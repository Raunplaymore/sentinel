"""Bounded macOS file-operation evidence. No raw trace or privilege in the daemon."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import psutil
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from sentinel_mac.installer.paths import resolve_data_dir, unsafe_path

_NAME = re.compile(r"[\w.-]{1,64}")
_LINE = re.compile(
    r"^\s*(\d\d:\d\d:\d\d\.\d{6})\s+(rename(?:at|atx_np)?|unlink(?:at)?|open(?:at)?|WrData\[\w+\])\s+"
    r"(.*?)\s+\d+\.\d{6}\s+(?:W\s+)?([\w.-]+)\.\d+\s*$"
)
_FILE = "file-trace-v1.json"
_KINDS = {"unlink", "rename_out", "rename_into", "write", "truncate"}


@dataclass(frozen=True)
class Hit:
    at: float
    operation: str
    actor: str


class Moves(FileSystemEventHandler):
    """Retain only sources of moves to this exact destination, in memory."""

    def __init__(self, target: str):
        self.target = target
        self.incoming: deque[tuple[float, str]] = deque(maxlen=2048)

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory and os.fsdecode(event.dest_path) == self.target:
            self.incoming.append((time.time(), os.fsdecode(event.src_path)))


def parse(line: str, day: float, target: str, moves: list[tuple[float, str]]) -> Hit | None:
    """fs_usage's numeric suffix is a thread ID. Do not present it as a PID."""
    match = _LINE.fullmatch(line)
    if not match:
        return None
    clock, op, fields, actor = match.groups()
    if not _NAME.fullmatch(actor) or re.search(r"\[\s*\d+\]", fields):
        return None
    try:
        stamp = datetime.strptime(clock, "%H:%M:%S.%f").time()
        at = datetime.combine(datetime.fromtimestamp(day).date(), stamp).timestamp()
    except (ValueError, OverflowError, OSError):
        return None
    if day - at > 43200:
        at += 86400
    elif at - day > 43200:
        at -= 86400
    if op.startswith("rename"):
        if fields == target:
            return Hit(at, "rename_out", actor)
        # fs_usage often prints only the source. Require a matching,
        # independently observed move, not a shared directory or basename.
        links = [src for when, src in moves if src == fields and -0.05 <= when - at <= 1.5]
        if len(links) == 1:
            return Hit(at, "rename_into", actor)
    if op.startswith("unlink") and fields == target:
        return Hit(at, "unlink", actor)
    if op.startswith("open") and re.fullmatch(r"F=\d+\s+\([A-Z_]*T[A-Z_]*\)\s+" + re.escape(target), fields):
        return Hit(at, "truncate", actor)
    if op.startswith("WrData") and re.fullmatch(r"D=\S+\s+B=\S+\s+/dev/\S+\s+" + re.escape(target), fields):
        return Hit(at, "write", actor)
    return None


def token(target: str) -> str:
    return hashlib.sha256(target.encode()).hexdigest().upper()


def save(folder: Path, target: str, hits: list[Hit]) -> None:
    """Replace the last opt-in trace, never rewrite daily audit data."""
    if unsafe_path(folder) or len(hits) > 2048:
        raise ValueError("Unsafe location or too many results")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    name = None
    try:
        with tempfile.NamedTemporaryFile(dir=folder, mode="w", delete=False) as temp:
            name = temp.name
            json.dump({"token": token(target), "hits": [vars(hit) for hit in hits]}, temp)
        os.replace(temp.name, folder / _FILE)
    finally:
        if name is not None:
            Path(name).unlink(missing_ok=True)


def load(folder: Path, end: float) -> tuple[str, list[Hit]]:
    """Invalid, stale or unreadable evidence must not break the dashboard."""
    path = folder / _FILE
    try:
        if unsafe_path(path):
            return "", []
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
            info = os.fstat(f.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
                or info.st_nlink != 1
            ):
                return "", []
            data = json.loads(f.read(524289))
        digest, rows = data["token"], data["hits"]
        if not re.fullmatch("[A-F0-9]{64}", digest) or not isinstance(rows, list) or len(rows) > 2048:
            return "", []
        hits = []
        for row in rows:
            hit = Hit(**row)
            if not _NAME.fullmatch(hit.actor) or hit.operation not in _KINDS or type(hit.at) not in (float, int):
                return "", []
            if end - 86400 <= hit.at <= end:
                hits.append(hit)
        return digest, hits
    except (OSError, KeyError, TypeError, ValueError, OverflowError, RecursionError):
        return "", []


def correlate(events: list[dict], evidence: tuple[str, list[Hit]]) -> None:
    """Only one-to-one operation matches. Keep the original risk and event ID."""
    digest, hits = evidence
    if not hits:
        return
    kinds = {
        "file_delete": {"unlink", "rename_into"},
        "file_move": {"rename_out"},
        "file_modify": {"write", "truncate"},
        "file_create": {"write", "truncate"},
    }
    rows = [r for r in events if r["source"] == "fs_watcher" and r["target_known"] and r["token"] == digest]
    pairs: dict[int, list[int]] = {}
    used: set[int] = set()
    ambiguous: set[int] = set()
    for i, row in enumerate(rows):
        operations = kinds.get(row["event_type"], set())
        if row["event_type"] == "file_move" and row.get("detail", {}).get("arrival"):
            operations = {"rename_into"}
        for j, hit in enumerate(hits):
            if hit.operation in operations and -0.05 <= row["at"] - hit.at <= 1.5:
                pairs.setdefault(i, []).append(j)
                if j in used:
                    ambiguous.add(j)
                used.add(j)
    for i, indices in pairs.items():
        if any(j in ambiguous for j in indices):
            continue
        matches = [hits[j] for j in indices]
        if len({h.actor for h in matches}) != 1:
            continue
        ops = {h.operation for h in matches}
        if len(ops) > 1 and ops != {"write", "truncate"}:
            continue
        op = "truncate" if "truncate" in ops else matches[0].operation
        if rows[i].get("replacement") and op == "unlink":
            continue
        rows[i].update(actor_name=matches[0].actor, attribution="trace_" + op)
        if op == "rename_into" and rows[i]["event_type"] == "file_delete":
            rows[i]["replacement"] = True


def capture(targets: list[Path], pids: list[int], seconds: int) -> dict[str, list[Hit]]:
    """One bounded system prompt. Only validated numeric arguments run elevated."""
    if sys.platform != "darwin" or not 1 <= seconds <= 90 or not 1 <= len(pids) <= 8 or not targets:
        raise ValueError("Expected macOS, 1–8 PIDs and 1–90 seconds")
    if any(type(p) is not int or p <= 1 for p in pids) or type(seconds) is not int:
        raise ValueError("Invalid selection")
    processes = [psutil.Process(pid) for pid in pids]
    if not os.getuid() or any(p.uids().real != os.getuid() for p in processes):
        raise ValueError("Choose processes owned by the current non-root user")
    observer = Observer()
    handlers: dict[str, Moves] = {}
    for path in targets:
        if not path.is_absolute() or not path.parent.is_dir() or path.is_dir() or path.is_symlink():
            raise ValueError("Expected a file in an existing directory")
        target = str(path.parent.resolve() / path.name)
        handler = Moves(target)
        handlers[target] = handler
        observer.schedule(handler, str(Path(target).parent), recursive=False)
    # No path, file name, regex or environment variable supplied by the user
    # enters the administrator command. Filtering and matching run unprivileged.
    args = " ".join(str(pid) for pid in pids)
    command = f"set -o pipefail; /usr/bin/fs_usage -w -t {seconds} -f filesys {args} | /usr/bin/head -c 8388609"
    script = 'do shell script "' + command + '" with administrator privileges'
    observer.start()
    try:
        result = subprocess.run(
            ["/usr/bin/osascript", "-e", script],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=seconds + 150,
            check=True,
        )
        end = time.time()
        time.sleep(1.5)
    finally:
        observer.stop()
        observer.join()
    if len(result.stdout) > 8388608:
        raise ValueError("Trace too large")
    if not all(p.is_running() for p in processes):
        raise ValueError("Process ended or PID changed during observation")
    records: dict[str, list[Hit]] = {target: [] for target in handlers}
    for raw in result.stdout.splitlines():
        line = raw.decode("utf-8", "replace")
        for target, handler in handlers.items():
            hit = parse(line, end, target, list(handler.incoming))
            if hit and end - seconds - 3 <= hit.at <= end + 0.1:
                records[target].append(hit)
    return records


def dispatch(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="sentinel trace-file", description="One-shot macOS file attribution (administrator prompt)"
    )
    parser.add_argument("target", type=Path)
    parser.add_argument("--pid", required=True, type=int, action="append")
    parser.add_argument("--seconds", type=int, default=45)
    parser.add_argument(
        "--remember", action="store_true", help="Replace the last local Monitor trace with matched metadata"
    )
    args = parser.parse_args(argv)
    try:
        target, hits = next(iter(capture([args.target.expanduser().absolute()], args.pid, args.seconds).items()))
        if hits and args.remember:
            save(resolve_data_dir(), target, hits)
        print(json.dumps({"token": token(target), "observations": [vars(h) for h in hits]}))
    except (OSError, ValueError, psutil.Error, subprocess.SubprocessError) as error:
        print(
            f"File trace unavailable ({type(error).__name__}). Check the target, current-user PID and authorization.",
            file=sys.stderr,
        )
        return 1
    return 0
