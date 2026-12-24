"""Read-only local correlations. Command evidence is never process attribution."""
from __future__ import annotations

import ast
import hashlib
import os
import re
import shlex
import stat
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import BinaryIO
from urllib.parse import unquote

from sentinel_mac.collectors.codex import MAX_ROW, _files, _parse, local_actor
from sentinel_mac.commands.codex_scope import _message
from sentinel_mac.installer.paths import unsafe_path

_STAMP = re.compile(rb'"timestamp"\s*:\s*"([^"]{18,40})"')
_TEMP = re.compile(r"\.!(?:\d+)!([^/]+)")
_LITERAL = r"""[\w./+-]+"""


def _stamp(line: bytes) -> float:
    m = _STAMP.search(line[:128])
    if not m:
        raise ValueError
    return datetime.fromisoformat(m[1].decode().replace("Z", "+00:00")).timestamp()


def _seek(stream: BinaryIO, size: int, start: float) -> None:
    """Seek near the requested time without reading years of conversation."""
    lo, hi = stream.tell(), size
    while hi - lo > 262144:
        mid = (lo + hi) // 2
        stream.seek(mid)
        stream.readline(MAX_ROW)
        pos = stream.tell()
        if pos >= hi or _stamp(stream.readline(128)) >= start:
            hi = mid
        else:
            lo = pos
    stream.seek(lo)


def _loop(line: str) -> tuple[str, list[str]]:
    """Recognize literal pairs in a simple Python loop without executing them."""
    if len(line) > 2048 or not line.startswith("for ") or not line.endswith(":"):
        return "", []
    try:
        tree = ast.parse(line + " pass")
    except (SyntaxError, ValueError, RecursionError):
        return "", []
    node = tree.body[0]
    if (not isinstance(node, ast.For) or not isinstance(node.iter, ast.List)
            or not isinstance(node.target, ast.Tuple) or not node.target.elts
            or not isinstance(node.target.elts[0], ast.Name)):
        return "", []
    keys = []
    for pair in node.iter.elts:
        if (not isinstance(pair, ast.Tuple) or not pair.elts or not isinstance(pair.elts[0], ast.Constant)
                or not isinstance(pair.elts[0].value, str) or not re.fullmatch(r"[\w-]+", pair.elts[0].value)):
            return "", []
        keys.append(pair.elts[0].value)
    return node.target.elts[0].id, keys


def _topic(item: dict) -> str:
    text = _message(item)
    for tag, pattern in (("review", r"수정하지|변경하지|read.only|do not edit"),
                         ("transition", "롤백|업그레이드"), ("release", "배포|출시|빌드"),
                         ("test", "검증|테스트"), ("develop", "개발|구현|수정|프로토타입")):
        if re.search(pattern, text):
            return tag
    return ""


def _writes(item: dict) -> dict[str, str]:
    """Only hints from literal targets. Never evaluate shell or Python input."""
    args, cwd = item.get("command"), item.get("cwd")
    if not isinstance(cwd, str) or not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        return {}
    if cwd.startswith("file:///"):
        cwd = unquote(cwd[7:])
    if not os.path.isabs(cwd) or len(args) != 3 or args[1] not in ("-lc", "-c"):
        return {}
    if os.path.basename(args[0]) not in ("bash", "sh", "zsh") or len(args[2]) > 65536:
        return {}
    found: dict[str, str] = {}
    paths: dict[str, list[str]] = {}
    loop: tuple[str, list[str]] = ("", [])
    end = ""
    for line in args[2].splitlines():
        if end:
            if line == end:
                end = ""
                paths.clear()
                loop = ("", [])
            elif end.startswith("PY"):
                if line.startswith("for "):
                    loop = _loop(line)
                dynamic = re.fullmatch(r"""(\w+)\s*=\s*Path\(['"]([\w./-]+)['"]\s*\+\s*(\w+)\s*\+\s*['"]([.\w-]+)['"]\)""", line.strip())
                if dynamic and loop[0] == dynamic[3]:
                    paths[dynamic[1]] = [os.path.normpath(os.path.join(cwd, dynamic[2] + k + dynamic[4])) for k in loop[1]]
                mode = re.fullmatch(r"(\w+)\.chmod\(0o([0-7]{3,4})\)", line.strip())
                if mode and int(mode[2], 8) & 0o111:
                    for target in paths.get(mode[1], []):
                        if target in found:
                            found[target] = "script_mode"
                var = re.fullmatch(rf"""(\w+)\s*=\s*(?:Path\()?['"]({_LITERAL})['"]\)?""", line.strip())
                if var:
                    paths[var[1]] = [os.path.normpath(os.path.join(cwd, var[2]))]
                write = re.match(r"""\s*(?:(\w+)\.write_(?:text|bytes)\(|open\((\w+),\s*['"]w['"]\).write\()""", line)
                if write and (key := write[1] or write[2]) in paths:
                    for target in paths[key]:
                        found[target] = "script"
            continue
        for cd in re.finditer(rf"(?:^|&&|;)\s*cd\s+({_LITERAL})(?=\s|;|$)", line):
            cwd = os.path.normpath(os.path.join(cwd, cd[1]))
        cat = re.search(rf"""(?:^|;)\s*cat\s*>\s*['"]?({_LITERAL})['"]?\s*<<""", line)
        if cat:
            found[os.path.normpath(os.path.join(cwd, cat[1]))] = "write"
        here = re.search(r"""<<\s*['"]?(\w+)['"]?\s*$""", line)
        if here:
            end = here[1]
        if line.startswith("chmod "):
            parts = shlex.split(line)
            if len(parts) >= 3 and (re.fullmatch(r"[ugoa]*[+]\w*x\w*", parts[1])
                                    or (re.fullmatch("[0-7]{3,4}", parts[1]) and int(parts[1], 8) & 0o111)):
                for name in parts[2:]:
                    target = os.path.normpath(os.path.join(cwd, name))
                    if target in found:
                        found[target] = "write_mode"
        if line.startswith(("sed -i ", "open -a Terminal ")):
            parts = shlex.split(line)
            for path in parts[3:]:
                if re.fullmatch(_LITERAL, path):
                    found[os.path.normpath(os.path.join(cwd, path))] = "launch" if parts[0] == "open" else "replace"
    return found


def _history(root: Path, targets: dict[str, list[dict]], hits: dict) -> None:
    if not targets or not root.is_absolute() or unsafe_path(root):
        return
    earliest = min(r["at"] for events in targets.values() for r in events) - 6
    budget = 64 * 1024 * 1024
    files = sorted((p for p in _files(root) if p.stat().st_mtime >= earliest),
                   key=lambda p: p.stat().st_mtime, reverse=True)
    for path in files[:96]:
        if budget <= 0:
            return
        try:
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or unsafe_path(path):
                    continue
                header = stream.readline(min(MAX_ROW, budget))
                budget -= len(header)
                typ, meta, _ = _parse(header)
                base = meta.get("cwd")
                if typ != "session_meta" or not local_actor(meta) or not isinstance(base, str) or not os.path.isabs(base):
                    continue
                times = [r["at"] for name, events in targets.items() if name.startswith(base + "/") for r in events]
                if not times or _stamp(header) > max(times) + 5:
                    continue
                start, stop = min(times) - 6, max(times) + 125
                topics: dict[str, str] = {}
                _seek(stream, info.st_size, start - 900)
                while budget > 0 and stream.tell() < info.st_size:
                    line = stream.readline(min(budget, MAX_ROW))
                    budget -= len(line)
                    if not line.endswith(b"\n"):
                        break
                    if (b'"CommandExecution"' not in line and b'"UserMessage"' not in line) or b'"item_completed"' not in line:
                        continue
                    at = _stamp(line)
                    if at > stop:
                        break
                    kind, payload, _ = _parse(line)
                    item = payload.get("item")
                    turn = payload.get("turn_id")
                    if not isinstance(turn, str) or not turn:
                        continue
                    if (kind == "event_msg" and payload.get("type") == "item_completed" and isinstance(item, dict)
                            and item.get("type") == "UserMessage" and payload.get("thread_id") == meta.get("id")):
                        topics[turn] = _topic(item)
                        continue
                    if (at < start or kind != "event_msg" or payload.get("type") != "item_completed"
                            or not isinstance(item, dict) or item.get("type") != "CommandExecution"
                            or item.get("status") != "completed" or item.get("exit_code") != 0
                            or not meta.get("id") or payload.get("thread_id") != meta["id"]):
                        continue
                    duration = item.get("duration")
                    seconds = duration.get("secs") if isinstance(duration, dict) else None
                    if type(seconds) is not int or not 0 <= seconds <= 120:
                        continue
                    try:
                        writes = _writes(item)
                    except ValueError:
                        continue
                    for target, method in writes.items():
                        if not target.startswith(base + "/"):
                            continue
                        for row in targets.get(target, ()):
                            if not at - seconds - 2 <= row["at"] <= at + 5:
                                continue
                            if row["display"] != os.path.basename(target):
                                if method != "replace":
                                    continue
                                method_here = "temporary"
                            else:
                                method_here = method
                            hits[row["event_id"]].append((method_here, at, topics.get(turn, "")))
        except (ValueError, OSError, OverflowError, RecursionError):
            continue


def correlate(files: list[tuple[dict, str, dict]], edits: list[tuple[dict, dict]], roots: list[Path]) -> None:
    by_token: dict[str, list[dict]] = defaultdict(list)
    for edit, _ in edits:
        token = edit.pop("_file_token", None)
        if token and edit.get("explanation"):
            by_token[token].append(edit)
    targets: dict[str, list[dict]] = defaultdict(list)
    hits: dict[str, list] = defaultdict(list)
    for row, path, detail in files:
        op = row["event_type"]
        matches = [e for e in by_token[row["token"]] if op in ("file_create", "file_modify", "file_delete")
                   and abs(e["at"] - row["at"]) <= 3
                   and (e["detail"].get("activity") == "file_delete") == (op == "file_delete")]
        flags = row["detail"]
        if len(matches) == 1:
            edit = matches[0]
            note = edit["explanation"]
            state = note.get("scope", {}).get("state")
            flags.update(codex_link="edit", linked_at=edit["at"], linked_id=edit["event_id"])
            if state in ("check", "preserve") or note["review"] or edit["detail"].get("cautions"):
                flags["linked_risk"] = True
            elif (state == "related" and op in ("file_create", "file_modify")
                  and row["target_kind"] in ("document", "source") and row["severity"] == "info"
                  and ((row["actor_name"] == "unknown" and row["attribution"] == "unknown")
                       or (row["actor_name"].lower() in ("codex", "codex-cli", "codex_desktop")
                           and row["attribution"] == "writable_fd"))
                  and not any(detail.get(k) for k in ("sensitive", "custom_rule", "executable", "boundary", "rename_into"))
                  and detail.get("allowed") is not False):
                flags["routine_reason"] = "related_edit"
        elif len(matches) > 1:
            flags["codex_link"] = "ambiguous"
        elif op in ("file_create", "file_modify") and not flags.get("routine_reason") and row["severity"] != "info" and row["target_kind"] not in ("cache", "telemetry"):
            temp = _TEMP.fullmatch(os.path.basename(path))
            target = os.path.join(os.path.dirname(path), temp[1]) if temp else path
            targets[target].append(row)
    for root in set(roots):
        try:
            _history(root, targets, hits)
        except (OSError, ValueError):
            continue
    for group in targets.values():
        for row in group:
            found = hits[row["event_id"]]
            if len(found) == 1:
                row["detail"].update(codex_link=found[0][0], linked_at=found[0][1], request_topic=found[0][2])
            elif found:
                row["detail"]["codex_link"] = "ambiguous"


def file_token(path: str) -> str:
    return hashlib.sha256(path.encode()).hexdigest().upper()
