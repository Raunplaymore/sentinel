"""Read a narrow, opt-in Codex exec trace without copying the conversation."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import BinaryIO

from sentinel_mac.installer.paths import unsafe_path
from sentinel_mac.models import SecurityEvent

VERSION = "0.173.0"
MAX_ROW = 4 * 1024 * 1024


def _opaque(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("missing identifier")
    return hashlib.sha256(value.encode()).hexdigest()[:24]


def _files(path: Path, depth: int = 0) -> Iterator[Path]:
    # Only YYYY/MM/DD/rollout-*.jsonl. Never recurse through a symlink.
    for entry in path.iterdir():
        if entry.is_symlink():
            continue
        if depth < 3:
            if len(entry.name) == (4 if depth == 0 else 2) and entry.name.isdigit() and entry.is_dir():
                yield from _files(entry, depth + 1)
        elif entry.match("rollout-*.jsonl") and entry.is_file():
            yield entry


def _parse(line: bytes) -> tuple[str, dict, str]:
    obj = json.loads(line)
    if not isinstance(obj, dict) or not isinstance(obj.get("payload"), dict) or not isinstance(obj.get("type"), str):
        raise ValueError("unknown format")
    return obj["type"], obj["payload"], str(obj.get("timestamp", ""))


def _event(line: bytes, sid: str) -> SecurityEvent | None:
    typ, fields, stamp = _parse(line)
    if typ == "session_meta":
        raise ValueError("unexpected session change")
    if typ != "response_item":
        return None
    kind = fields.get("type")
    if kind not in ("function_call", "function_call_output"):
        return None
    request = kind == "function_call"
    if request and fields.get("name") != "exec_command":
        raise ValueError("unsupported tool")
    call = _opaque(fields.get("call_id"))
    dt = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    if not dt.tzinfo:
        raise ValueError("missing timezone")
    return SecurityEvent(
        timestamp=dt,
        source="agent_log",
        actor_pid=0,
        actor_name="codex_cli",
        event_type="agent_request" if request else "agent_result",
        target="exec_command" if request else "tool_response",
        detail={
            "session": {"id": sid, "version": VERSION, "model": None, "cwd": None},
            "project_meta": None,
            "call_id": call,
            "stage": "requested" if request else "result_observed",
            "location": "unverified",
            "tool": "exec_command" if request else "tool_response",
        },
    )


class CodexReader:
    def __init__(self) -> None:
        self.positions: dict[Path, tuple[int, int, int]] = {}
        self.scanned: set[Path] = set()
        self.validated: dict[Path, tuple[int, int, int, int]] = {}
        self.state = "unknown"

    def scan(self, root: Path) -> Iterator[SecurityEvent]:
        if not root.is_absolute() or unsafe_path(root):
            raise ValueError("unsafe directory")
        self.state = "active"
        initial = root not in self.scanned
        seen = False
        for path in _files(root):
            seen = True
            try:
                if unsafe_path(path):
                    raise ValueError("unsafe file")
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as stream:
                    info = os.fstat(fd)
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise ValueError("not an isolated log")
                    signature = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
                    if self.validated.get(path) == signature:
                        continue
                    yield from self._read(path, stream, info, initial)
                    if self.positions[path][2] == info.st_size and self.state == "active":
                        self.validated[path] = signature
            except (ValueError, RecursionError, OverflowError):
                self.state = "unsupported_format"
            except OSError as exc:
                self.state = "permission_denied" if isinstance(exc, PermissionError) else "error"
        if not seen:
            self.state = "no_session"
        self.scanned.add(root)

    def _read(self, path: Path, stream: BinaryIO, info: os.stat_result, initial: bool) -> Iterator[SecurityEvent]:
        identity = info.st_dev, info.st_ino
        old = self.positions.get(path)
        offset = old[2] if old else (info.st_size if initial else 0)
        if old and (identity != old[:2] or info.st_size < offset):
            offset = 0
            self.state = "replaced"
        self.positions[path] = (*identity, offset)
        header = stream.readline(MAX_ROW)
        if not header.endswith(b"\n"):
            self.state = "incomplete_header"
            return
        typ, fields, _ = _parse(header)
        if (
            typ != "session_meta"
            or fields.get("cli_version") != VERSION
            or fields.get("source") != "exec"
            or fields.get("originator") != "codex_exec"
        ):
            raise ValueError("unsupported header")
        sid = _opaque(fields.get("id"))
        project = fields.get("cwd")
        project_id = _opaque(project) if isinstance(project, str) and project else None
        stream.seek(max(stream.tell(), offset))
        self.positions[path] = (*identity, stream.tell())
        while stream.tell() < info.st_size:
            line = stream.readline(MAX_ROW)
            if not line.endswith(b"\n"):
                if len(line) >= MAX_ROW:
                    raise ValueError("oversize row")
                break
            self.positions[path] = (*identity, stream.tell())
            try:
                event = _event(line, sid)
            except (ValueError, RecursionError, OverflowError):
                self.state = "unsupported_record"
                continue
            if event:
                event.detail["project_id"] = project_id
                yield event
