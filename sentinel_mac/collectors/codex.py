"""Read opt-in Codex CLI and Desktop tool metadata without copying the conversation."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import BinaryIO

from sentinel_mac.collectors.codex_actions import actions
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


# Some Desktop tool results contain multi-megabyte inline screenshots.
# Compact long base64 runs *after* the result identifier. The sentinel
# character is invalid outside a JSON string, so malformed framing still
# fails the normal JSON decoder. Never decode images or persist the output.
_ENCODED_RUN = re.compile(rb"[A-Za-z0-9+/_=-]{1024,}")


def _large_result(stream: BinaryIO, first: bytes) -> tuple[str, dict, str] | None:
    """Consume exactly one long line. Defer incomplete writes until a newline arrives."""
    header = first[:4096]
    output = re.search(rb'"output"\s*:', header)
    compact = bytearray()
    start = 0
    if output and b'"call_id"' in header[:output.start()]:
        start = output.end()
        compact.extend(header[:start])
    chunk = first
    while chunk:
        if compact:
            compact.extend(_ENCODED_RUN.sub(b"~", memoryview(chunk)[start:]))
            start = 0
            if len(compact) > 256 * 1024:
                compact.clear()
        if chunk.endswith(b"\n"):
            if not compact:
                raise ValueError("unsupported oversized record")
            kind, result, stamp = _parse(bytes(compact))
            if (kind != "response_item" or result.get("type") not in ("function_call_output", "custom_tool_call_output")
                    or "output" not in result or output is None
                    or not isinstance(result.get("call_id"), str)
                    or len(result["call_id"]) > 512 or result["call_id"].encode() not in header[:output.start()]):
                raise ValueError("unsupported oversized result")
            return kind, result, stamp
        chunk = stream.readline(64 * 1024)
    return None


def _event(typ: str, fields: dict, stamp: str, sid: str, desktop: bool) -> SecurityEvent | None:
    if typ == "session_meta":
        raise ValueError("unexpected session change")
    if typ != "response_item":
        return None
    kind = fields.get("type")
    if desktop and kind in ("custom_tool_call", "custom_tool_call_output"):
        request = kind == "custom_tool_call"
    elif kind in ("function_call", "function_call_output"):
        request = kind == "function_call"
    else:
        return None
    if request and not desktop and fields.get("name") != "exec_command":
        raise ValueError("unsupported tool")
    # Never serialize arbitrary tool identifiers, arguments, or output.
    tool = "desktop_tool" if desktop else "exec_command"
    if not request:
        tool = "tool_response"
    call = _opaque(fields.get("call_id"))
    dt = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    if not dt.tzinfo:
        raise ValueError("missing timezone")
    return SecurityEvent(
        timestamp=dt,
        source="agent_log",
        actor_pid=0,
        actor_name="codex_desktop" if desktop else "codex_cli",
        event_type="agent_request" if request else "agent_result",
        target=tool,
        detail={
            "session": {"id": sid, "version": None if desktop else VERSION, "model": None, "cwd": None},
            "project_meta": None,
            "call_id": call,
            "stage": "requested" if request else "result_observed",
            "location": "unverified",
            "tool": tool,
        },
    )


def local_actor(fields: dict) -> str | None:
    """Recognize local interactive session headers, separate from versioned exec logs."""
    source, origin = fields.get("source"), fields.get("originator")
    if source == "cli" and origin == "codex-tui":
        return "codex_cli"
    if origin in ("Codex Desktop", "codex_work_desktop") and source == "vscode":
        return "codex_desktop"
    if isinstance(source, dict) and origin in ("Codex Desktop", "codex_work_desktop", "codex-tui"):
        agent = source.get("subagent")
        spawn = agent.get("thread_spawn") if isinstance(agent, dict) else None
        if isinstance(spawn, dict):
            parent = spawn.get("parent_thread_id")
            if isinstance(parent, str) and parent and parent != fields.get("id"):
                return "codex_subagent"
    return None


def _subagent_body(stream: BinaryIO, fields: dict) -> bool:
    """Skip only a verified parent history. Ordinals count JSONL rows from header 0."""
    ordinal = fields.get("subagent_history_start_ordinal")
    if ordinal is None:
        # Older writers can start directly with child records. Never interpret
        # a copied session as child activity when its boundary is unknown.
        start = stream.tell()
        first = stream.readline(MAX_ROW)
        stream.seek(start)
        if first.endswith(b"\n") and _parse(first)[0] == "session_meta":
            raise ValueError("missing subagent history boundary")
        return True
    if type(ordinal) is not int or ordinal < 2:
        raise ValueError("invalid subagent history ordinal")
    parent = fields["source"]["subagent"]["thread_spawn"]["parent_thread_id"]
    for index in range(1, ordinal + 1):
        line = stream.readline(MAX_ROW)
        if index not in (1, ordinal):
            # Parent tool outputs may exceed MAX_ROW. Do not decode or retain them.
            while line and not line.endswith(b"\n"):
                line = stream.readline(MAX_ROW)
        if not line.endswith(b"\n"):
            if len(line) >= MAX_ROW:
                raise ValueError("oversized history marker")
            return False
        if index == 1:
            record, data, _ = _parse(line)
            if record != "session_meta" or data.get("id") != parent or fields.get("parent_thread_id", parent) != parent:
                raise ValueError("unexpected copied parent")
        elif index == ordinal:
            record, data, _ = _parse(line)
            if (record != "event_msg" or data.get("type") != "thread_settings_applied"
                    or data.get("thread_id") != fields["id"]):
                raise ValueError("unexpected subagent history boundary")
    return True


class CodexReader:
    def __init__(self, *, desktop: bool = False) -> None:
        self.desktop = desktop
        self.supported: set[Path] = set()
        self.positions: dict[Path, tuple[int, int, int]] = {}
        self.scanned: set[Path] = set()
        self.validated: dict[Path, tuple[int, int, int, int]] = {}
        self.state = "unknown"
        # Offsets only. Never put request text or raw thread/turn IDs in Sentinel logs.
        self.requests: dict[tuple[str, str], list[int]] = {}

    def watch_missing(self, root: Path) -> bool:
        """Record an empty first scan only when the configured root is truly absent."""
        try:
            if not root.is_absolute() or unsafe_path(root):
                return False
            root.lstat()
        except FileNotFoundError:
            self.scanned.add(root)
            return True
        except OSError:
            pass  # Never treat permission errors as proof that there is no history.
        return False

    def scan(self, root: Path) -> Iterator[SecurityEvent]:
        if not root.is_absolute() or unsafe_path(root):
            raise ValueError("unsafe directory")
        self.state = "active"
        initial = root not in self.scanned
        seen = False
        matched = False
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
                        matched |= path in self.supported
                        continue
                    self.supported.discard(path)
                    yield from self._read(path, stream, info, initial)
                    matched |= path in self.supported
                    if self.positions[path][2] == info.st_size and self.state == "active":
                        self.validated[path] = signature
            except (ValueError, RecursionError, OverflowError):
                self.state = "unsupported_format"
            except OSError as exc:
                self.state = "permission_denied" if isinstance(exc, PermissionError) else "error"
        if not seen or (self.desktop and not matched and self.state == "active"):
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
        if self.desktop:
            if typ != "session_meta":
                raise ValueError("invalid Desktop header")
            if not local_actor(fields):
                # Ignore unrelated producers.
                self.positions[path] = (*identity, info.st_size)
                return
        elif (
            typ != "session_meta"
            or fields.get("cli_version") != VERSION
            or fields.get("source") != "exec"
            or fields.get("originator") != "codex_exec"
        ):
            raise ValueError("unsupported header")
        actor = local_actor(fields) if self.desktop else None
        sid = _opaque(fields.get("id"))
        if actor == "codex_subagent" and (not old or offset <= len(header)):
            # A partial or mismatched prefix must be checked again on the next
            # poll, even if the daemon first saw the file midway through a copy.
            self.positions[path] = (*identity, 0)
            if not _subagent_body(stream, fields):
                self.state = "incomplete_header"
                return
        self.supported.add(path)
        project = fields.get("cwd")
        project_id = _opaque(project) if isinstance(project, str) and project else None
        stream.seek(max(stream.tell(), offset))
        self.positions[path] = (*identity, stream.tell())
        while stream.tell() < info.st_size:
            line = stream.readline(MAX_ROW)
            try:
                if not line.endswith(b"\n"):
                    if len(line) < MAX_ROW:
                        break
                    large = _large_result(stream, line)
                    if large is None:
                        break
                    record, payload, stamp = large
                else:
                    record, payload, stamp = _parse(line)
                self.positions[path] = (*identity, stream.tell())
                if self.desktop and record == "event_msg":
                    turn = payload.get("turn_id")
                    key = (sid, _opaque(turn)) if isinstance(turn, str) and turn else None
                    item = payload.get("item")
                    if key and payload.get("type") in ("task_complete", "turn_aborted", "task_started"):
                        self.requests.pop(key, None)
                    if (key and actor != "codex_subagent" and payload.get("type") == "item_completed"
                            and payload.get("thread_id") == fields.get("id") and isinstance(item, dict)
                            and item.get("type") == "UserMessage"):
                        if len(self.requests) >= 512 and key not in self.requests:
                            self.requests.pop(next(iter(self.requests)))
                        refs = self.requests.setdefault(key, [])
                        if len(refs) < 17:
                            refs.append(stream.tell() - len(line))
                    for completed in actions(payload, stamp, sid, project):
                        if key and self.requests.get(key) and completed.detail["activity"].startswith("file_"):
                            completed.detail["request_offsets"] = list(self.requests[key])
                        if actor:
                            completed.actor_name = actor
                        completed.detail["record_offset"] = stream.tell() - len(line)
                        completed.detail["project_id"] = project_id
                        yield completed
                    continue
                event = _event(record, payload, stamp, sid, self.desktop)
            except (ValueError, RecursionError, OverflowError):
                self.positions[path] = (*identity, stream.tell())
                self.state = "unsupported_record"
                continue
            if event:
                if actor:
                    event.actor_name = actor
                event.detail["project_id"] = project_id
                yield event
