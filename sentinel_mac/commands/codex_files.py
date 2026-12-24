"""Resolve local display labels from Codex receipts. Never read the affected files."""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import stat
import unicodedata
from pathlib import Path
from urllib.parse import unquote, urlsplit

from sentinel_mac.collectors.codex import MAX_ROW, _files, _opaque, _parse, local_actor
from sentinel_mac.collectors.codex_actions import actions
from sentinel_mac.commands.codex_diff import comparison
from sentinel_mac.commands.codex_link import file_token
from sentinel_mac.commands.codex_plan import plan_scope
from sentinel_mac.commands.codex_scope import Requests, assess
from sentinel_mac.commands.codex_summary import explain
from sentinel_mac.commands.monitor_protection import _security
from sentinel_mac.installer.paths import unsafe_path

# Old events have no byte offset. Scan only the recent tail of matching sessions.
MAX_HISTORY = 64 * 1024 * 1024


def _safe(s: str) -> str:
    return "".join(c if unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Zl", "Zp") else "�" for c in s)


def _label(path: str, base: str) -> str:
    full = os.path.normpath(os.path.join(base, path))
    if os.path.commonpath([full, base]) != base:
        return "폴더 밖 · " + _safe(os.path.basename(full))
    return _safe(os.path.relpath(full, base))


def _metrics(change: dict) -> dict:
    body = change.get("content")
    if change.get("type") in ("add", "delete") and isinstance(body, str):
        count = len(body.splitlines())
        return {"added": count if change["type"] == "add" else 0, "removed": count if change["type"] == "delete" else 0}
    patch = change.get("unified_diff")
    if not isinstance(patch, str):
        return {}
    added = removed = 0
    lines: list[int] = []
    for line in patch.splitlines():
        if line.startswith("@@"):
            match = re.match(r"@@ -[0-9]+(?:,[0-9]+)? \+([0-9]{1,9})(?:,[0-9]+)? @@", line)
            if match and len(lines) < 5:
                lines.append(int(match[1]))
        elif lines and line.startswith("+"):
            added += 1
        elif lines and line.startswith("-"):
            removed += 1
    return dict(added=added, removed=removed, hunks=lines) if lines else {}


def _operands(item: dict, base: str) -> list[str]:
    # Only explicit literal operands of a single command. No evaluation, expansion or globbing.
    args = item.get("command")
    cwd = item.get("cwd")
    if not isinstance(args, list) or not args or not all(isinstance(x, str) for x in args) or not isinstance(cwd, str):
        return []
    if cwd.startswith("file:///"):
        cwd = unquote(urlsplit(cwd).path)
    if not os.path.isabs(cwd):
        return []
    if os.path.basename(args[0]) in ("sh", "bash", "zsh"):
        if len(args) != 3 or args[1] not in ("-lc", "-c") or re.search(r"[\n\r;&|<>`$*?{}()~\[\]#]", args[2]):
            return []
        args = shlex.split(args[2])
    if not args:
        return []
    tool = os.path.basename(args[0])
    if tool not in ("rm", "unlink", "rmdir", "touch", "mv", "cp", "mkdir"):
        return []
    names = args[1:]
    if names and names[0] == "--":
        names = names[1:]
    if names and tool == "rm" and re.fullmatch("-[rfRiIv]+", names[0]):
        names = names[1:]
    if len(names) != (2 if tool in ("cp", "mv") else 1) or any(not n or n.startswith("-") for n in names):
        return []
    return [_label(os.path.join(cwd, n), base) for n in names]


def _descriptions(item: dict, base: str) -> dict[str, dict]:
    result = {}
    if item.get("type") == "FileChange" and isinstance(item.get("changes"), dict):
        for name, change in item["changes"].items():
            if not isinstance(name, str) or not isinstance(change, dict):
                continue
            dest = change.get("move_path") or name
            if not isinstance(dest, str):
                continue
            key = _opaque(dest)
            edit = dict(path=_label(dest, base), **_metrics(change))
            if dest != name:
                edit["previous"] = _label(name, base)
            result[key] = edit
    elif item.get("type") == "CommandExecution":
        paths = _operands(item, base)
        if paths:
            result["command"] = dict(path=paths[-1], previous=paths[0] if len(paths) == 2 else None, operand=True)
    return result


def resolve(pending: list[tuple[dict, dict]], root: Path, *, compare: bool = False) -> None:
    if not pending or not root.is_absolute() or "\0" in str(root) or unsafe_path(root):
        return
    groups: dict[str, dict] = {}
    for row, detail in pending:
        session = detail.get("session") or {}
        sid = session.get("id") if isinstance(session, dict) else None
        if not isinstance(sid, str) or not re.fullmatch("[a-f0-9]{24}", sid):
            continue
        key = (row["at"], detail.get("activity"), row["token"], detail.get("project_id"), detail.get("outcome"))
        if not all(isinstance(k, str) for k in key[1:]):
            continue
        groups.setdefault(sid, {}).setdefault(key, []).append((row, detail.get("record_offset")))
    budget = MAX_HISTORY
    remaining = MAX_HISTORY
    references = {id(row): detail.get("request_offsets") for row, detail in pending}
    try:
        files = sorted(_files(root), key=lambda f: f.stat().st_mtime, reverse=True)
    except OSError:
        return
    for path in files:
        if not groups:
            return
        try:
            if unsafe_path(path):
                continue
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    continue
                header = stream.readline(MAX_ROW)
                typ, fields, _ = _parse(header)
                if typ != "session_meta" or not local_actor(fields):
                    continue
                sid = _opaque(fields.get("id"))
                base = fields.get("cwd")
                if sid not in groups or not isinstance(base, str) or not os.path.isabs(base):
                    continue
                project_id = _opaque(base)
                base = os.path.normpath(base)
                entries = groups.pop(sid)
                offsets = {off for rows in entries.values() for _, off in rows if type(off) is int and 0 <= off < info.st_size}
                if budget > 0 and any(off is None for rows in entries.values() for _, off in rows):
                    start = max(stream.tell(), info.st_size - budget)
                    stream.seek(start)
                    budget -= info.st_size - start
                    while stream.tell() < info.st_size:
                        pos = stream.tell()
                        line = stream.readline(MAX_ROW)
                        if not line:
                            break
                        if b'"FileChange"' in line:
                            offsets.add(pos)
                requests = Requests(stream, fields, max(offsets, default=0), remaining)
                child = local_actor(fields) == "codex_subagent"
                for pos in sorted(offsets):
                    stream.seek(pos)
                    line = stream.readline(MAX_ROW)
                    if not line.endswith(b"\n"):
                        continue
                    try:
                        typ, payload, stamp = _parse(line)
                        if typ != "event_msg" or payload.get("type") != "item_completed":
                            continue
                        item = payload.get("item")
                        if not isinstance(item, dict):
                            continue
                        descriptions = _descriptions(item, base)
                        if not descriptions:
                            continue
                        for event in actions(payload, stamp, sid, base):
                            token = hashlib.sha256(event.target.encode()).hexdigest().upper()
                            key = (event.timestamp.timestamp(), event.detail["activity"], token, project_id, event.detail["outcome"])
                            targets = entries.get(key, [])
                            if len(targets) != 1:
                                continue
                            row, offset = targets[0]
                            if offset is not None and offset != pos:
                                continue
                            edit = descriptions.get(event.target if item["type"] == "FileChange" else "command")
                            if edit:
                                row["edit"] = dict(project=_safe(os.path.basename(base)), **edit)
                                if item["type"] == "FileChange" and event.detail["outcome"] == "completed":
                                    matches = [c for n, c in item["changes"].items() if isinstance(c, dict)
                                               and _opaque(c.get("move_path") or n) == event.target]
                                    if not compare:
                                        if len(matches) == 1:
                                            if not edit["path"].startswith("폴더 밖 · ") and not edit.get("previous"):
                                                row["_file_token"] = file_token(os.path.join(base, edit["path"]))
                                            turn = payload.get("turn_id")
                                            part = "turn:" + turn if isinstance(turn, str) and turn else f"receipt:{pos}"
                                            row["_turn"] = _opaque(f"{sid}:{project_id}:{part}")
                                            note = explain(edit["path"], matches[0], event.detail["cautions"],
                                                           signals=row.setdefault("_signals", []))
                                            if "outside" in event.detail["cautions"]:
                                                note["why"] = "세션을 시작한 폴더 밖도 관련되어 있습니다. " + note["why"]
                                                note["review"] = True
                                            request = "" if child else requests.read(payload, pos, references[id(row)])
                                            scope = assess(request, edit["path"], note, event.detail["cautions"], child)
                                            if request and isinstance(turn, str):
                                                scope = plan_scope(request, requests.plan(turn), row["_signals"], note, scope)
                                            note["scope"] = scope
                                            if scope["state"] in ("check", "preserve"):
                                                note["review"] = True
                                                note["title"] = "범위 확인 · " + note["title"]
                                            row["explanation"] = note
                                    elif len(matches) != 1 or "comparison" in row:
                                        row["comparison"] = {"state": "missing"}
                                    else:
                                        row["comparison"] = comparison(
                                            matches[0], sensitive="credential" in event.detail["cautions"]
                                        )
                    except (ValueError, OSError, RecursionError, OverflowError):
                        continue
                remaining = requests.budget
        except (ValueError, OSError, RecursionError, OverflowError):
            continue


def local_roots() -> list[Path]:
    security = _security()
    logs = security.get("agent_logs", {})
    if not isinstance(logs, dict) or security.get("enabled") is False or logs.get("enabled") is False:
        return []
    roots = []
    parsers = logs.get("parsers")
    if isinstance(parsers, list):
        for parser in parsers:
            if isinstance(parser, dict) and parser.get("type") == "codex_desktop" and isinstance(parser.get("log_dir"), str):
                roots.append(Path(os.path.expanduser(parser["log_dir"])))
    return roots


def enrich(pending: list[tuple[dict, dict]], *, compare: bool = False) -> None:
    if pending:
        for root in local_roots():
            resolve(pending, root, compare=compare)
