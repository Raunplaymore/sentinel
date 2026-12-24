"""Reduce Desktop completion records to fixed labels. Never execute or retain input."""
from __future__ import annotations

import hashlib
import os
import shlex
from collections.abc import Iterator
from datetime import datetime

from sentinel_mac.agent_files import agent_file_kind
from sentinel_mac.models import SecurityEvent

ACTIONS = frozenset({
    "inspect", "git_read", "test", "build", "script", "command", "network", "publish", "install",
    "delete", "write", "permission", "git_change", "file_add", "file_update", "file_delete", "file_move", "mcp",
})
CAUTIONS = frozenset({"credential", "agent_rules", "tool_config", "outside", "delete", "permission",
                      "publish", "install", "network", "git_change", "elevated"})
RESULTS = ("completed", "failed", "unknown")


def _subject(path: str) -> str:
    name = os.path.basename(path).lower()
    if (name in {".env", ".npmrc", ".netrc", "credentials", "credentials.json", "auth.json"}
            or name.startswith((".env.", "id_rsa", "id_ed25519")) or name.endswith((".pem", ".key", ".p12"))):
        return "credential"
    return agent_file_kind(path) or ""


def _command(args: object) -> tuple[str, set[str]]:
    flags: set[str] = set()
    if not isinstance(args, list) or not args or not all(isinstance(a, str) for a in args):
        return "command", flags
    words = args
    if os.path.basename(args[0]) in ("zsh", "bash", "sh", "fish"):
        if len(args) != 3 or args[1] not in ("-c", "-lc"):
            return "script", flags
        code = args[2].strip()
        # Treat scripts as opaque. A quoted example or heredoc is not another command.
        if len(code) > 16384 or "\n" in code or "`" in code or "$(" in code:
            return "script", flags
        try:
            lexer = shlex.shlex(code, posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            words = list(lexer)
        except ValueError:
            return "script", flags
        if not words or any(w in (";", "&&", "||", "|", "&", "(", ")") for w in words):
            return "script", flags
    name = os.path.basename(words[0])
    rest = words[1:]
    if name in ("sudo", "doas"):
        flags.add("elevated")
        if not rest:
            return "command", flags
        name, rest = os.path.basename(rest[0]), rest[1:]
    first = rest[0] if rest else ""
    if name in ("rm", "rmdir", "unlink", "trash"):
        action = "delete"
    elif name in ("chmod", "chown", "chgrp"):
        action = "permission"
    elif name in ("curl", "wget", "scp", "ssh", "rsync"):
        action = "network"
    elif name == "git":
        if first in ("push", "send-pack"):
            action = "publish"
        elif first in ("status", "log", "diff", "show", "ls-files", "rev-parse"):
            action = "git_read"
        elif first in ("reset", "clean", "restore", "checkout", "rebase"):
            action = "git_change"
        else:
            action = "command"
    elif name in ("pip", "pip3", "npm", "brew", "yarn", "pnpm", "uv", "pipx") and first in ("install", "add", "ci") or name in ("python", "python3") and rest[:3] == ["-m", "pip", "install"]:
        action = "install"
    elif name == "pytest" or rest[:2] == ["-m", "pytest"] or (name in ("npm", "swift", "cargo") and first == "test"):
        action = "test"
    elif name in ("swiftc", "xcodebuild", "make") or (name in ("swift", "cargo") and first == "build"):
        action = "build"
    elif name in ("ls", "cat", "head", "tail", "stat", "pwd", "wc", "rg", "grep", "du", "find", "file"):
        action = "inspect"
    elif name in ("touch", "cp", "mv", "mkdir", "tee"):
        action = "write"
    elif name in ("python", "python3", "node", "sh", "bash", "zsh", "osascript"):
        action = "script"
    else:
        action = "command"
    if action in CAUTIONS:
        flags.add(action)
    if ">" in rest or ">>" in rest:
        action = "write"
    if action in ("inspect", "write", "delete", "permission", "network"):
        flags.update(filter(None, map(_subject, rest)))
    return action, flags


def _changes(item: dict, root: object) -> Iterator[tuple[str, set[str], str]]:
    changes = item.get("changes")
    if not isinstance(changes, dict):
        return
    for path, change in changes.items():
        if not isinstance(path, str) or not isinstance(change, dict):
            continue
        action = {"add": "file_add", "update": "file_update", "delete": "file_delete"}.get(str(change.get("type")))
        if not action:
            continue
        paths = [path]
        if isinstance(change.get("move_path"), str) and change["move_path"]:
            paths.append(change["move_path"])
            action = "file_move"
        flags = {"delete"} if action == "file_delete" else set()
        for name in paths:
            subject = _subject(name)
            if subject:
                flags.add(subject)
            if isinstance(root, str) and os.path.isabs(root):
                base = os.path.normpath(root)
                full = os.path.normpath(os.path.join(base, name))
                if os.path.commonpath([base, full]) != base:
                    flags.add("outside")
        yield action, flags, paths[-1]


def actions(payload: dict, stamp: str, sid: str, root: object) -> Iterator[SecurityEvent]:
    item = payload.get("item")
    if payload.get("type") != "item_completed" or not isinstance(item, dict):
        return
    kind = item.get("type")
    result = item.get("status")
    if result not in RESULTS:
        result = "unknown"
    records: Iterator[tuple[str, set[str], str]]
    if kind == "CommandExecution":
        action, flags = _command(item.get("command"))
        code = item.get("exit_code")
        if type(code) is int and code != 0:
            result = "failed"
        elif result == "completed" and type(code) is not int:
            result = "unknown"
        records = iter([(action, flags, "")])
    elif kind == "FileChange":
        records = _changes(item, root)
    elif kind == "McpToolCall":
        records = iter([("mcp", set(), "")])
    else:
        return
    dt = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    if not dt.tzinfo:
        raise ValueError("missing timezone")
    for action, flags, path in records:
        token = hashlib.sha256(path.encode()).hexdigest()[:24] if path else action
        yield SecurityEvent(
            timestamp=dt, source="agent_log", actor_pid=0, actor_name="codex_desktop",
            event_type="codex_action", target=token, risk_score=0.6 if flags else 0,
            detail={"session": {"id": sid}, "activity": action, "outcome": result, "cautions": sorted(flags)},
        )
