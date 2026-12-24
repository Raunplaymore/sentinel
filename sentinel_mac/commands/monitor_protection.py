"""Project independent evidence into the Monitor's path-free protection summary."""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

import yaml

from sentinel_mac import __version__, hook_evidence
from sentinel_mac.installer import paths


def _regular(path: Path, limit: int) -> bool:
    if paths.unsafe_path(path):
        raise ValueError("Linked metadata")
    try:
        info = path.stat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError("Invalid metadata")
    return True


def _evidence(path: Path, now: float) -> dict | None:
    """None means unreadable or malformed. An empty mapping means absent."""
    try:
        if not _regular(path, 4096):
            return {}
        row = json.loads(path.read_bytes())
        if isinstance(row, dict) and type(row.get("checked")) in (int, float) and 0 < row["checked"] <= now:
            return row
    except (OSError, ValueError, RecursionError):
        pass
    return None


def _hooks(folder: Path, now: float) -> dict[str, str]:
    settings = Path.home() / ".claude" / "settings.json"
    try:
        registration = hook_evidence.registration(settings)[0] if _regular(settings, 262144) else "absent"
    except (OSError, ValueError):
        registration = "unknown"
    probe = _evidence(folder / "hook-probe.json", now)
    local = "unknown"
    if (
        probe
        and probe.get("version") == __version__
        and probe.get("status") in ("passed", "failed")
        and now - probe["checked"] <= 86400
    ):
        local = probe["status"]

    # Monitor has no selected project. Its own working directory (often /)
    # cannot prove a receipt matches the user's current Claude Code project.
    receipt = _evidence(folder / "hook-receipt.json", now)
    invocation = "unknown"
    if receipt == {}:
        invocation = "unverified"
    elif (
        receipt
        and all(
            isinstance(receipt.get(k), str) and re.fullmatch("[a-f0-9]{64}", receipt[k]) for k in ("identity", "tool")
        )
        and isinstance(receipt.get("session"), str)
        and receipt["session"]
    ):
        invocation = "historical"
    return dict(claude_registration=registration, claude_probe=local, claude_invocation=invocation)


def _security() -> dict:
    config = paths.resolve_config_path()
    try:
        if _regular(config, 262144):
            document = yaml.safe_load(config.read_bytes())
            if isinstance(document, dict) and isinstance(document.get("security"), dict):
                return document["security"]
    except (OSError, ValueError, RecursionError, yaml.YAMLError):
        pass
    return {}


def _boundary(security: dict) -> str:
    # These roots describe config only. Do not open them or claim the
    # running daemon has loaded them, or that every write is covered.
    context = security.get("project_context", {})
    if not security or not isinstance(context, dict):
        return "unknown"
    roots = context.get("review_roots", [])
    if not isinstance(roots, list):
        return "unknown"
    if not roots:
        return "not_configured"
    for root in roots:
        if isinstance(root, str) and "\0" not in root and os.path.isabs(os.path.expanduser(root)):
            return "configured"
    return "unknown"


def _records(kind: str, collectors: dict, security: dict) -> str:
    # Prefer actual live samples. Config may have changed since the last
    # daemon reload and cannot establish that a parser is working.
    if collectors.get("agent_log") == "disabled":
        return "disabled"
    if kind in collectors:
        state = collectors[kind]
        if state in ("unsupported_format", "unsupported_record", "incomplete_header"):
            return "unsupported"
        if state in (
            "active",
            "starting",
            "disabled",
            "expired",
            "unavailable",
            "permission_denied",
            "limited",
            "error",
            "unsupported",
            "no_session",
        ):
            return state
        return "unknown"
    logs = security.get("agent_logs", {})
    if not security or not isinstance(logs, dict):
        return "unknown"
    if security.get("enabled") is False or logs.get("enabled") is False:
        return "disabled"
    # AgentLogParser defaults to Claude only when the list is omitted.
    parsers = logs.get("parsers", [{"type": "claude_code"}])
    if not isinstance(parsers, list) or not all(
        isinstance(p, dict) and isinstance(p.get("type"), str) for p in parsers
    ):
        return "unknown"
    return "unknown" if any(p["type"] == kind for p in parsers) else "not_configured"


def protection(folder: Path, coverage: dict, now: float) -> dict[str, str]:
    security = _security()
    collectors = coverage["collectors"] if coverage["runtime"] == "current" else {}
    return dict(
        **_hooks(folder, now),
        project_boundary=_boundary(security),
        claude_records=_records("claude_code", collectors, security),
        desktop_records=_records("codex_desktop", collectors, security),
        codex_records=_records("codex_cli", collectors, security),
    )
