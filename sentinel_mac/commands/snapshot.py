"""Read one bounded event stream for the SwiftUI monitor. No persistent cursors."""

from __future__ import annotations

import argparse
import hashlib
import math
import os
import re
import time
from pathlib import Path

from sentinel_mac.collectors.codex_actions import ACTIONS, CAUTIONS, RESULTS
from sentinel_mac.commands import codex_files, codex_link, file_trace
from sentinel_mac.commands.codex_work import summarize
from sentinel_mac.commands.doctor import _collector_snapshot, _runtime_health
from sentinel_mac.commands.monitor_protection import protection
from sentinel_mac.commands.sessions import _label, _when, review
from sentinel_mac.core import _emit_json_envelope, parse_since
from sentinel_mac.coverage import rows as audit_rows
from sentinel_mac.file_review import file_kind as _file_kind
from sentinel_mac.installer.paths import resolve_data_dir

MAX_EVENTS = 20000
KIND = "monitor_snapshot"
COLLECTORS = ("fs_watcher", "net_tracker", "agent_log", "claude_code", "codex_cli", "codex_desktop", "cursor")
APP_AREAS = {
    ".config/herdr-app/": "herdr",
    ".claude/": "claude",
    ".codex/": "codex",
    ".cursor/": "cursor",
    "Library/Application Support/Claude/": "claude",
    "Library/Application Support/Codex/": "codex",
    "Library/Application Support/Cursor/": "cursor",
}


class SnapshotTooLarge(Exception):
    pass


def _file_area(target: str) -> str | None:
    """Recognize personal app directories, without inferring who changed a file."""
    home = os.path.expanduser("~").rstrip("/") + "/"
    if home == "/" or not target.startswith(home) or os.path.normpath(target) != target:
        return None
    relative = target[len(home) :]
    return next((area for root, area in APP_AREAS.items() if relative.startswith(root)), None)


def _archive_binary(path: str, detail: dict) -> bool:
    """Only a newly created bundle's own executable, never arbitrary archive contents."""
    root = (detail.get("project_meta") or {}).get("root") if isinstance(detail.get("project_meta"), dict) else None
    if (not isinstance(root, str) or not os.path.isabs(root) or root == "/"
            or not path.startswith(root + "/") or os.path.normpath(path) != path):
        return False
    match = re.fullmatch(
        r".*/[^/]+\.xcarchive/Products/Applications/([^/]+)\.app/"
        r"(?:(?:Frameworks/([^/]+)\.framework|PlugIns/([^/]+)\.appex)/)?([\w-]+)", path)
    return bool(match and match[4] == (match[2] or match[3] or match[1]))


def _herdr_stats_change(target: str, detail: dict) -> bool:
    """A review hint only. The app directory does not identify the writer."""
    if (_file_area(target) != "herdr" or detail.get("sensitive") is not True
            or detail.get("actor_evidence") != "unknown" or detail.get("allowed") is False
            or any(detail.get(k) for k in ("ai_process", "custom_rule", "boundary", "downgrade", "executable"))):
        return False
    root = os.path.expanduser("~/.config/herdr-app/telemetry/")
    if target in (root + "frozen", root + "last-sent.json"):
        return detail.get("rename_into") is True and detail.get("path_after") == "present"
    return bool(not detail.get("rename_into") and detail.get("path_after") == "absent"
                and re.fullmatch(re.escape(root) + r"queue/[0-9]{4}-[0-9]{2}-[0-9]{2}[.]json", target))


def _project(raw: dict, ident: str, ts: float, severity: str) -> dict:
    source = _label(raw.get("source"))
    event_type = _label(raw.get("event_type"))
    target = raw.get("target")
    if not isinstance(target, str) or not target:
        target = ident
    token = hashlib.sha256(target.encode()).hexdigest().upper()
    detail = raw.get("detail") or {}
    flags: dict[str, object] = {
        k: detail[k]
        for k in ("sensitive", "executable", "allowed", "nonstandard_port")
        if isinstance(detail.get(k), bool)
    }
    actor = _label(raw.get("actor_name"))
    attribution = "unknown"
    if actor not in ("unknown", "unassigned"):
        sid = (detail.get("session") or {}).get("id")
        if source == "agent_log" and isinstance(sid, str) and sid:
            attribution = "session"
        elif source == "fs_watcher" and detail.get("actor_evidence") == "writable_fd":
            attribution = "writable_fd"
        elif source in ("fs_watcher", "net_tracker"):
            attribution = "inferred"

    display = None
    target_kind = "other"
    target_known = False
    if source == "fs_watcher":
        if event_type == "bulk_change":
            target_kind = "bulk"
        elif (
            event_type in ("file_create", "file_modify", "file_delete", "file_move")
            and target != ident
            and os.path.isabs(target)
            and "\0" not in target
            and os.path.basename(target) not in ("", ".", "..")
        ):
            target_known = True
            display = os.path.basename(target)[:255]
            target_kind = _file_kind(target, flags)
            if event_type == "file_move" and detail.get("rename_into") is True:
                state = detail.get("path_after")
                flags["arrival"] = state if state in ("present", "absent") else "unknown"
    elif source == "net_tracker":
        target_kind = "network"
        if re.fullmatch(r"[\w.:%\[\]-]{1,255}:\d{1,5}", target):
            display = target
    elif source == "agent_log":
        target_kind = "agent"
        if actor in ("codex_desktop", "codex_cli", "codex_subagent") and event_type == "codex_action":
            for key, allowed in (("activity", ACTIONS), ("outcome", RESULTS)):
                value = detail.get(key)
                if isinstance(value, str) and value in allowed:
                    flags[key] = value
            labels = detail.get("cautions")
            if isinstance(labels, list):
                flags["cautions"] = sorted({k for k in labels if isinstance(k, str) and k in CAUTIONS})
        if (
            event_type == "agent_tool_use"
            and detail.get("file_path") == target
            and detail.get("tool") in ("Read", "Write", "Edit")
        ):
            target_kind = _file_kind(target, flags)
    if (target_known and event_type == "file_delete" and actor == "unknown" and severity == "warning"
            and raw.get("risk_score") == 0.7 and target_kind in ("config", "telemetry")
            and _herdr_stats_change(target, detail)):
        flags["stats_change"] = True
    # Local triage hint only. Never trust an incoming hint, path prefix or hostname alone.
    if (severity == "warning" and not any(detail.get(k) for k in (
            "sensitive", "ai_process", "custom_rule", "boundary", "downgrade", "rename_into"))
            and detail.get("allowed") is not False):
        if (target_kind == "executable" and event_type == "file_create" and actor == "unknown"
                and detail.get("executable") is True and raw.get("risk_score") == 0.6
                and _archive_binary(target, detail)):
            flags["routine_reason"] = "archive_create"
        elif (source == "net_tracker" and event_type == "net_connect" and raw.get("risk_score") == 0.4
              and detail.get("remote_ip") in ("127.0.0.1", "::1") and detail.get("allowed") is True
              and detail.get("nonstandard_port") is True and type(detail.get("remote_port")) is int
              and 49152 <= detail["remote_port"] <= 65535 and target == f"localhost:{detail['remote_port']}"):
            flags["routine_reason"] = "local_port"
    return dict(
        event_id=ident,
        at=ts,
        source=source,
        event_type=event_type,
        severity=severity,
        actor_name=actor if actor != "unassigned" else "unknown",
        attribution=attribution,
        token=token,
        target_known=target_known,
        replacement=target_known and event_type == "file_delete" and detail.get("rename_into") is True and detail.get("path_after") == "present",
        target_kind=target_kind,
        target_area=_file_area(target) if target_known else None,
        display=display,
        detail=flags,
    )


def snapshot(folder: Path, seconds: int, page_size: int = 500, *, local_files: bool = False) -> dict:
    if not 0 < seconds <= 86400 or not 1 <= page_size <= 2000:
        raise ValueError("Invalid snapshot bounds")
    health = _runtime_health(folder)
    end = time.time()
    coverage = _collector_snapshot(health, folder, end)
    events: list[dict] = []

    pending: list[tuple[dict, dict]] = []
    observed = []
    accepted = 0

    def collect(raw: dict, ident: str, ts: float, severity: str) -> None:
        nonlocal accepted
        accepted += 1
        if accepted > MAX_EVENTS:
            raise SnapshotTooLarge
        if ident == "unassigned":
            return  # counted explicitly, never eligible for local acknowledgement
        row = _project(raw, ident, ts, severity)
        events.append(row)
        if local_files and row["source"] == "fs_watcher" and row["target_known"]:
            observed.append((row, raw["target"], raw.get("detail") or {}))
        if local_files and row["source"] == "agent_log" and row["actor_name"] in ("codex_desktop", "codex_cli", "codex_subagent") and row["event_type"] == "codex_action":
            activity = row["detail"].get("activity", "")
            if activity.startswith("file_") or (activity in ("delete", "write") and type(raw["detail"].get("record_offset")) is int):
                pending.append((row, raw["detail"]))

    result = review(folder, seconds, end, on_event=collect, coverage=coverage)
    codex_files.enrich(pending)
    if local_files:
        summarize(pending)
        # Local review prompts do not alter stored events or send notifications.
        prompts = {row["event_id"]: row for row, _ in pending if row.get("explanation", {}).get("review")}
        for group in result["sessions"]:
            seen = {entry["event_id"] for entry in group["review"]}
            for ident in group["evidence"]:
                if ident in prompts and ident not in seen:
                    prompt = prompts[ident]
                    prompt["severity"] = "warning"
                    group["review"].append(dict(event_id=ident, at=prompt["at"], severity="warning",
                                                stage="observed", reasons=["codex_change"]))
                    result["summary"]["candidates"] += 1
    file_trace.correlate(events, file_trace.load(folder, end))
    if local_files:
        codex_link.correlate(observed, pending, codex_files.local_roots())
    result.pop("coverage")
    for gap in result["gaps"]:
        for field in ("source", "reason"):
            if _label(gap[field]) == "unassigned":
                gap[field] = "unknown"
    for group in result["sessions"]:
        for field in tuple(group):
            if field not in ("agent", "session", "review", "evidence", "call_count", "paired_results"):
                del group[field]
    events.sort(key=lambda row: row["at"], reverse=True)
    pages = [dict(offset=i, events=events[i : i + page_size]) for i in range(0, len(events), page_size)]
    runtime = {
        k: health[k]
        for k in ("pid", "dropped", "pending", "storage_failures", "interval", "updated_epoch", "process_started")
        if type(health.get(k)) in (int, float) and 0 <= health[k] < 2**63
    }
    checks = health.get("checks")
    # Project only public timing/count fields. Path checks contain private metadata.
    samples: dict[str, dict] = {}
    if isinstance(checks, dict):
        for source in COLLECTORS:
            check = checks.get(source)
            if not isinstance(check, dict):
                continue
            sample: dict = {}
            stamp = check.get("success_epoch")
            if (
                isinstance(stamp, (int, float))
                and not isinstance(stamp, bool)
                and 0 < stamp <= end
                and math.isfinite(stamp)
            ):
                sample["success_epoch"] = stamp
            if source == "fs_watcher" and type(check.get("waiting")) is int and 0 <= check["waiting"] < 2**63:
                sample["waiting"] = check["waiting"]
            if sample:
                samples[source] = sample
    if samples:
        runtime["checks"] = samples
    scope = coverage["network_scope"]
    status = dict(
        runtime=coverage["runtime"],
        collectors={
            key: state if _label(state) != "unassigned" else "unknown"
            for key, state in coverage["collectors"].items()
            if key in COLLECTORS
        },
        network_scope=scope if scope in ("current_user", "system") else "unknown",
    )
    return dict(
        health=dict(runtime=runtime or None, coverage=status, protection=protection(folder, coverage, end)),
        review=result,
        pages=pages,
        page_size=page_size,
        total=len(events),
    )


def compare_event(folder: Path, ident: str) -> dict:
    """Keep code out of snapshots, notifications and the event store."""
    missing = {"state": "missing"}
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", ident):
        return missing
    end = time.time()
    pending: list[tuple[dict, dict]] = []
    for raw in audit_rows(folder / "events", end - 86400, end):
        if not raw or raw.get("event_id") != ident:
            continue
        if pending or raw.get("actor_name") not in ("codex_desktop", "codex_cli", "codex_subagent") or raw.get("source") != "agent_log" or raw.get("event_type") != "codex_action":
            return missing
        detail = raw.get("detail")
        if not isinstance(detail, dict) or detail.get("outcome") != "completed" or detail.get("activity") not in (
            "file_add", "file_update", "file_move", "file_delete"
        ):
            return missing
        stamp = _when(raw)
        if not end - 86400 <= stamp <= end:
            return missing
        pending.append((_project(raw, ident, stamp, "info"), detail))
    if not pending:
        return missing
    codex_files.enrich(pending, compare=True)
    return pending[0][0].get("comparison", missing)


def dispatch(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="sentinel snapshot")
    parser.add_argument("--json", action="store_true", required=True)
    parser.add_argument("--since", type=parse_since, default=43200)
    parser.add_argument("--page-size", type=int, default=500)
    parser.add_argument("--local-files", action="store_true", help="Include local Codex file labels for Monitor")
    parser.add_argument("--compare-event", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.since > 86400 or not 1 <= args.page_size <= 2000:
        parser.error("Use at most 24h and a page size of 1–2000")
    try:
        if args.compare_event is not None:
            _emit_json_envelope(kind="codex_diff", payload=compare_event(resolve_data_dir(), args.compare_event))
            return 0
        payload = snapshot(resolve_data_dir(), args.since, args.page_size, local_files=args.local_files)
        _emit_json_envelope(kind=KIND, payload=payload)
    except SnapshotTooLarge:
        _emit_json_envelope(kind=KIND, payload={"error": "snapshot_too_large"})
        return 3
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        _emit_json_envelope(kind=KIND, payload={"error": "unreadable_history"})
        return 1
    return 0
