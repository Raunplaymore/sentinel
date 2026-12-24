"""Bounded, local session review shared by the CLI and macOS menu."""

from __future__ import annotations

import argparse
import hashlib
import math
import re
import time
from collections import Counter
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from sentinel_mac.commands.doctor import _coverage, _runtime_health
from sentinel_mac.core import _classify_severity, _emit_json_envelope, parse_since
from sentinel_mac.coverage import gaps, rows
from sentinel_mac.file_review import file_kind, repeat_key
from sentinel_mac.installer.paths import resolve_data_dir


def _label(value: object) -> str:
    if isinstance(value, str) and re.fullmatch(r"[\w.-]{1,128}", value):
        return value
    return "unassigned"


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def _when(row: dict) -> float:
    # v0.12 and earlier writers also used local ISO strings without offsets.
    return datetime.fromisoformat(row["ts"].replace("Z", "+00:00")).timestamp()


def review(
    folder: Path, seconds: int = 43200, now: float | None = None, *,
    on_event: Callable[[dict, str, float, str], None] | None = None,
    coverage: dict | None = None,
) -> dict:
    end = time.time() if now is None else now
    start = end - seconds
    observed: set[str] = set()
    missing = gaps(folder, start, end, observed)
    sessions: dict[tuple, dict] = {}
    unassigned: list[dict] = []
    latest: dict[tuple, dict] = {}
    routine: list[dict] = []
    counts: Counter[str] = Counter()
    seen: set[str] = set()
    calls: set[tuple] = set()
    responses: dict[tuple, str] = {}
    for raw in rows(folder / "events", start, end):
        try:
            if not raw:
                raise ValueError
            ts = _when(raw)
            if not start <= ts <= end:
                continue
            risk = float(raw.get("risk_score", 0))
            if not math.isfinite(risk):
                raise ValueError
            detail = raw.get("detail") or {}
            if not isinstance(detail, dict):
                raise ValueError
            project = detail.get("project_meta") or {}
            session = detail.get("session") or {}
            if not isinstance(project, dict) or not isinstance(session, dict):
                raise ValueError
        except (KeyError, ValueError, TypeError, OverflowError, AttributeError, OSError):
            counts["invalid_rows"] += 1
            continue
        ident = _label(raw.get("event_id"))
        if ident == "unassigned":
            counts["untraceable"] += 1
        elif ident in seen:
            counts["duplicates"] += 1
            continue
        else:
            seen.add(ident)
        counts["events"] += 1
        source = raw.get("source")
        typ = raw.get("event_type")
        actor = _label(raw.get("actor_name"))
        sid = session.get("id")
        severity = _classify_severity(risk)
        if on_event is not None:
            on_event(raw, ident, ts, severity)
        reasons = []
        if severity != "info":
            reasons.append(severity)
        if detail.get("boundary") == "outside":
            reasons.append("outside_write_requested")
        if detail.get("boundary") == "unknown":
            reasons.append("boundary_unverified")
        event = dict(
            event_id=ident,
            at=ts,
            severity=severity,
            reasons=reasons,
            stage="requested"
            if typ in ("agent_request", "agent_command", "agent_tool_use", "mcp_tool_call")
            else "observed",
        )
        if source != "agent_log" or not isinstance(sid, str) or not sid or actor == "unassigned":
            counts["unassigned_events"] += 1
            if source == "fs_watcher" and (
                typ in ("file_modify", "file_create", "file_delete", "bulk_change")
                or (typ == "file_move" and detail.get("rename_into") is True)
            ):
                reasons.append("unattributed_change")
            if reasons:
                key = repeat_key(raw, severity) if source == "fs_watcher" and ident != "unassigned" else None
                if key is None:
                    if source == "fs_watcher" and file_kind(str(raw.get("target")), detail) in (
                        "telemetry", "cache", "build"
                    ):
                        reasons.append("protected_change")
                    unassigned.append(event)
                elif key not in latest:
                    latest[key] = event
                elif latest[key]["at"] < ts:
                    routine.append(latest[key])
                    latest[key] = event
                else:
                    routine.append(event)
            continue
        root = project.get("root")
        project_id = _digest(root) if isinstance(root, str) and root else "unknown"
        if actor in ("codex_cli", "codex_desktop", "codex_subagent") and isinstance(detail.get("project_id"), str):
            project_id = _digest(detail["project_id"])
        key = (actor, sid, project_id)
        group = sessions.setdefault(
            key,
            dict(
                agent=actor,
                session=_digest(sid),
                project=project_id,
                name=_label(project.get("name")),
                event_count=0,
                call_count=0,
                review=[],
                evidence=[],
            ),
        )
        group["event_count"] += 1
        group["evidence"].append(ident)
        call = detail.get("call_id")
        if isinstance(call, str) and call:
            call_key = (*key, call)
            if typ == "agent_result":
                responses[call_key] = ident
            else:
                if call_key not in calls:
                    calls.add(call_key)
                    group["call_count"] += 1
                if reasons:
                    event["_key"] = call_key
        if reasons:
            group["review"].append(event)
    unassigned.extend(latest.values())
    if counts["invalid_rows"]:
        missing.append(dict(source="audit", reason="invalid_rows", since=start, until=end))

    def order(event: dict) -> tuple:
        return (("critical", "warning", "info").index(event["severity"]), -event["at"])

    for group in sessions.values():
        group["paired_results"] = 0
        for event in group["review"]:
            k = event.pop("_key", None)
            if k in responses:
                event.update(stage="result_observed", result_id=responses[k])
        group["review"].sort(key=order)
    for key in calls.intersection(responses):
        sessions[key[:3]]["paired_results"] += 1
    ordered = sorted(sessions.values(), key=lambda x: order(x["review"][0]) if x["review"] else (3, 0))
    summary = dict(
        events=counts["events"],
        recorded_sessions=len({key[:2] for key in sessions}),
        calls=len(calls),
        paired_results=len(calls.intersection(responses)),
        candidates=sum(len(g["review"]) for g in ordered) + len(unassigned),
        unassigned_events=counts["unassigned_events"],
        untraceable=counts["untraceable"],
        invalid_rows=counts["invalid_rows"],
        duplicates=counts["duplicates"],
    )
    return dict(
        window={"since": start, "until": end},
        coverage=dict(coverage if coverage is not None else _coverage(_runtime_health()), observed_sources=sorted(observed)),
        gaps=missing,
        sessions=ordered,
        unassigned=sorted(unassigned, key=order),
        routine=routine,
        summary=summary,
    )


def _stamp(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).astimezone().strftime("%m-%d %H:%M:%S %Z")


def render(data: dict, limit: int | None = None) -> str:
    window, stats = data["window"], data["summary"]
    current = data["coverage"]
    hook = current["claude_bash"]
    lines = [
        f"Now · {current['runtime']} · Claude Bash {hook['registration']} / probe {hook['local_probe']} / hook {hook['invocation']}",
        f"Codex log {current['codex_cli']['records']} · no Codex blocking · remote unobserved",
        f"{_stamp(window['since'])} – {_stamp(window['until'])}",
        "Collectors seen active during window: " + (", ".join(current["observed_sources"]) or "none verified"),
        f"Coverage gaps: {len(data['gaps'])} (estimated) · recorded sessions: {stats['recorded_sessions']}",
        f"Review: {stats['candidates']} · events: {stats['events']} · calls with IDs: {stats['calls']} · paired results: {stats['paired_results']}",
    ]
    if stats["untraceable"] or stats["duplicates"]:
        lines.append(f"Missing IDs: {stats['untraceable']} · duplicate IDs: {stats['duplicates']}")
    for gap in data["gaps"][:limit]:
        lines.append(f"{_stamp(gap['since'])} – {_stamp(gap['until'])} · {gap['source']} · {gap['reason']}")
    if not stats["candidates"]:
        lines.append("No review candidates in recorded events. Unobserved work is unknown.")
    for group in data["sessions"][:limit]:
        lines.append(
            f"{group['agent']} · {group['name']} {group['project'][:8]} · {group['session'][:8]} · "
            f"{group['event_count']} events · {group['call_count']} calls · {group['paired_results']} results"
        )
    items = []
    for g in data["sessions"]:
        for e in g["review"]:
            items.append((g["agent"] + " · " + g["name"] + " " + g["project"][:8] + " · " + g["session"][:8], e))
    items.extend(("Unassigned", e) for e in data["unassigned"])
    for who, event in items[:limit]:
        lines.append(f"{who} · {', '.join(event['reasons'])} · {event['stage']} · ID {event['event_id']}")
    if limit and (len(items) > limit or len(data["gaps"]) > limit or len(data["sessions"]) > limit):
        lines.append("More results · sentinel sessions --since 12h")
    lines.append(
        "Check settings: sentinel doctor · Evidence: sentinel --report --since "
        + str(round(window["until"] - window["since"]))
        + "s --json"
    )
    return "\n".join(lines)


def dispatch(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="sentinel sessions")
    parser.add_argument("--since", type=parse_since, default=43200, metavar="DURATION")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        data = review(resolve_data_dir(), args.since)
    except OSError:
        if args.json:
            _emit_json_envelope(kind="report_sessions", payload={"error": "unreadable_history"})
        else:
            print("Cannot read local history. Check path safety and permissions.")
        return 1
    if args.json:
        _emit_json_envelope(kind="report_sessions", payload=data)
    else:
        print(render(data))
    return 0
