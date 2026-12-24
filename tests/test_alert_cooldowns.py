"""Notification dedup must never discard an audit event or hide another risk."""

import json
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from sentinel_mac import core, engine
from sentinel_mac.engine import AlertEngine
from sentinel_mac.models import SecurityEvent

START = datetime(2026, 12, 18, 12)


def change(
    target: str = "/private/project-a/.env",
    seconds: int = 0,
    action: str = "file_modify",
    actor: str = "agent",
) -> SecurityEvent:
    return SecurityEvent(
        START + timedelta(seconds=seconds), "fs_watcher", 42, actor, action, target,
        {"sensitive": True, "ai_process": True},
    )


def test_distinct_targets_actions_and_actors_keep_independent_windows() -> None:
    evaluate = AlertEngine({}).evaluate_security_event
    assert evaluate(change())
    repeated = change(seconds=1)
    repeated.actor_pid += 1
    assert not evaluate(repeated)
    assert repeated.risk_score == 0.9
    assert evaluate(change("/private/project-b/.env", seconds=2))
    assert evaluate(change(seconds=4, actor="other"))
    assert not evaluate(change(seconds=179))
    assert evaluate(change(seconds=181))
    assert evaluate(change(seconds=182, action="file_delete"))


@pytest.mark.parametrize("first,second", [("file_create", "file_modify"), ("file_modify", "file_create")])
def test_one_save_only_coalesces_matching_writes_in_a_short_window(first: str, second: str) -> None:
    evaluate = AlertEngine({}).evaluate_security_event
    alert = evaluate(change(action=first))[0]
    assert "Possible" in alert.title and "Possible process" in alert.message
    assert not evaluate(change(seconds=2, action=second))
    assert evaluate(change(seconds=2, action=second, actor="other"))
    assert evaluate(change("/private/project-b/.env", seconds=2, action=second))
    assert evaluate(change(seconds=3, action=second))


@pytest.mark.parametrize("action", ["file_delete", "file_move"])
def test_recreation_after_removal_is_a_new_incident(action: str) -> None:
    evaluate = AlertEngine({}).evaluate_security_event
    assert evaluate(change(action="file_create"))
    assert evaluate(change(action=action))
    assert evaluate(change(action="file_create"))


def test_host_trust_change_can_escalate_immediately() -> None:
    evaluate = AlertEngine({}).evaluate_security_event
    event = SecurityEvent(
        START, "net_tracker", 1, "agent", "net_connect", "example.invalid:8444",
        {"allowed": False, "nonstandard_port": True, "downgrade": True, "trust_level": "known"},
    )
    assert evaluate(event)[0].level == "warning"
    event.detail["trust_level"] = "blocked"
    assert evaluate(event)[0].level == "critical"
    assert not evaluate(event)
    event.detail["remote_port"] = 8445
    assert evaluate(event)[0].level == "critical"


def test_truncated_commands_sessions_and_destinations_remain_distinct() -> None:
    evaluate = AlertEngine({}).evaluate_security_event
    prefix = "a" * 200
    event = SecurityEvent(
        START, "agent_log", 0, "agent", "agent_command", prefix,
        {"high_risk": True, "command": prefix + "1", "session": {"id": "1"}},
    )
    assert evaluate(event)
    assert not evaluate(event)
    event.detail["command"] = prefix + "2"
    assert evaluate(event)
    event.detail["session"]["id"] = "2"
    assert evaluate(event)
    event.detail["risk_reason"] = "another reason"
    assert evaluate(event)
    download = SecurityEvent(
        START, "agent_log", 0, "agent", "agent_download", "https://example.invalid",
        {"output_path": "/private/a"}, risk_score=0.9,
    )
    assert evaluate(download)
    assert not evaluate(download)
    download.detail["output_path"] = "/private/b"
    assert evaluate(download)


def test_cooldown_cache_is_bounded_and_does_not_keep_paths(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(engine, "_MAX_COOLDOWNS", 2)
    rules = AlertEngine({})
    for name in "abc":
        assert rules.evaluate_security_event(change(f"/private/secret/{name}"))
    assert len(rules._cooldowns) == 2
    assert "secret" not in repr(rules._cooldowns) + caplog.text
    assert not rules.evaluate_security_event(change("/private/secret/b"))
    assert rules.evaluate_security_event(change("/private/secret/a"))


def test_multiple_rules_submit_one_notification_and_audit_every_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    cfg = tmp_path / "config.yaml"
    cfg.write_text("notifications: {macos: false}")
    with patch.object(core, "MacOSCollector"):
        daemon = core.Sentinel(str(cfg), acquire_lock=False, install_signal_handlers=False)
    try:
        daemon.notifier = notifier = Mock()
        daemon.engine = AlertEngine({"security": {"custom_rules": [
            {"name": "Any change", "pattern": "project", "level": "critical"},
            {"name": "Dotenv", "pattern": "env", "level": "critical"},
        ]}})
        events = [
            change(action="file_create"), change(), change(action="file_create"), change("/private/project-b/.env"),
        ]
        now = datetime.now()
        for event in events:
            event.timestamp = now
            # A downgraded built-in warning retains priority 5. The two
            # custom critical rules must still win on final severity.
            event.detail.update(downgrade=True, trust_level="known")
            daemon._security_queue.put_nowait(event)
        daemon._process_security_events()
        sent = [call.args[0] for call in notifier.send.call_args_list]
        assert [a.event_id for a in sent] == [events[0].event_id, events[3].event_id]
        assert all(a.level == "critical" for a in sent)
        path = next((daemon._data_dir / "events").glob("*.jsonl"))
        rows = [json.loads(row) for row in path.read_text().splitlines()]
        assert [row["event_id"] for row in rows] == [event.event_id for event in events]
        assert [row["event_type"] for row in rows] == [event.event_type for event in events]
        assert all(row["risk_score"] == 0.9 for row in rows)
    finally:
        daemon.stop()
