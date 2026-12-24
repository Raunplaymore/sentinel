"""Release gates for evidence, privacy and session review."""

import json
import os
import queue
from datetime import datetime, timezone

import pytest

from sentinel_mac.collectors.agent_log_parser import AgentLogParser
from sentinel_mac.commands import doctor


def test_stopped_daemon_cannot_reuse_recent_snapshot(tmp_path):
    from sentinel_mac.health import runtime_state

    assert runtime_state(tmp_path, {"pid": os.getpid(), "updated_epoch": 500, "interval": 5}, 500) != "current"


def test_marker_only_is_not_a_working_hook(tmp_path, monkeypatch):
    path = tmp_path / "settings.json"
    monkeypatch.setattr(doctor, "CLAUDE_SETTINGS_PATH", path)
    path.write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [
                        {"matcher": "Write", "hooks": [{"type": "command", "command": "/missing/sentinel hook-check"}]}
                    ]
                }
            }
        )
    )
    assert doctor._check_hook().status != doctor.STATUS_OK


def test_coverage_idle_failure_and_recovery(tmp_path):
    from sentinel_mac.coverage import gaps, record

    state = {"instance": "x", "interval": 5, "dropped": 0, "storage_failures": 0}
    for t in (100, 105, 110, 115, 120):
        state.update(updated_epoch=t, collectors={"claude_code": "permission_denied" if t == 110 else "active"})
        record(tmp_path, state, 7)
    assert not gaps(tmp_path, 100, 105)
    assert any(r["reason"] == "permission_denied" for r in gaps(tmp_path, 100, 120))
    assert gaps(tmp_path, 0, 90)


def test_review_separates_sources_and_unknown(tmp_path):
    from sentinel_mac.commands.sessions import review

    d = tmp_path / "events"
    d.mkdir()
    now = datetime.now(timezone.utc)
    rows = [
        dict(
            ts=now.isoformat(),
            actor_name=name,
            event_id=str(i),
            detail={"session": {"id": "same"}},
            source="agent_log" if i < 2 else "fs_watcher",
            event_type="agent_command" if i < 2 else "file_modify",
            risk_score=0.9,
            target="PRIVATE_MARKER",
        )
        for i, name in enumerate(["claude_code", "codex_cli", "node"])
    ]
    (d / (now.date().isoformat() + ".jsonl")).write_text("".join(json.dumps(e) + "\n" for e in rows))
    summary = review(tmp_path, 3600, now.timestamp() + 1)
    assert len(summary["sessions"]) == 2 and len(summary["unassigned"]) == 1
    assert summary["gaps"] and "PRIVATE_MARKER" not in json.dumps(summary)


def test_codex_disabled_and_opt_in(tmp_path):
    q = queue.Queue()
    cfg = {"security": {"agent_logs": {"parsers": [{"type": "codex_cli", "log_dir": str(tmp_path)}]}}}
    parser = AgentLogParser(cfg, q)
    log = tmp_path / "2026/12/18/rollout-test.jsonl"
    log.parent.mkdir(parents=True)
    parser.scan_once()
    items = [
        ("session_meta", dict(id="local", source="exec", cli_version="0.173.0", originator="codex_exec")),
        ("response_item", dict(type="function_call", name="exec_command", call_id="id1", arguments="PRIVATE_MARKER")),
        ("response_item", dict(type="function_call_output", call_id="id1", output="PRIVATE_MARKER")),
    ]
    text = "".join(json.dumps(dict(type=t, timestamp="2026-12-18T00:00:00Z", payload=p)) + "\n" for t, p in items)
    log.write_text(text[:-1])
    parser.scan_once()
    assert q.qsize() == 1
    with log.open("a") as stream:
        stream.write("\n")
    parser.scan_once()
    parser.scan_once()
    assert q.qsize() == 2
    assert "PRIVATE_MARKER" not in str(list(q.queue))


def test_real_lock_identity_expiry_and_stop(tmp_path, monkeypatch):
    import time

    from sentinel_mac import core
    from sentinel_mac.health import EventQueue, runtime_state

    monkeypatch.setattr(core, "resolve_data_dir", lambda: tmp_path)
    lock = core.try_acquire_daemon_lock()
    assert lock
    with lock:
        EventQueue().publish(tmp_path, {"agent_log": "active"}, 5)
        raw = json.loads((tmp_path / "health.json").read_bytes())
        assert runtime_state(tmp_path, raw, time.time()) == "current"
        assert runtime_state(tmp_path, raw, time.time() + 17) == "expired"
        assert runtime_state(tmp_path, raw, time.time() - 60) == "expired"
        assert runtime_state(tmp_path, dict(raw, process_started=0), time.time()) == "stale"
    assert runtime_state(tmp_path, raw, time.time()) == "stopped"


def test_short_scan_error_retained_between_heartbeats(tmp_path, monkeypatch):
    import time

    from sentinel_mac.coverage import gaps
    from sentinel_mac.health import EventQueue

    q = EventQueue()
    q.publish(tmp_path, {"claude_code": "active"})
    begin = time.time()
    q.publish(
        tmp_path,
        {"claude_code": "active"},
        samples={"claude_code": {"state": "active", "failure_epoch": begin, "error": "permission_denied"}},
    )
    q.publish(tmp_path, {"claude_code": "active"})
    assert [x["reason"] for x in gaps(tmp_path, begin, time.time())] == ["permission_denied"]
    assert (tmp_path / "coverage").stat().st_mode & 0o777 == 0o700
    assert next((tmp_path / "coverage").glob("*.jsonl")).stat().st_mode & 0o777 == 0o600


def test_bad_history_does_not_mask_missing_heartbeat(tmp_path):
    from sentinel_mac.coverage import gaps, record

    sample = dict(instance="x", collectors={"claude_code": "active"}, interval=5, storage_failures=0, dropped=0)
    for stamp in (10, 45, 50):
        record(tmp_path, dict(sample, updated_epoch=stamp, dropped=int(stamp >= 45)), 7)
    result = gaps(tmp_path, 5, 50)
    assert {x["reason"] for x in result} == {"missing_heartbeat", "dropped", "no_history"}
    with next((tmp_path / "coverage").glob("*.jsonl")).open("a") as f:
        f.write('{"oops":\n')
    assert any(g["reason"] == "invalid_history" for g in gaps(tmp_path, 10, 50))


def test_no_history_redirect_or_unmanaged_purge(tmp_path):
    import pytest

    from sentinel_mac.coverage import gaps
    from sentinel_mac.health import EventQueue
    from sentinel_mac.installer.uninstall import collect_purge_targets

    other = tmp_path / "private"
    other.mkdir()
    (tmp_path / "coverage").symlink_to(other)
    EventQueue().publish(tmp_path, {})
    assert not list(other.iterdir())
    with pytest.raises(OSError):
        gaps(tmp_path, 1, 5)
    (tmp_path / "coverage").unlink()
    EventQueue().publish(tmp_path, {})
    note = tmp_path / "coverage" / "other.jsonl"
    note.touch()
    paths = collect_purge_targets(tmp_path, tmp_path / "config.yaml")
    assert note not in paths and next((tmp_path / "coverage").glob("20*.jsonl")) in paths


def test_missing_parser_does_not_disappear_behind_active_one(tmp_path):
    existing = tmp_path / "sessions"
    existing.mkdir()
    cfg = {
        "security": {
            "agent_logs": {
                "parsers": [
                    {"type": "claude_code", "log_dir": str(tmp_path / "missing")},
                    {"type": "claude_code", "log_dir": str(existing)},
                ]
            }
        }
    }
    p = AgentLogParser(cfg, queue.Queue())
    p.scan_once()
    assert p.health == "unavailable"
    (tmp_path / "missing").mkdir()
    p.scan_once()
    assert p.health == "active"
    assert p._samples["claude_code"]["failure_epoch"] <= p._samples["claude_code"]["success_epoch"]


def _challenge(tmp_path, monkeypatch):
    import sys

    from sentinel_mac import hook_evidence as hook

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    binary = tmp_path / "sentinel"
    binary.touch(mode=0o700)
    monkeypatch.setattr(sys, "argv", [str(binary), "hook-check"])
    settings = tmp_path / "settings"
    settings.write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [
                        {"matcher": "Bash", "hooks": [{"type": "command", "command": str(binary) + " hook-check"}]}
                    ]
                }
            }
        )
    )
    token = hook.begin(settings)
    return settings, dict(
        session_id=token["session_id"],
        hook_event_name="PreToolUse",
        tool_use_id="tool_1",
        cwd=str(tmp_path),
        tool_input={"command": token["command"]},
    )


def test_hook_receipt_needs_session_parent_and_consumes_nonce(tmp_path, monkeypatch):
    from sentinel_mac import hook_evidence as hook

    settings, request = _challenge(tmp_path, monkeypatch)
    monkeypatch.setattr(hook, "_claude_parent", lambda: False)
    hook.receive(settings, request)
    assert hook.evidence(settings)["invocation"] == "unverified"
    monkeypatch.setattr(hook, "_claude_parent", lambda: True)
    hook.receive(settings, dict(request, session_id="another"))
    assert hook.evidence(settings)["invocation"] == "unverified"
    hook.receive(settings, request)
    result = hook.evidence(settings)
    assert result["invocation"] == "received" and result["execution"] == "unverified"
    hook.receive(settings, request)
    assert hook.evidence(settings) == result
    assert not hook._read("hook-challenge.json")
    assert "SENTINEL_VERIFY" not in json.dumps(hook._read("hook-receipt.json"))
    settings.write_text(settings.read_text() + " ")
    assert hook.evidence(settings)["invocation"] == "historical"


def test_expired_challenge_ignored(tmp_path, monkeypatch):
    from sentinel_mac import hook_evidence as hook

    settings, request = _challenge(tmp_path, monkeypatch)
    monkeypatch.setattr(hook, "_claude_parent", lambda: True)
    expiry = hook._read("hook-challenge.json")["expires"]
    monkeypatch.setattr(hook.time, "time", lambda: expiry + 1)
    hook.receive(settings, request)
    assert hook.evidence(settings)["invocation"] == "unverified"


def test_local_probe_no_settings_execution(tmp_path, monkeypatch):
    from sentinel_mac import hook_evidence as hook

    monkeypatch.setenv("HOME", str(tmp_path))
    s = tmp_path / "settings"
    s.write_text(
        json.dumps(
            {
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Bash",
                            "hooks": [{"type": "command", "command": "sentinel hook-check && echo BAD"}],
                        }
                    ]
                }
            }
        )
    )
    assert hook.registration(s)[0] == "unverified"
    assert hook.probe()["status"] == "passed"
    assert hook.evidence(s)["invocation"] == "unverified"


def test_claude_structured_boundary_only(tmp_path):
    repo = tmp_path / "project"
    repo.mkdir()
    other = tmp_path / "project-extra"
    other.mkdir()
    (repo / "linked").symlink_to(other, target_is_directory=True)
    q = queue.Queue()
    p = AgentLogParser({"security": {"project_context": {"review_roots": [str(tmp_path), str(repo)]}}}, q)
    p._current_file = "synthetic"
    for tool, name in [
        ("Write", "in"),
        ("Write", "linked/out"),
        ("Read", "linked/out"),
        ("Edit", "../project-extra/out"),
    ]:
        p._process_claude_code_entry(
            dict(
                type="assistant",
                sessionId="id1",
                cwd=str(repo),
                message={
                    "content": [
                        dict(
                            type="tool_use",
                            name=tool,
                            id="call",
                            input={"file_path": name, "content": "PRIVATE_MARKER"},
                        )
                    ]
                },
            )
        )
    assert q.qsize() == 2
    for ev in q.queue:
        assert ev.detail["boundary"] == "outside" and ev.detail["stage"] == "requested"
        assert "PRIVATE_MARKER" not in str(ev)
    assert p._boundary("relative", {}) == "unknown"


def test_codex_skips_history_symlinks_and_other_versions(tmp_path):
    from sentinel_mac.collectors.codex import CodexReader

    path = tmp_path / "2026/01/01/rollout-real.jsonl"
    path.parent.mkdir(parents=True)
    row = (
        json.dumps(
            dict(
                type="response_item",
                timestamp="2026-12-18T00:00:00Z",
                payload={"type": "function_call", "name": "exec_command", "call_id": "k"},
            )
        )
        + "\n"
    )
    header = (
        json.dumps(
            dict(
                type="session_meta",
                payload=dict(id="local", cli_version="0.173.0", source="exec", originator="codex_exec"),
            )
        )
        + "\n"
    )
    path.write_text(header + row)
    reader = CodexReader()
    assert not list(reader.scan(tmp_path))
    with path.open("a") as f:
        f.write(row)
    path.with_name("rollout-linked.jsonl").symlink_to(path)
    path.with_name("rollout-unknown.jsonl").write_text(header.replace("0.173.0", "0.200.0") + row)
    assert len(list(reader.scan(tmp_path))) == 1
    assert reader.state == "unsupported_format"
    new = path.with_name("new")
    new.write_text(header + row)
    new.replace(path)
    assert len(list(reader.scan(tmp_path))) == 1
    assert not list(reader.scan(tmp_path))


def test_default_parser_never_opens_codex(tmp_path, monkeypatch):
    p = AgentLogParser({}, queue.Queue())
    monkeypatch.setenv("HOME", str(tmp_path))
    invoked = []
    monkeypatch.setattr(p.codex, "scan", lambda _: invoked.append(True))
    p.scan_once()
    assert not invoked


def test_history_mixed_results_and_invalid_rows(tmp_path):
    from sentinel_mac.commands.sessions import render, review

    now = datetime.now(timezone.utc)
    folder = tmp_path / "events"
    folder.mkdir()
    base = {
        "source": "agent_log",
        "actor_name": "codex_cli",
        "ts": now.isoformat(),
        "risk_score": 0.9,
        "target": "PRIVATE",
        "detail": {"session": {"id": "sid"}, "call_id": "id1", "boundary": "outside"},
    }
    request = dict(base, event_id="e1", event_type="agent_request")
    outcome = dict(base, event_id="e2", event_type="agent_result", risk_score=0)
    (folder / (now.date().isoformat() + ".jsonl")).write_text(
        "".join(json.dumps(r) + "\n" for r in [request, outcome, request]) + "broken\n"
    )
    result = review(tmp_path, 300, now.timestamp() + 1)
    assert result["summary"]["duplicates"] == 1 and result["summary"]["paired_results"] == 1
    assert result["summary"]["invalid_rows"] == 1
    assert "PRIVATE" not in render(result)
    assert result["sessions"][0]["review"][0]["result_id"] == "e2"


def test_review_cli_contract(tmp_path, monkeypatch, capsys):
    from sentinel_mac.commands.sessions import dispatch

    monkeypatch.setenv("HOME", str(tmp_path))
    assert dispatch(["--since", "1h", "--json"]) == 0
    body = json.loads(capsys.readouterr().out)
    assert body["version"] == 1 and body["kind"] == "report_sessions"
    assert body["data"]["summary"]["events"] == 0 and body["data"]["gaps"]
    assert list(tmp_path.iterdir()) == []


def test_private_operational_log_rotation(tmp_path):
    from sentinel_mac.core import _PrivateLogHandler

    path = tmp_path / "sentinel.log"
    handler = _PrivateLogHandler(path, maxBytes=100, backupCount=1)
    try:
        handler.doRollover()
    finally:
        handler.close()
    assert all(f.stat().st_mode & 0o777 == 0o600 for f in tmp_path.glob("sentinel.log*"))


def test_menu_review_does_not_render_invalid_success(monkeypatch):
    import subprocess
    from types import SimpleNamespace

    from sentinel_mac import menubar_app

    obj = SimpleNamespace()
    for payload in ["{", '{"version":1,"kind":"report_events"}', '{"version":1,"kind":"report_sessions","data":{}}']:
        monkeypatch.setattr(subprocess, "run", lambda *a, reply=payload, **kw: SimpleNamespace(stdout=reply))
        menubar_app.SentinelApp._review_worker(obj)
        assert obj._review_pending[0] is False

    def timeout(*a, **kw):
        raise subprocess.TimeoutExpired("test", 15)

    monkeypatch.setattr(subprocess, "run", timeout)
    menubar_app.SentinelApp._review_worker(obj)
    assert obj._review_pending[0] is False and "timed out" in obj._review_pending[1]


def test_codex_claude_mixed_scoped_coverage(tmp_path):
    from sentinel_mac.commands.sessions import review
    from sentinel_mac.coverage import record

    sample = dict(
        instance="run",
        collectors={"codex_cli": "unsupported_format", "claude_code": "active"},
        interval=5,
        storage_failures=0,
        dropped=0,
    )
    for ts in (20, 25, 30):
        record(tmp_path, dict(sample, updated_epoch=ts), 2)
    data = review(tmp_path, 10, 30)
    assert data["coverage"]["observed_sources"] == ["claude_code"]
    assert data["gaps"] == [{"source": "codex_cli", "reason": "unsupported_format", "since": 20, "until": 30}]


def test_mac_boot_clock_preserves_seconds(monkeypatch):
    from sentinel_mac import coverage

    monkeypatch.setattr(coverage.sys, "platform", "darwin")
    monkeypatch.setattr(coverage.time, "time", lambda: 1798087478.13)
    monkeypatch.setattr(coverage.time, "clock_gettime", lambda clock: 3600.125)
    assert coverage.system_boot() == 1798083878.005


@pytest.mark.parametrize("asleep,expected", [(90, "includes_sleep"), (0, "missing_heartbeat"),
                                             (999, "missing_heartbeat"), (None, "missing_heartbeat")])
def test_only_label_sleep_with_clock_evidence(tmp_path, monkeypatch, asleep, expected):
    from sentinel_mac.coverage import gaps, record

    for t, value in [(100, 0), (200, asleep)]:
        monkeypatch.setattr("sentinel_mac.coverage.sleep_seconds", lambda value=value: value)
        record(tmp_path, dict(instance="x", collectors={"fs_watcher": "active"}, boot_epoch=5,
                              updated_epoch=t, interval=5, storage_failures=0, dropped=0), 2)
    assert gaps(tmp_path, 100, 200) == [dict(source="daemon", reason=expected, since=100, until=200)]


def test_reboot_splits_history_without_inventing_shutdown_or_login(tmp_path, monkeypatch):
    from sentinel_mac.coverage import gaps, record

    monkeypatch.setattr("sentinel_mac.coverage.system_boot", lambda: 999)
    row = dict(interval=30, storage_failures=0, dropped=0)
    record(tmp_path, dict(row, instance="old", updated_epoch=100, collectors={"codex_desktop": "active"}), 2)
    record(tmp_path, dict(row, instance="new", updated_epoch=500, boot_epoch=400,
                          collectors={"codex_desktop": "starting", "claude_code": "starting"}), 2)
    record(tmp_path, dict(row, instance="new", updated_epoch=504, boot_epoch=400,
                          collectors={"codex_desktop": "active", "claude_code": "active"}), 2)
    assert gaps(tmp_path, 100, 505) == [
        dict(source="daemon", reason="before_boot", since=100, until=400),
        dict(source="daemon", reason="boot_to_monitor", since=400, until=500),
        dict(source="daemon", reason="starting", since=500, until=504),
    ]
    assert gaps(tmp_path, 480, 505)[0] == dict(source="daemon", reason="boot_to_monitor", since=480, until=500)


def test_legacy_boot_evidence_only_between_different_instances(tmp_path, monkeypatch):
    from sentinel_mac.coverage import gaps, record

    for t, run in [(100, "old"), (300, "old"), (500, "new")]:
        record(tmp_path, dict(instance=run, collectors={"fs_watcher": "active"},
                              updated_epoch=t, interval=5, storage_failures=0, dropped=0), 2)
    for boot in (None, 200, 800):
        monkeypatch.setattr("sentinel_mac.coverage.system_boot", lambda boot=boot: boot)
        assert [g["reason"] for g in gaps(tmp_path, 100, 500)] == ["missing_heartbeat", "restart"]
    monkeypatch.setattr("sentinel_mac.coverage.system_boot", lambda: 400)
    assert [g["reason"] for g in gaps(tmp_path, 100, 500)] == ["missing_heartbeat", "before_boot", "boot_to_monitor"]


def test_clean_restart_is_one_gap_not_each_collector(tmp_path):
    from sentinel_mac.coverage import gaps, record

    for t, run in [(20, "previous"), (25, "previous"), (30, "new")]:
        states = {"daemon": "stopped"} if t == 25 else {"net_tracker": "disabled", "claude_code": "active"}
        record(
            tmp_path,
            dict(instance=run, collectors=states, updated_epoch=t, interval=5, storage_failures=0, dropped=0),
            2,
        )
    assert gaps(tmp_path, 20, 30) == [dict(source="daemon", reason="restart", since=25, until=30)]


def test_signal_defers_queue_and_file_cleanup_until_loop_exit(tmp_path, monkeypatch):
    import signal

    from sentinel_mac import core

    monkeypatch.setenv("HOME", str(tmp_path))
    cfg = tmp_path / "config.yaml"
    cfg.write_text("notifications: {macos: false}\nsecurity: {enabled: false}\n")
    daemon = core.Sentinel(str(cfg), install_signal_handlers=False)
    daemon._started = True
    try:
        daemon._shutdown(signal.SIGTERM, None)
        assert daemon._deferred_shutdown and not daemon._running and not daemon._pid_file.closed
    finally:
        daemon.stop()
    assert daemon._pid_file.closed
