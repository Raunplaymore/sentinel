"""Regression checks across package boundaries."""

import io
import json
import plistlib
import queue
import sys
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from sentinel_mac import core
from sentinel_mac.collectors.agent_log_parser import AgentLogParser
from sentinel_mac.commands import uninstall, update
from sentinel_mac.models import Alert, SecurityEvent
from sentinel_mac.notifier import MacOSNotifier, NotificationManager
from sentinel_mac.updater import menubar_helpers


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in ("NTFY_TOPIC", "TELEGRAM_TOKEN", "TELEGRAM_CHAT_ID", "SLACK_WEBHOOK"):
        monkeypatch.delenv("SENTINEL_" + name, raising=False)
    return tmp_path


def test_purge_is_scoped(home):
    (home / "config.yaml").touch()
    (home / "logs/events").mkdir(parents=True)
    unrelated = home / "logs/events/2026-05-07.jsonl"
    unrelated.touch()
    assert uninstall.dispatch(["--yes", "--purge"]) == 2
    assert unrelated.exists() and (home / "config.yaml").exists()


def test_defaults(home):
    cfg = home / "test.yaml"
    cfg.write_text("status_interval_minutes: 0")
    config = core.load_config(cfg)
    assert NotificationManager(config).channel_names == ["macos"]
    assert config["status_interval_minutes"] == 0
    with core.try_acquire_daemon_lock():
        before = core.daemon_lock_path().read_text()
        assert core.try_acquire_daemon_lock() is None
        assert core.daemon_lock_path().read_text() == before


@pytest.mark.parametrize("level", ["minimal", "standard", "full"])
def test_external_privacy(level):
    manager = NotificationManager(
        {
            "notifications": dict(
                macos=False,
                context_level=level,
                ntfy_topic="selected",
                slack_webhook="https://example.invalid",
                telegram_bot_token="bot",
                telegram_chat_id="id",
            )
        }
    )
    with patch("requests.post", return_value=Mock(status_code=200)) as post:
        manager.send(Alert("critical", "agent_high_risk_command", "FAKE_SECRET", "FAKE_SECRET"))
        assert post.call_count == 3
        post.return_value.status_code = 503
        manager.send(Alert("critical", "test", "FAKE_SECRET", "FAKE_SECRET"))
        post.return_value.status_code = 200
        manager.send(Alert("critical", "test", "next", "next"))
        assert post.call_count == 10
        assert "FAKE_SECRET" not in str(post.call_args_list)


def test_native_args():
    notifier = MacOSNotifier()
    notifier._use_terminal_notifier = False
    with patch("subprocess.run", return_value=Mock(returncode=0)) as run:
        for msg in ("hello", '한글 " \\ \n'):
            assert notifier.send(Alert("info", "test", "title", msg))
            assert run.call_args.args[0][-1] == msg
        assert len({call.args[0][2] for call in run.call_args_list}) == 1


def test_event_flow_and_reload(home):
    cfg = home / "settings.yaml"
    cfg.write_text("security: {enabled: true}")
    with patch.object(core, "MacOSCollector"):
        daemon = core.Sentinel(str(cfg), acquire_lock=False, install_signal_handlers=False)
    try:
        daemon.notifier = Mock()
        now = datetime.now()
        for source, detail in [
            ("fs_watcher", dict(sensitive=True, ai_process=True)),
            ("net_tracker", dict(allowed=False, nonstandard_port=True)),
        ]:
            daemon._security_queue.put(
                SecurityEvent(
                    now,
                    source,
                    5,
                    "claude",
                    "file_modify" if source == "fs_watcher" else "net_connect",
                    "example",
                    detail,
                )
            )
        expected_ids = {event.event_id for event in daemon._security_queue.queue}
        for minutes in (10, 61):
            daemon._security_queue.put(
                SecurityEvent(
                    datetime.now(timezone.utc) - timedelta(minutes=minutes),
                    "agent_log",
                    0,
                    "claude",
                    "agent_tool_use",
                    "example",
                )
            )
        daemon._process_security_events()
        out = io.StringIO()
        with redirect_stdout(out):
            core.generate_report(since_seconds=3600, as_json=True)
        rows = json.loads(out.getvalue())["data"]["events"]
        assert [row["risk_score"] for row in rows] == [0.9, 0.9, 0]
        out = io.StringIO()
        with redirect_stdout(out):
            core.generate_report(since_seconds=3600, severity={"critical"}, as_json=True)
        critical = json.loads(out.getvalue())["data"]["events"]
        assert len(critical) == 2
        assert {row["event_id"] for row in critical} == expected_ids
        cfg.write_text("security: {enabled: true, context_aware: {enabled: true, blocklist: [test.invalid]}}")
        daemon._do_reload()
        for collector in (daemon._agent_log_parser, daemon._net_tracker):
            assert collector._host_ctx.classify("test.invalid").value == "blocked"
        previous = daemon.host_ctx
        cfg.write_text("broken: [")
        daemon._do_reload()
        assert daemon.host_ctx is previous
    finally:
        daemon.stop()


def test_first_session_and_partial_write(home):
    parser = AgentLogParser({}, queue.Queue())
    parser._scan_claude_code_logs(str(home))
    log = home / "project/session.jsonl"
    log.parent.mkdir()
    parser._process_claude_code_entry = Mock()
    log.write_text('{"type":')
    parser._scan_claude_code_logs(str(home))
    with log.open("a") as fp:
        fp.write('"user"}\n')
    parser._scan_claude_code_logs(str(home))
    parser._scan_claude_code_logs(str(home))
    parser._process_claude_code_entry.assert_called_once_with({"type": "user"})


def test_real_envelope():
    envelope = update._make_json_envelope("update_check", "0.11.2", "0.12.0")
    assert menubar_helpers.should_show_dialog(menubar_helpers.parse_check_envelope(json.dumps(envelope)), set())


@pytest.mark.parametrize("fail_install, start_ok", [(True, True), (False, False), (False, True)])
def test_update_service_recovery(home, fail_install, start_ok):
    from sentinel_mac.updater import apply
    from sentinel_mac.updater.detect import InstallMethod

    plist = home / "test.plist"
    plist.write_bytes(
        plistlib.dumps(
            {"Label": core.PLIST_NAME, "ProgramArguments": [str(Path(sys.executable).with_name("sentinel"))]}
        )
    )
    with (
        patch.object(apply, "check_daemon_running", side_effect=[(True, 42), (False, None), (True, 43), (True, 43)]),
        patch.object(apply, "stop_daemon", return_value=True),
        patch.object(apply, "start_daemon", return_value=start_ok) as start,
        patch.object(apply, "verify_running_version", return_value=True),
        patch.object(
            apply, "run_upgrade", side_effect=[Mock(returncode=int(fail_install)), Mock(returncode=0)]
        ) as upgrade,
        patch("time.sleep"),
    ):
        rc = apply.apply_update(InstallMethod.PIPX, "1.0", yes=True, emit_json=True, data_dir=home, plist_path=plist)
    start.assert_called_once()
    assert rc == int(fail_install or not start_ok)
    assert upgrade.call_count == 1 + int(fail_install)


def test_legacy_topic():
    notif = {"ntfy_topic": "sentinel-ab012345"}
    assert NotificationManager({"notifications": notif}).channel_names == ["macos"]
    notif["confirm_legacy_topic"] = True
    assert "ntfy" in NotificationManager({"notifications": notif}).channel_names


def test_protected_log_and_health(home):
    from sentinel_mac.health import EventQueue

    q = EventQueue(1)
    event = SecurityEvent(datetime.now(), "agent_log", 0, "test", "test", "FAKE_SECRET")
    q.put_nowait(event)
    with pytest.raises(queue.Full):
        q.put_nowait(event)
    logger = core.EventLogger(home)
    logger.log(q.get_nowait())
    logger.close()
    q.publish(home, {})
    assert "FAKE_SECRET" not in (home / "health.json").read_text()
    assert q.stats()["dropped"] == 1
    log = next((home / "events").glob("*.jsonl"))
    assert log.stat().st_mode & 0o777 == 0o600
    assert log.parent.stat().st_mode & 0o777 == 0o700


def test_purge_link(home):
    cfg = uninstall.resolve_config_path()
    cfg.parent.mkdir(parents=True)
    other = home / "other"
    other.write_text("important")
    cfg.symlink_to(other)
    assert uninstall.dispatch(["--purge", "--yes"]) == 1
    assert other.read_text() == "important" and cfg.is_symlink()


def test_install_config_only(home):
    from sentinel_mac.commands import install
    from sentinel_mac.updater.detect import InstallMethod

    with (
        patch.object(install, "detect_install_method", return_value=InstallMethod.PIPX),
        patch("subprocess.run") as run,
    ):
        assert install.dispatch(["--no-launchagent", "--yes"]) == 0
        run.assert_not_called()
    cfg = install.resolve_config_path()
    assert core.load_config(cfg)["security"]["enabled"]
    assert cfg.stat().st_mode & 0o777 == 0o600


def test_failed_force_install_restores_existing_files(home):
    from sentinel_mac.commands import install
    from sentinel_mac.updater.detect import InstallMethod

    cfg = install.resolve_config_path()
    cfg.parent.mkdir(parents=True)
    cfg.write_bytes(b"# original\nsecurity: {}\n")
    plist = home / "Library/LaunchAgents/com.sentinel.agent.plist"
    plist.parent.mkdir(parents=True)
    plist.write_bytes(b"original plist")
    with (
        patch.object(install, "detect_install_method", return_value=InstallMethod.PIPX),
        patch.object(install, "check_daemon_running", return_value=(False, None)),
        patch("subprocess.run", return_value=Mock(returncode=1, stderr="load failed")) as run,
    ):
        assert install.dispatch(["--force", "--yes"]) == 1
        assert run.call_args.args[0][:2] == ["launchctl", "load"]
    assert cfg.read_bytes() == b"# original\nsecurity: {}\n"
    assert plist.read_bytes() == b"original plist"
