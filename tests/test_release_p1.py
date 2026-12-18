"""Release regressions for installer, live reload, update and delivery status."""

import json
import os
import plistlib
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from sentinel_mac import core
from sentinel_mac.commands import install, update
from sentinel_mac.updater import apply, menubar_helpers
from sentinel_mac.updater.detect import InstallMethod


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    for key in ("NTFY_TOPIC", "SLACK_WEBHOOK", "TELEGRAM_TOKEN", "TELEGRAM_CHAT_ID"):
        monkeypatch.delenv("SENTINEL_" + key, raising=False)
    monkeypatch.setattr(install, "detect_install_method", lambda: InstallMethod.PIP_VENV)
    return tmp_path


def agent(binary=None):
    path = install.plist_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        plistlib.dumps(
            {"Label": core.PLIST_NAME, "ProgramArguments": [str(binary or Path(sys.executable).with_name("sentinel"))]}
        )
    )
    path.chmod(0o600)
    return path


@pytest.mark.parametrize("binary", [None, "/other/bin/sentinel"])
def test_install_does_not_rewrite_existing_plist(home, binary):
    p = agent(binary)
    original = p.read_bytes()
    with (
        patch.object(install, "check_daemon_running", return_value=(False, None)),
        patch("subprocess.run", return_value=Mock(returncode=1, stderr="failed")) as run,
    ):
        assert install.dispatch(["--yes"]) == 1
        assert run.call_count == int(binary is None)
    assert p.read_bytes() == original and p.stat().st_mode & 0o777 == 0o600


def test_failed_force_recovers_running_service(home, capsys):
    p = agent("/previous/bin/sentinel")
    original = p.read_bytes()
    cfg = install.resolve_config_path()
    cfg.parent.mkdir(parents=True)
    cfg.write_text("original")
    cfg.chmod(0o640)
    with (
        patch.object(install, "check_daemon_running", side_effect=[(True, 1), (True, 2)]) as checks,
        patch("subprocess.run", side_effect=[Mock(returncode=x, stderr="fail") for x in [0, 1, 0]]) as run,
    ):
        assert install.dispatch(["--force", "--yes", "--json"]) == 1
    assert [c.args[0][1] for c in run.call_args_list] == ["unload", "load", "load"]
    assert p.read_bytes() == original and p.stat().st_mode & 0o777 == 0o600
    assert cfg.read_text() == "original" and cfg.stat().st_mode & 0o777 == 0o640
    assert checks.call_count == 2
    assert "restored" in capsys.readouterr().out


@pytest.mark.parametrize("active", [False, True])
def test_reload_missing_session_path(home, active):
    cfg = home / "settings.yaml"
    initial = (
        "security: {enabled: true, fs_watcher: {enabled: false}}\nnotifications: {macos: false, ntfy_topic: selected}\n"
    )
    cfg.write_text(initial)
    if active:
        (home / ".claude/projects").mkdir(parents=True)
    with patch.object(core, "MacOSCollector"):
        d = core.Sentinel(str(cfg), acquire_lock=False, install_signal_handlers=False)
    try:
        d._started = True
        parser = d._agent_log_parser
        parser.start()
        assert parser._running is active
        cfg.write_text(
            "security: {enabled: true, fs_watcher: {enabled: false}, agent_logs: {parsers: [{type: claude_code, log_dir: /missing-session-dir}]}}\nnotifications: {macos: false}\ncheck_interval_seconds: 45"
        )
        d._do_reload()
        assert d.interval == (30 if active else 45)
        assert d.notifier.channel_names == (["ntfy"] if active else [])
        if active:
            assert d._agent_log_parser is parser and parser._running
    finally:
        d.stop()


def run_update(home, p):
    return apply.apply_update(InstallMethod.PIP_VENV, "1.0", yes=True, emit_json=True, data_dir=home, plist_path=p)


@pytest.mark.parametrize("problem", ["timeout", "wrong_binary", "still_running", "malformed"])
def test_no_upgrade_when_service_uncertain(home, problem):
    p = agent("/other/bin/sentinel" if problem == "wrong_binary" else None)
    result = Mock(returncode=0, stdout="bad" if problem == "malformed" else '"PID" = 42;', stderr="")
    with (
        patch(
            "subprocess.run",
            side_effect=subprocess.TimeoutExpired("list", 5) if problem == "timeout" else None,
            return_value=result,
        ),
        patch.object(apply, "stop_daemon", return_value=True),
        patch.object(apply, "run_upgrade", return_value=Mock(returncode=0)) as upgrade,
        patch.object(apply, "verify_running_version", return_value=True),
        patch("time.sleep"),
    ):
        assert run_update(home, p) == 1
        upgrade.assert_not_called()


@pytest.mark.parametrize("native", [False, True])
@pytest.mark.parametrize("error", [subprocess.TimeoutExpired("notify", 5), subprocess.CalledProcessError(1, "notify")])
def test_failed_native_notification_is_not_success(home, native, error, capsys):
    with (
        patch("shutil.which", return_value="terminal-notifier" if native else None),
        patch("subprocess.run", side_effect=error),
        patch.object(sys, "argv", ["sentinel", "--test-notify"]),
    ):
        with pytest.raises(SystemExit) as exc:
            core.main()
        assert exc.value.code == 1
    assert "macos: failed" in capsys.readouterr().out


@pytest.mark.parametrize("code,kind", [(1, "update_check"), (2, "update_apply"), (0, "update_check")])
def test_check_requires_matching_exit_and_kind(code, kind):
    raw = json.dumps(update._make_json_envelope(kind, "0.11.2", "0.12.0"))
    assert menubar_helpers.parse_check_envelope(raw, returncode=code)["result"] == "error"


def test_already_current_does_not_prompt_restart():
    from sentinel_mac import menubar_app as ui

    with patch.object(ui.rumps, "notification") as notify:
        ui.SentinelApp._handle_apply_result(Mock(), {"result": "already_up_to_date", "latest": "1.0"})
        assert "up to date" in notify.call_args.args[0]


def test_foreign_installation_is_preserved_by_both_paths(home):
    from sentinel_mac.commands import uninstall

    p = agent("/other/bin/sentinel")
    original = p.read_bytes()
    helper = Path(__file__).resolve().parents[1] / "scripts/dev_launchagent.py"
    for action in ("check", "start", "remove"):
        result = subprocess.run([sys.executable, "-I", str(helper), action], capture_output=True, text=True)
        assert result.returncode == 1 and "conflict" in result.stderr
    with patch("subprocess.run") as run:
        assert uninstall.dispatch(["--yes", "--purge", "--json"]) == 1
        run.assert_not_called()
    assert p.read_bytes() == original


def test_no_channels_returns_failure(home, capsys):
    cfg = home / "cfg"
    cfg.write_text("notifications: {macos: false}")
    with (
        patch.object(sys, "argv", ["sentinel", "--config", str(cfg), "--test-notify"]),
        pytest.raises(SystemExit) as exc,
    ):
        core.main()
    assert exc.value.code == 1
    assert "No notification channels" in capsys.readouterr().out


def test_partial_delivery_reports_each_channel(home, capsys):
    cfg = home / "cfg"
    cfg.write_text("notifications: {ntfy_topic: selected, slack_webhook: 'https://example.invalid'}")
    with (
        patch.object(sys, "argv", ["sentinel", "--config", str(cfg), "--test-notify"]),
        patch("subprocess.run"),
        patch("requests.post", return_value=Mock(status_code=503)),
        pytest.raises(SystemExit) as exc,
    ):
        core.main()
    output = capsys.readouterr().out
    assert exc.value.code == 1
    assert "macos: accepted" in output and "ntfy: queued" in output and "slack: failed" in output


@pytest.mark.parametrize(
    "outcome", ["success", "rollback", "recovery_failed", "same_pid", "stopped", "locked", "already", "network"]
)
def test_cli_apply_to_menu(home, capsys, outcome):
    from sentinel_mac import menubar_app as ui

    p = agent()
    states = (
        [(False, None)]
        if outcome == "stopped"
        else [(True, 41), (False, None)] + [(True, 41 if outcome == "same_pid" else 42)] * 10
    )
    calls = []

    def upgrade(method, new_version=None):
        calls.append(new_version)
        return Mock(returncode=int(outcome == "recovery_failed" or (outcome == "rollback" and new_version is None)))

    lock = apply.acquire_update_lock(home) if outcome == "locked" else None
    try:
        with (
            patch.object(apply, "check_daemon_running", side_effect=states),
            patch.object(apply, "stop_daemon", return_value=True) as stop,
            patch.object(apply, "start_daemon", return_value=True) as start,
            patch.object(apply, "run_upgrade", side_effect=upgrade),
            patch.object(apply, "verify_running_version", return_value=True),
            patch("time.sleep"),
            patch("importlib.metadata.version", return_value="0.12.0"),
            patch.object(update, "get_running_version", return_value="0.12.0"),
            patch.object(update, "detect_install_method", return_value=InstallMethod.PIP_VENV),
            patch.object(update, "PLIST_PATH", p),
            patch.dict("os.environ", {"SENTINEL_DATA_DIR": str(home)}),
            patch.object(
                update,
                "fetch_latest_pypi_version",
                return_value={"already": "0.12.0", "network": None}.get(outcome, "1.0"),
            ),
        ):
            code = update.dispatch(["--apply", "--yes", "--json"])
            raw = capsys.readouterr().out
    finally:
        if lock:
            apply.release_update_lock(lock, home / "updater.lock")
    app = Mock()
    with (
        patch("subprocess.run", return_value=Mock(stdout=raw, returncode=code)),
        patch.object(ui.rumps, "notification") as notify,
        patch.object(ui.rumps, "alert") as alert,
    ):
        ui.SentinelApp._apply_update_worker(app, "1.0")
        envelope = app._pending_update_action["envelope"]
        ui.SentinelApp._handle_apply_result(app, envelope)
        if outcome in ("success", "stopped"):
            assert code == 0 and "updated to v1.0" in notify.call_args.args[0]
            assert stop.called == start.called == (outcome == "success")
            assert menubar_helpers.parse_apply_envelope(raw, 1)["result"] == "error"
        elif outcome == "locked":
            assert str(os.getpid()) in notify.call_args.args[1]
        elif outcome == "already":
            assert "up to date" in notify.call_args.args[0]
        else:
            assert code == 1
            message = alert.call_args.args[1]
            expected = {
                "rollback": "Previous version restored",
                "recovery_failed": "rollback failed",
                "network": "PyPI",
                "same_pid": "restart failed",
            }
            assert expected[outcome] in message
            if outcome in ("rollback", "recovery_failed"):
                assert calls == [None, "0.12.0"]
                assert start.called == (outcome == "rollback")


def test_truncated_plist_is_preserved(home):
    p = agent()
    original = b'<?xml version="1.0"?><plist>'
    p.write_bytes(original)
    with (
        patch.object(install, "check_daemon_running", return_value=(False, None)),
        patch.object(apply, "run_upgrade") as upgrade,
    ):
        assert install.dispatch(["--yes"]) == 1
        assert run_update(home, p) == 1
        upgrade.assert_not_called()
    assert p.read_bytes() == original


def test_rollback_restart_failure_is_reported(home, capsys):
    p = agent()
    with (
        patch.object(install, "check_daemon_running", return_value=(True, 21)),
        patch("subprocess.run", side_effect=[Mock(returncode=rc, stderr="failure") for rc in (0, 1, 1)]),
    ):
        assert install.dispatch(["--yes", "--force", "--json"]) == 1
    assert "restart failed" in json.loads(capsys.readouterr().out)["data"]["message"]
    assert p.exists()


@pytest.mark.parametrize("latest,expected", [("0.12.0", "up_to_date"), ("1.0", "update_available"), (None, "error")])
def test_check_worker_accepts_real_cli_status(home, latest, expected, capsys):
    from sentinel_mac import menubar_app as ui

    with (
        patch.object(update, "get_running_version", return_value="0.12.0"),
        patch.object(update, "detect_install_method", return_value=InstallMethod.PIP_VENV),
        patch.object(update, "fetch_latest_pypi_version", return_value=latest),
    ):
        code = update.dispatch(["--check", "--json"])
    app = Mock()
    with patch("subprocess.run", return_value=Mock(stdout=capsys.readouterr().out, returncode=code)):
        ui.SentinelApp._check_updates_worker(app)
    assert app._pending_update_action["result"] == expected
