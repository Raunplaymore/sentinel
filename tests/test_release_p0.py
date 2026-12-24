"""Data isolation and alert delivery across audit storage failures."""

import json
from datetime import datetime
from unittest.mock import Mock, patch

import pytest

from sentinel_mac import core
from sentinel_mac.commands import doctor
from sentinel_mac.installer import paths
from sentinel_mac.models import Alert, SecurityEvent


@pytest.fixture
def daemon(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    project = tmp_path / "other"
    project.mkdir()
    monkeypatch.chdir(project)
    (project / "config.yaml").write_text("status_interval_minutes: 123")
    old = project / "logs/events/2020-01-02.jsonl"
    old.parent.mkdir(parents=True)
    old.write_text("unrelated")
    old.chmod(0o640)
    cfg = paths.resolve_config_path()
    cfg.parent.mkdir(parents=True)
    cfg.write_text("notifications: {macos: false}")
    with patch.object(core, "MacOSCollector"):
        instance = core.Sentinel(acquire_lock=False, install_signal_handlers=False)
    instance.notifier = Mock()
    instance.engine.evaluate_security_event = Mock(return_value=[Alert("critical", "test", "title", "body")])
    try:
        yield instance
    finally:
        instance.stop()


def enqueue(daemon):
    event = SecurityEvent(
        datetime.now(), "agent_log", 1, "test", "agent_download", "example", {"output_path": "/tmp/example"}
    )
    daemon._security_queue.put_nowait(event)
    return event.event_id


def test_project_is_not_a_storage_root(daemon, tmp_path, capsys):
    old = tmp_path / "other/logs/events/2020-01-02.jsonl"
    first = enqueue(daemon)
    daemon._process_security_events()
    daemon._event_logger._current_date = "1999-01-01"
    enqueue(daemon)
    daemon._process_security_events()
    assert old.read_text() == "unrelated" and old.stat().st_mode & 0o777 == 0o640
    assert list(old.parents[1].rglob("*")) == [old.parent, old]
    assert daemon._config_path == paths.resolve_config_path()
    assert core.resolve_config_path("config.yaml").read_text().endswith("123")
    assert daemon._data_dir == doctor._data_dir() == paths.resolve_data_dir()
    core.generate_report(since_seconds=3600, as_json=True)
    assert first in {row["event_id"] for row in json.loads(capsys.readouterr().out)["data"]["events"]}


def test_linked_event_directory_is_not_pruned(daemon, tmp_path):
    folder = daemon._data_dir / "events"
    folder.rmdir()
    other = tmp_path / "other/logs/events"
    folder.symlink_to(other)
    enqueue(daemon)
    daemon._process_security_events()
    assert [f.name for f in other.iterdir()] == ["2020-01-02.jsonl"]
    daemon.notifier.send.assert_called_once()
    assert daemon._security_queue.stats()["storage_failures"] == 1


@pytest.mark.parametrize("failure", ["rotate", "write", "flush", "serialize"])
def test_storage_failure_keeps_alerts_and_recovers(daemon, failure):
    watcher = Mock(join_window_seconds=3, download_tracking_enabled=True)
    daemon._fs_watcher = watcher
    enqueue(daemon)
    second = enqueue(daemon)
    log = daemon._event_logger
    if failure == "rotate":
        original = log._rotate
        attempts = iter([False, True])

        def rotate(day):
            if not next(attempts):
                raise OSError("open failed")
            original(day)

        with patch.object(log, "_rotate", side_effect=rotate):
            daemon._process_security_events()
    else:
        if failure == "serialize":
            daemon._security_queue.queue[0].detail["bad"] = object()
        else:
            log._current_date = datetime.now().date().isoformat()
            log._current_file = Mock()
            getattr(log._current_file, failure).side_effect = OSError("disk full")
        daemon._process_security_events()
    assert daemon.notifier.send.call_count == 2
    assert [call.args[0].event_id for call in daemon.notifier.send.call_args_list] == [None, second]
    watcher.register_download.assert_called_once()
    assert watcher.register_download.call_args.kwargs["event_id"] == second
    rows = next((daemon._data_dir / "events").glob("*.jsonl")).read_text().splitlines()
    assert [json.loads(row)["event_id"] for row in rows] == [second]
    daemon._security_queue.publish(daemon._data_dir, {})
    stats = doctor._runtime_health()
    assert stats["storage_failures"] == 1 and stats["pending"] == stats["dropped"] == 0


def test_retention_error_does_not_cancel_append(daemon):
    event_id = enqueue(daemon)
    with patch.object(daemon._event_logger, "_cleanup", side_effect=OSError("denied")):
        daemon._process_security_events()
    daemon.notifier.send.assert_called_once()
    assert event_id in next((daemon._data_dir / "events").glob("*.jsonl")).read_text()
    assert daemon._security_queue.stats()["storage_failures"] == 0


def test_retention_removes_only_managed_regular_files(daemon, tmp_path):
    folder = daemon._data_dir / "events"
    old = folder / "2020-01-01.jsonl"
    old.touch()
    link = folder / "2020-01-02.jsonl"
    external = tmp_path / "other/logs/events/2020-01-02.jsonl"
    link.symlink_to(external)
    unknown = folder / "2020-1-3.jsonl"
    unknown.touch()
    enqueue(daemon)
    daemon._process_security_events()
    assert not old.exists()
    assert link.is_symlink() and external.read_text() == "unrelated"
    assert unknown.exists()


def test_data_root_link_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    root = paths.resolve_data_dir()
    root.parent.mkdir(parents=True)
    other = tmp_path / "other"
    other.mkdir()
    root.symlink_to(other)
    with pytest.raises(OSError, match="linked"):
        core.resolve_data_dir()
    assert doctor._check_data_dir().status == "fail"
    assert not list(other.iterdir())


def test_linked_day_is_skipped_then_writes_resume(daemon, tmp_path):
    folder = daemon._data_dir / "events"
    day = folder / f"{datetime.now().date()}.jsonl"
    other = tmp_path / "other/logs/events/2020-01-02.jsonl"
    day.symlink_to(other)
    enqueue(daemon)
    daemon._process_security_events()
    assert other.read_text() == "unrelated"
    day.unlink()
    event_id = enqueue(daemon)
    daemon._process_security_events()
    assert json.loads(day.read_text())["event_id"] == event_id
    assert daemon.notifier.send.call_count == 2
    assert daemon._security_queue.stats()["storage_failures"] == 1


def test_security_wakeup_priority_and_burst(daemon):
    import threading

    from sentinel_mac.health import EventQueue

    q = EventQueue()
    daemon._security_queue = q
    daemon._wake = q.ready
    daemon.interval = 30
    for _ in range(205):
        enqueue(daemon)
    urgent = SecurityEvent(datetime.now(), "fs_watcher", 0, "unknown", "file_modify", "/test",
                           {"sensitive": True, "ai_process": True})
    q.put_nowait(urgent)
    done = threading.Event()

    def notify(alert):
        if daemon.notifier.send.call_count == 207:
            done.set()

    daemon.notifier.send.side_effect = notify
    worker = threading.Thread(target=daemon._wait_for_security, daemon=True)
    worker.start()
    try:
        assert q.ready.wait(0.01) or worker.is_alive()
        enqueue(daemon)
        assert done.wait(3)
        assert daemon.notifier.send.call_args_list[0].args[0].event_id == urgent.event_id
        assert q.stats()["pending"] == 0
        assert not daemon.collector.collect.called
    finally:
        daemon._running = False
        q.ready.set()
        worker.join(1)
    assert not worker.is_alive()


@pytest.mark.parametrize("initial", ["starting", "expired"])
def test_expiry_recheck_does_not_replace_missed_heartbeat_or_repeat_metrics(daemon, initial):
    parser = Mock(health="active")
    daemon._agent_log_parser = parser
    daemon._net_tracker = None
    daemon._fs_watcher = None
    parser.status_samples.side_effect = [
        {"codex_desktop": dict(state=state, checked_epoch=stamp, period=3)}
        for state, stamp in [(initial, 90), ("active", 103)]
    ]
    daemon.interval = 30
    with patch.object(daemon._security_queue, "publish") as publish:
        daemon._publish_health()
        assert daemon._retry_parser_health
        with patch("sentinel_mac.core.time.monotonic", side_effect=[100, 100, 104, 104, 130]):
            daemon._wait_for_security()
        assert [call.args[1]["codex_desktop"] for call in publish.call_args_list] == [initial, "active"]
        assert not daemon._retry_parser_health
        assert not daemon.collector.collect.called
