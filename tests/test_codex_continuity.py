"""Local Codex readers must advance only across complete records."""
import json
import queue
from pathlib import Path
from unittest.mock import patch

from sentinel_mac import core
from sentinel_mac.collectors.agent_log_parser import AgentLogParser


def _row(kind, **data):
    return json.dumps(dict(type=kind, payload=data, timestamp="2026-12-22T00:00:00Z")) + "\n"


def _call(identifier):
    return _row("response_item", type="function_call", name="local", call_id=identifier)


def _start_session(root, body=""):
    day = root / "2026/12/22"
    day.mkdir(parents=True)
    path = day / "rollout-session.jsonl"
    path.write_text(_row("session_meta", id="private", originator="Codex Desktop", source="vscode") + body)
    return path


def _config(root):
    return dict(security=dict(enabled=True, fs_watcher=dict(enabled=False), net_tracker=dict(enabled=False),
                              agent_logs=dict(parsers=[dict(type="codex_desktop", log_dir=str(root))])),
                notifications=dict(macos=False))


def test_pending_desktop_records_survive_unrelated_config_reload(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    root = tmp_path / "sessions"
    path = _start_session(root, _call("old"))
    config = _config(root)
    settings = tmp_path / "config.yaml"
    settings.write_text(json.dumps(config))
    with patch.object(core, "MacOSCollector"):
        daemon = core.Sentinel(str(settings), acquire_lock=False, install_signal_handlers=False)
    try:
        before = daemon._agent_log_parser
        before.scan_once()
        assert daemon._security_queue.empty()
        with path.open("a") as log:
            log.write(_call("before") + _call("part")[:-1])
        before.scan_once()
        assert daemon._security_queue.get_nowait().event_type == "agent_request"
        with path.open("a") as log:
            log.write("\n" + _call("pending"))

        settings.write_text(json.dumps(dict(config, check_interval_seconds=45)))
        daemon._do_reload()
        after = daemon._agent_log_parser
        assert after is not before and daemon.interval == 45
        after.scan_once()
        after.scan_once()
        assert daemon._security_queue.qsize() == 2
        events = [daemon._security_queue.get_nowait() for _ in range(2)]
        assert all(e.actor_name == "codex_desktop" for e in events)
        assert events[0].detail["call_id"] != events[1].detail["call_id"]
    finally:
        daemon.stop()


def test_existing_root_not_reported_active_before_first_scan(tmp_path):
    _start_session(tmp_path)
    parser = AgentLogParser(_config(tmp_path), queue.Queue())
    with patch.object(parser, "_run_loop", side_effect=parser._stop_event.wait):
        try:
            parser.start()
            sample = parser.status_samples()["codex_desktop"]
            assert sample["state"] == "starting"
            assert "success_epoch" not in sample and "failure_epoch" not in sample
            parser.scan_once()
            assert parser.status_samples()["codex_desktop"]["state"] == "active"
        finally:
            parser.stop()


def test_desktop_first_session_after_missing_root_is_not_skipped(tmp_path):
    root = tmp_path / "not-yet-created"
    events = queue.Queue()
    parser = AgentLogParser(_config(root), events)
    # Freeze the worker so the first poll occurs after the complete initial turn.
    with patch.object(parser, "_run_loop", side_effect=parser._stop_event.wait):
        try:
            parser.start()
            assert parser._running
            assert parser.status_samples()["codex_desktop"]["state"] == "unavailable"
            _start_session(root, _call("first"))
            parser.scan_once()
            parser.scan_once()
            assert parser.status_samples()["codex_desktop"]["state"] == "active"
            assert events.qsize() == 1 and events.get_nowait().event_type == "agent_request"
        finally:
            parser.stop()


def test_unreadable_or_linked_root_is_not_an_empty_baseline(tmp_path):
    root = tmp_path / "sessions"
    parser = AgentLogParser(_config(root), queue.Queue())
    with patch.object(Path, "lstat", side_effect=PermissionError):
        assert not parser.desktop.watch_missing(root)
    linked = tmp_path / "link"
    linked.symlink_to(root)
    assert not parser.desktop.watch_missing(linked / "missing")
    _start_session(root, _call("old"))
    assert not parser.desktop.watch_missing(root)
    assert not list(parser.desktop.scan(root))


def test_desktop_pause_resume_keeps_partial_lines_and_splits_one_request_result(tmp_path):
    root = tmp_path / "sessions"
    path = _start_session(root, _call("old"))
    events = queue.Queue()
    parser = AgentLogParser(_config(root), events)
    parser.scan_once()
    with path.open("a") as log:
        log.write(_call("request")[:-1])
    parser.scan_once()
    assert events.empty()
    # No polling during the pause. Both records have the same timestamp.
    with path.open("a") as log:
        log.write("\n" + _row("response_item", type="function_call_output", call_id="request"))
    parser.scan_once()
    parser.scan_once()
    assert events.qsize() == 2
    request, result = events.get_nowait(), events.get_nowait()
    assert (request.event_type, result.event_type) == ("agent_request", "agent_result")
    assert request.detail["call_id"] == result.detail["call_id"]


def _child_prefix(ordinal=4, parent="parent", thread="child"):
    source = dict(subagent=dict(thread_spawn=dict(parent_thread_id="parent")))
    child = _row("session_meta", id="child", source=source, originator="Codex Desktop",
                 parent_thread_id="parent", subagent_history_start_ordinal=ordinal)
    inherited = (_row("session_meta", id=parent) + _call("inherited")
                 + _row("event_msg", type="item_completed", item=dict(type="McpToolCall", status="completed")))
    boundary = _row("event_msg", type="thread_settings_applied", thread_id=thread)
    return child + inherited, boundary


def test_subagent_parent_copy_split_across_polls_and_restart(tmp_path):
    root = tmp_path / "sessions"
    root.mkdir()
    events = queue.Queue()
    parser = AgentLogParser(_config(root), events)
    parser.scan_once()
    path = _start_session(root)
    prefix, boundary = _child_prefix()
    path.write_text(prefix + boundary[:-1])
    parser.scan_once()
    assert parser.health == "incomplete_header" and events.empty()
    restarting = AgentLogParser(_config(root), events)
    restarting.scan_once()
    assert restarting.health == "incomplete_header" and events.empty()
    with path.open("a") as log:
        log.write("\n" + _call("child-request"))
    for worker in (parser, restarting):
        worker.scan_once()
        worker.scan_once()
        assert worker.health == "active" and events.qsize() == 1
        event = events.get_nowait()
        assert event.actor_name == "codex_subagent" and event.event_type == "agent_request"
        assert "inherited" not in repr(event)
    fresh = AgentLogParser(_config(root), events)
    fresh.scan_once()
    assert fresh.health == "active" and events.empty()
    with path.open("a") as log:
        log.write(_row("response_item", type="function_call_output", call_id="child-request"))
    fresh.scan_once()
    assert events.qsize() == 1 and events.get_nowait().event_type == "agent_result"


def test_subagent_parent_copy_checks_both_markers_and_ordinal(tmp_path):
    for i, malformed in enumerate([dict(ordinal=None), dict(ordinal=3), dict(ordinal=True),
                                   dict(parent="another"), dict(thread="another")]):
        root = tmp_path / str(i)
        root.mkdir()
        events = queue.Queue()
        parser = AgentLogParser(_config(root), events)
        parser.scan_once()
        path = _start_session(root)
        path.write_text("".join(_child_prefix(**malformed)) + _call("child-request"))
        for _ in range(2):
            parser.scan_once()
            assert parser.health == "unsupported_format" and events.empty()


def test_large_image_result_is_metadata_only_and_waits_for_newline(tmp_path):
    from sentinel_mac.collectors.codex import MAX_ROW, CodexReader

    reader = CodexReader(desktop=True)
    assert not list(reader.scan(tmp_path))
    result = _row("response_item", type="custom_tool_call_output", id="private", call_id="sensitive",
                  output=[dict(image_url="data:image/png;base64," + "A" * (MAX_ROW + 92324))])
    path = _start_session(tmp_path, _call("sensitive") + result[:-1])
    request, = reader.scan(tmp_path)
    assert request.event_type == "agent_request"
    with path.open("a") as stream:
        stream.write("\n")
    response, = reader.scan(tmp_path)
    assert response.event_type == "agent_result" and response.detail["call_id"] == request.detail["call_id"]
    assert not any(k in repr(response) for k in ("sensitive", "private", "image_url", "AAAA"))
    assert reader.state == "active" and not list(reader.scan(tmp_path))
    with path.open("a") as stream:
        stream.write(result[:-3] + "\n" + _call("next"))
    next_call, = reader.scan(tmp_path)
    assert next_call.event_type == "agent_request" and reader.state == "unsupported_record"


def test_desktop_sample_snapshot_precedes_clock(tmp_path, monkeypatch):
    import threading

    parser = AgentLogParser(_config(tmp_path), queue.Queue())
    parser._running = True
    parser._thread = threading.current_thread()
    parser._samples["codex_desktop"] = dict(state="active", period=3, checked_epoch=99)

    def concurrent_check():
        parser._samples["codex_desktop"] = dict(state="active", period=3, checked_epoch=100.01)
        return 100

    monkeypatch.setattr("time.time", concurrent_check)
    assert parser.status_samples()["codex_desktop"]["state"] == "active"
    monkeypatch.setattr("time.time", lambda: 110)
    assert parser.status_samples()["codex_desktop"]["state"] == "expired"
