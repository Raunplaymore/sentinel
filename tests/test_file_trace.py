import json
import os
import queue
import time
from datetime import datetime
from unittest.mock import patch

import pytest
from watchdog.events import FileDeletedEvent, FileModifiedEvent, FileMovedEvent

from sentinel_mac.collectors.fs_watcher import FSWatcher, _SentinelEventHandler
from sentinel_mac.commands import file_trace as tr
from sentinel_mac.commands.snapshot import _project


@pytest.mark.parametrize("name", ["AGENTS.md", ".mcp.json", ".env.local", "CLAUDE.md"])
@pytest.mark.parametrize("source", ["private.tmp", "private.json"])
def test_protected_move_stands_alone_without_temp_name(tmp_path, name, source):
    events = queue.Queue()
    watcher = FSWatcher({}, events)
    handler = _SentinelEventHandler(watcher)
    old = tmp_path / source
    old.write_text("draft")
    dest = old.rename(tmp_path / name)
    with patch.object(watcher, "_identify_actor", side_effect=AssertionError("not a writer")):
        handler.on_any_event(FileMovedEvent(str(old), str(dest)))
    moved = events.get_nowait()
    assert (moved.target, moved.event_type, moved.actor_name) == (str(dest), "file_move", "unknown")
    assert moved.detail["rename_into"] and moved.detail["path_after"] == "present"
    assert moved.detail["sensitive"] and source not in repr(moved)
    assert events.empty()
    assert len(watcher._recent_events) == 1


def test_move_echoes_are_distinct_from_later_edits_and_removal(tmp_path):
    events = queue.Queue()
    watcher = FSWatcher({}, events)
    handler = _SentinelEventHandler(watcher)
    for name in ("AGENTS.md", ".mcp.json"):
        target = tmp_path / name
        old = tmp_path / "temp.tmp"
        target.write_text("old")
        old.write_text("new")
        old.replace(target)
        handler.on_any_event(FileMovedEvent(str(old), str(target)))
        assert events.get_nowait().target == str(target)
    # Interleaved saves may have both modification and displaced inode signals.
    for name in ("AGENTS.md", ".mcp.json"):
        path = str(tmp_path / name)
        with patch.object(watcher, "_identify_actor", side_effect=AssertionError("stale holder")):
            handler.on_any_event(FileModifiedEvent(path))
            handler.on_any_event(FileDeletedEvent(path))
        assert events.empty()
    old.write_text("replacement")
    old.replace(target)
    handler.on_any_event(FileMovedEvent(str(old), str(target)))
    assert events.get_nowait().event_type == "file_move"
    target.write_text("actual later edit")
    with patch.object(watcher, "_identify_actor", return_value=(0, "unknown")):
        handler.on_any_event(FileModifiedEvent(str(target)))
    assert events.get_nowait().event_type == "file_modify"
    target.unlink()
    handler.on_any_event(FileDeletedEvent(str(target)))
    deleted = events.get_nowait()
    assert deleted.detail["path_after"] == "absent" and "rename_into" not in deleted.detail
    assert events.empty()


def test_ignored_destination_and_sensitive_source(tmp_path):
    events = queue.Queue()
    watcher = FSWatcher({}, events)
    handler = _SentinelEventHandler(watcher)
    draft = str(tmp_path / "draft.tmp")
    for name in ("node_modules/AGENTS.md", "example.md", "AGENTS.md.tmp"):
        handler.on_any_event(FileMovedEvent(draft, str(tmp_path / name)))
    assert events.empty()
    source = str(tmp_path / "CLAUDE.md")
    dest = str(tmp_path / "AGENTS.md")
    handler.on_any_event(FileMovedEvent(source, dest))
    incoming, outgoing = events.get_nowait(), events.get_nowait()
    assert incoming.target == dest and incoming.detail["path_after"] == "absent"
    assert outgoing.target == source and "rename_into" not in outgoing.detail
    assert events.empty() and len(watcher._recent_events) == 1


@pytest.mark.parametrize("case", ["expired", "other_inode", "queue_full"])
def test_unmatched_delete_is_not_hidden_by_move(tmp_path, case):
    events = queue.Queue(maxsize=1)
    watcher = FSWatcher({}, events)
    handler = _SentinelEventHandler(watcher)
    draft = tmp_path / "ignored.tmp"
    draft.write_text("draft")
    target = draft.rename(tmp_path / "AGENTS.md")
    if case == "queue_full":
        events.put_nowait(None)
    with patch("time.monotonic", return_value=100):
        handler.on_any_event(FileMovedEvent(str(draft), str(target)))
    observed = events.get_nowait()
    assert (observed is None) == (case == "queue_full")
    if case == "other_inode":
        draft.write_text("second file")
        draft.replace(target)
    with patch("time.monotonic", return_value=102 if case == "expired" else 100.1):
        handler.on_any_event(FileDeletedEvent(str(target)))
    deleted = events.get_nowait()
    assert deleted.event_type == "file_delete"
    assert ("rename_into" in deleted.detail) == (case == "queue_full")


@pytest.mark.parametrize("modified", [False, True])
def test_replace_and_subsequent_real_unlink(tmp_path, modified):
    folder = str(tmp_path)
    events = queue.Queue()
    watcher = FSWatcher(
        {
            "security": {
                "fs_watcher": {
                    "watch_paths": [folder],
                    "sensitive_paths": [folder],
                    "ignore_patterns": ["*.tmp"],
                }
            }
        },
        events,
    )
    handler = _SentinelEventHandler(watcher)
    target = tmp_path / "today.json"
    temp = tmp_path / "today.tmp"
    target.write_text("old")
    temp.write_text("new")
    os.replace(temp, target)
    with patch.object(watcher, "_identify_actor", side_effect=AssertionError("stale holder")):
        handler.on_any_event(FileMovedEvent(str(temp), str(target)))
        if modified:
            with patch.object(watcher, "_identify_actor", return_value=(0, "unknown")):
                handler.on_any_event(FileModifiedEvent(str(target)))
            assert events.get_nowait().event_type == "file_modify"
        handler.on_any_event(FileDeletedEvent(str(target)))
        replaced = events.get_nowait()
        assert replaced.detail["rename_into"] and replaced.detail["path_after"] == "present"
        assert replaced.actor_name == "unknown"
        target.unlink()
        handler.on_any_event(FileDeletedEvent(str(target)))
        deleted = events.get_nowait()
        assert deleted.detail["path_after"] == "absent" and "rename_into" not in deleted.detail
        assert events.empty()


def test_trace_exact_path_and_rename_destination():
    at = datetime(2026, 12, 19, 20, 39, 47, 804555).timestamp()
    source = "/config/app dir/today.tmp"
    target = "/config/app dir/today.json"

    def line(op, path):
        return f"20:39:47.804555  {op}    {path}    0.000360   Helper.55940593"

    rename = line("rename", source)
    moves = [(at + 0.4, source)]
    assert tr.parse(rename, at, target, moves) == tr.Hit(at, "rename_into", "Helper")
    assert not tr.parse(rename, at, target, moves + moves)
    assert not tr.parse(rename, at, target, [(at + 4, source)])
    assert not tr.parse(rename, at, target, [])
    assert tr.parse(line("unlink", target), at, target, []) == tr.Hit(at, "unlink", "Helper")
    assert not tr.parse(line("unlink", target + ".bak"), at, target, [])
    assert not tr.parse(line("unlink", "[  2] " + target), at, target, [])
    assert not tr.parse(line("open", "F=8 (R____________) " + target), at, target, [])
    assert tr.parse(line("open", "F=8 (_WC_T_____) " + target), at, target, []).operation == "truncate"
    assert tr.parse(line("WrData[AT2]", "D=0x1 B=0x4 /dev/disk1 " + target), at, target, []).operation == "write"


def test_ambiguous_matches_cannot_overwrite_history(tmp_path):
    now = time.time()
    path = "/config/telemetry/today.json"
    raw = {"source": "fs_watcher", "event_type": "file_delete", "target": path, "actor_name": "unknown"}
    row = _project(raw, "a", now, "critical")
    hit = tr.Hit(now - 0.5, "rename_into", "Tool")
    other = tr.Hit(now - 0.6, "unlink", "Second")
    tr.save(tmp_path, path, [hit])
    file = tmp_path / "file-trace-v1.json"
    assert file.stat().st_mode & 0o077 == 0 and path not in file.read_text()
    evidence = tr.load(tmp_path, now)
    tr.correlate([row, dict(row, event_id="b")], evidence)
    assert row["attribution"] == "unknown"
    tr.correlate([row], (tr.token(path), [hit, other]))
    assert row["attribution"] == "unknown"
    tr.correlate([row], (tr.token(path + ".bak"), [hit]))
    assert row["attribution"] == "unknown"
    tr.correlate([row], evidence)
    assert row["actor_name"] == "Tool" and row["replacement"] and row["attribution"] == "trace_rename_into"
    assert row["severity"] == "critical" and raw["actor_name"] == "unknown"
    assert not tr.load(tmp_path, now + 90000)[1]
    file.write_text(json.dumps({"token": tr.token(path), "hits": [{"actor": "bad"}]}))
    assert not tr.load(tmp_path, now)[1]
    file.unlink()
    file.symlink_to(tmp_path / "other")
    assert not tr.load(tmp_path, now)[1]


def test_arrival_and_source_match_only_their_own_direction():
    raw = dict(source="fs_watcher", event_type="file_move", target="/project/.mcp.json", actor_name="unknown")
    source = _project(raw, "source", 1, "warning")
    dest = _project(dict(raw, detail=dict(rename_into=True, path_after="present")), "dest", 1, "warning")
    assert dest["detail"]["arrival"] == "present" and "arrival" not in source["detail"]
    tr.correlate([dest, source], (dest["token"], [tr.Hit(1, "rename_into", "In"), tr.Hit(1, "rename_out", "Out")]))
    assert dest["actor_name"] == "In" and dest["attribution"] == "trace_rename_into"
    assert source["actor_name"] == "Out" and source["attribution"] == "trace_rename_out"
    assert not dest["replacement"] and not source["replacement"]
