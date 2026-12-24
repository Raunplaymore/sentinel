import json
import time
from datetime import datetime, timezone

from sentinel_mac.collectors.codex import MAX_ROW, CodexReader, local_actor
from sentinel_mac.commands import codex_files, snapshot
from sentinel_mac.event_logger import EventLogger


def test_local_work_sources_turn_boundaries_and_redaction(tmp_path, monkeypatch):
    folder = tmp_path / "sessions"
    day = folder / "2026/12/19"
    day.mkdir(parents=True)
    reader = CodexReader(desktop=True)
    assert not list(reader.scan(folder))

    def record(name, text, turn=None, status="completed"):
        item = dict(type="FileChange", status=status, changes={name: dict(type="add", content=text)})
        return json.dumps(dict(timestamp=datetime.now(timezone.utc).isoformat(), type="event_msg",
                               payload=dict(type="item_completed", turn_id=turn, item=item))) + "\n"

    def write(sid, source, origin, data):
        header = dict(id=sid, source=source, originator=origin, cwd="/private/project")
        (day / f"rollout-{sid}.jsonl").write_text(json.dumps(dict(type="session_meta", payload=header)) + "\n" + data)

    child = {"subagent": {"thread_spawn": {"parent_thread_id": "parent-private"}}}
    write("child", child, "Codex Desktop",
          record("first.swift", "retakingShot = shot", "turn-private")
          + record("second.swift", "replacePhoto()\ntry fileManager.removeItem(at: photoURL(for: original))", "turn-private")
          + record("third.swift", "something()", "next-private")
          + record("failed.swift", "something()", "turn-private", "failed"))
    write("cli", "cli", "codex-tui", "x" * MAX_ROW + "\n" + record("cli.swift", "doSomething()", "turn-private")
          + record("a.swift", "unknown()") + record("b.swift", "unknown()"))
    assert not local_actor(dict(source=child, originator="unknown"))
    assert not local_actor(dict(source="cli", originator="unknown"))
    events = list(reader.scan(folder))
    assert len(events) == 7 and reader.state == "unsupported_record"
    assert not list(reader.scan(folder))
    assert {e.actor_name for e in events} == {"codex_subagent", "codex_cli"}
    logs = tmp_path / "events"
    logs.mkdir()
    raw = "".join(json.dumps(EventLogger._serialize(e)) + "\n" for e in events)
    assert "private" not in raw and "swift" not in raw
    (logs / time.strftime("%Y-%m-%d.jsonl")).write_text(raw)
    monkeypatch.setattr(codex_files, "_security", lambda: dict(
        agent_logs=dict(parsers=[dict(type="codex_desktop", log_dir=str(folder))])))
    assert "brief" not in json.dumps(snapshot.snapshot(tmp_path, 3600))
    result = snapshot.snapshot(tmp_path, 3600, local_files=True)
    edits = [r["edit"] for p in result["pages"] for r in p["events"]]
    briefs = [e["brief"] for e in edits if "brief" in e]
    assert len(briefs) == 5
    photo, = [b for b in briefs if b["files"] == 2]
    assert photo["review"] and "파일 삭제 코드 변경" in photo["title"] and "사진" not in photo["title"]
    assert all(value not in json.dumps(result) for value in ("private", "replacePhoto", "_signals"))
