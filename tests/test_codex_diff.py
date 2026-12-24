import json
import time
from datetime import datetime, timezone

from sentinel_mac.collectors.codex import CodexReader
from sentinel_mac.commands import codex_files, snapshot
from sentinel_mac.commands.codex_diff import comparison
from sentinel_mac.event_logger import EventLogger


def test_unified_diff_alignment_gaps_and_redaction():
    patch = "@@ -1,3 +1,4 @@\n x\n-before\n+after\n+extra\n end\n@@ -12 +13 @@\n-last\n+api_key=do_not_show\n"
    data = comparison(dict(type="update", unified_diff=patch))
    assert data["state"] == "ready"
    h, context, changed, added, end, h2, masked = data["rows"]
    assert h["hunk"] and h2["hunk"] and not context["changed"]
    assert changed["before"] == dict(number=2, text="before") and changed["after"]["text"] == "after"
    assert added["before"] is None and added["after"]["number"] == 3
    assert end["before"]["number"] == 3 and end["after"]["number"] == 4
    assert masked["before"]["number"] == 12 and masked["after"]["masked"]
    assert "do_not_show" not in json.dumps(data)
    assert comparison(dict(type="update", unified_diff=patch[:-28]))["state"] == "missing"


def test_only_the_selected_receipt_including_after_deletion(tmp_path, monkeypatch):
    root = tmp_path / "local"
    path = root / "2026/12/19/rollout-001.jsonl"
    path.parent.mkdir(parents=True)
    reader = CodexReader(desktop=True)
    assert not list(reader.scan(root))
    header = dict(type="session_meta", payload=dict(id="s", originator="Codex Desktop", source="vscode", cwd="/example"))
    item = dict(type="FileChange", status="completed", changes={
        "gone.css": dict(type="delete", content="OLD_ONLY\n"),
        "added.css": dict(type="add", content="NEW_ONLY\n"),
        ".env": dict(type="add", content="HIDDEN\n"),
    })
    row = dict(type="event_msg", timestamp=datetime.now(timezone.utc).isoformat(),
               payload=dict(type="item_completed", item=item))
    path.write_text(json.dumps(header) + "\n" + json.dumps(row) + "\n")
    events = list(reader.scan(root))
    logs = tmp_path / "events"
    logs.mkdir()
    (logs / time.strftime("%Y-%m-%d.jsonl")).write_text(
        "".join(json.dumps(EventLogger._serialize(e)) + "\n" for e in events)
    )
    monkeypatch.setattr(codex_files, "_security", lambda: dict(
        agent_logs=dict(parsers=[dict(type="codex_desktop", log_dir=str(root))])))
    normal = json.dumps(snapshot.snapshot(tmp_path, 3600, local_files=True))
    assert "OLD_ONLY" not in normal and "NEW_ONLY" not in normal and "HIDDEN" not in normal
    a, b, c = (snapshot.compare_event(tmp_path, e.event_id) for e in events)
    assert a["rows"] == [dict(before=dict(number=1, text="OLD_ONLY"), changed=True)]
    assert b["rows"] == [dict(after=dict(number=1, text="NEW_ONLY"), changed=True)]
    assert c == {"state": "protected"}
    path.unlink()
    assert snapshot.compare_event(tmp_path, events[0].event_id) == {"state": "missing"}


def test_no_guessing_and_preview_size():
    assert comparison(dict(type="update", move_path="new", unified_diff=""))["state"] == "moved"
    assert comparison(dict(type="update", unified_diff="bad"))["state"] == "missing"
    assert comparison(dict(type="delete", content=""))["state"] == "empty"
    assert comparison(dict(type="add", content="a\0b"))["state"] == "protected"
    assert comparison(dict(type="add", content="a" * 4100))["state"] == "large"
