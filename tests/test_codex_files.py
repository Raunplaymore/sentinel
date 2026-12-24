import json
from pathlib import Path

from sentinel_mac.collectors.codex import CodexReader
from sentinel_mac.commands.codex_files import _metrics, _operands, resolve
from sentinel_mac.commands.snapshot import _project
from sentinel_mac.event_logger import EventLogger


def test_path_recovery_and_old_records(tmp_path: Path):
    root = tmp_path / "logs"
    folder = root / "2026/12/19"
    folder.mkdir(parents=True)
    path = folder / "rollout-test.jsonl"
    reader = CodexReader(desktop=True)
    assert not list(reader.scan(root))
    header = dict(type="session_meta", payload=dict(id="test", source="vscode", originator="Codex Desktop",
                                                     cwd="/private-user/demo"))
    item = {"type": "FileChange", "status": "completed", "changes": {
        "/private-user/demo/sub/one.py": {"type": "delete", "content": "SECRET\nline2\n"},
        "two.py": {"type": "update", "move_path": "new/two.py",
                   "unified_diff": "@@ -3,1 +3,2 @@\n-hidden\n+SECRET\n+new\n"},
        "/private-user/other/one.py": {"type": "add", "content": "secret\n"},
    }}
    row = dict(type="event_msg", timestamp="2026-12-19T00:00:00.123Z", payload=dict(type="item_completed", item=item))
    path.write_text(json.dumps(header) + "\n" + json.dumps(row) + "\n")
    events = list(reader.scan(root))
    assert len(events) == 3
    for old in (True, False):
        pending = []
        for event in events:
            raw = EventLogger._serialize(event)
            assert "one.py" not in json.dumps(raw)
            detail = dict(event.detail)
            if old:
                detail.pop("record_offset")
            projected = _project(raw, event.event_id, event.timestamp.timestamp(), "info")
            assert "edit" not in projected
            pending.append((projected, detail))
        resolve(pending, root)
        edits = [p["edit"] for p, _ in pending]
        assert edits[0] == dict(project="demo", path="sub/one.py", removed=2, added=0)
        assert edits[1] == dict(project="demo", path="new/two.py", previous="two.py", removed=1, added=2, hunks=[3])
        assert edits[2]["path"] == "폴더 밖 · one.py"
        assert all(v not in json.dumps(edits) for v in ("SECRET", "hidden", "private-user"))
    projected.pop("edit")
    projected["token"] = "0" * 64
    resolve([(projected, detail)], root)
    assert "edit" not in projected
    path.unlink()
    resolve(pending, root)


def test_commands_and_diff_limits():
    def names(s):
        return _operands(dict(command=["/bin/zsh", "-lc", s], cwd="file:///Users/test/demo"), "/Users/test/demo")
    assert names("rm 'folder/a b.md'") == ["folder/a b.md"]
    assert names("mv a b") == ["a", "b"]
    for text in ("rm *.txt", "echo rm file", "rm $FILE", "rm one && rm two", "rm a b"):
        assert not names(text)
    assert _metrics({"unified_diff": "not a patch"}) == {}
