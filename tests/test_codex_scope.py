import json
from datetime import datetime, timezone

from sentinel_mac.collectors.codex import CodexReader
from sentinel_mac.commands import codex_files, snapshot
from sentinel_mac.commands.codex_scope import assess
from sentinel_mac.event_logger import EventLogger


def test_scope_comparison_boundaries():
    def state(text, title="항목 삭제 동작 변경", child=False):
        return assess(text, "src/main.swift", dict(title=title, review=True), [], child)["state"]

    assert state("목록에서 delete가 되도록") == "related"
    assert state("delete 버튼의 갭만 좁혀줘") == "check"
    assert state("목록에서 삭제하지 말고") == "check"
    assert state("사진을 다시 찍고 실패하면 원본을 남겨줘", "사진 파일 삭제 코드 변경") == "preserve"
    assert state("로그인 버튼 색상만 변경", "로그인 필수 설정 꺼짐") == "check"
    assert state("readme.md만 수정", "파일 수정") == "check"
    assert state("문서만 변경", "파일 수정") == "check"
    assert state("추가!") == "unknown"
    assert state("삭제 버튼 갭 조정", child=True) == "unknown"


def test_scope_uses_only_earlier_verified_user_records(tmp_path, monkeypatch):
    root = tmp_path / "sessions"
    path = root / "2026/12/19/rollout-current.jsonl"
    path.parent.mkdir(parents=True)
    reader = CodexReader(desktop=True)
    assert not list(reader.scan(root))
    header = dict(type="session_meta", payload=dict(id="s", source="vscode", originator="Codex Desktop", cwd="/project"))

    def item(turn, kind, **data):
        return dict(timestamp=datetime.now(timezone.utc).isoformat(), type="event_msg",
                    payload=dict(thread_id="s", turn_id=turn, type="item_completed", item=dict(type=kind, **data)))

    def user(turn, text):
        return item(turn, "UserMessage", content=[dict(type="text", text=text)])

    rows = [header, user("other", "로그인 해제"), user("a", "버튼 색상만 바꿔줘 PRIVATE_PROMPT"),
            item("a", "AgentMessage", content=[dict(type="text", text="로그인 해제")]),
            item("a", "FileChange", status="completed", changes={
                "prefs.json": dict(type="add", content='"requireLogin": false')}),
            user("a", "로그인 해제도 해줘")]
    path.write_text("".join(json.dumps(x) + "\n" for x in rows))
    event, = reader.scan(root)
    assert len(event.detail["request_offsets"]) == 1
    logs = tmp_path / "events"
    logs.mkdir()
    file = logs / (datetime.now().strftime("%Y-%m-%d") + ".jsonl")
    monkeypatch.setattr(codex_files, "_security", lambda: dict(
        agent_logs=dict(parsers=[dict(type="codex_desktop", log_dir=str(root))])))
    for indexed in (True, False):
        raw = EventLogger._serialize(event)
        if not indexed:
            raw["detail"].pop("request_offsets")
        file.write_text(json.dumps(raw) + "\n")
        assert "PRIVATE_PROMPT" not in file.read_text()
        assert "explanation" not in snapshot.snapshot(tmp_path, 3600)["pages"][0]["events"][0]
        data = snapshot.snapshot(tmp_path, 3600, local_files=True)
        assert "PRIVATE_PROMPT" not in json.dumps(data)
        row = data["pages"][0]["events"][0]
        assert row["edit"]["brief"]["scope"]["state"] == "check"
        assert row["explanation"]["review"]
        assert data["review"]["summary"]["candidates"] == 1
