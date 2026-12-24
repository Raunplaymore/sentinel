import json
from io import BytesIO

from sentinel_mac.commands.codex_plan import plan_scope, previous_plan, selection
from sentinel_mac.commands.codex_scope import Requests, _message

UNKNOWN = dict(state="unknown", request="", reason="")
OPTIONS = "1. 필터 추가\n2. 설정 화면 개선"


def evaluate(text, topic, message=OPTIONS, review=False, limits=()):
    return plan_scope(text, (message, set(limits)), ["plan_" + topic],
                      dict(title="파일 삭제" if review else "편집", review=review), UNKNOWN)


def test_only_selected_topics_and_independent_limits():
    assert evaluate("1번만 진행해", "filter")["state"] == "related"
    assert evaluate("1번만 진행해", "settings")["state"] == "check"
    assert evaluate("1번만 진행해", "filter", limits=["docs"])["state"] == "check"
    assert evaluate("1번만 진행해", "filter", review=True)["state"] == "check"
    assert evaluate("진행해", "filter") == UNKNOWN
    assert evaluate("1번만 진행해\n취소", "filter") == UNKNOWN
    assert evaluate("1안으로 개발해라", "settings", "A안 설정 화면") == UNKNOWN
    assert evaluate("b안 적용", "filter", "A안 설정 화면\nB안 필터 기능")["state"] == "related"
    assert evaluate("진행해", "filter", "필터를 적용했습니다.") == UNKNOWN
    assert not selection("좋아", "저널 필터를 추천합니다.")
    assert not selection("진행해", "> 필터를 제안합니다.")
    assert evaluate("진행해", "style", "버튼 간격을 조정하겠습니다.")["state"] == "related"


def record(kind, turn, **kw):
    return (json.dumps(dict(type="event_msg", payload=dict(type=kind, turn_id=turn, **kw))) + "\n").encode()


def user(turn, content):
    return record("item_completed", turn, thread_id="s",
                  item=dict(type="UserMessage", content=[dict(type="text", text=content)]))


def test_prior_request_temporal_and_session_guards():
    prefix = user("one", "문서만 수정하고 삭제하지 마") + record(
        "task_complete", "one", last_agent_message="필터를 추가하겠습니다. PRIVATE_PROPOSAL")
    start = record("task_started", "two")
    approval = user("two", "진행해")
    stream = BytesIO(prefix + start + approval + user("two", "취소"))
    pos = len(prefix + start + approval)
    lookup = Requests(stream, dict(id="s"), pos, 1024 * 1024)
    text = lookup.read(dict(thread_id="s", turn_id="two"), pos, [len(prefix + start)])
    ctx = lookup.plan("two")
    assert ctx[1] == {"docs", "keep"}
    scope = plan_scope(text, ctx, ["plan_filter"], dict(review=False, title="편집"), UNKNOWN)
    assert scope["state"] == "check" and "PRIVATE_PROPOSAL" not in str(scope)
    for barrier in (record("turn_aborted", "x"), record("task_started", "x"),
                    record("task_complete", "x", error=True), user("x", "다른 범위")):
        data = prefix + barrier + start
        assert not previous_plan(BytesIO(data), len(data), "two", len(data), "s", _message)[0]
    assert not previous_plan(stream, len(prefix + start), "other", pos, "s", _message)[0]
    assert not previous_plan(stream, len(prefix + start), "two", 10, "s", _message)[0]


def test_selected_and_unselected_edits_only_in_local_snapshot(tmp_path, monkeypatch):
    from datetime import datetime, timezone

    from sentinel_mac.collectors.codex import CodexReader
    from sentinel_mac.commands import codex_files, snapshot
    from sentinel_mac.event_logger import EventLogger

    root = tmp_path / "sessions"
    path = root / "2026/12/19/rollout-choice.jsonl"
    path.parent.mkdir(parents=True)
    reader = CodexReader(desktop=True)
    assert not list(reader.scan(root))
    header = dict(type="session_meta", payload=dict(id="s", originator="Codex Desktop", source="vscode", cwd="/demo"))
    now = datetime.now(timezone.utc)
    changes = {"first.swift": dict(type="add", content="func filterRows() {}"),
               "other.swift": dict(type="add", content="struct SettingsView {}")}
    edit = dict(type="event_msg", timestamp=now.isoformat(), payload=dict(type="item_completed", turn_id="two",
                thread_id="s", item=dict(type="FileChange", status="completed", changes=changes)))
    path.write_bytes(json.dumps(header).encode() + b"\n"
                     + record("task_complete", "one", last_agent_message=OPTIONS + " PRIVATE_PROPOSAL")
                     + record("task_started", "two") + user("two", "1번만 진행해")
                     + json.dumps(edit).encode() + b"\n")
    events = list(reader.scan(root))
    logs = tmp_path / "events"
    logs.mkdir()
    data = "".join(json.dumps(EventLogger._serialize(e)) + "\n" for e in events)
    assert "PRIVATE_PROPOSAL" not in data
    (logs / now.astimezone().strftime("%Y-%m-%d.jsonl")).write_text(data)
    monkeypatch.setattr(codex_files, "_security", lambda: dict(
        agent_logs=dict(parsers=[dict(type="codex_desktop", log_dir=str(root))])))
    normal = snapshot.snapshot(tmp_path, 3600)
    assert normal["review"]["summary"]["candidates"] == 0
    result = snapshot.snapshot(tmp_path, 3600, local_files=True)
    assert "PRIVATE_PROPOSAL" not in json.dumps(result)
    assert result["review"]["summary"]["candidates"] == 1
    rows = result["pages"][0]["events"]
    assert {r["edit"]["path"]: r["explanation"]["scope"]["state"] for r in rows} == {
        "first.swift": "related", "other.swift": "check"}
    brief, = [r["edit"]["brief"] for r in rows if "brief" in r["edit"]]
    assert brief["review"] and "1번" in brief["scope"]["basis"]
