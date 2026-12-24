import json
from datetime import datetime, timezone

from sentinel_mac.collectors.codex import CodexReader
from sentinel_mac.commands import codex_files, snapshot
from sentinel_mac.commands.codex_summary import explain
from sentinel_mac.event_logger import EventLogger


def test_style_explains_impact_without_code():
    patch = "@@ -1,3 +1,4 @@\n .notice {\n- color: #444;\n- padding: 8px;\n+ color: #075e54;\n+ padding: 12px 16px;\n+ border-radius: 8px;\n"
    note = explain("notice.css", dict(type="update", unified_diff=patch), [])
    assert all(v in note["what"] for v in ("글자색", "여백", "모서리", "짙은 회색", "청록색", "12픽셀", "16픽셀"))
    assert not note["review"] and "작은 화면" in note["check"]
    assert "#075e54" not in str(note)


def test_explanations_do_not_infer_runtime_or_copy_values():
    note = explain("prefs.json", dict(type="add", content='"requireLogin": false,\n"password":"SENSITIVE"'), [])
    assert note["review"] and "꺼짐" in note["what"] and "SENSITIVE" not in str(note)
    assert not explain("prefs.json", dict(type="add", content='"requireLogin": true'), [])["review"]
    assert not explain("demo.md", dict(type="add", content='"requireLogin": false'), [])["review"]
    assert not explain("x.sql", dict(type="update", unified_diff="@@ -1 +1 @@\n-DELETE FROM test\n+SELECT 1"), [])["review"]
    note = explain("x.sql", dict(type="add", content="DELETE FROM sample"), [])
    assert note["review"] and "실제 삭제 여부" in note["why"]
    assert "실제 전송" in explain("x.ts", dict(type="add", content="fetch('private')"), [])["why"]
    assert "비밀번호" in explain(".env.example", dict(type="add", content="SENSITIVE"), ["credential"])["why"]
    assert "확인하기 어렵" in explain("x.py", dict(type="update", unified_diff="bad"), [])["what"]


def test_only_local_monitor_promotes_login_change(tmp_path, monkeypatch):
    root = tmp_path / "local"
    path = root / "2026/12/19/rollout-001.jsonl"
    path.parent.mkdir(parents=True)
    reader = CodexReader(desktop=True)
    assert not list(reader.scan(root))
    header = dict(type="session_meta", payload=dict(id="s", originator="Codex Desktop", source="vscode", cwd="/demo"))
    item = dict(type="FileChange", status="completed", changes={
        "prefs.json": dict(type="update", unified_diff='@@ -1 +1 @@\n-"requireLogin": true\n+"requireLogin": false\n'),
        "other.json": dict(type="add", content="{}"),
    })
    row = dict(type="event_msg", timestamp=datetime.now(timezone.utc).isoformat(),
               payload=dict(type="item_completed", item=item))
    path.write_text(json.dumps(header) + "\n" + json.dumps(row) + "\n")
    events = list(reader.scan(root))
    logs = tmp_path / "events"
    logs.mkdir()
    (logs / datetime.now().strftime("%Y-%m-%d.jsonl")).write_text(
        "".join(json.dumps(EventLogger._serialize(e)) + "\n" for e in events)
    )
    monkeypatch.setattr(codex_files, "_security", lambda: dict(
        agent_logs=dict(parsers=[dict(type="codex_desktop", log_dir=str(root))])))
    normal = snapshot.snapshot(tmp_path, 3600)
    assert normal["review"]["summary"]["candidates"] == 0 and "explanation" not in json.dumps(normal)
    result = snapshot.snapshot(tmp_path, 3600, local_files=True)
    assert result["review"]["summary"]["candidates"] == 1
    assert result["review"]["sessions"][0]["review"][0]["event_id"] == events[0].event_id
    assert "requireLogin" not in json.dumps(result)
    note = result["pages"][0]["events"][0]["explanation"]
    assert "켜짐에서 꺼짐" in note["what"] and "로그아웃" in note["check"]


def test_swift_edit_priorities_and_limitations():
    def edit(old, new):
        return explain("Screen.swift", dict(type="update", unified_diff=f"@@ -1 +1 @@\n-{old}\n+{new}\n"), [])

    deletion = edit("save()", "try? fileManager.removeItem(at: photoURL(for: original))")
    assert deletion["review"] and "파일" in deletion["what"] and "알 수 없습니다" in deletion["why"]
    assert not edit("try fileManager.removeItem(at: url)", "save()")["review"]
    assert not edit("", "// fileManager.removeItem(at: url)")["review"]
    assert "0에서 8" in edit("DragGesture(minimumDistance: 0)", "DragGesture(minimumDistance: 8)")["what"]
    assert "64에서 70" in edit(".padding(.bottom, 64)", ".padding(.bottom, 70)")["what"]
    assert "확인하기 어렵" in edit(" .disabled(true)", ".disabled(true)")["what"]
    assert "터치 허용" in edit("", ".disabled(false).accessibilityLabel(privateValue)")["title"]
    assert "privateValue" not in str(edit("", ".accessibilityLabel(privateValue)"))


def test_permission_text_and_docs_are_not_execution():
    note = explain("Info.plist", dict(type="add", content="<key>NSLocationWhenInUseUsageDescription</key>"), [])
    assert note["review"] and "위치" in note["what"] and "사용했다는 뜻은 아닙니다" in note["why"]
    note = explain("guide.md", dict(type="add", content="개인정보 안내\nfileManager.removeItem(at: url)"), [])
    assert not note["review"] and "문서" in note["title"]
