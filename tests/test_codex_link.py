import json
from datetime import datetime, timezone

from sentinel_mac.commands.codex_link import correlate, file_token
from sentinel_mac.commands.snapshot import _project


def observed(name="file.md", action="file_modify", **details):
    target = "/project/" + name
    raw = dict(source="fs_watcher", event_type=action, target=target, detail=details)
    return _project(raw, "evt", 100, "info" if name.endswith(".md") else "warning"), target, details


def edit(state="related", name="file.md"):
    return dict(_file_token=file_token("/project/" + name), event_id="action", at=100,
                detail=dict(activity="file_update"), explanation=dict(scope=dict(state=state), review=False)), {}


def test_receipts_require_same_file_time_and_action():
    for inputs in [[], [edit(name="other/file.md")], [(dict(edit()[0], at=104), {})]]:
        fs = observed()
        correlate([fs], inputs, [])
        assert not fs[0]["detail"].get("codex_link")
    fs = observed(action="file_delete")
    correlate([fs], [edit()], [])
    assert not fs[0]["detail"].get("codex_link")
    fs = observed()
    correlate([fs], [edit(), edit()], [])
    assert fs[0]["detail"] == {"codex_link": "ambiguous"}


def test_scope_and_security_take_precedence():
    fs = observed()
    data = edit()
    correlate([fs], [data], [])
    assert fs[0]["detail"]["routine_reason"] == "related_edit"
    assert "_file_token" not in data[0]
    for state in ("check", "preserve"):
        fs = observed()
        correlate([fs], [edit(state)], [])
        assert fs[0]["detail"]["linked_risk"] and "routine_reason" not in fs[0]["detail"]
    for fs in [observed("setup.sh"), observed(".env"), observed(sensitive=True), observed(executable=True),
               observed(allowed=False), observed(custom_rule=True), observed(boundary="outside")]:
        correlate([fs], [edit(name=fs[0]["display"])], [])
        assert "routine_reason" not in fs[0]["detail"]


def test_local_history_only_reports_hints(tmp_path):
    folder = tmp_path / "2026/01/01"
    folder.mkdir(parents=True)
    log = folder / "rollout-test.jsonl"
    header = dict(type="session_meta", payload=dict(id="thread", source="vscode", originator="Codex Desktop",
                                                   cwd="/project"))
    def line(obj, at):
        return json.dumps(dict(timestamp=datetime.fromtimestamp(at, timezone.utc).isoformat(), **obj)) + "\n"

    def event(command, code=0):
        item = dict(type="CommandExecution", cwd="file:///project", command=["bash", "-c", command],
                    exit_code=code, status="completed", duration={"secs": 2})
        return dict(type="event_msg", payload=dict(type="item_completed", thread_id="thread", turn_id="t", item=item))

    def check(command, code=0, at=101, name="test.sh"):
        log.write_text(line(header, 1) + line(event(command, code), at))
        fs = observed(name)
        correlate([fs], [], [tmp_path])
        assert "SECRET" not in json.dumps(fs[0]) and "routine_reason" not in fs[0]["detail"]
        return fs[0]["detail"].get("codex_link")

    write = "cat > test.sh <<'END'\nSECRET\nEND"
    assert check(write) == "write"
    assert check(write, 1) is None
    assert check(write, at=120) is None
    assert check("cat test.sh") is None
    assert check("cd other; " + write) is None
    assert check("open -a Terminal /project/test.sh") == "launch"
    assert check("sed -i '' 's/a/b/' test.sh", name=".!123!test.sh") == "temporary"
    assert check("python3 - <<'PY'\np=Path('test.sh')\np.write_text('SECRET')\nPY") == "script"
    assert check("python3 - <<'PY'\np=Path('test.sh')\np.read_text()\nPY") is None
    assert check("python3 - <<'PY'\nfor name,d in [('test','x')]:\n p=Path('./'+name+'.sh')\n p.write_text(d)\nPY") == "script"
    log.rename(tmp_path / "outside")
    log.symlink_to(tmp_path / "outside")
    fs = observed("test.sh")
    correlate([fs], [], [tmp_path])
    assert "codex_link" not in fs[0]["detail"]
    log.unlink()
    assert check(write + "\nchmod +x test.sh") == "write_mode"
    assert check(write + "\nchmod +x other.sh") == "write"
    assert check(write + "\nchmod 600 test.sh") == "write"
    assert check("python3 - <<'PY'\nt=Path('test.sh')\nt.write_text('')\nt.chmod(0o700)\nPY") == "script_mode"
