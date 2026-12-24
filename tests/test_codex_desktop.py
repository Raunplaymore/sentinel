import json

from sentinel_mac.collectors.codex import CodexReader


def test_desktop_incremental_redacted_and_mixed_sessions(tmp_path):
    folder = tmp_path / "2026/12/19"
    folder.mkdir(parents=True)
    path = folder / "rollout-active.jsonl"

    def row(kind, **fields):
        return json.dumps(dict(type=kind, payload=fields, timestamp="2026-12-19T00:00:00.123Z")) + "\n"

    header = dict(originator="Codex Desktop", source="vscode", id="private-id", cwd="/private-path")
    req = row("response_item", type="custom_tool_call", name="private-name", call_id="private-call", input="secret")
    out = row("response_item", type="custom_tool_call_output", call_id="private-call", output="secret")
    (folder / "rollout-child.jsonl").write_text(row("session_meta", **dict(header, source={"subagent": {}})))
    reader = CodexReader(desktop=True)
    assert not list(reader.scan(tmp_path))
    assert reader.state == "no_session"
    path.write_text(row("session_meta", **header) + req + out[:-1])
    first, = reader.scan(tmp_path)
    assert first.actor_name == "codex_desktop" and first.event_type == "agent_request"
    with path.open("a") as stream:
        stream.write("\n" + row("response_item", type="message", content="secret"))
    second, = reader.scan(tmp_path)
    assert second.event_type == "agent_result" and first.detail["call_id"] == second.detail["call_id"]
    for event in (first, second):
        assert "secret" not in repr(event) and "private" not in repr(event)
    assert not list(reader.scan(tmp_path)) and reader.state == "active"
    assert not list(CodexReader(desktop=True).scan(tmp_path))


def test_desktop_completed_actions_do_not_copy_commands_or_paths(tmp_path):
    from sentinel_mac.commands.snapshot import _project
    from sentinel_mac.event_logger import EventLogger

    folder = tmp_path / "2026/12/19"
    folder.mkdir(parents=True)
    path = folder / "rollout-desktop.jsonl"
    reader = CodexReader(desktop=True)
    assert not list(reader.scan(tmp_path))

    def record(item):
        return json.dumps(dict(timestamp="2026-12-19T00:00:01Z", type="event_msg",
                               payload=dict(type="item_completed", item=item))) + "\n"

    def command(cmd, exit_code=0):
        return record(dict(type="CommandExecution", command=["/bin/zsh", "-lc", cmd],
                           aggregated_output="private-output", status="completed", exit_code=exit_code))

    header = dict(originator="Codex Desktop", source="vscode", id="private-session", cwd="/private-project")
    path.write_text(
        json.dumps(dict(type="session_meta", payload=header)) + "\n"
        + command("cat /private-project/.env.local")
        + command("git status --short")
        + command("rm private-path", 1)
        + command("python3 - <<'PY'\nprint('rm file')\nPY")
        + command("git push origin private-name")
        + command("ls", None)
        + record(dict(type="FileChange", status="completed", changes={
            "/private-project/AGENTS.md": {"type": "update", "unified_diff": "private-content"},
            "/private-project/../elsewhere/.mcp.json": {"type": "delete", "content": "private-content"},
        }))
        + record(dict(type="McpToolCall", status="failed", arguments="private-argument"))
        + record(dict(type="AgentMessage", content="private-conversation"))
    )
    events = list(reader.scan(tmp_path))
    assert len(events) == 9
    assert events[0].detail["cautions"] == ["credential"]
    assert events[1].detail["activity"] == "git_read" and not events[1].risk_score
    assert events[2].detail["outcome"] == "failed" and events[2].risk_score >= 0.4
    assert events[3].detail["activity"] == "script" and not events[3].risk_score
    assert events[4].detail["cautions"] == ["publish"]
    assert events[5].detail["outcome"] == "unknown"
    assert events[6].detail["cautions"] == ["agent_rules"]
    assert events[7].detail["cautions"] == ["delete", "outside", "tool_config"]
    assert events[8].detail["outcome"] == "failed"
    for event in events:
        raw = EventLogger._serialize(event)
        assert "private" not in json.dumps(raw)
        row = _project(raw, event.event_id, 1, "info")
        assert row["detail"]["activity"] == event.detail["activity"]
        assert row["detail"]["outcome"] == event.detail["outcome"]
    raw["detail"].update(activity="private", outcome="private", cautions=["private", "delete", {}])
    assert _project(raw, "id", 1, "info")["detail"] == {"cautions": ["delete"]}
    assert not list(reader.scan(tmp_path))
