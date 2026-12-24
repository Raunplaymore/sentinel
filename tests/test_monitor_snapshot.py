import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from sentinel_mac import __version__, hook_evidence
from sentinel_mac.commands import sessions, snapshot


def event(t, name, **fields):
    return dict(
        ts=t.isoformat(),
        source="fs_watcher",
        event_type="file_modify",
        actor_name="test",
        event_id=name,
        target="/private/secret/file.txt",
        risk_score=0.8,
        **fields,
    )


def write(folder, t, *rows):
    root = folder / "events"
    root.mkdir(exist_ok=True)
    path = root / (str(t.astimezone().date()) + ".jsonl")
    with path.open("a") as stream:
        for row in rows:
            stream.write(json.dumps(row) + "\n")
    return path


@pytest.fixture
def clock(monkeypatch, tmp_path):
    end = datetime(2026, 6, 12, 0, 20).astimezone()
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(snapshot, "time", SimpleNamespace(time=end.timestamp))
    monkeypatch.setattr(snapshot, "resolve_data_dir", lambda: tmp_path)
    monkeypatch.setattr(snapshot, "_runtime_health", lambda folder: {"pid": 123, "private": "hidden"})
    return end


def test_boundary_pages_and_privacy(clock, tmp_path):
    first = clock - timedelta(hours=1)
    write(
        tmp_path,
        first,
        event(first, "start", detail={"command": "hidden", "sensitive": True}),
        event(first - timedelta(microseconds=2), "too-early"),
    )
    write(tmp_path, clock, event(clock.astimezone(timezone.utc), "end"), event(clock + timedelta(seconds=1), "future"))
    body = snapshot.snapshot(tmp_path, 3600, 1)
    assert [p["offset"] for p in body["pages"]] == [0, 1]
    rows = [p["events"][0] for p in body["pages"]]
    assert [r["event_id"] for r in rows] == ["end", "start"]
    assert rows[-1]["detail"] == {"sensitive": True}
    assert rows[-1]["display"] == "file.txt"
    assert body["total"] == body["review"]["summary"]["events"] == 2
    assert "hidden" not in json.dumps(body) and "/private" not in json.dumps(body)


def test_one_scan_concurrent_append_and_one_health(clock, tmp_path, monkeypatch):
    path = write(tmp_path, clock, event(clock, "old"), event(clock, "second"))
    orig = snapshot._project
    calls = []

    def project(*args):
        if not calls:
            with path.open("a") as f:
                f.write(json.dumps(event(clock, "concurrent")) + "\n")
        calls.append(True)
        return orig(*args)

    monkeypatch.setattr(snapshot, "_project", project)
    monkeypatch.setattr(sessions, "_runtime_health", lambda: pytest.fail("re-read health"))
    body = snapshot.snapshot(tmp_path, 3600)
    assert len(calls) == body["total"] == 2
    assert {r["event_id"] for r in body["review"]["unassigned"]} == {"old", "second"}
    assert snapshot.snapshot(tmp_path, 3600)["total"] == 3


def test_invalid_duplicate_and_missing_identifier(clock, tmp_path):
    path = write(tmp_path, clock, event(clock, "id"), event(clock, "id"), event(clock, None))
    with path.open("a") as f:
        f.write("{bad\n")
    body = snapshot.snapshot(tmp_path, 3600)
    counts = body["review"]["summary"]
    assert counts["duplicates"] == counts["invalid_rows"] == counts["untraceable"] == 1
    assert body["total"] == 1
    assert any(g["reason"] == "invalid_rows" for g in body["review"]["gaps"])


def test_session_and_nonfile_fields(clock, tmp_path):
    detail = {
        "session": {"id": "private-session"},
        "project_meta": {"root": "/private/secret", "name": "private-project"},
        "call_id": "private-call",
        "command": "private-command",
        "url": "private-url",
    }
    call = dict(
        event(clock, "call"), source="agent_log", event_type="agent_tool_use", target="private-command", detail=detail
    )
    response = dict(call, event_type="agent_result", event_id="result", risk_score=0)
    net = dict(event(clock, "net"), source="net_tracker", target="localhost:7788")
    write(tmp_path, clock, call, response, net)
    body = snapshot.snapshot(tmp_path, 3600, 1)
    projected = {p["events"][0]["event_id"]: p["events"][0] for p in body["pages"]}
    assert projected["call"]["target_kind"] == "agent"
    assert projected["call"]["attribution"] == "session"
    assert projected["net"]["target_kind"] == "network"
    assert projected["net"]["attribution"] == "inferred"
    assert not any(row["target_known"] for row in projected.values())
    assert all(row["target_area"] is None for row in projected.values())
    assert body["review"]["sessions"][0]["review"][0]["stage"] == "result_observed"
    assert "private-" not in json.dumps(body)
    assert "localhost:7788" in json.dumps(body)


def test_failures_are_not_empty_snapshots(tmp_path, clock, monkeypatch, capsys):
    write(tmp_path, clock, event(clock, "one"), event(clock, "two"))
    monkeypatch.setattr(snapshot, "MAX_EVENTS", 1)
    assert snapshot.dispatch(["--json"]) == 3
    assert json.loads(capsys.readouterr().out)["data"] == {"error": "snapshot_too_large"}

    def unreadable(*args):
        raise PermissionError

    monkeypatch.setattr(sessions, "rows", unreadable)
    assert snapshot.dispatch(["--json"]) == 1
    assert json.loads(capsys.readouterr().out)["data"] == {"error": "unreadable_history"}


def test_bounds_and_empty(clock, tmp_path):
    for seconds, size in [(0, 1), (86401, 1), (1, 0), (1, 2001)]:
        with pytest.raises(ValueError):
            snapshot.snapshot(tmp_path, seconds, size)
    body = snapshot.snapshot(tmp_path, 3600)
    assert body["total"] == 0 and body["pages"] == []
    assert body["review"]["gaps"]


def test_only_safe_collector_samples(tmp_path, clock, monkeypatch):
    now = clock.timestamp()
    checks = {
        "fs_watcher": {"waiting": 4, "success_epoch": now - 2, "paths": ["PRIVATE"]},
        "net_tracker": {"success_epoch": now + 10},
        "claude_code": {"success_epoch": True},
        "agent_log": {"success_epoch": now - 5, "error": "PRIVATE"},
        "cursor": {"success_epoch": float("nan")},
        "PRIVATE": {"success_epoch": now},
    }
    monkeypatch.setattr(snapshot, "_runtime_health", lambda folder: {"checks": checks})
    body = snapshot.snapshot(tmp_path, 3600)
    assert body["health"]["runtime"]["checks"] == {
        "fs_watcher": {"waiting": 4, "success_epoch": now - 2},
        "agent_log": {"success_epoch": now - 5},
    }
    assert "PRIVATE" not in json.dumps(body)


@pytest.mark.parametrize(
    ("path", "kind"),
    [
        ("build/.env.local", "credential"),
        ("Caches/id_ed25519", "credential"),
        (".config/app/telemetry/credentials.json", "credential"),
        (".ssh/authorized_keys", "security_config"),
        ("build/.git/hooks/pre-commit", "security_config"),
        (".claude/settings.json", "security_config"),
        (".config/sentinel/config.yaml", "security_config"),
        ("cache/AGENTS.md", "agent_rules"),
        ("CLAUDE.md", "agent_rules"),
        (".cursor/rules/test.mdc", "agent_rules"),
        ("dist/.mcp.json", "tool_config"),
        (".vscode/mcp.json", "tool_config"),
        (".cursor/mcp.json", "tool_config"),
        ("examples/mcp.json", "config"),
        ("cache/package.json", "project_config"),
        (".config/app/telemetry/counter.JSON", "telemetry"),
        ("Library/Caches/app/index.dat", "cache"),
        ("DerivedData/Project/Products/MyApp", "build"),
        ("dist/stuff.js", "build"),
        ("build-tools/source.swift", "source"),
        ("telemetry/report.docx", "document"),
        ("scripts/install.sh", "executable"),
        (".config/app/preferences.yml", "config"),
        ("telemetry-old/event.json", "config"),
        ("unknown.asset", "other"),
    ],
)
def test_file_roles_use_recorded_path_only(clock, path, kind, monkeypatch):
    def no_access(*args, **kwargs):
        pytest.fail("event projection must not inspect files")

    raw = dict(event(clock, "id"), target=f"/PRIVATE/{path}", actor_name="unknown", detail={"sensitive": True})
    with monkeypatch.context() as guard:
        guard.setattr("os.stat", no_access)
        guard.setattr("builtins.open", no_access)
        row = snapshot._project(raw, "id", clock.timestamp(), "warning")
    assert row["target_kind"] == kind
    assert row["target_known"]
    assert row["display"] == path.split("/")[-1]
    assert row["attribution"] == "unknown"
    assert row["detail"]["sensitive"]
    assert "PRIVATE" not in json.dumps(row)


@pytest.mark.parametrize(
    ("directory", "area"),
    [
        (".config/herdr-app", "herdr"),
        (".claude", "claude"),
        (".codex", "codex"),
        (".cursor", "cursor"),
        ("Library/Application Support/Claude", "claude"),
        ("Library/Application Support/Codex", "codex"),
        ("Library/Application Support/Cursor", "cursor"),
        ("workspace/.config/herdr-app", None),
        ("workspace/.codex", None),
        (".config/herdr-app-backup", None),
        (".config/herdr-app/../unknown", None),
        (".config/unknown", None),
        (".claude-local", None),
        ("Library/Application Support/Cursor Helper", None),
    ],
)
def test_file_app_area_is_not_actor_or_arbitrary_path(clock, tmp_path, directory, area):
    target = f"{tmp_path}/{directory}/telemetry/count.json"
    raw = dict(event(clock, "id"), target=target, actor_name="unknown", event_type="file_delete")
    row = snapshot._project(raw, "id", clock.timestamp(), "info")
    assert row["target_area"] == area
    assert row["target_kind"] == "telemetry"
    assert row["attribution"] == row["actor_name"] == "unknown"
    assert row["display"] == "count.json"
    assert directory not in json.dumps(row) and str(tmp_path) not in json.dumps(row)
    other_user = dict(raw, target=f"{tmp_path}-other/{directory}/telemetry/count.json")
    assert snapshot._project(other_user, "id", clock.timestamp(), "info")["target_area"] is None
    bulk = dict(raw, event_type="bulk_change")
    assert snapshot._project(bulk, "id", clock.timestamp(), "info")["target_area"] is None


def test_per_path_identity_and_repeat_counts(tmp_path, clock):
    row = dict(event(clock, "id"), target="/PRIVATE/A/telemetry/usage.json", actor_name="unknown")
    repeated = [dict(row, event_id=f"event-{i}", event_type="file_delete") for i in range(446)]
    other = dict(row, target="/PRIVATE/B/telemetry/usage.json", event_id="other", event_type="file_move")
    elevated = dict(row, target="/PRIVATE/A/telemetry/.env", event_id="sensitive", risk_score=0.95)
    executable = dict(event(clock, "build"), target="/PRIVATE/.build/app", detail={"executable": True})
    write(tmp_path, clock, *repeated, other, elevated, executable)
    body = snapshot.snapshot(tmp_path, 3600, 50)
    rows = {r["event_id"]: r for p in body["pages"] for r in p["events"]}
    assert len(rows) == body["total"] == 449
    assert sum(r["token"] == rows["event-0"]["token"] for r in rows.values()) == 446
    assert rows["other"]["display"] == rows["event-0"]["display"]
    assert rows["other"]["target_known"]
    assert rows["other"]["token"] != rows["event-0"]["token"]
    assert rows["sensitive"]["target_kind"] == "credential"
    assert rows["sensitive"]["severity"] == "critical"
    assert rows["build"]["detail"]["executable"]
    assert rows["build"]["target_kind"] == "build"
    assert rows["build"]["attribution"] == "inferred"
    assert "PRIVATE" not in json.dumps(body)


@pytest.mark.parametrize(
    ("target", "typ", "kind"),
    [
        ("312 files in 10s", "bulk_change", "bulk"),
        ("/PRIVATE/project/filename", "bulk_change", "bulk"),
        (None, "file_modify", "other"),
        ("unknown", "file_modify", "other"),
        ("/", "file_delete", "other"),
    ],
)
def test_missing_or_aggregate_targets_are_not_single_files(clock, target, typ, kind):
    row = snapshot._project(dict(event(clock, "id"), target=target, event_type=typ), "id", clock.timestamp(), "info")
    assert row["target_kind"] == kind and not row["target_known"]
    assert row["display"] is None


def test_agent_file_request_does_not_claim_observed_file_or_session(clock):
    path = "/PRIVATE/project/.env"
    detail = dict(tool="Edit", file_path=path)
    raw = dict(event(clock, "id"), source="agent_log", event_type="agent_tool_use", target=path, detail=detail)
    row = snapshot._project(raw, "id", clock.timestamp(), "warning")
    assert row["attribution"] == "unknown" and row["target_kind"] == "credential"
    assert row["display"] is None and not row["target_known"]
    assert "PRIVATE" not in json.dumps(row)


def config(tmp_path, data):
    root = tmp_path / ".config/sentinel"
    root.mkdir(parents=True, exist_ok=True)
    (root / "config.yaml").write_text(json.dumps({"security": data}))


def test_unconfigured_protection_and_expired_samples(tmp_path, clock, monkeypatch):
    config(tmp_path, dict(enabled=True, project_context={"review_roots": []}))
    monkeypatch.setattr("sentinel_mac.commands.doctor.runtime_state", lambda *args: "current")
    sample = {"checked_epoch": clock.timestamp(), "period": 10}
    health = {
        "collectors": {"agent_log": "active", "claude_code": "active"},
        "checks": {"claude_code": sample},
        "interval": 5,
    }
    monkeypatch.setattr(snapshot, "_runtime_health", lambda folder: health)
    assert snapshot.snapshot(tmp_path, 3600)["health"]["protection"] == {
        "claude_registration": "absent",
        "claude_probe": "unknown",
        "claude_invocation": "unverified",
        "claude_records": "active",
        "desktop_records": "not_configured",
        "codex_records": "not_configured",
        "project_boundary": "not_configured",
    }
    sample["checked_epoch"] -= 60
    assert snapshot.snapshot(tmp_path, 3600)["health"]["protection"]["claude_records"] == "expired"
    monkeypatch.setattr("sentinel_mac.commands.doctor.runtime_state", lambda *args: "stopped")
    assert snapshot.snapshot(tmp_path, 3600)["health"]["protection"]["claude_records"] == "unknown"


def test_config_probe_and_receipt_are_distinct_from_live_protection(tmp_path, clock, monkeypatch):
    config(
        tmp_path,
        dict(
            enabled=True,
            project_context={"review_roots": ["/PRIVATE/project"]},
            agent_logs={"parsers": [{"type": "codex_cli", "log_dir": "/PRIVATE/logs"}]},
        ),
    )
    settings = tmp_path / ".claude/settings.json"
    settings.parent.mkdir()
    binary = tmp_path / "sentinel"
    binary.touch(mode=0o700)
    hook = {"type": "command", "command": f"'{binary}' hook-check"}
    settings.write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [hook]}]}}))
    probe = dict(checked=clock.timestamp(), version=__version__, status="passed")
    (tmp_path / "hook-probe.json").write_text(json.dumps(probe))
    receipt = dict(checked=clock.timestamp(), session="PRIVATE", tool="b" * 64, identity="a" * 64)
    (tmp_path / "hook-receipt.json").write_text(json.dumps(receipt))
    monkeypatch.chdir("/")
    monkeypatch.setattr(hook_evidence, "_identity", lambda *args: pytest.fail("cwd cannot establish project identity"))
    body = snapshot.snapshot(tmp_path, 3600)
    assert body["health"]["protection"] == {
        "claude_registration": "registered",
        "claude_probe": "passed",
        "claude_invocation": "historical",
        "claude_records": "not_configured",
        "desktop_records": "not_configured",
        "codex_records": "unknown",
        "project_boundary": "configured",
    }
    assert "PRIVATE" not in json.dumps(body)
    assert str(tmp_path) not in json.dumps(body)


def test_unreadable_evidence_remains_unknown_and_does_not_hide_events(clock, tmp_path):
    write(tmp_path, clock, event(clock, "one"))
    config(tmp_path, {"agent_logs": {"parsers": "unexpected"}, "project_context": {"review_roots": ["relative"]}})
    settings = tmp_path / ".claude/settings.json"
    settings.parent.mkdir()
    settings.symlink_to(tmp_path / "elsewhere")
    (tmp_path / "hook-receipt.json").write_text("{")
    for version, when in [(__version__, 5), ("old", 0), (__version__, -86401)]:
        probe = dict(checked=clock.timestamp() + when, version=version, status="passed")
        (tmp_path / "hook-probe.json").write_text(json.dumps(probe))
        body = snapshot.snapshot(tmp_path, 3600)
        assert body["total"] == 1
        assert set(body["health"]["protection"].values()) == {"unknown"}


@pytest.mark.parametrize(
    ("sample", "visible"),
    [
        ("active", "active"),
        ("no_session", "no_session"),
        ("unsupported_record", "unsupported"),
        ("permission_denied", "permission_denied"),
        ("/PRIVATE/unexpected", "unknown"),
    ],
)
def test_live_record_status_and_invalid_health_fields(clock, tmp_path, monkeypatch, sample, visible):
    config(tmp_path, {"enabled": True, "agent_logs": {"parsers": []}})
    check = {"checked_epoch": clock.timestamp(), "period": 10}
    health = {
        "collectors": {"codex_cli": sample, "agent_log": "partial", "/PRIVATE": "active"},
        "checks": {"codex_cli": check, "net_tracker": {"scope": "/PRIVATE"}},
        "interval": 5,
        "pending": "/PRIVATE",
    }
    monkeypatch.setattr("sentinel_mac.commands.doctor.runtime_state", lambda *args: "current")
    monkeypatch.setattr(snapshot, "_runtime_health", lambda folder: health)
    body = snapshot.snapshot(tmp_path, 3600)
    assert body["health"]["protection"]["codex_records"] == visible
    assert body["health"]["coverage"]["network_scope"] == "unknown"
    assert "PRIVATE" not in json.dumps(body)
    health["collectors"]["agent_log"] = "disabled"
    assert snapshot.snapshot(tmp_path, 3600)["health"]["protection"]["codex_records"] == "disabled"


def test_only_identical_routine_repeats_leave_candidates(clock, tmp_path):
    earlier = clock - timedelta(seconds=30)
    paths = ["telemetry/today.json", ".cache/normal.pyc", "build/app", "build/.env",
             "build/settings.json", "build/setup.sh", "build/.git/hooks/pre-commit", "telemetry/auth.json"]
    rows = []
    for i, path in enumerate(paths):
        for j, timestamp in enumerate((earlier, clock)):
            rows.append(dict(event(timestamp, f"p{i}-{j}"), target="/project/" + path, risk_score=0.6))
    for ident, details in (("ai", {"ai_process": True}), ("outside", {"boundary": "outside"}),
                           ("denied", {"allowed": False}), ("custom", {"custom_rule": True})):
        rows.append(dict(event(earlier, ident, detail=details), target="/project/build/app", risk_score=0.6))
    rows.append(dict(event(earlier, "critical"), target="/project/build/app"))
    write(tmp_path, clock, *reversed(rows))
    result = snapshot.snapshot(tmp_path, 3600)
    review = result["review"]
    assert result["total"] == len(rows)
    assert {r["event_id"] for r in review["routine"]} == {"p0-0", "p1-0", "p2-0"}
    assert review["summary"]["candidates"] == len(rows) - 3
    assert "critical" in {r["event_id"] for r in review["unassigned"]}


def test_routine_evidence_is_narrow_and_derived():
    def reason(raw):
        return snapshot._project(raw, "id", 1, "warning")["detail"].get("routine_reason")

    prefix = "/repo/output/a.xcarchive/Products/Applications/My.app/"
    archive = dict(source="fs_watcher", event_type="file_create", actor_name="unknown", risk_score=0.6,
                   target=prefix + "My", detail=dict(executable=True, project_meta=dict(root="/repo")))
    for suffix in ["My", "Frameworks/A.framework/A", "PlugIns/Widget.appex/Widget"]:
        assert reason(dict(archive, target=prefix + suffix)) == "archive_create"
    for suffix in ["extra", "My.sh", "Frameworks/A.framework/B", "../My", ".env"]:
        assert reason(dict(archive, target=prefix + suffix)) is None
    for change in [dict(event_type="file_delete"), dict(event_type="file_modify"), dict(actor_name="node"),
                   dict(target="/other" + archive["target"]), dict(risk_score=0.8)]:
        assert reason({**archive, **change}) is None
    net = dict(source="net_tracker", event_type="net_connect", target="localhost:51998", risk_score=0.4,
               detail=dict(nonstandard_port=True, allowed=True, remote_ip="127.0.0.1", remote_port=51998))
    assert reason(net) == "local_port"
    for change in [dict(remote_ip="192.0.2.2"), dict(remote_ip=None), dict(remote_port=50123),
                   dict(allowed=False), dict(downgrade=True)]:
        assert reason(dict(net, detail={**net["detail"], **change})) is None
    for raw in [archive, net]:
        for key in ["sensitive", "custom_rule", "ai_process", "boundary"]:
            assert reason(dict(raw, detail=dict(raw["detail"], **{key: True}))) is None
        assert "routine_reason" not in snapshot._project(raw, "id", 1, "critical")["detail"]
        assert reason(dict(raw, detail=dict(routine_reason="local_port"))) is None


@pytest.mark.parametrize("name", ["frozen", "last-sent.json", "queue/2026-12-21.json"])
def test_herdr_stats_review_requires_exact_evidence(clock, tmp_path, name):
    base = tmp_path / ".config/herdr-app/telemetry"
    detail = dict(sensitive=True, actor_evidence="unknown", path_after="absent")
    if not name.startswith("queue/"):
        detail.update(rename_into=True, path_after="present")
    raw = dict(event(clock, "id"), target=str(base / name), event_type="file_delete",
               risk_score=0.7, actor_name="unknown", detail=detail)

    def hint(severity="warning", **changes):
        return snapshot._project(dict(raw, **changes), "id", clock.timestamp(), severity)["detail"].get("stats_change")

    assert hint() is True
    assert not hint("critical") and not hint(actor_name="codex_cli")
    assert not hint(event_type="file_modify") and not hint(risk_score=0.9)
    assert not hint(target=str(base / "auth.json")) and not hint(target=str(base / "nested" / name))
    assert not hint(target=str(base / ".." / "telemetry" / name))
    for override in (dict(allowed=False), dict(executable=True), dict(custom_rule=True), dict(boundary="outside"),
                     dict(ai_process=True), dict(path_after="unknown"), dict(actor_evidence="writable_fd")):
        assert not hint(detail={**detail, **override, "stats_change": True})
