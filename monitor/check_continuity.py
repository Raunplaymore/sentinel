"""Live checks in a private HOME. Only the child daemon is paused or reloaded."""
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


def exercise(home, check=None):
    watched = home / "watched"
    watched.mkdir()
    names = ("AGENTS.md", ".mcp.json")
    drafts = ("private.tmp", "draft.json")
    for draft in drafts:
        (watched / draft).write_text("{}")
    logs = home / ".codex/sessions"
    config = home / ".config/sentinel/config.yaml"
    config.parent.mkdir(parents=True)
    settings = dict(
        check_interval_seconds=5, notifications_enabled=False, notifications=dict(macos=False),
        security=dict(enabled=True, net_tracker=dict(enabled=False), fs_watcher=dict(watch_paths=["~/watched"]),
                      agent_logs=dict(enabled=True, parsers=[dict(type="codex_desktop", log_dir=str(logs))])),
    )
    config.write_text(json.dumps(settings))
    env = dict(HOME=str(home), PATH="/usr/bin:/bin:/usr/sbin:/sbin", PYTHONNOUSERSITE="1")
    base = home / ".local/share/sentinel"
    python = [sys.executable, "-I", "-B", "-m", "sentinel_mac"]
    proc = subprocess.Popen([*python, "--config", str(config)], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def rows():
        return [json.loads(line) for file in (base / "events").glob("*.jsonl")
                for line in file.read_bytes().splitlines(keepends=True) if line.endswith(b"\n")]

    def wait(label, predicate):
        deadline = time.monotonic() + 30
        h = {}
        while time.monotonic() < deadline:
            assert proc.poll() is None, proc.returncode
            if (base / "health.json").exists():
                h = json.loads((base / "health.json").read_text())
                assert h["pid"] == proc.pid
                if predicate(h):
                    print("PASS", label, flush=True)
                    return h
            time.sleep(0.2)
        raise AssertionError((label, h.get("collectors"), [(r["event_type"], Path(r["target"]).name) for r in rows()]))

    def files():
        return [e for e in rows() if e["source"] == "fs_watcher"]

    def calls():
        return Counter((r["event_type"], r["detail"]["call_id"]) for r in rows() if r["source"] == "agent_log")

    def snapshot():
        result = subprocess.check_output([*python, "snapshot", "--since", "1h", "--json"], env=env)
        return json.loads(result)["data"]

    def record(kind, **data):
        return json.dumps(dict(type=kind, payload=data, timestamp=datetime.now(timezone.utc).isoformat())) + "\n"

    expected = Counter()
    log = logs / datetime.now().strftime("%Y/%m/%d") / "rollout-local.jsonl"

    def pair(tag):
        with log.open("a") as out:
            for kind, typ in (("function_call", "agent_request"), ("function_call_output", "agent_result")):
                if tag == "paused" and typ == "agent_result":
                    image = "data:image/png;base64," + "A" * (5 * 1024 * 1024)
                    out.write(record("response_item", type=kind, call_id=tag, output=[dict(image_url=image)]))
                else:
                    out.write(record("response_item", type=kind, name="local", call_id=tag))
                expected[typ, hashlib.sha256(tag.encode()).hexdigest()[:24]] += 1

    try:
        wait("watch active", lambda h: h["collectors"].get("fs_watcher") == "active")
        log.parent.mkdir(parents=True)
        log.write_text(record("session_meta", id="local", source="vscode", originator="Codex Desktop"))
        pair("first")
        for draft, name in zip(drafts, names):
            (watched / draft).rename(watched / name)
        (watched / "ordinary.tmp").write_text("draft")
        (watched / "ordinary.tmp").rename(watched / "ordinary.txt")
        wait("first session, both file arrivals", lambda h: calls() == expected and len(files()) >= 2)
        wait("reader active", lambda h: h["collectors"].get("codex_desktop") == "active")
        arrivals = [(e["event_type"], Path(e["target"]).name) for e in files()]
        assert sorted(arrivals) == sorted(("file_move", name) for name in names), arrivals
        body = snapshot()
        events = [e for p in body["pages"] for e in p["events"] if e["source"] == "fs_watcher"]
        assert len(events) == 2 and {e["display"] for e in events} == set(names)
        assert all(e["detail"]["arrival"] == "present" and not e["replacement"] for e in events)
        assert {e["event_id"] for e in events} == {e["event_id"] for e in body["review"]["unassigned"]}
        assert not any(d in json.dumps(rows()) for d in drafts)
        if check:
            subprocess.run([check, "--fixture", "--arrivals"], input=json.dumps(body).encode(), check=True)
        print("PASS arrivals through snapshot, ignored paths absent", flush=True)
        # Settle the draft before replacing the existing inode.
        draft = watched / drafts[0]
        draft.write_text("updated")
        time.sleep(1.1)
        draft.replace(watched / names[0])
        wait("atomic replacement", lambda h: len(files()) >= 3)
        time.sleep(1.2)
        (watched / names[0]).unlink()
        wait("subsequent removal", lambda h: len(files()) >= 4)
        pair("pending")
        settings["check_interval_seconds"] = 6
        config.write_text(json.dumps(settings))
        proc.send_signal(signal.SIGHUP)
        wait("reload without missed calls", lambda h: h["interval"] == 6 and calls() == expected)
        # Simulate a suspended process. Never suspend macOS or a user's service.
        proc.send_signal(signal.SIGSTOP)
        try:
            time.sleep(1)
            pair("paused")
            time.sleep(19)
        finally:
            proc.send_signal(signal.SIGCONT)
        pair("resumed")
        health = wait("backlog and live calls collected once", lambda h: calls() == expected and
                      h["collectors"].get("codex_desktop") == "active" and time.time() - h["updated_epoch"] < 7)
        assert not health["dropped"] and not health["storage_failures"]
        assert any(g["reason"] == "missing_heartbeat" for g in snapshot()["review"]["gaps"])
        assert calls() == expected and "image_url" not in json.dumps(rows())
        assert [e["event_type"] for e in files()][2:] == ["file_move", "file_delete"]
        print("PASS real pause visible, 4 requests + 4 results, no duplicates or drops", flush=True)
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=15)


if __name__ == "__main__":
    if os.geteuid() == 0:
        raise SystemExit("Run as a normal user")
    with tempfile.TemporaryDirectory() as directory:
        exercise(Path(directory).resolve(), sys.argv[1] if len(sys.argv) > 1 else None)
