"""Live macOS check using the installed wheel and a private notification sink."""

import json
import plistlib
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def exercise(home):
    watched = home / "watched"
    watched.mkdir()
    a, b, c = (watched / f"{name}.txt" for name in "ABC")
    for target in (a, b):
        target.write_text("initial\n")

    config = home / ".config/sentinel/config.yaml"
    config.parent.mkdir(parents=True)
    settings = {
        "check_interval_seconds": 6,
        "status_interval_minutes": 0,
        "cooldown_minutes": 10,
        "notifications": {"macos": True, "ntfy_topic": ""},
        "security": {
            "enabled": True,
            "net_tracker": {"enabled": False},
            "agent_logs": {"enabled": False},
            "fs_watcher": {"watch_paths": ["~/watched"], "sensitive_paths": ["~/watched"]},
        },
    }
    config.write_text(json.dumps(settings))

    # Keep unrelated system alerts and legacy fallbacks off the user's desktop.
    tools = home / "bin"
    tools.mkdir()
    for name in ("terminal-notifier", "osascript"):
        stub = tools / name
        stub.write_text("#!/bin/sh\nexit 0\n")
        stub.chmod(0o700)
    helper = home / "Applications/Sentinel Monitor.app/Contents/MacOS/SentinelMonitor"
    helper.parent.mkdir(parents=True)
    (helper.parents[1] / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleIdentifier": "org.raunplaymore.sentinel.monitor"})
    )
    helper.write_text(
        '#!/bin/sh\n[ "$#" -eq 2 ] && [ "$1" = --post-event ] || exit 2\nprintf "%s\\n" "$2" >> "$HOME/submitted.ids"\n'
    )
    helper.chmod(0o700)
    submitted = home / "submitted.ids"
    submitted.touch()
    env = {"HOME": str(home), "PATH": f"{tools}:/usr/bin:/bin:/usr/sbin:/sbin"}
    python = [sys.executable, "-I", "-B"]
    # Refuse to use any real notification helper during the fixture check.
    probe = "from sentinel_mac.notifier import MacOSNotifier; print(MacOSNotifier._monitor_binary())"
    resolved = subprocess.check_output([*python, "-c", probe], env=env, cwd=home, text=True).strip()
    if resolved != str(helper):
        raise RuntimeError("Refusing to start with a non-fixture Monitor. Use the wheel's Python.")

    data = home / ".local/share/sentinel"
    health = data / "health.json"

    def events():
        return [
            row
            for log in sorted((data / "events").glob("*.jsonl"))
            for row in map(json.loads, log.read_text().splitlines())
            if row["source"] == "fs_watcher"
        ]

    def wait_for(label, ready):
        deadline = time.monotonic() + 30
        last = time.time()
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"Test daemon exited early ({proc.returncode})")
            if health.exists():
                state = json.loads(health.read_text())
                if state["pid"] != proc.pid:
                    raise RuntimeError("Unexpected daemon in test HOME")
                # Each new heartbeat follows persistence and synchronous helper calls.
                if state["updated_epoch"] > last and state["collectors"]["fs_watcher"] == "active":
                    last = state["updated_epoch"]
                    if ready(state):
                        return
            time.sleep(0.2)
        raise TimeoutError(f"Waiting for {label} with active watcher, found {len(events())} events")

    proc = subprocess.Popen(
        [*python, "-m", "sentinel_mac", "--config", str(config)],
        env=env,
        cwd=home,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_for("startup", lambda _: True)
        # macOS can include historic create flags on the first write. Prime each
        # inode before enabling the critical rules so all three edits are alike.
        for target in (a, b):
            target.write_text("warmup\n")
        wait_for("warmup", lambda _: {row["target"] for row in events()} == {str(a), str(b)})
        settings["security"]["custom_rules"] = [
            {"source": "fs_watcher", "name": name, "pattern": r"/watched/[ABC]\.txt", "level": "critical"}
            for name in ("targets", "overlap")
        ]
        settings["check_interval_seconds"] = 5
        config.write_text(json.dumps(settings))
        proc.send_signal(signal.SIGHUP)
        wait_for("rule reload", lambda state: state["interval"] == 5)
        baseline = len(events())
        # One physical write may emit repeated modifications. Bound each
        # action separately and verify its first ID, never assume row offsets.
        batches = []
        expected = []
        for i, target in enumerate((a, a, b, c), 1):
            start = len(events())
            target.write_text(f"change {i}\n")
            wait_for(f"edit {i}", lambda _, start=start: len(events()) > start)
            wait_for(f"settle {i}", lambda _: True)
            rows = events()[start:]
            allowed = {"file_create", "file_modify"} if target == c else {"file_modify"}
            for row in rows:
                if row["target"] != str(target) or row["risk_score"] != 0.9 or row["event_type"] not in allowed:
                    raise AssertionError(f"Unexpected event at edit {i}: {row['event_type']} {row['risk_score']}")
            if i != 2:
                expected.append(rows[0]["event_id"])
            if submitted.read_text().splitlines() != expected:
                raise AssertionError(f"Delivery mismatch at edit {i}: {expected} vs {submitted.read_text()}")
            batches.append(rows)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise

    rows = events()[baseline:]
    ids = [row["event_id"] for row in rows]
    if not all(ids) or len(set(ids)) != len(ids) or rows != [row for batch in batches for row in batch]:
        raise AssertionError("Audit rows changed or were duplicated across saves")
    if submitted.read_text().splitlines() != expected:
        raise AssertionError("Unexpected late delivery")
    print("PASS A, A, B, C audit actions", [[r["event_type"] for r in batch] for batch in batches])
    print(f"PASS {len(rows)} unique audit IDs. Exactly three Monitor calls for first A, B and C: {expected}")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        exercise(Path(folder).resolve())
