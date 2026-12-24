"""Live macOS integration check. Run from repo root with the Sentinel venv."""

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def exercise(root):
    cfg = root / ".config/sentinel/config.yaml"
    cfg.parent.mkdir(parents=True)
    target = root / ".aws"
    required = root / "needed"
    required.mkdir()
    cfg.write_text(
        json.dumps(
            dict(
                notifications_enabled=False,
                notifications={"macos": False},
                check_interval_seconds=5,
                security=dict(
                    enabled=True,
                    agent_logs=dict(enabled=False),
                    net_tracker=dict(enabled=False),
                    fs_watcher=dict(watch_paths=["~/needed", "~/.aws", "~/.env"], sensitive_paths=["~/.aws", "~/.env"]),
                ),
            )
        )
    )
    env = dict(HOME=str(root), PATH="/usr/bin:/bin:/usr/sbin:/sbin", PYTHONNOUSERSITE="1")
    base = root / ".local/share/sentinel"
    proc = subprocess.Popen(
        [sys.executable, "-m", "sentinel_mac", "--config", str(cfg)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    def wait_for(label, condition):
        deadline = time.monotonic() + 25
        h = {}
        while time.monotonic() < deadline:
            assert proc.poll() is None, proc.returncode
            if (base / "health.json").exists():
                h = json.loads((base / "health.json").read_text())
                assert h["pid"] == proc.pid
                if condition(h):
                    print(
                        label, proc.pid, h["collectors"]["fs_watcher"], h["checks"]["fs_watcher"]["paths"], flush=True
                    )
                    return
            time.sleep(0.2)
        raise AssertionError((label, h.get("checks")))

    def states(paths, status="active"):
        wait_for(
            "state", lambda h: h["checks"]["fs_watcher"]["paths"] == paths and h["collectors"]["fs_watcher"] == status
        )

    def event(path):
        time.sleep(0.45)
        path.write_text("# Sentinel auto registration test\n")

        def recorded(_):
            return any(
                json.loads(s).get("target") == str(path)
                for f in (base / "events").glob("*.jsonl")
                for s in f.read_text().splitlines()
            )

        wait_for("event " + path.name, recorded)

    try:
        states(["active", "waiting", "waiting"])
        target.mkdir()
        states(["active", "active", "waiting"])
        event(target / "first.sh")
        target.rename(root / "removed")
        states(["active", "waiting", "waiting"])
        target.mkdir()
        states(["active", "active", "waiting"])
        event(target / "second.sh")
        required.rmdir()
        states(["missing", "active", "waiting"], "partial")
        required.mkdir()
        (root / ".env").touch()
        states(["active"] * 3)
        event(root / ".env")
        target.chmod(0)
        states(["active", "denied", "active"], "permission_denied")
        target.chmod(0o700)
        states(["active"] * 3)
    finally:
        if target.exists():
            target.chmod(0o700)
        proc.terminate()
        proc.wait(timeout=15)
        if (base / "health.json").exists():
            print("shutdown", json.loads((base / "health.json").read_text())["collectors"])


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        exercise(Path(folder).resolve())
