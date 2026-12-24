"""macOS-only local wheel transition. Never replace the account's LaunchAgent."""

import argparse
import hashlib
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def wait_for(label, read):
    for _ in range(100):
        try:
            if result := read():
                return result
        except (FileNotFoundError, json.JSONDecodeError):
            pass
        time.sleep(0.25)
    raise RuntimeError(label)


def run(home, old, rc, app, dependencies):
    label = "org.sentinel.transition." + uuid.uuid4().hex
    domain = f"gui/{os.getuid()}"
    service = domain + "/" + label
    env = dict(
        HOME=str(home),
        PATH=os.environ["PATH"],
        PIPX_HOME=str(home / "pipx"),
        PIPX_BIN_DIR=str(home / ".local/bin"),
        PIPX_MAN_DIR=str(home / "man"),
        PIP_NO_INDEX="1",
        PIP_FIND_LINKS=dependencies.as_uri(),
        PIP_DISABLE_PIP_VERSION_CHECK="1",
        PIPX_DEFAULT_BACKEND="pip",
        PIPX_USE_PIP="1",
        CFFIXED_USER_HOME=str(home),
    )
    cli = home / ".local/bin/sentinel"
    data = home / ".local/share/sentinel"
    cfg = home / ".config/sentinel/config.yaml"
    plist = home / "agent.plist"
    watched = home / "watched"
    watched.mkdir()
    cfg.parent.mkdir(parents=True)
    cfg.write_text(
        json.dumps(
            dict(
                check_interval_seconds=5,
                status_interval_minutes=0,
                notifications={"macos": False},
                security=dict(
                    enabled=True,
                    net_tracker={"enabled": False},
                    agent_logs={"enabled": False},
                    fs_watcher=dict(enabled=True, watch_paths=["~/watched"], sensitive_paths=["~/watched"]),
                ),
            )
        )
    )
    plist.write_bytes(
        plistlib.dumps(
            dict(
                Label=label,
                RunAtLoad=True,
                KeepAlive=True,
                ProgramArguments=[str(cli), "--config", str(cfg)],
                WorkingDirectory=str(home),
                EnvironmentVariables={"HOME": str(home), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"},
                StandardOutPath=str(home / "stdout"),
                StandardErrorPath=str(home / "stderr"),
            )
        )
    )
    original = (digest(cfg), digest(plist))
    reviewed = home / "Library/Application Support/Sentinel Monitor/reviewed-v1.json"
    pids = set()
    saved = {}
    print("isolated", home, service, flush=True)

    def call(*args):
        p = subprocess.run(args, cwd=home, env=env, text=True, capture_output=True, timeout=120)
        if p.returncode:
            raise RuntimeError((args[0], p.returncode, p.stderr[-600:]))
        return p.stdout

    def loaded():
        return subprocess.run(["launchctl", "print", service], capture_output=True).returncode == 0

    def stop():
        call("launchctl", "bootout", service)
        wait_for("bootout", lambda: not loaded())
        wait_for(
            "stop", lambda: json.loads((data / "health.json").read_text())["collectors"].get("daemon") == "stopped"
        )

    def rows():
        return [
            json.loads(line) for f in sorted((data / "events").glob("*.jsonl")) for line in f.read_text().splitlines()
        ]

    def verify():
        assert (digest(cfg), digest(plist)) == original
        current = rows()
        records = {r["event_id"]: r for r in current}
        assert len(records) == len(current) and all(records[k] == v for k, v in saved.items())
        if saved:
            assert reviewed.read_bytes() == review_bytes
        return records

    def install(wheel, version):
        assert not loaded()
        call("pipx", "install", "--force", "--python", os.path.realpath(sys.executable), wheel)
        assert call(cli, "--version").splitlines()[0] == "sentinel-mac " + version
        assert not loaded()
        assert verify() == saved
        print("installed", version, "stopped, preserved", len(saved), flush=True)

    def active():
        h = json.loads((data / "health.json").read_text())
        if h["pid"] not in pids and h["collectors"].get("fs_watcher") == "active":
            return h["pid"]

    try:
        for stage, wheel, version in [
            ("base", old, "0.13.1"),
            ("upgrade", rc, "0.14.0"),
            ("rollback", old, "0.13.1"),
        ]:
            install(wheel, version)
            call("launchctl", "bootstrap", domain, plist)
            pid = wait_for("new healthy daemon", active)
            pids.add(pid)
            assert f"pid = {pid}\n" in call("launchctl", "print", service)
            assert int((data / "sentinel.lock").read_text()) == pid
            target = watched / (stage + ".txt")
            target.write_text("Sentinel transition fixture")
            wait_for("new file event", lambda target=target: any(r["target"] == str(target) for r in rows()))
            records = verify()
            if not saved:
                reviewed.parent.mkdir(parents=True, exist_ok=True)
                review_bytes = json.dumps([next(iter(records))]).encode()
                reviewed.write_bytes(review_bytes)
            saved = records
            diag = json.loads(call(cli, "doctor", "--json"))["data"]["runtime"]
            assert diag["pid"] == pid and diag["dropped"] == diag["storage_failures"] == 0
            report = json.loads(call(cli, "--report", "--since", "1h", "--json"))["data"]["events"]
            assert set(saved) == {e["event_id"] for e in report}
            if stage == "upgrade":
                snap = json.loads(call(cli, "snapshot", "--since", "1h", "--json"))["data"]
                assert {e["event_id"] for page in snap["pages"] for e in page["events"]} == set(saved)
            print(stage, version, pid, len(saved), call(app, "--verify-install").strip(), flush=True)
            stop()
            saved = verify()
        print("PASS configuration, plist, audit records, review IDs, fresh events", flush=True)
    finally:
        if loaded():
            call("launchctl", "bootout", service)
        assert not loaded()
        print("test agent removed", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("old", "rc", "app", "dependencies"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="sentinel-transition-", dir="/private/tmp") as tmp:
        run(Path(tmp), args.old.resolve(), args.rc.resolve(), args.app.resolve(), args.dependencies.resolve())
