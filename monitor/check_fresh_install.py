"""Check the extracted wheel in verify-release.sh's empty, disposable account."""

import json
import os
import plistlib
import pwd
import subprocess
import sys
import time
import uuid
from pathlib import Path

from sentinel_mac import __version__
from sentinel_mac.installer.config_init import template_path
from sentinel_mac.installer.plist import generate_plist


def check(home, live):
    binary = Path(sys.executable).with_name("sentinel")
    cli = home / ".local/bin/sentinel"
    app = home / "Applications/Sentinel Monitor.app/Contents/MacOS/SentinelMonitor"
    cfg = home / ".config/sentinel/config.yaml"
    data = home / ".local/share/sentinel"
    if (home == Path(pwd.getpwuid(os.getuid()).pw_dir).resolve() or home.name != "home"
            or not home.parent.name.startswith("sentinel-verify.") or cfg.exists()
            or cli.resolve() != binary.resolve() or home.parent / "pipx" not in binary.resolve().parents):
        raise RuntimeError("Run only through verify-release.sh in its isolated pipx environment")

    env = dict(HOME=str(home), CFFIXED_USER_HOME=str(home), PATH="/usr/bin:/bin:/usr/sbin:/sbin")

    def run(*args):
        return subprocess.check_output(args, cwd=home, env=env, text=True, timeout=30).strip()

    result = json.loads(run(cli, "install", "--no-launchagent", "--yes", "--json"))
    assert result["kind"] == "install" and result["data"]["config_path"] == str(cfg)
    assert result["data"]["data_dir"] == str(data) and not result["data"].get("daemon_pid")
    assert cfg.read_bytes() == template_path().read_bytes() and cfg.stat().st_mode & 0o777 == 0o600
    assert not (home / "Library/LaunchAgents/com.sentinel.agent.plist").exists()
    spec = plistlib.loads(generate_plist(binary, data).encode())
    assert spec["Label"] == "com.sentinel.agent" and spec["RunAtLoad"] and spec["KeepAlive"]
    assert spec["ProgramArguments"] == [str(binary), "--config", str(cfg)]
    print("PASS fresh install, bundled default config (0600) and LaunchAgent paths", flush=True)
    if not live:
        return

    # The login domain is shared even with a private HOME. Never load the
    # production label, and never send stop/uninstall to the user's agent.
    for name in (".ssh", "Desktop", "Documents", "Downloads", ".claude/projects"):
        (home / name).mkdir(parents=True, exist_ok=True)
    (home / ".zshrc").touch()
    domain = f"gui/{os.getuid()}"
    label = "org.sentinel.fresh." + uuid.uuid4().hex
    service = domain + "/" + label
    spec.update(Label=label, EnvironmentVariables=env, WorkingDirectory=str(home))
    plist = home / "fresh.plist"
    plist.write_bytes(plistlib.dumps(spec))
    health = data / "health.json"

    def wait_for(predicate):
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            if health.exists():
                state = json.loads(health.read_bytes())
                if predicate(state):
                    return state
            time.sleep(0.5)
        raise TimeoutError(f"Timed out waiting for {label}")

    try:
        run("launchctl", "bootstrap", domain, plist)
        active = wait_for(lambda s: all(s["collectors"].get(k) == "active"
                                        for k in ("fs_watcher", "net_tracker", "claude_code")))
        pid = active["pid"]
        assert f"pid = {pid}\n" in run("launchctl", "print", service)
        assert int((data / "sentinel.lock").read_text()) == pid
        target = cfg.parent / "fresh-install-check.txt"
        target.write_text("Isolated installation check\n")

        def captured(state):
            assert state["pid"] == pid and state["storage_failures"] == state["dropped"] == 0
            return any(str(target) in f.read_text() for f in (data / "events").glob("*.jsonl"))

        wait_for(captured)
        report = json.loads(run(cli, "--report", "--since", "1h", "--json"))["data"]["events"]
        ids = {r["event_id"] for r in report if r["source"] == "fs_watcher" and r["target"] == str(target)}
        snapshot = json.loads(run(cli, "snapshot", "--since", "1h", "--json"))["data"]
        assert ids and ids <= {r["event_id"] for page in snapshot["pages"] for r in page["events"]}
        assert snapshot["health"]["coverage"]["runtime"] == "current"
        assert snapshot["health"]["runtime"]["pid"] == pid
        viewer = run(app, "--verify-install")
        assert viewer == f"Sentinel Monitor {__version__} snapshot v1 {snapshot['total']} events"
        print("PASS fresh user agent", pid, active["collectors"], len(ids), "file IDs in snapshot", viewer, flush=True)
    finally:
        if subprocess.run(["launchctl", "print", service], capture_output=True, timeout=10).returncode == 0:
            run("launchctl", "bootout", service)
            wait_for(lambda s: s["collectors"].get("daemon") == "stopped")
        assert subprocess.run(["launchctl", "print", service], capture_output=True, timeout=10).returncode != 0
        print("PASS removed temporary service", label, flush=True)


if __name__ == "__main__":
    check(Path.home().resolve(), "--live" in sys.argv[1:])
