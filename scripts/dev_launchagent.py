"""Manage only the LaunchAgent owned by this checkout, before dependencies exist."""

import plistlib
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sentinel_mac.installer.paths import unsafe_path  # noqa: E402
from sentinel_mac.installer.plist import PLIST_NAME, matches_installation, plist_path, write_plist  # noqa: E402
from sentinel_mac.installer.verify import check_daemon_running  # noqa: E402


def manage(action: str) -> None:
    path = plist_path()
    binary = ROOT / ".venv/bin/sentinel"
    exists = path.exists()
    if unsafe_path(path) or (exists and not matches_installation(path, binary)):
        raise SystemExit(f"LaunchAgent conflict. Preserving {path}")
    if action == "check":
        return
    running, _ = check_daemon_running()
    if running is None or (running and not exists):
        raise SystemExit("Cannot verify LaunchAgent ownership or state")
    if action == "remove":
        if exists:
            if running:
                subprocess.run(["launchctl", "unload", str(path)], check=True, timeout=5)
            path.unlink()
        return
    if action != "start":
        raise SystemExit("Unknown LaunchAgent action")
    if running:
        # Restart the same job without replacing its plist.
        subprocess.run(["launchctl", "unload", str(path)], check=True, timeout=5)
    if not exists:
        doc = {
            "Label": PLIST_NAME,
            "ProgramArguments": [str(binary), "--config", str(ROOT / "config.yaml")],
            "RunAtLoad": True,
            "KeepAlive": True,
            "WorkingDirectory": str(ROOT),
            "StandardOutPath": str(ROOT / "logs/stdout.log"),
            "StandardErrorPath": str(ROOT / "logs/stderr.log"),
        }
        write_plist(plistlib.dumps(doc).decode(), path)
    try:
        subprocess.run(["launchctl", "load", str(path)], check=True, timeout=5)
        time.sleep(2)
        if not check_daemon_running()[0]:
            subprocess.run(["launchctl", "unload", str(path)], check=True, timeout=5)
            raise RuntimeError("LaunchAgent failed to start")
    except (OSError, subprocess.SubprocessError, RuntimeError):
        if running:
            subprocess.run(["launchctl", "load", str(path)], check=True, timeout=5)
        elif not exists and check_daemon_running()[0] is False:
            path.unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    manage(sys.argv[1])
