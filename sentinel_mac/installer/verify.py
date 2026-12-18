"""Verification and summary for sentinel install (ADR 0011 §D2 steps 6-7).

Checks daemon liveness and builds post-install banner.
"""

import re
import subprocess
from pathlib import Path
from typing import Optional


def check_daemon_running(
    plist_name: str = "com.sentinel.agent", timeout: float = 5.0
) -> tuple[Optional[bool], Optional[int]]:
    """Return running, stopped, or indeterminate (None). Never infer stopped from a timeout."""
    try:
        result = subprocess.run(["launchctl", "list", plist_name], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None, None
    if result.returncode:
        if any(
            reason in result.stderr.lower()
            for reason in ("could not find service", "no such process", "service not found")
        ):
            return False, None
        return None, None
    match = re.fullmatch(r"([0-9]+)", result.stdout.strip()) or re.search(
        r'(?m)^\s*"?PID"?\s*=\s*([0-9]+)\s*;?\s*$', result.stdout
    )
    if match and int(match.group(1)) > 0:
        return True, int(match.group(1))
    if (
        result.stdout.strip().startswith("{")
        and result.stdout.strip().endswith("}")
        and re.search(r'"?Label"?\s*=\s*"?' + re.escape(plist_name) + r'"?\s*;', result.stdout)
        and not re.search(r'"?PID"?\s*=', result.stdout)
    ):
        return False, None
    return None, None


def build_install_summary(
    config_path: Path,
    data_dir: Path,
    daemon_pid: Optional[int],
    no_launchagent: bool = False,
) -> str:
    """Build post-install banner (ADR 0011 §D8).

    Args:
        config_path: Absolute path to config.yaml.
        data_dir: Absolute path to data directory.
        daemon_pid: PID of running daemon, or None.
        no_launchagent: If True, show "not started" message.

    Returns:
        Formatted banner string.
    """
    # Format paths for display (~ expansion for readability)
    home = Path.home()
    try:
        config_display = "~/" + str(config_path.relative_to(home))
    except ValueError:
        config_display = str(config_path)

    try:
        data_display = "~/" + str(data_dir.relative_to(home))
    except ValueError:
        data_display = str(data_dir)

    if no_launchagent:
        daemon_line = "daemon:    not started (--no-launchagent; start manually)"
    elif daemon_pid:
        daemon_line = f"daemon:    running (PID {daemon_pid})"
    else:
        daemon_line = "daemon:    not running (check logs)"

    banner = f"""Sentinel installed.

  config:    {config_display}
  data dir:  {data_display}
  {daemon_line}

Next steps:
  - macOS notifications are enabled by default. Remote channels are off. Edit config.yaml to enable ntfy/Slack/Telegram.
  - Claude Code hook is not installed. Run `sentinel hooks install` to enable.
  - macOS may prompt for Full Disk Access on first event. Allow it in:
      System Settings > Privacy & Security > Full Disk Access
"""
    return banner.rstrip() + "\n"
