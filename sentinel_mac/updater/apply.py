"""Apply update sequence (ADR 0010 §D3 Track B)."""

import fcntl
import importlib.metadata
import os
import subprocess
import sys
import time
from io import TextIOBase
from pathlib import Path
from typing import Optional

from sentinel_mac.installer.plist import matches_installation
from sentinel_mac.installer.verify import check_daemon_running
from sentinel_mac.updater.detect import InstallMethod


def run_upgrade(method: InstallMethod, new_version: Optional[str] = None) -> subprocess.CompletedProcess[str]:
    """Install or upgrade sentinel-mac via the appropriate method.

    Args:
        method: InstallMethod enum value (PIPX or PIP_VENV).
        new_version: Version string to pin (for rollback). If provided,
                     upgrade command uses ==new_version. Otherwise upgrades
                     to latest.

    Returns:
        subprocess.CompletedProcess with returncode, stdout, stderr.

    Raises:
        FileNotFoundError: If pipx is not found on PATH.
        RuntimeError: For unsupported install methods.
    """
    if method == InstallMethod.PIPX:
        # pipx must be on PATH
        cmd: list[str] = ["pipx"]
        try:
            subprocess.run(
                [cmd[0], "--version"],
                capture_output=True,
                timeout=5,
                check=False,
            )
        except FileNotFoundError as e:
            raise FileNotFoundError("pipx not found on PATH") from e

        if new_version:
            cmd.extend(["install", "--force", f"sentinel-mac=={new_version}"])
        else:
            cmd.extend(["upgrade", "sentinel-mac"])

        return subprocess.run(cmd, timeout=120, capture_output=True, text=True)

    if method == InstallMethod.PIP_VENV:
        # Use sys.executable (venv python) for pip
        cmd = [sys.executable, "-m", "pip", "install"]
        if new_version:
            cmd.append(f"sentinel-mac=={new_version}")
        else:
            cmd.extend(["--upgrade", "sentinel-mac"])

        return subprocess.run(cmd, timeout=120, capture_output=True, text=True)

    raise RuntimeError(f"Unsupported install method for upgrade: {method}")


def stop_daemon(plist_path: Path) -> bool:
    """Stop the sentinel daemon via launchctl unload.

    Args:
        plist_path: Path to the LaunchAgent plist file.

    Returns:
        True if launchctl unload succeeded or plist not found (warning),
        False if launchctl unload failed.
    """
    if not plist_path.exists():
        print(
            f"warning: LaunchAgent plist not found: {plist_path}",
            file=sys.stderr,
        )
        return False

    result = subprocess.run(
        ["launchctl", "unload", str(plist_path)],
        timeout=5,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print(
            f"error: launchctl unload failed: {result.stderr.strip()}",
            file=sys.stderr,
        )
        return False
    return True


def start_daemon(plist_path: Path) -> bool:
    """Start the sentinel daemon via launchctl load.

    Args:
        plist_path: Path to the LaunchAgent plist file.

    Returns:
        True if launchctl load succeeded, False otherwise.
    """
    if not plist_path.exists():
        print(
            f"warning: LaunchAgent plist not found: {plist_path}",
            file=sys.stderr,
        )
        return False

    result = subprocess.run(
        ["launchctl", "load", str(plist_path)],
        timeout=5,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print(
            f"error: launchctl load failed: {result.stderr.strip()}",
            file=sys.stderr,
        )
        return False
    return True


def verify_running_version(expected: str) -> bool:
    """Verify that sentinel --version outputs the expected version.

    Args:
        expected: Expected version string (e.g. "0.10.0").

    Returns:
        True if first line of sentinel --version equals
        f"sentinel-mac {expected}", False otherwise.
    """
    # Sleep 2 seconds to allow daemon to fully start
    time.sleep(2)

    result = subprocess.run(
        [str(Path(sys.executable).with_name("sentinel")), "--version"],
        timeout=5,
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        return False

    first_line = result.stdout.strip().split("\n")[0]
    expected_prefix = f"sentinel-mac {expected}"
    return first_line == expected_prefix


def acquire_update_lock(data_dir: Path) -> Optional[TextIOBase]:
    """Acquire exclusive lock on <data_dir>/updater.lock.

    Uses fcntl.flock(LOCK_EX | LOCK_NB). If already locked, returns None
    and does not raise; caller checks for None.

    Args:
        data_dir: Data directory path.

    Returns:
        Open file object if lock acquired, None if already locked.
    """
    lock_path = data_dir / "updater.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)

    # Open without context manager since we need to hold the file open
    # while maintaining the lock across the update sequence
    lock_fp: TextIOBase = open(lock_path, "a+")  # noqa: SIM115
    try:
        fcntl.flock(lock_fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        # Already locked by another process
        lock_fp.close()
        return None

    # Write our PID to the lockfile
    lock_fp.truncate(0)
    lock_fp.write(str(os.getpid()))
    lock_fp.flush()
    return lock_fp


def release_update_lock(lock_fp: Optional[TextIOBase], lock_path: Path) -> None:
    """Release exclusive lock and clean up lockfile.

    Args:
        lock_fp: File object returned by acquire_update_lock.
        lock_path: Path to lockfile.
    """
    if lock_fp is None:
        return

    try:
        fcntl.flock(lock_fp.fileno(), fcntl.LOCK_UN)
        lock_fp.close()
        # A stable inode prevents a second lock being created during handover.
    except (OSError, AttributeError):
        # Already released or invalid object; ignore
        pass


def apply_update(
    method: InstallMethod,
    target_version: str,
    *,
    yes: bool,
    emit_json: bool,
    data_dir: Path,
    plist_path: Path,
) -> int:
    """Execute the full update sequence: lock → stop → install → start → verify → rollback-on-fail.

    Args:
        method: InstallMethod enum value (PIPX or PIP_VENV).
        target_version: New version to install (e.g. "0.10.0").
        yes: If True, skip confirmation prompt.
        emit_json: If True, emit ADR 0004 envelope to stdout.
        data_dir: Data directory for lockfile.
        plist_path: Path to LaunchAgent plist.

    Returns:
        Exit code: 0 (success), 1 (error/locked/cancelled), etc.
    """
    lock_fp: Optional[TextIOBase] = None
    lock_path = data_dir / "updater.lock"
    old_version: Optional[str] = None
    steps_completed: list[str] = []

    try:
        # Step 1: Acquire lock
        lock_fp = acquire_update_lock(data_dir)
        if lock_fp is None:
            # Already locked — read existing PID
            try:
                existing_pid = lock_path.read_text().strip()
            except (OSError, FileNotFoundError):
                existing_pid = "unknown"

            if emit_json:
                # JSON output to stdout
                import json
                from datetime import datetime, timezone

                envelope = {
                    "version": 1,
                    "kind": "update_apply",
                    "generated_at": datetime.now(timezone.utc).isoformat(),
                    "data": {
                        "result": "locked",
                        "pid": existing_pid,
                        "error": f"another sentinel update is in progress (PID {existing_pid})",
                    },
                }
                print(json.dumps(envelope))
            else:
                print(
                    f"another sentinel update is in progress (PID {existing_pid})",
                    file=sys.stderr,
                )

            return 1

        # Record old version for rollback
        old_version = importlib.metadata.version("sentinel-mac")

        # Step 2: Confirmation prompt (unless --yes)
        if not yes:
            if not sys.stdin.isatty():
                if emit_json:
                    import json
                    from datetime import datetime, timezone

                    envelope = {
                        "version": 1,
                        "kind": "update_apply",
                        "generated_at": datetime.now(timezone.utc).isoformat(),
                        "data": {
                            "from_version": old_version,
                            "to_version": target_version,
                            "install_method": method.value,
                            "result": "cancelled",
                            "error": "non-interactive invocation without --yes",
                        },
                    }
                    print(json.dumps(envelope))
                else:
                    print(
                        "warning: cannot prompt in non-interactive mode. use --yes",
                        file=sys.stderr,
                    )
                return 1

            prompt_msg = (
                f"Sentinel will: stop daemon → install {target_version} via {method.value} → restart. Proceed? [y/N]: "
            )
            try:
                response = input(prompt_msg).strip().lower()
                if response not in ("y", "yes"):
                    if emit_json:
                        import json
                        from datetime import datetime, timezone

                        envelope = {
                            "version": 1,
                            "kind": "update_apply",
                            "generated_at": datetime.now(timezone.utc).isoformat(),
                            "data": {
                                "from_version": old_version,
                                "to_version": target_version,
                                "install_method": method.value,
                                "result": "cancelled",
                            },
                        }
                        print(json.dumps(envelope))
                    else:
                        print("cancelled", file=sys.stderr)
                    return 1
            except EOFError:
                if emit_json:
                    import json
                    from datetime import datetime, timezone

                    envelope = {
                        "version": 1,
                        "kind": "update_apply",
                        "generated_at": datetime.now(timezone.utc).isoformat(),
                        "data": {
                            "from_version": old_version,
                            "to_version": target_version,
                            "install_method": method.value,
                            "result": "cancelled",
                        },
                    }
                    print(json.dumps(envelope))
                else:
                    print("cancelled", file=sys.stderr)
                return 1

        import json
        from datetime import datetime, timezone

        def finish(error: str = "") -> int:
            if emit_json:
                print(
                    json.dumps(
                        {
                            "version": 1,
                            "kind": "update_apply",
                            "generated_at": datetime.now(timezone.utc).isoformat(),
                            "data": {
                                "from_version": old_version,
                                "to_version": target_version,
                                "install_method": method.value,
                                "result": "failure" if error else "success",
                                "steps_completed": steps_completed,
                                "error": error,
                            },
                        }
                    )
                )
            elif error:
                print(error, file=sys.stderr)
            else:
                print(f"sentinel-mac updated to {target_version}")
            return int(bool(error))

        managed = plist_path.exists() or plist_path.is_symlink()
        if managed and not matches_installation(plist_path, Path(sys.executable).with_name("sentinel")):
            return finish("LaunchAgent target does not match this installation. Update cancelled.")
        running, old_pid = check_daemon_running()
        if running is None or (running and (not managed or not old_pid)):
            return finish("Cannot verify LaunchAgent state. Update cancelled.")
        if running:
            try:
                if not stop_daemon(plist_path):
                    return finish("Could not stop service")
            except (OSError, subprocess.SubprocessError) as exc:
                return finish(str(exc))
            for _ in range(10):
                state, _ = check_daemon_running(timeout=1)
                if state is False:
                    break
                time.sleep(0.5)
            else:
                return finish("Cannot confirm service stop. Package unchanged. Check the LaunchAgent before retrying.")
            steps_completed.append("stop_daemon")

        def restart() -> bool:
            if not running:
                return True
            try:
                started = start_daemon(plist_path)
            except (OSError, subprocess.SubprocessError):
                started = False
            if started:
                previous = None
                for _ in range(10):
                    time.sleep(0.5)
                    active, pid = check_daemon_running(timeout=1)
                    if active and pid and pid != old_pid and pid == previous:
                        steps_completed.append("start_daemon")
                        return True
                    previous = pid if active else None
            steps_completed.append("restart_failed")
            return False

        try:
            ok = run_upgrade(method).returncode == 0 and verify_running_version(target_version)
        except (OSError, RuntimeError, subprocess.SubprocessError):
            ok = False
        try:
            if not ok:
                steps_completed.append("upgrade_failed")
                if run_upgrade(method, new_version=old_version).returncode or not verify_running_version(old_version):
                    steps_completed.append("rollback_failed")
                    return finish(f"Upgrade and rollback failed. Restore sentinel-mac=={old_version} manually.")
                steps_completed.append("rollback_succeeded")
                if not restart():
                    return finish("Previous version restored but service restart failed")
                return finish("Update failed. Previous version restored.")
            steps_completed.extend(["upgrade_succeeded", "verify_succeeded"])
            if not restart():
                return finish("Version installed but service restart failed")
            return finish()
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            steps_completed.append("rollback_failed")
            return finish(f"Rollback failed ({exc}). Restore sentinel-mac=={old_version} manually.")

    finally:
        if lock_fp is not None:
            release_update_lock(lock_fp, lock_path)
