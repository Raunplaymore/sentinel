"""CLI entry point for `sentinel install` command (ADR 0011 Track A)."""

import argparse
import json
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from sentinel_mac.core import PLIST_NAME
from sentinel_mac.installer.config_init import ensure_config
from sentinel_mac.installer.paths import resolve_config_path, resolve_data_dir, unsafe_path
from sentinel_mac.installer.plist import (
    generate_plist,
    matches_installation,
    plist_path,
    write_plist,
)
from sentinel_mac.installer.verify import build_install_summary, check_daemon_running
from sentinel_mac.updater.detect import InstallMethod, detect_install_method


def _make_json_envelope(
    kind: str,
    message: Optional[str] = None,
    config_path: Optional[str] = None,
    data_dir: Optional[str] = None,
    daemon_pid: Optional[int] = None,
) -> dict[str, Any]:
    """Create ADR 0004 §D2 versioned JSON envelope for install command.

    Args:
        kind: Envelope kind, e.g. "install" or "install_error".
        message: Error or success message (optional).
        config_path: Absolute path to config (optional).
        data_dir: Absolute path to data dir (optional).
        daemon_pid: PID of running daemon (optional).

    Returns:
        JSON-serializable dict.
    """
    data: dict[str, Any] = {}
    if message is not None:
        data["message"] = message
    if config_path is not None:
        data["config_path"] = config_path
    if data_dir is not None:
        data["data_dir"] = data_dir
    if daemon_pid is not None:
        data["daemon_pid"] = daemon_pid

    return {
        "version": 1,
        "kind": kind,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "data": data,
    }


def cmd_install(args: argparse.Namespace) -> int:
    """Handle `sentinel install` subcommand (ADR 0011 §D2 sequence).

    Implements the strict 7-step install sequence with idempotency,
    conflict detection, and rollback.

    Args:
        args: Parsed arguments from argparse.

    Returns:
        Exit code (0 = success, 1 = error, 2 = already installed, 3 = unsupported method).
    """
    # Step 1: Detect install method (ADR 0011 §D3)
    method = detect_install_method()

    if method == InstallMethod.EDITABLE:
        message = (
            "sentinel-mac is installed in editable/development mode.\n"
            "For development, use install.sh; sentinel install is for operational installs."
        )
        if args.json:
            print(json.dumps(_make_json_envelope("install_error", message=message)))
        else:
            print(message)
        return 3

    if method == InstallMethod.SYSTEM_UNSAFE:
        message = (
            "sentinel-mac appears to be installed under the system Python\n"
            "(/usr/bin/python3). Installation via sentinel install is not supported\n"
            "because write access requires sudo, which sentinel will never request.\n"
            "\n"
            "To install manually:\n"
            "  sudo pip install --upgrade sentinel-mac\n"
            "  launchctl load ~/Library/LaunchAgents/com.sentinel.agent.plist"
        )
        if args.json:
            print(json.dumps(_make_json_envelope("install_error", message=message)))
        else:
            print(message)
        return 3

    if method == InstallMethod.HOMEBREW:
        message = (
            "sentinel-mac appears to be managed by Homebrew.\n"
            "Homebrew installs are unsupported. For now, use:\n"
            "  pipx install sentinel-mac && sentinel install"
        )
        if args.json:
            print(json.dumps(_make_json_envelope("install_error", message=message)))
        else:
            print(message)
        return 3

    # Resolve paths (steps 2-3)
    config_path = resolve_config_path() or (Path.home() / ".config" / "sentinel" / "config.yaml")
    data_dir = resolve_data_dir()

    # Check idempotency before prompting (ADR 0011 §D4)
    plist = plist_path()
    if any(unsafe_path(x) for x in (config_path, data_dir, plist)):
        print("Refusing linked installation path", file=sys.stderr)
        return 1
    config_exists = config_path.exists()
    plist_exists = plist.exists()

    # Detect if daemon is running
    daemon_running, daemon_pid = (False, None) if args.no_launchagent else check_daemon_running(PLIST_NAME, timeout=5.0)

    binary_path = Path(sys.executable).with_name("sentinel")
    conflict = (
        plist_exists and not args.force and not args.no_launchagent and not matches_installation(plist, binary_path)
    )
    if conflict or daemon_running is None or (daemon_running and not plist_exists):
        message = (
            "LaunchAgent conflict. Review the existing plist before using --force to migrate."
            if conflict
            else "Could not determine LaunchAgent state. No changes made."
        )
        if args.json:
            print(json.dumps(_make_json_envelope("install_error", message=message)))
        else:
            print(message)
        return 1

    # Idempotency: all artifacts exist and healthy
    if config_exists and plist_exists and daemon_running and not args.force and not args.no_launchagent:
        message = "Sentinel is already installed and running. Use --force to reinstall."
        if args.json:
            print(json.dumps(_make_json_envelope("install", message=message)))
        else:
            print(message)
        return 2

    # Step 5: Confirmation prompt (unless --yes or non-interactive)
    if not args.yes:
        if not sys.stdin.isatty():
            print("warning: sentinel install requires interactive confirmation", file=sys.stderr)
            print("run with --yes to skip confirmation (use in cron/CI only)", file=sys.stderr)
            return 1

        # Show what will be done (unless --json)
        if not args.json:
            print("\nSentinel install will:")
            if not config_exists or args.force:
                print("  - Create config.yaml at", config_path)
            if not args.no_launchagent and (not plist_exists or args.force):
                print("  - Create LaunchAgent plist")
            if not args.no_launchagent and (not daemon_running or args.force):
                print("  - Register and start the daemon")

        response = input("\nProceed? (y/n) > ").strip().lower()
        if response not in ("y", "yes"):
            if not args.json:
                print("Cancelled.")
            return 1

    # Track what was created for rollback
    created_paths: list[Path] = []
    backup_plist: Optional[Path] = None
    backup_config: Optional[Path] = None
    unloaded = loaded = False
    original_modes: dict[Path, int] = {}

    try:
        # Step 2: Config initialization (ADR 0011 §D2 step 2)
        if args.force and config_exists:
            original_modes[config_path] = stat.S_IMODE(config_path.stat().st_mode)
            backup = config_path.with_name(f"config.yaml.bak.{int(time.time())}")
            with backup.open("xb") as handle:
                backup.chmod(0o600)
                handle.write(config_path.read_bytes())
            backup_config = backup
        if ensure_config(config_path, force=args.force) and not config_exists:
            created_paths.append(config_path)

        # Step 3: Data dir mkdir (ADR 0011 §D2 step 3)
        data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

        # Step 4: Plist generation and write (ADR 0011 §D2 step 4)
        if not args.no_launchagent and (not plist_exists or args.force):
            # Backup existing plist if --force
            if plist_exists and args.force:
                original_modes[plist] = stat.S_IMODE(plist.stat().st_mode)
                destination = plist.with_name(f"{plist.name}.bak")
                if destination.exists():
                    destination = plist.with_name(f"{plist.name}.bak.{time.time_ns()}")
                with destination.open("xb") as stream:
                    destination.chmod(0o600)
                    stream.write(plist.read_bytes())
                backup_plist = destination

            # Unload first if --force and already loaded
            if args.force and daemon_running:
                try:
                    stopped = subprocess.run(
                        ["launchctl", "unload", str(plist)],
                        capture_output=True,
                        timeout=5.0,
                    )
                    if stopped.returncode != 0:
                        raise RuntimeError("Unload failed")
                    unloaded = True
                except Exception as e:
                    raise RuntimeError(f"Failed to unload LaunchAgent: {e}") from e

            # Generate and write plist
            plist_content = generate_plist(binary_path, data_dir)
            write_plist(plist_content, plist)
            if not plist_exists:
                created_paths.append(plist)

        # Step 5: launchctl load (ADR 0011 §D2 step 5)
        if not args.no_launchagent and (not daemon_running or args.force or not plist_exists):
            # Load plist
            try:
                result = subprocess.run(
                    ["launchctl", "load", str(plist)],
                    capture_output=True,
                    text=True,
                    timeout=5.0,
                )
                if result.returncode != 0:
                    error_msg = result.stderr.strip() if result.stderr else result.stdout.strip()
                    raise RuntimeError(f"launchctl load failed: {error_msg}")
            except subprocess.TimeoutExpired as e:
                loaded = check_daemon_running()[0] is True
                raise RuntimeError("launchctl load timed out") from e
            except Exception as e:
                raise RuntimeError(f"Failed to load LaunchAgent: {e}") from e

            # Step 6: Daemon liveness check (ADR 0011 §D2 step 6)
            loaded = True
            # Sleep briefly to allow daemon to start
            time.sleep(2)

            # Check if daemon is running
            daemon_running, daemon_pid = check_daemon_running(PLIST_NAME, timeout=5.0)
            if not daemon_running:
                raise RuntimeError(
                    "Daemon did not start after launchctl load.\n"
                    "Run `sentinel doctor` for diagnosis and manual recovery steps."
                )

        # Step 7: Post-install banner (ADR 0011 §D2 step 7, D8)

        banner = build_install_summary(
            config_path,
            data_dir,
            daemon_pid,
            no_launchagent=args.no_launchagent,
        )

        if args.json:
            print(
                json.dumps(
                    _make_json_envelope(
                        "install",
                        config_path=str(config_path),
                        data_dir=str(data_dir),
                        daemon_pid=daemon_pid,
                    )
                )
            )
        else:
            print(banner)

        return 0

    except Exception as e:
        # Rollback: delete newly created artifacts
        error_message = str(e)

        if loaded:
            try:
                subprocess.run(["launchctl", "unload", str(plist)], timeout=5, capture_output=True, check=True)
            except (OSError, subprocess.SubprocessError) as exc:
                error_message += f" Unload during recovery failed ({exc})."
        restored = True
        for backup_path, target in ((backup_config, config_path), (backup_plist, plist)):
            if backup_path:
                try:
                    backup_path.replace(target)
                    target.chmod(original_modes[target])
                except OSError as exc:
                    restored = False
                    error_message += f" Restore {target} from {backup_path} failed ({exc})."
        for path in reversed(created_paths):
            try:
                path.unlink(missing_ok=True)
            except OSError as exc:
                error_message += f" Cleanup failed for {path} ({exc})."
        if unloaded and restored:
            try:
                recovery = subprocess.run(["launchctl", "load", str(plist)], timeout=5, capture_output=True)
                if recovery.returncode:
                    raise RuntimeError("launchctl load failed")
                for _ in range(10):
                    if check_daemon_running(timeout=1)[0]:
                        break
                    time.sleep(0.5)
                else:
                    raise RuntimeError("no verified PID")
                error_message += " Previous service restored."
            except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
                error_message += f" Previous service restart failed for {plist} ({exc})."
        elif unloaded:
            error_message += " Service remains stopped. Restore files before restarting."
        if args.json:
            print(json.dumps(_make_json_envelope("install_error", message=error_message)))
        else:
            print(f"error: {error_message}", file=sys.stderr)

        return 1


def dispatch(argv: list[str]) -> int:
    """Main dispatch entry for `sentinel install` subcommand.

    Args:
        argv: Command-line arguments (excluding the 'install' keyword).

    Returns:
        Exit code.
    """
    parser = argparse.ArgumentParser(
        prog="sentinel install",
        description="Install Sentinel as a persistent LaunchAgent daemon (ADR 0011 Track A)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Reinstall even if already installed; backs up existing plist",
    )
    parser.add_argument(
        "--no-launchagent",
        action="store_true",
        help="Create config only; do not register LaunchAgent (CLI-only users)",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Skip confirmation prompt (for cron/CI use)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON output (ADR 0004 §D2 versioned envelope, kind=install)",
    )

    args = parser.parse_args(argv)
    return cmd_install(args)
