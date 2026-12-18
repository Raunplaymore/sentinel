"""Pure helpers for the menu bar app's update flow (ADR 0010 §D4 Track C).

Extracted from `menubar_app.py` so they can be unit-tested without importing
rumps (which requires a display). The menu bar app and the test suite both
import these — the production logic and the tested logic are guaranteed to
be the same module.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from packaging.version import Version

logger = logging.getLogger(__name__)

_SKIPPED_VERSIONS_RELPATH = ("updater", "skipped_versions.txt")


def _skipped_versions_path(data_dir: Path) -> Path:
    return data_dir.joinpath(*_SKIPPED_VERSIONS_RELPATH)


def read_skipped_versions(data_dir: Path) -> set[str]:
    """Read set of skipped versions from <data_dir>/updater/skipped_versions.txt."""
    skipped_path = _skipped_versions_path(data_dir)
    if not skipped_path.exists():
        return set()
    try:
        lines = skipped_path.read_text().strip().split("\n")
        return {line.strip() for line in lines if line.strip()}
    except Exception:
        logger.exception("failed to read skipped_versions")
        return set()


def add_skipped_version(data_dir: Path, version: str) -> None:
    """Append `version` to the skipped list (idempotent — duplicates ignored)."""
    updater_dir = data_dir / "updater"
    updater_dir.mkdir(parents=True, exist_ok=True)
    skipped_path = _skipped_versions_path(data_dir)

    skipped = read_skipped_versions(data_dir)
    if version in skipped:
        return
    skipped.add(version)
    try:
        skipped_path.write_text("\n".join(sorted(skipped)) + "\n")
    except Exception:
        logger.exception("failed to write skipped_versions")


def _response(stdout: str, kind: str) -> dict:
    raw = json.loads(stdout)
    if not isinstance(raw, dict) or raw.get("version") != 1 or raw.get("kind") != kind:
        raise ValueError("Unexpected update response")
    data = raw.get("data")
    if not isinstance(data, dict):
        raise ValueError("Missing response data")
    return data


def parse_check_envelope(stdout: str, returncode: int | None = None) -> dict:
    """Versioned CLI checks exit 2 for available and 0 for current or a network warning."""
    try:
        if returncode is None:
            # Older callers supplied a flat result with no subprocess status.
            raw = json.loads(stdout)
            if isinstance(raw, dict) and "version" not in raw and "result" in raw:
                return raw
        data = _response(stdout, "update_check")
        if "latest" not in data and data.get("message"):
            return {"result": "error", "message": data["message"]}
        available = Version(data["latest"]) > Version(data["running"])
        if returncode is not None and returncode != (2 if available else 0):
            raise ValueError("Inconsistent check status")
        return {**data, "result": "update_available" if available else "up_to_date"}
    except (TypeError, ValueError, KeyError):
        return {"result": "error", "message": "Failed to parse JSON or inconsistent update check status"}


def parse_apply_envelope(stdout: str, returncode: int) -> dict:
    """Only a successful, matching apply response can request a relaunch."""
    try:
        data = _response(stdout, "update_apply")
        result = data.get("result")
        if result in ("success", "already_up_to_date"):
            if returncode != 0 or data.get("error"):
                raise ValueError("Conflicting success")
            current, target = Version(data["from_version"]), Version(data["to_version"])
            if (target > current) != (result == "success"):
                raise ValueError("Inconsistent version change")
            return {**data, "latest": data["to_version"], "running": data["from_version"]}
        if returncode == 1 and result in ("failure", "locked", "cancelled"):
            return {**data, "message": data.get("error") or data.get("message") or "Update failed"}
        if returncode in (1, 3) and data.get("message"):
            return {"result": "error", "message": data["message"]}
    except (TypeError, ValueError, KeyError):
        pass
    return {"result": "error", "message": "Invalid or inconsistent update response"}


def should_show_dialog(envelope: dict, skipped: set[str]) -> bool:
    """Whether the menu bar should pop the modal `Update Now / Skip / Cancel` dialog.

    Returns True only for `update_available` envelopes whose `latest` version
    has not been skipped previously. All other results (up_to_date, error,
    editable, system_unsafe, homebrew) get a notification, never a dialog.
    """
    if envelope.get("result") != "update_available":
        return False
    latest = envelope.get("latest", "unknown")
    return latest not in skipped
