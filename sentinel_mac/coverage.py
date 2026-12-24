"""Local heartbeat history. Never infer earlier coverage from the current daemon."""

from __future__ import annotations

import json
import math
import os
import stat
import sys
import time
from collections.abc import Iterator
from datetime import date, datetime, timedelta
from pathlib import Path

import psutil

from sentinel_mac.installer.paths import unsafe_path


def system_boot() -> float | None:
    """One local clock reading. Failure must not block collection or a report."""
    try:
        if sys.platform == "darwin":
            # On this platform CLOCK_MONOTONIC includes sleep. psutil 6 can
            # round a modern Unix timestamp by tens of seconds on macOS.
            return round(time.time() - time.clock_gettime(time.CLOCK_MONOTONIC), 3)
        return psutil.boot_time()
    except (OSError, RuntimeError, psutil.Error):
        return None


def sleep_seconds() -> int | None:
    """Compare the sleep-inclusive and awake-only clocks on the same boot."""
    if sys.platform != "darwin":
        return None
    try:
        return round(time.clock_gettime(time.CLOCK_MONOTONIC_RAW) - time.clock_gettime(time.CLOCK_UPTIME_RAW))
    except (AttributeError, OSError, ValueError):
        return None


def record(folder: Path, snapshot: dict, days: int) -> None:
    directory = folder / "coverage"
    if unsafe_path(directory):
        raise OSError("Linked coverage folder")
    directory.mkdir(mode=0o700, exist_ok=True)
    day = datetime.fromtimestamp(snapshot["updated_epoch"]).date()
    name = f"{day}.jsonl"
    data = {
        k: snapshot[k] for k in ("instance", "interval", "updated_epoch", "collectors", "dropped", "storage_failures")
    }
    if snapshot.get("interruptions"):
        data["interruptions"] = snapshot["interruptions"]
    if snapshot.get("boot_epoch") is not None:
        data["boot_epoch"] = snapshot["boot_epoch"]
        asleep = sleep_seconds()
        if asleep is not None:
            data["sleep_seconds"] = asleep
    root = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(name, flags, 0o600, dir_fd=root)
        with os.fdopen(fd, "ab") as f:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise OSError("Invalid coverage file")
            os.fchmod(fd, 0o600)
            f.write((json.dumps(data, separators=(",", ":")) + "\n").encode())
        if not info.st_size or snapshot.get("cleanup"):
            cutoff = day - timedelta(days=min(max(days, 1), 36500) - 1)
            for old in os.listdir(root):
                try:
                    d = date.fromisoformat(old[:-6])
                except ValueError:
                    continue
                if (
                    d < cutoff
                    and old == f"{d}.jsonl"
                    and stat.S_ISREG(os.stat(old, dir_fd=root, follow_symlinks=False).st_mode)
                ):
                    os.unlink(old, dir_fd=root)
    finally:
        os.close(root)


def rows(directory: Path, start: float, end: float) -> Iterator[dict | None]:
    """Read daily logs including adjacent write days. A broken row stays visible."""
    if unsafe_path(directory):
        raise OSError("Unsafe log directory")
    try:
        directory.stat()
    except FileNotFoundError:
        return
    first = datetime.fromtimestamp(start).date() - timedelta(days=1)
    last = datetime.fromtimestamp(end).date() + timedelta(days=1)
    for path in sorted(directory.iterdir()):
        if not path.name.endswith(".jsonl"):
            continue
        try:
            day = date.fromisoformat(path.stem)
        except ValueError:
            continue
        if day < first or day > last or path.name != f"{day}.jsonl":
            continue
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise OSError("Invalid daily log")
            # Do not chase a running writer past the size at open.
            remaining = info.st_size
            while remaining:
                raw = stream.readline(min(remaining, 4 * 1024 * 1024))
                if not raw or (not raw.endswith(b"\n") and len(raw) < remaining):
                    raise OSError("Truncated or oversized log record")
                remaining -= len(raw)
                try:
                    row = json.loads(raw)
                except (ValueError, RecursionError):
                    row = None
                yield row if isinstance(row, dict) else None


def gaps(folder: Path, start: float, end: float, observed: set[str] | None = None) -> list[dict]:
    """Return clipped, estimated intervals. Count a lost sample conservatively."""
    result: list[dict] = []
    latest: dict[tuple, dict] = {}

    def add(source: str, reason: str, a: float, b: float) -> None:
        if b < start or a > end:
            return
        a, b = max(start, a), min(end, b)
        last = latest.get((source, reason))
        if last and last["since"] <= a <= last["until"]:
            last["until"] = max(b, last["until"])
        else:
            item = dict(source=source, reason=reason, since=a, until=b)
            result.append(item)
            latest[source, reason] = item

    prev: dict = {}
    prior = start
    # Legacy rows can be attributed only across the *current* boot boundary.
    boot_now = system_boot()
    for current in rows(folder / "coverage", start, end):
        try:
            if not current:
                raise ValueError
            ts = float(current["updated_epoch"])
            interval = float(current["interval"])
            status = current["collectors"]
            if (
                not math.isfinite(ts)
                or not (0 < interval <= 3600)
                or not isinstance(status, dict)
                or not isinstance(current["instance"], str)
            ):
                raise ValueError
            if not all(isinstance(v, str) for v in status.values()) or not all(
                type(current[k]) is int and current[k] >= 0 for k in ("dropped", "storage_failures")
            ):
                raise ValueError
        except (KeyError, TypeError, ValueError, OverflowError):
            add("daemon", "invalid_history", prior, end)
            prev = {}
            continue
        if ts > end:
            continue
        changed = bool(prev) and current["instance"] != prev["instance"]
        sample_start = ts if changed or not prev else min(prior, ts)
        if not prev:
            if ts > start:
                add("daemon", "no_history", start, ts)
        elif ts < prior:
            add("daemon", "clock_change", ts, prior)
        elif changed:
            boot = current.get("boot_epoch", boot_now)
            if isinstance(boot, (int, float)) and not isinstance(boot, bool) and 0 < prior < boot < ts:
                # No evidence for a shutdown time or the user's login time.
                before = "stopped" if prev["collectors"].get("daemon") == "stopped" else "before_boot"
                if boot > start:
                    add("daemon", before, prior, boot)
                add("daemon", "boot_to_monitor", boot, ts)
            else:
                add("daemon", "restart", prior, ts)
        elif ts - prior > float(prev["interval"]) * 3:
            a, b = prev.get("sleep_seconds"), current.get("sleep_seconds")
            includes_sleep = type(a) is int and type(b) is int and a >= 0 and 2 <= b - a <= ts - prior + 1
            add("daemon", "includes_sleep" if includes_sleep else "missing_heartbeat", prior, ts)
        if ts >= start:
            interruptions = current.get("interruptions", {})
            if isinstance(interruptions, dict):
                for src, error in interruptions.items():
                    add(src, error if isinstance(error, str) else "invalid_history", sample_start, ts)
            if observed is not None:
                observed.update(k for k, v in status.items() if v == "active" and k != "agent_log")
            if not status or all(v == "disabled" for v in status.values()):
                add("daemon", "all_disabled", sample_start, ts)
            for key in ("dropped", "storage_failures"):
                base = prev.get(key, 0) if prev.get("instance") == current["instance"] else 0
                if current[key] > base:
                    add("audit", key, sample_start, ts)
            old = prev.get("collectors", {})
            if prev.get("instance") == current["instance"] and "daemon" not in status:
                for key in old.keys() - status.keys():
                    if old[key] != "disabled":
                        add(key, "source_changed", prior, ts)
        for group in (status, {} if changed else prev.get("collectors", {})):
            for key, value in group.items():
                if key == "agent_log" and any(k in group for k in ("claude_code", "codex_cli", "codex_desktop", "cursor")):
                    continue
                if value == "starting":
                    add("daemon", "starting", sample_start, ts)
                elif value not in ("active", "disabled", "stopped"):
                    add(key, value, sample_start, ts)
        prior = ts
        prev = current
    last_states = prev.get("collectors", {})
    if last_states.get("daemon") == "stopped":
        add("daemon", "stopped", prior, end)
    elif not prev or end - prior > 3 * float(prev["interval"]):
        add("daemon", "missing_heartbeat" if prev else "no_history", prior, end)
    for key, value in last_states.items():
        if value == "starting":
            add("daemon", "starting", prior, end)
        elif value not in ("active", "disabled", "stopped") and key != "agent_log":
            add(key, value, prior, end)
    return result
