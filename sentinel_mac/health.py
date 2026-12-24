"""Local-only collector and queue health. No event bodies or remote addresses."""

from __future__ import annotations

import fcntl
import json
import os
import queue
import tempfile
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from statistics import median

import psutil

from sentinel_mac.coverage import record, system_boot
from sentinel_mac.installer.paths import unsafe_path
from sentinel_mac.models import SecurityEvent


class EventQueue(queue.Queue[SecurityEvent]):
    def __init__(self, maxsize: int = 1000):
        super().__init__(maxsize)
        self.ready = threading.Event()
        self._urgent = 0
        self.dropped = 0
        self.instance = uuid.uuid4().hex
        self.started = psutil.Process().create_time()
        self.boot_epoch = system_boot()
        self.checks: dict[str, dict] = {}
        self.last_days = 0
        self.last_record = 0.0
        self.history_failed = False
        self.storage_failures = 0
        self.last_event: dict[str, float] = {}
        self.arrivals: deque[float] = deque()
        self.delays: deque[float] = deque(maxlen=1024)

    def put(self, item: SecurityEvent, block: bool = True, timeout: float | None = None) -> None:
        try:
            super().put(item, block, timeout)
        except queue.Full:
            with self.mutex:
                self.dropped += 1
            raise

    def _put(self, item: SecurityEvent) -> None:
        # FIFO within each class. Classification in the engine remains authoritative.
        if item.risk_score >= 0.8 or (item.detail.get("ai_process") and item.detail.get("sensitive")):
            self.queue.insert(self._urgent, item)
            self.arrivals.insert(self._urgent, time.monotonic())
            self._urgent += 1
        else:
            super()._put(item)
            self.arrivals.append(time.monotonic())
        self.last_event[item.source] = time.time()
        self.ready.set()

    def _get(self) -> SecurityEvent:
        item = super()._get()
        if self._urgent:
            self._urgent -= 1
        self.delays.append(round((time.monotonic() - self.arrivals.popleft()) * 1000, 2))
        return item

    def record_storage_failure(self) -> None:
        with self.mutex:
            self.storage_failures += 1

    def stats(self) -> dict:
        with self.mutex:
            delays = sorted(self.delays)
            return dict(
                pending=len(self.arrivals),
                dropped=self.dropped,
                storage_failures=self.storage_failures,
                last_event_epoch=self.last_event.copy(),
                median_ms=median(delays) if delays else None,
                p95_ms=delays[(95 * len(delays) - 1) // 100] if delays else None,
            )

    def publish(
        self, folder: Path, collectors: dict, interval: int = 30, days: int = 90, samples: dict | None = None
    ) -> None:
        now = time.time()
        for key, state in collectors.items():
            row = self.checks.setdefault(key, {})
            row.update(state=state, period=interval)
            if samples and key in samples:
                row.update(samples[key])
            elif state != "disabled":
                row["success_epoch" if state == "active" else "failure_epoch"] = now
        snapshot = dict(
            self.stats(),
            collectors=collectors,
            updated_epoch=now,
            pid=os.getpid(),
            interval=interval,
            instance=self.instance,
            process_started=self.started,
            checks={k: self.checks[k] for k in collectors},
        )
        try:
            interruptions = {
                k: v.get("error", "error")
                for k, v in (samples or {}).items()
                if v.get("failure_epoch", 0) > self.last_record and v["state"] == "active"
            }
            if self.history_failed:
                interruptions["audit"] = "history_unavailable"
            record(folder, dict(snapshot, boot_epoch=self.boot_epoch, interruptions=interruptions,
                                cleanup=days != self.last_days), days)
            self.last_record = now
            self.history_failed = False
            self.last_days = days
            snapshot["history"] = "recorded"
        except OSError:
            self.history_failed = True
            snapshot["history"] = "unavailable"

        with tempfile.NamedTemporaryFile(dir=folder, mode="w", delete=False) as out:
            try:
                json.dump(snapshot, out)
                out.flush()
                os.replace(out.name, folder / "health.json")
            finally:
                Path(out.name).unlink(missing_ok=True)


def runtime_state(folder: Path, snapshot: dict, now: float) -> str:
    """Readers never acquire a second daemon role, even after PID reuse."""
    if not snapshot:
        return "unknown"
    path = folder / "sentinel.lock"
    if unsafe_path(path) or (path.exists() and not path.is_file()):
        return "unknown"
    try:
        pid = snapshot["pid"]
        if type(pid) is not int or pid <= 0 or not snapshot.get("instance"):
            return "unknown"
        with path.open("rb") as f:
            if int(f.read(32)) != pid:
                return "stale"
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                return "stopped"
        if psutil.Process(pid).create_time() != snapshot["process_started"]:
            return "stale"
        period = snapshot["interval"]
        if not 0 < period <= 3600 or not 0 <= now - snapshot["updated_epoch"] <= period * 3:
            return "expired"
        if snapshot.get("collectors", {}).get("daemon") == "stopped":
            return "stopped"
        return "current"
    except (FileNotFoundError, psutil.NoSuchProcess):
        return "stopped"
    except (AttributeError, ValueError, TypeError, OverflowError, KeyError, OSError, psutil.Error):
        return "unknown"
