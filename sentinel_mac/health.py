"""Local-only collector and queue health. No event bodies or remote addresses."""

from __future__ import annotations

import json
import os
import queue
import tempfile
import time
from collections import deque
from pathlib import Path
from statistics import median

from sentinel_mac.models import SecurityEvent


class EventQueue(queue.Queue[SecurityEvent]):
    def __init__(self, maxsize: int = 1000):
        super().__init__(maxsize)
        self.dropped = 0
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
        super()._put(item)
        self.arrivals.append(time.monotonic())
        self.last_event[item.source] = time.time()

    def _get(self) -> SecurityEvent:
        item = super()._get()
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

    def publish(self, folder: Path, collectors: dict) -> None:
        snapshot = dict(self.stats(), collectors=collectors, updated_epoch=time.time(), pid=os.getpid())
        with tempfile.NamedTemporaryFile(dir=folder, mode="w", delete=False) as out:
            try:
                json.dump(snapshot, out)
                out.flush()
                os.replace(out.name, folder / "health.json")
            finally:
                Path(out.name).unlink(missing_ok=True)
