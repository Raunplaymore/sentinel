"""Measure one actual drain cycle using an isolated logger and simulated transport."""

import contextlib
import json
import queue
import tempfile
import time
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from sentinel_mac import core


def measure(count: int, delay: float) -> dict:
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.object(core, "resolve_data_dir", return_value=Path(tmp)),
        patch.object(core, "MacOSCollector"),
    ):
        cfg = Path(tmp) / "config.yaml"
        cfg.write_text("notifications: {macos: false}")
        daemon = core.Sentinel(str(cfg), acquire_lock=False, install_signal_handlers=False)
        try:
            for _ in range(count):
                with contextlib.suppress(queue.Full):
                    daemon._security_queue.put_nowait(
                        core.SecurityEvent(datetime.now(), "fs_watcher", 1, "test", "file_modify", "example")
                    )
            alerts = [core.Alert("critical", "test", "test", "test")]
            with (
                patch.object(daemon.engine, "evaluate_security_event", return_value=alerts),
                patch.object(daemon.notifier, "send", side_effect=lambda _: time.sleep(delay) if delay else None),
            ):
                daemon._process_security_events()
            saved = sum(len(p.read_text().splitlines()) for p in (Path(tmp) / "events").glob("*.jsonl"))
            stats = daemon._security_queue.stats()
            assert count == saved + stats["pending"] + stats["dropped"]
            stats.pop("last_event_epoch")
            return dict(inputs=count, delay_ms=int(1000 * delay), saved=saved, **stats)
        finally:
            daemon.stop()


if __name__ == "__main__":
    for n, latency in [(25, 0), (150, 0), (1100, 0), (100, 0.005)]:
        print(json.dumps(measure(n, latency)))
