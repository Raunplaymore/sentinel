import queue
from unittest.mock import patch

from sentinel_mac.collectors.fs_watcher import FSWatcher


def watcher(paths, optional):
    return FSWatcher(
        {
            "security": {
                "fs_watcher": {"watch_paths": list(map(str, paths)), "optional_watch_paths": list(map(str, optional))}
            }
        },
        queue.Queue(),
    )


def test_waiting_then_registered_then_deleted(tmp_path):
    path = tmp_path / "future"
    w = watcher([path], [path])
    w.start()
    try:
        assert w.status() == "waiting"
        assert w.path_sample("waiting")["waiting"] == 1
        path.mkdir()
        assert w.status() == "active"
        assert w.status() == "active"
        assert len(w._observer.emitters) == 1
        path.rmdir()
        assert w.status() == "waiting"
        path.mkdir()
        assert w.status() == "active"
        assert str(path) not in str(w.path_sample("active"))
    finally:
        w.stop()
    assert w.status() == "unavailable"


def test_required_missing_and_permission_priority(tmp_path):
    required = tmp_path / "required"
    optional = tmp_path / "optional"
    w = watcher([required, optional, tmp_path], [optional])
    w.start()
    try:
        assert w.status() == "partial"
        with patch("sentinel_mac.collectors.fs_watcher.os.access", return_value=False):
            assert w.status() == "permission_denied"
        required.mkdir()
        assert w.status() == "active"
        assert w.path_sample("active")["paths"] == ["active", "waiting", "active"]
        optional.symlink_to(required)
        assert w.status() == "partial"
        assert w.path_sample("partial")["paths"][1] == "unsupported"
    finally:
        w.stop()
