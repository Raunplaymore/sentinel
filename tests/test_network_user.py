"""Current-user network monitoring must preserve event filtering and report gaps."""
import os
import queue
from types import SimpleNamespace
from unittest.mock import Mock

import psutil
import pytest

from sentinel_mac.collectors.net_tracker import NetTracker


def process(pid, name="claude", port=49152):
    p = Mock(pid=pid)
    p.info = {"uids": SimpleNamespace(real=os.getuid()), "name": name}
    p.cmdline.return_value = ["node", "openai"]
    p.net_connections.return_value = [
        SimpleNamespace(status="LISTEN", raddr=()),
        SimpleNamespace(status="ESTABLISHED", raddr=SimpleNamespace(ip="127.0.0.1", port=port)),
    ]
    return p


@pytest.fixture
def tracker(monkeypatch):
    monkeypatch.setattr(psutil, "net_connections", Mock(side_effect=psutil.AccessDenied()))
    return NetTracker({}, queue.Queue())


def test_user_scope_filters_and_deduplicates(tracker, monkeypatch):
    other, browser, node, allowed = process(1), process(2, "browser"), process(3, "node"), process(4, port=443)
    other.info["uids"].real += 1
    monkeypatch.setattr(psutil, "process_iter", lambda **kw: iter([other, browser, node, allowed]))
    tracker.poll()
    tracker.poll()
    assert tracker.health == "active" and tracker.scope == "current_user"
    other.net_connections.assert_not_called()
    browser.net_connections.assert_not_called()
    event = tracker._event_queue.get_nowait()
    assert (event.actor_pid, event.actor_name, event.target) == (3, "node", "localhost:49152")
    assert tracker._event_queue.empty()


def test_partial_denial_and_recovery(tracker, monkeypatch):
    blocked, gone, ok = process(1), process(2), process(3)
    blocked.net_connections.side_effect = psutil.AccessDenied(1)
    gone.net_connections.side_effect = psutil.NoSuchProcess(2)
    procs = [blocked, gone]
    monkeypatch.setattr(psutil, "process_iter", lambda **kw: iter(procs))
    tracker.poll()
    assert tracker.health == "permission_denied"
    procs.append(ok)
    tracker.poll()
    assert tracker.health == "partial" and tracker._event_queue.qsize() == 1
    procs.remove(blocked)
    tracker.poll()
    assert tracker.health == "active"


def test_legacy_api_and_idle(tracker, monkeypatch):
    p = process(12)
    p.connections.return_value = p.net_connections.return_value
    del p.net_connections
    monkeypatch.setattr(psutil, "process_iter", lambda **kw: iter([p]))
    tracker.poll()
    assert tracker._event_queue.qsize() == 1
    p.info["name"] = "browser"
    tracker.poll()
    assert tracker.health == "active"


@pytest.mark.parametrize("failure,expected", [(psutil.AccessDenied(), "permission_denied"), (OSError(), "error")])
def test_enumeration_error(tracker, monkeypatch, failure, expected):
    monkeypatch.setattr(psutil, "process_iter", Mock(side_effect=failure))
    tracker.poll()
    assert tracker.health == expected


def test_generic_command_unreadable_and_no_owned_process(tracker, monkeypatch):
    p = process(13, "node")
    p.cmdline.side_effect = psutil.AccessDenied(13)
    monkeypatch.setattr(psutil, "process_iter", lambda **kw: iter([p]))
    tracker.poll()
    assert tracker.health == "permission_denied"
    p.info["uids"] = None
    tracker.poll()
    assert tracker.health == "permission_denied"
    p.net_connections.assert_not_called()


def test_non_permission_failure_does_not_fallback(tracker, monkeypatch):
    monkeypatch.setattr(psutil, "net_connections", Mock(side_effect=OSError()))
    scan = Mock()
    monkeypatch.setattr(psutil, "process_iter", scan)
    tracker.poll()
    scan.assert_not_called()
    assert tracker.health == "error"


def test_scope_visible_for_live_daemon_only(monkeypatch):
    from sentinel_mac.commands import doctor

    sample = dict(collectors={"net_tracker": "active"}, checks={"net_tracker": {"scope": "current_user"}})
    monkeypatch.setattr(doctor, "runtime_state", lambda *args: "current")
    assert doctor._coverage(sample)["network_scope"] == "current_user"
    monkeypatch.setattr(doctor, "runtime_state", lambda *args: "stopped")
    assert doctor._coverage(sample)["network_scope"] == "unknown"
