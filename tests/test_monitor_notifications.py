import plistlib
from pathlib import Path
from subprocess import TimeoutExpired
from unittest.mock import patch
from uuid import uuid4

import pytest

from sentinel_mac.models import Alert
from sentinel_mac.notifier import MacOSNotifier, _external


def test_monitor_ignores_preview_and_malformed_bundle(tmp_path, monkeypatch):
    import sentinel_mac.notifier as notifier

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(notifier, "__file__", str(tmp_path / "sentinel_mac/notifier.py"))
    (tmp_path / "monitor").mkdir()
    (tmp_path / "monitor/build.sh").touch()

    def bundle(folder, suffix):
        root = tmp_path / folder / "Sentinel Monitor.app/Contents"
        binary = root / "MacOS/SentinelMonitor"
        binary.parent.mkdir(parents=True)
        binary.touch()
        (root / "Info.plist").write_bytes(
            plistlib.dumps(dict(CFBundleIdentifier="org.raunplaymore.sentinel.monitor" + suffix))
        )
        return binary

    bundle("dist", ".preview")
    installed = bundle("Applications", "")
    assert MacOSNotifier._monitor_binary() == installed
    info = installed.parents[1] / "Info.plist"
    for content in (plistlib.dumps(dict(CFBundleIdentifier="org.raunplaymore.sentinel.monitor.preview")),
                    b"<?xml version='1.0'?><plist>"):
        info.write_bytes(content)
        assert MacOSNotifier._monitor_binary() in (None, Path("/Applications/Sentinel Monitor.app/Contents/MacOS/SentinelMonitor"))


def test_saved_event_only_sends_id():
    event = str(uuid4())
    alert = Alert("critical", "test", "private", "private", event_id=event)
    channel = MacOSNotifier()
    with patch.object(channel, "_monitor_binary", return_value=Path("/app")), \
            patch("sentinel_mac.notifier.subprocess.run") as run:
        assert channel.send(alert)
        run.assert_called_once_with(
            ["/app", "--post-event", event], capture_output=True, timeout=5, check=True
        )
    assert _external(alert).event_id is None


@pytest.mark.parametrize("event", [None, "../x", str(uuid4()).upper(), str(uuid4())])
def test_legacy_delivery(event):
    channel = MacOSNotifier()
    channel._use_terminal_notifier = False
    with patch.object(channel, "_monitor_binary", return_value=Path("/app")), \
            patch("sentinel_mac.notifier.subprocess.run", side_effect=TimeoutExpired("app", 5)) as run, \
            patch.object(channel, "_send_osascript", return_value=True) as fallback:
        alert = Alert("critical", "test", "a", "b", event_id=event)
        assert channel.send(alert)
        fallback.assert_called_once()
        assert fallback.call_args.args[0].event_id is None
        assert run.call_count == int(bool(event and len(event) == 36 and event == event.lower()))


def test_missing_app():
    channel = MacOSNotifier()
    channel._use_terminal_notifier = True
    with patch.object(channel, "_monitor_binary", return_value=None), \
            patch.object(channel, "_send_terminal_notifier", return_value=True) as send:
        alert = Alert("critical", "test", "a", "b", event_id=str(uuid4()))
        assert channel.send(alert)
        send.assert_called_once()
        assert send.call_args.args[0].event_id is None


@pytest.mark.parametrize("native", [True, False])
@pytest.mark.parametrize("saved", [True, False])
def test_private_fallback(native, saved, caplog):
    import subprocess

    event = str(uuid4()) if saved else None
    original = Alert("critical", "custom_private", "SECRET_RULE", "/private/SECRET_PATH command", event_id=event)
    channel = MacOSNotifier()
    channel._use_terminal_notifier = native
    calls = []

    def submit(args, **kwargs):
        calls.append(args)
        if args[0] == "/monitor":
            raise subprocess.CalledProcessError(3, args)

    with patch.object(channel, "_monitor_binary", return_value=Path("/monitor")), \
            patch("sentinel_mac.notifier.subprocess.run", side_effect=submit), caplog.at_level("INFO"):
        assert channel.send(original)
    assert len(calls) == 1 + int(saved)
    assert calls[-1][0] == ("terminal-notifier" if native else "osascript")
    assert "Sentinel · 긴급 경고" in calls[-1]
    assert "SECRET" not in str(calls) + caplog.text
    assert not event or event not in str(calls[-1])
    assert original.title == "SECRET_RULE"
