"""Sentinel — Multi-channel Notification Delivery.

Design principles:
- Install and it works: macOS native notifications enabled by default.
- "Value means enabled": if ntfy_topic has a value, ntfy is active.
  If slack_webhook has a URL, Slack is active. No separate on/off switches.
- Watch everything, notify minimally: only critical alerts push notifications.
  Warning/info are logged but not sent to any notification channel.
"""

import logging
import plistlib
import re
import shutil
import subprocess
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Protocol
from uuid import UUID
from xml.parsers.expat import ExpatError

import requests

from sentinel_mac.models import Alert, SystemMetrics

# ─── Channel Protocol ───

class NotificationChannel(Protocol):
    """Interface for notification channels."""

    def send(self, alert: Alert) -> bool:
        """Send an alert. Returns True on success."""
        ...

    @property
    def name(self) -> str:
        ...


# ─── macOS Native Notifications ───

class MacOSNotifier:
    """Prefer Monitor for saved events, retaining legacy delivery as fallback."""

    def __init__(self) -> None:
        self._use_terminal_notifier = shutil.which("terminal-notifier") is not None

    @property
    def name(self) -> str:
        return "macos"

    def send(self, alert: Alert) -> bool:
        if alert.level == "critical" and alert.event_id and self._send_monitor(alert.event_id):
            return True
        if alert.level == "critical":
            # Storage failures also arrive without an ID. Never expose the original
            # title, rule, target or command via legacy argv, logs or lock screen.
            title = {
                "battery_critical": "Sentinel · 배터리 경고",
                "temp_critical": "Sentinel · 온도 경고",
                "test": "Sentinel · 알림 테스트",
            }.get(alert.category, "Sentinel · 긴급 경고")
            alert = Alert("critical", "local", title, "자세한 내용은 Sentinel에서 확인하세요.")
        if self._use_terminal_notifier:
            return self._send_terminal_notifier(alert)
        return self._send_osascript(alert)

    @staticmethod
    def _monitor_binary() -> Optional[Path]:
        # The preview has a separate notification identity and permission.
        # Do not launch it for daemon alerts, even in an editable checkout.
        roots = [Path.home() / "Applications", Path("/Applications")]
        for root in roots:
            contents = root / "Sentinel Monitor.app/Contents"
            binary = contents / "MacOS/SentinelMonitor"
            if not binary.is_file():
                continue
            try:
                info = plistlib.loads((contents / "Info.plist").read_bytes())
            except (OSError, ValueError, ExpatError, plistlib.InvalidFileException):
                continue
            if isinstance(info, dict) and info.get("CFBundleIdentifier") == "org.raunplaymore.sentinel.monitor":
                return binary
        return None

    def _send_monitor(self, event_id: str, *, test: bool = False) -> bool:
        try:
            if not isinstance(event_id, str) or str(UUID(event_id)) != event_id:
                return False
            binary = self._monitor_binary()
            if binary is None:
                return False
            subprocess.run(
                [str(binary), "--test-event" if test else "--post-event", event_id],
                capture_output=True, timeout=5, check=True,
            )
            return True
        except (ValueError, OSError, subprocess.SubprocessError):
            logging.warning("[macos] Monitor unavailable, using legacy delivery")
            return False

    def _send_terminal_notifier(self, alert: Alert) -> bool:
        cmd = [
            "terminal-notifier",
            "-title", alert.title,
            "-subtitle", "Sentinel",
            "-message", alert.message,
        ]
        if alert.level == "critical":
            cmd.extend(["-sound", "Funk"])
        try:
            subprocess.run(cmd, capture_output=True, timeout=5, check=True)
            logging.info(f"[macos] Alert sent (terminal-notifier): {alert.title}")
            return True
        except Exception as e:
            logging.error(f"[macos] terminal-notifier failed: {e}")
            return False

    def _send_osascript(self, alert: Alert) -> bool:
        script = (
            'on run argv\n'
            'display notification (item 2 of argv) with title (item 1 of argv) subtitle "Sentinel"'
        )
        if alert.level == "critical":
            script += ' sound name "Funk"'
        script += '\nend run'
        try:
            subprocess.run(
                ["osascript", "-e", script, "--", alert.title, alert.message],
                capture_output=True, timeout=5, check=True,
            )
            logging.info(f"[macos] Alert sent (osascript): {alert.title}")
            return True
        except Exception as e:
            logging.error(f"[macos] osascript failed: {e}")
            return False


# ─── ntfy.sh Notifications ───

def _external(alert: Alert) -> Alert:
    """Only allow built-in identifiers. Custom rule names can contain user data."""
    category = alert.category if alert.category in {
        "test", "status", "battery_critical", "temp_critical", "fs_sensitive_ai",
        "net_unknown_suspicious", "agent_high_risk_command", "mcp_injection",
        "typosquatting_suspect", "agent_download_sensitive",
    } else "event"
    level = alert.level if alert.level in ("critical", "info", "warning") else "event"
    title = "Sentinel " + category.replace("_", " ").title()
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return Alert(level, category, title, f"{level} · {timestamp} · See Sentinel logs on your Mac", priority=alert.priority)


class NtfyNotifier:
    """Sends push notifications via ntfy.sh with retry queue."""

    PRIORITY_MAP = {1: "min", 2: "low", 3: "default", 4: "high", 5: "urgent"}
    MAX_RETRIES = 3
    RETRY_QUEUE_SIZE = 50

    def __init__(self, topic: str, server: str = "https://ntfy.sh"):
        self.topic = topic
        self.server = server
        self._retry_queue: deque[tuple[Alert, int]] = deque(maxlen=self.RETRY_QUEUE_SIZE)

    @property
    def name(self) -> str:
        return "ntfy"

    def send(self, alert: Alert) -> bool:
        alert = _external(alert)
        self._flush_retries()

        if not self._do_send(alert):
            self._retry_queue.append((alert, 1))
            return False
        return True

    def _do_send(self, alert: Alert) -> bool:
        url = f"{self.server}/{self.topic}"
        headers = {
            "Title": alert.title.encode("ascii", errors="ignore").decode("ascii").strip(),
            "Priority": self.PRIORITY_MAP.get(alert.priority, "default"),
            "Tags": alert.category,
        }

        try:
            resp = requests.post(url, data=alert.message.encode("utf-8"),
                                 headers=headers, timeout=10)
            if resp.status_code == 200:
                logging.info(f"[ntfy] Alert sent: {alert.title}")
                return True
            else:
                logging.warning(f"[ntfy] Error: {resp.status_code}")
                return False
        except Exception as e:
            logging.error(f"[ntfy] Send failed: {type(e).__name__}")
            return False

    def _flush_retries(self) -> None:
        if not self._retry_queue:
            return

        remaining: deque[tuple[Alert, int]] = deque(maxlen=self.RETRY_QUEUE_SIZE)
        while self._retry_queue:
            alert, attempt = self._retry_queue.popleft()
            if self._do_send(alert):
                logging.info(f"[ntfy] Retry succeeded: {alert.title} (attempt {attempt})")
            elif attempt < self.MAX_RETRIES:
                remaining.append((alert, attempt + 1))
            else:
                logging.error(f"[ntfy] Retry exhausted, dropping: {alert.title}")
        self._retry_queue = remaining


# ─── Slack Webhook Notifications ───

class SlackNotifier:
    """Sends notifications to Slack via incoming webhook."""

    LEVEL_EMOJI = {"critical": ":red_circle:", "warning": ":large_yellow_circle:", "info": ":white_circle:"}

    def __init__(self, webhook_url: str):
        self.webhook_url = webhook_url

    @property
    def name(self) -> str:
        return "slack"

    def send(self, alert: Alert) -> bool:
        alert = _external(alert)
        emoji = self.LEVEL_EMOJI.get(alert.level, ":white_circle:")
        payload = {
            "text": f"{emoji} *{alert.title}*\n{alert.message}",
        }
        try:
            resp = requests.post(self.webhook_url, json=payload, timeout=10)
            if resp.status_code == 200:
                logging.info(f"[slack] Alert sent: {alert.title}")
                return True
            else:
                logging.warning(f"[slack] Error: {resp.status_code}")
                return False
        except Exception as e:
            logging.error(f"[slack] Send failed: {type(e).__name__}")
            return False


# ─── Telegram Bot Notifications ───

class TelegramNotifier:
    """Sends notifications via Telegram Bot API."""

    LEVEL_EMOJI = {"critical": "\U0001f534", "warning": "\U0001f7e0", "info": "\u26aa"}

    def __init__(self, bot_token: str, chat_id: str):
        self.bot_token = bot_token
        self.chat_id = chat_id

    @property
    def name(self) -> str:
        return "telegram"

    def send(self, alert: Alert) -> bool:
        alert = _external(alert)
        emoji = self.LEVEL_EMOJI.get(alert.level, "\u26aa")
        text = f"{emoji} *{alert.title}*\n{alert.message}"
        url = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
        payload = {
            "chat_id": self.chat_id,
            "text": text,

        }
        try:
            resp = requests.post(url, json=payload, timeout=10)
            if resp.status_code == 200:
                logging.info(f"[telegram] Alert sent: {alert.title}")
                return True
            else:
                logging.warning(f"[telegram] Error: {resp.status_code}")
                return False
        except Exception as e:
            logging.error(f"[telegram] Send failed: {type(e).__name__}")
            return False


# ─── Notification Manager ───

class NotificationManager:
    """Multi-channel notification manager.

    Core rule: only critical alerts are pushed to notification channels.
    Warning and info alerts are logged but NOT sent.
    """

    def __init__(self, config: dict):
        self._channels: list = []
        self._setup_channels(config)

    def _setup_channels(self, config: dict) -> None:
        """Auto-detect enabled channels from config values."""
        notif = config.get("notifications", {})

        # macOS native — enabled by default
        if notif.get("macos", True):
            self._channels.append(MacOSNotifier())

        # ntfy.sh — enabled if topic is set and non-default
        # notifications.ntfy_topic takes precedence; fall back to top-level only if not in notifications block
        ntfy_topic = notif.get("ntfy_topic") if "ntfy_topic" in notif else config.get("ntfy_topic", "")
        ntfy_server = notif.get("ntfy_server") or config.get("ntfy_server", "https://ntfy.sh")
        if isinstance(ntfy_topic, str) and ntfy_topic.strip() not in ("", "sentinel-CHANGE-ME", "sentinel-default") and (
            not re.fullmatch(r"sentinel-[0-9a-fA-F]{8}",ntfy_topic.strip()) or notif.get("confirm_legacy_topic") is True
        ):
            self._channels.append(NtfyNotifier(ntfy_topic, ntfy_server))

        # Slack — enabled if webhook URL is set
        slack_url = notif.get("slack_webhook", "")
        if slack_url:
            self._channels.append(SlackNotifier(slack_url))

        # Telegram — enabled if both bot_token and chat_id are set
        tg_token = notif.get("telegram_bot_token", "")
        tg_chat_id = notif.get("telegram_chat_id", "")
        if tg_token and tg_chat_id:
            self._channels.append(TelegramNotifier(tg_token, tg_chat_id))

    @property
    def channel_names(self) -> list[str]:
        return [ch.name for ch in self._channels]

    def send(self, alert: Alert) -> dict[str, str]:
        """Return per-channel submission results, without claiming visual delivery."""
        if alert.level != "critical":
            logging.info(f"[{alert.level}] {alert.title} — logged only")
            return {}
        results: dict[str, str] = {}
        for channel in self._channels:
            try:
                if channel.send(alert):
                    results[channel.name] = "accepted"
                elif isinstance(channel, NtfyNotifier) and channel._retry_queue:
                    results[channel.name] = "queued for retry (in memory only)"
                else:
                    results[channel.name] = "failed"
            except Exception as exc:
                results[channel.name] = "failed"
                logging.error("[%s] Channel error: %s", channel.name, type(exc).__name__)
        return results

    def send_status(self, m: SystemMetrics) -> None:
        """Send periodic status report. Status is always sent (operational heartbeat)."""
        cpu_temp = f" | {m.cpu_temp}°C" if m.cpu_temp else ""
        lines = [
            f"CPU: {m.cpu_percent}%{cpu_temp}",
            f"MEM: {m.memory_percent}% ({m.memory_used_gb}GB)",
            f"DISK: {m.disk_percent}% ({m.disk_free_gb}GB free)",
        ]
        if m.battery_percent is not None:
            plug = "\U0001f50c" if m.battery_plugged else "\U0001f50b"
            bat_remaining = f" ({m.battery_minutes_left} min)" if m.battery_minutes_left else ""
            lines.append(f"BAT: {plug} {m.battery_percent}%{bat_remaining}")
        if m.fan_speed_rpm:
            lines.append(f"FAN: {m.fan_speed_rpm} RPM")
        security = []
        if m.firewall_enabled is not None:
            security.append(f"FW {'ON' if m.firewall_enabled else 'OFF'}")
        if m.gatekeeper_enabled is not None:
            security.append(f"GK {'ON' if m.gatekeeper_enabled else 'OFF'}")
        if m.filevault_enabled is not None:
            security.append(f"FV {'ON' if m.filevault_enabled else 'OFF'}")
        if security:
            lines.append(f"SEC: {' | '.join(security)}")
        if m.ai_processes:
            lines.append(f"AI: {len(m.ai_processes)} process(es), CPU {m.ai_cpu_total:.0f}%")
            top = m.ai_processes[0]
            lines.append(f"  Top: {top['name']} ({top['cpu']}%)")

        message = "\n".join(lines)
        status_alert = Alert(
            level="info", category="status",
            title="\U0001f4ca Sentinel Status Report",
            message=message,
            priority=1
        )
        # Status reports bypass the critical-only filter
        for channel in self._channels:
            try:
                channel.send(status_alert)
            except Exception as e:
                logging.error(f"[{channel.name}] Status send error: {e}")
