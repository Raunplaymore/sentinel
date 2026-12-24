"""Sentinel — File System Watcher.

Monitors file access/modify/delete events using macOS FSEvents (via watchdog).
Maps file events to AI processes using lsof (best-effort).
"""

import contextlib
import fnmatch
import hashlib
import logging
import os
import queue
import stat
import subprocess
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import date as _date_cls
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer
from watchdog.observers.api import BaseObserver, ObservedWatch

from sentinel_mac.agent_files import agent_file_kind
from sentinel_mac.collectors.project_context import ProjectContext
from sentinel_mac.collectors.system import MacOSCollector
from sentinel_mac.file_review import file_kind
from sentinel_mac.models import SecurityEvent

if TYPE_CHECKING:  # pragma: no cover
    from sentinel_mac.event_logger import EventLogger

logger = logging.getLogger(__name__)

# Map watchdog event types to our event_type names
_EVENT_TYPE_MAP = {
    "created": "file_create",
    "modified": "file_modify",
    "deleted": "file_delete",
    "moved": "file_move",
}

# File extensions that are considered executable/binary
_EXECUTABLE_EXTENSIONS = {
    ".sh", ".bash", ".zsh", ".command",
    ".py", ".rb", ".pl",  # scripts (only flagged if chmod +x)
    ".dylib", ".so", ".bundle",
    "", # no extension — common for compiled binaries
}


@dataclass
class PendingDownload:
    """In-memory record of an ``agent_download`` event awaiting its
    matching file system event (ADR 0002 §D3).

    Attributes:
        event_id: UUID of the original ``agent_download`` SecurityEvent.
            Used to locate the JSONL line for in-place rewrite.
        expected_path: Normalized absolute path that the download will
            land at. We compare incoming fs paths via ``os.path.realpath``
            equality; if the recorded path is a relative basename
            (``wget`` no-flag case) the join cannot fire — we keep the
            entry around for cleanup but never match it.
        deadline_epoch: Unix epoch second after which the entry is
            considered expired and is dropped.
        date: Date of the JSONL file holding the original event.
    """
    event_id: str
    expected_path: str
    deadline_epoch: int
    date: _date_cls


@dataclass
class _Arrival:
    info: os.stat_result
    deadline: float
    reported: bool

    def matches(self, path: str, *, deletion: bool) -> bool:
        try:
            now = os.lstat(path)
        except OSError:
            return False
        # A displaced inode can generate a delete notification after the
        # destination was modified again. New writes must still be reported.
        return os.path.samestat(self.info, now) and (deletion or (
            self.info.st_mtime_ns == now.st_mtime_ns and self.info.st_ctime_ns == now.st_ctime_ns
            and self.info.st_size == now.st_size
        ))


class _SentinelEventHandler(FileSystemEventHandler):
    """Watchdog event handler that filters and forwards events."""

    def __init__(self, watcher: "FSWatcher"):
        super().__init__()
        self._watcher = watcher
        self._incoming: OrderedDict[str, _Arrival] = OrderedDict()

    def _arrival(self, dest: str) -> bool:
        watcher = self._watcher
        if not watcher._is_sensitive_path(dest) or watcher._should_ignore(dest):
            return False
        self._incoming.pop(dest, None)
        try:
            info = os.lstat(dest)
            state = "present"
        except FileNotFoundError:
            info, state = None, "absent"
        except OSError:
            info, state = None, "unknown"

        # Agent rules, credentials and security settings can appear by a
        # single rename with no later create/delete notification. Do not
        # promote every cache or statistics save in a sensitive directory.
        report = dest in watcher._sensitive_patterns or file_kind(dest, {}) in {
            "agent_rules", "tool_config", "credential", "security_config",
        }
        if report:
            report = watcher._handle_fs_event(dest, "file_move", arrival=state)
        if info is not None and stat.S_ISREG(info.st_mode):
            self._incoming[dest] = _Arrival(info, time.monotonic() + 1, report)
            if len(self._incoming) > 128:
                self._incoming.popitem(last=False)
        return report

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        event_type = _EVENT_TYPE_MAP.get(event.event_type)
        if event_type is None:
            return
        # FSEvents may report a move into an existing path and then a
        # deletion for the displaced inode. Observe the destination *before*
        # filtering ignored temp names. Never record the ignored source.
        path = os.fsdecode(event.src_path)
        prior = self._incoming.pop(path, None)
        reported = False
        if event_type == "file_move" and event.dest_path:
            dest = os.fsdecode(event.dest_path)
            reported = dest != path and self._arrival(dest)
            # Only independently sensitive sources need their own record.
            if reported and not self._watcher._is_sensitive_path(path):
                return
        incoming = None
        if prior and time.monotonic() <= prior.deadline:
            if event_type == "file_delete":
                if prior.reported and prior.matches(path, deletion=True):
                    return
                incoming = prior.info.st_dev, prior.info.st_ino
            elif event_type == "file_modify":
                # watchdog may emit a destination modification between the
                # rename and the displaced inode's deletion. Keep the original
                # deadline and identity. The delete handler rechecks both IDs.
                self._incoming[path] = prior
                if prior.reported and prior.matches(path, deletion=False):
                    return
        self._watcher._handle_fs_event(path, event_type, incoming=incoming, track_bulk=not reported)


class FSWatcher:
    """Watches file system events and correlates them with AI processes.

    Runs a watchdog Observer in a background thread. Detected events are
    filtered, enriched with process info (best-effort via lsof), and
    pushed to an event queue as SecurityEvent instances.
    """

    # Reuse AI process detection from system collector
    AI_PROCESS_NAMES = MacOSCollector.AI_PROCESS_NAMES
    AI_CMDLINE_KEYWORDS = MacOSCollector.AI_CMDLINE_KEYWORDS
    GENERIC_PROCESS_NAMES = MacOSCollector.GENERIC_PROCESS_NAMES

    def __init__(
        self,
        config: dict,
        event_queue: queue.Queue,
        project_ctx: Optional[ProjectContext] = None,
    ):
        sec_config = config.get("security", {}).get("fs_watcher", {})

        self._event_queue = event_queue
        # `Observer` from watchdog is a platform-specific factory binding,
        # not a class — for typing purposes the public base is `BaseObserver`.
        self._observer: Optional[BaseObserver] = None
        self._scheduled: dict[str, tuple[ObservedWatch, int, int]] = {}
        self._path_states: list[str] = []
        self._path_lock = threading.RLock()
        optional = sec_config.get("optional_watch_paths", ["~/.env", "~/.bash_profile", "~/.gitconfig", "~/.aws"])
        if not isinstance(optional, list) or not all(isinstance(path, str) for path in optional):
            raise ValueError("optional_watch_paths must be a list of paths")
        self._optional = {os.path.expanduser(path) for path in optional}
        self._running = False

        # ADR 0007 D5 — project context for project_meta enrichment on
        # file events (session is not derivable from fs_watcher; that's
        # the agent_log_parser's job). Optional — when None, project_meta
        # is omitted from emitted detail dicts and existing tests keep
        # working unchanged.
        self._project_ctx: Optional[ProjectContext] = project_ctx

        # ADR 0002 — download join state. Populated by register_download()
        # when an agent_download event was just emitted. Cleared on match
        # or when the deadline passes. The event_logger reference is
        # attached lazily via attach_event_logger() so the existing
        # FSWatcher constructor signature is unchanged (back-compat).
        download_cfg = (
            config.get("security", {}).get("download_tracking", {}) or {}
        )
        self.download_tracking_enabled: bool = bool(
            download_cfg.get("enabled", False)
        )
        # Default 5 min; cap at 30 min per ADR 0002 §D3.
        join_window = int(download_cfg.get("join_window_seconds", 300) or 300)
        if join_window < 60:
            join_window = 60
        if join_window > 1800:
            join_window = 1800
        self.join_window_seconds: int = join_window
        self._pending_downloads: dict[str, PendingDownload] = {}
        self._pending_lock = threading.Lock()
        self._event_logger: Optional[EventLogger] = None

        # v0.9 Track 1 (2026-05-03) — background sweeper for the
        # pending-downloads dict. The previous design only GC'd inside
        # _consume_pending_download (i.e. on every fs event). When fs
        # events are sparse but registers are bursty (e.g. many curl
        # downloads to paths the watcher never sees because they land
        # outside watch_paths or under an ignore pattern), expired
        # entries piled up unboundedly. The sweeper runs every 30s and
        # drops any entry whose deadline has passed. Lifecycle is
        # owned by start()/stop() so unit tests that build an FSWatcher
        # without calling start() (most tests do) pay zero overhead.
        self._sweeper_thread: Optional[threading.Thread] = None
        self._sweeper_stop = threading.Event()
        self._sweeper_interval_seconds: float = float(
            download_cfg.get("sweeper_interval_seconds", 30)
        )

        # Paths to watch (expand ~)
        self._watch_paths = [
            os.path.expanduser(p)
            for p in sec_config.get("watch_paths", [os.path.expanduser("~")])
        ]

        # Sensitive paths — access triggers critical alert
        self._sensitive_patterns = [
            os.path.expanduser(p)
            for p in sec_config.get("sensitive_paths", [
                "~/.ssh",
                "~/.env",
                "~/.config",
                "~/.zshrc",
                "~/.bash_profile",
                "~/.gitconfig",
            ])
        ]

        # Ignore patterns (fnmatch style)
        self._ignore_patterns = sec_config.get("ignore_patterns", [
            "*.pyc",
            "__pycache__",
            "node_modules",
            ".git/objects",
            ".git/index",
            "*.swp",
            "*.tmp",
            ".DS_Store",
        ])

        # Bulk change detection
        self._bulk_threshold = sec_config.get("bulk_threshold", 50)
        self._bulk_window = sec_config.get("bulk_window_seconds", 30)
        self._recent_events: list[tuple[float, str]] = []  # (timestamp, path)
        self._bulk_lock = threading.Lock()
        self._last_bulk_alert_time = 0.0

        # lsof cache — per-path TTL with LRU eviction.
        # v0.11 perf fix (docs/perf/v0.11-lsof-2026-05-05.md): the prior
        # version stored only positive results under a single global
        # timestamp. fs_events mostly land on files with no holder, so the
        # cache was never populated and every call paid the macOS lsof cost
        # (~290ms/call measured). New cache stores both positive and
        # negative results per path with per-entry TTL.
        # TTL is 30s — generous because lsof on macOS is so slow that a
        # 10-path rotation cannot complete a round inside a 2s window
        # (10 * 290ms ≈ 3s). 30s is well within "actor attribution can be
        # mildly stale" tolerance for fs_watcher (best-effort by design).
        self._lsof_cache: OrderedDict[str, tuple[int, str, float]] = OrderedDict()
        self._lsof_cache_ttl = 30.0  # seconds
        self._lsof_cache_max = 512  # LRU cap

    def attach_event_logger(self, event_logger: "EventLogger") -> None:
        """Wire the EventLogger so download joins can rewrite the JSONL.

        Optional. Without an attached logger, ``register_download`` still
        records the pending entry but no in-place rewrite happens on
        match (the matched fs_event is silently suppressed only when
        suppression is safe — i.e. non-sensitive paths).
        """
        self._event_logger = event_logger

    def register_download(
        self,
        event_id: str,
        output_path: str,
        deadline_epoch: int,
        date: _date_cls,
    ) -> None:
        """Mark an agent_download event as awaiting its file system event.

        Called by the main loop when an ``agent_download`` SecurityEvent
        is drained from the security queue (see core._process_security_events).
        ``output_path`` is normalized via ``os.path.realpath`` for matching;
        callers should pass an absolute path. Relative basenames (the
        ``wget`` no-flag case) are stored as-is and will never match —
        they age out via ``deadline_epoch``.

        ADR 0002 §D3 — single-daemon assumption; lock is in-process only.
        """
        if not event_id or not output_path:
            return
        normalized = os.path.realpath(os.path.expanduser(output_path))
        entry = PendingDownload(
            event_id=event_id,
            expected_path=normalized,
            deadline_epoch=deadline_epoch,
            date=date,
        )
        with self._pending_lock:
            # Index by normalized path so an incoming fs event can do an
            # O(1) lookup. Multiple downloads racing for the same path is
            # rare; the most recent wins (older entry is dropped).
            self._pending_downloads[normalized] = entry

    def _consume_pending_download(
        self, path: str, *, now_epoch: int
    ) -> Optional[PendingDownload]:
        """Pop and return a pending download matching ``path``, or None.

        Cheap GC pass on every call: expired entries are dropped before
        the lookup so the dict cannot grow unboundedly even if no fs
        events ever arrive for the registered paths.
        """
        normalized = os.path.realpath(path)
        with self._pending_lock:
            # Drop expired entries first.
            if self._pending_downloads:
                expired = [
                    p for p, e in self._pending_downloads.items()
                    if e.deadline_epoch < now_epoch
                ]
                for p in expired:
                    self._pending_downloads.pop(p, None)
            entry = self._pending_downloads.pop(normalized, None)
        if entry is None:
            return None
        if entry.deadline_epoch < now_epoch:
            return None
        return entry

    def _remove(self, path: str) -> None:
        if path in self._scheduled and self._observer:
            self._observer.unschedule(self._scheduled[path][0])
            del self._scheduled[path]

    def _reconcile(self, path: str) -> str:
        try:
            info = os.stat(path)
        except FileNotFoundError:
            self._remove(path)
            if os.path.islink(path):
                return "broken"
            return "waiting" if path in self._optional else "missing"
        except PermissionError:
            self._remove(path)
            return "denied"
        mode = os.R_OK | (os.X_OK if stat.S_ISDIR(info.st_mode) else 0)
        if not os.access(path, mode):
            self._remove(path)
            return "denied"
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)) or (
            os.path.islink(path) and self._initial_links.get(path) != os.path.realpath(path)
        ):
            self._remove(path)
            return "unsupported"
        old = self._scheduled.get(path)
        if old and self._observer:
            alive = any(e.watch == old[0] and e.is_alive() for e in self._observer.emitters)
            if alive and old[1:] == (info.st_dev, info.st_ino):
                return "active"
            self._remove(path)
        if self._observer is None:
            self._observer = Observer()
            self._observer.daemon = True
            self._observer.start()
        watch = self._observer.schedule(_SentinelEventHandler(self), path, recursive=True)
        self._scheduled[path] = (watch, info.st_dev, info.st_ino)
        logger.info("FSWatcher: monitoring %s", path)
        return "active"

    def status(self) -> str:
        """Reconcile at startup and on every heartbeat, even with no emitters."""
        with self._path_lock:
            if not self._running or (self._observer and not self._observer.is_alive()):
                self._path_states = ["unavailable"] * len(self._watch_paths)
                return "unavailable"
            states = {}
            for path in dict.fromkeys(self._watch_paths):
                try:
                    states[path] = self._reconcile(path)
                except Exception:
                    logger.exception("FSWatcher: cannot register path")
                    states[path] = "error"
            self._path_states = [states[p] for p in self._watch_paths]
            values = set(self._path_states)
            if not values:
                return "unavailable"
            if "denied" in values:
                return "permission_denied"
            if values - {"active", "waiting"}:
                return "partial" if "active" in values or "missing" in values else "unavailable"
            return "active" if "active" in values else "waiting"

    def path_sample(self, state: str) -> dict:
        """Match ordered states to the local config without publishing path names."""
        with self._path_lock:
            digest = hashlib.sha256("\0".join(self._watch_paths).encode()).hexdigest()
            sample: dict = dict(state=state, path_key=digest, paths=self._path_states[:512],
                                waiting=self._path_states.count("waiting"))
            if state != "waiting":
                sample["success_epoch" if state == "active" else "failure_epoch"] = time.time()
            return sample

    def start(self) -> None:
        with self._path_lock:
            if self._running:
                return
            self._initial_links = {p: os.path.realpath(p) for p in self._watch_paths if os.path.islink(p)}
            self._running = True
            self.status()
            self._start_pending_sweeper()
            logger.info("FSWatcher: started (%d paths)", len(self._scheduled))

    def stop(self) -> None:
        with self._path_lock:
            self._running = False
            if self._observer:
                self._observer.stop()
                self._observer.join(timeout=5)
                self._observer = None
            self._scheduled.clear()
            self._stop_pending_sweeper()
            logger.info("FSWatcher: stopped")

    def _start_pending_sweeper(self) -> None:
        """Spawn the periodic GC thread for ``_pending_downloads``.

        Idempotent — safe to call multiple times; later calls are no-ops
        as long as the previous thread is still alive. The thread is
        marked daemon so an unexpected exit (e.g. test process crash)
        does not hang.
        """
        if self._sweeper_thread is not None and self._sweeper_thread.is_alive():
            return
        self._sweeper_stop.clear()
        thread = threading.Thread(
            target=self._pending_sweeper_loop,
            name="FSWatcher-pending-sweeper",
            daemon=True,
        )
        self._sweeper_thread = thread
        thread.start()

    def _stop_pending_sweeper(self) -> None:
        """Signal the sweeper thread to exit and join it.

        Bounded join (interval + 1s) so a stuck sweeper cannot hold up
        FSWatcher.stop() — the daemon flag is the final escape hatch.
        """
        thread = self._sweeper_thread
        if thread is None:
            return
        self._sweeper_stop.set()
        thread.join(timeout=self._sweeper_interval_seconds + 1.0)
        self._sweeper_thread = None

    def _pending_sweeper_loop(self) -> None:
        """Drop expired entries from ``_pending_downloads`` every tick.

        Uses ``Event.wait`` instead of ``time.sleep`` so ``stop()`` can
        cut the wait short. A swept-clean dict is the steady state when
        registers stop arriving — important for the long-running daemon
        case where the watcher is up for days.
        """
        interval = self._sweeper_interval_seconds
        while not self._sweeper_stop.wait(interval):
            try:
                self._sweep_pending_downloads()
            except Exception as exc:  # pragma: no cover — defensive
                logger.debug(
                    "FSWatcher: pending sweeper tick failed: %s", exc,
                )

    def _sweep_pending_downloads(self) -> int:
        """Drop expired entries; return the number swept (for tests).

        Cheap O(N) over a dict that's bounded in practice by the join
        window cap (1800s) × register rate. Holds the pending lock for
        the duration of one tick so `register_download` and
        `_consume_pending_download` see a consistent view.
        """
        now_epoch = int(time.time())
        with self._pending_lock:
            if not self._pending_downloads:
                return 0
            expired = [
                p for p, e in self._pending_downloads.items()
                if e.deadline_epoch < now_epoch
            ]
            for p in expired:
                self._pending_downloads.pop(p, None)
            return len(expired)

    def _handle_fs_event(
        self, path: str, event_type: str, *, incoming: Optional[tuple[int, int]] = None,
        arrival: Optional[str] = None, track_bulk: bool = True,
    ) -> bool:
        """Return whether the event was queued, so only reported moves can suppress echoes."""
        # Ignore filtered patterns
        if self._should_ignore(path):
            return False

        # Determine risk level early — skip lsof for non-interesting events
        is_sensitive = self._is_sensitive_path(path)
        is_executable = self._is_executable(path, event_type)

        # A holder of a recreated file or a sibling is not evidence of
        # who unlinked the original. Never reuse an old positive after a save.
        observed = datetime.now()
        actor_pid, actor_name = 0, "unknown"
        if is_sensitive or is_executable:
            if event_type != "file_modify" or self._lsof_cache.get(path, (0,))[0]:
                self._lsof_cache.pop(path, None)
            if event_type in ("file_create", "file_modify"):
                actor_pid, actor_name = self._identify_actor(path)

        # Count a move only once, even when both sides are protected.
        if track_bulk:
            self._track_bulk(path, event_type)

        # ADR 0002 §D3 — download join: if this fs event matches a
        # previously registered agent_download, populate joined_fs_event
        # on the original JSONL line and suppress this standalone
        # file_create / file_modify event (unless the path is sensitive,
        # in which case the event is preserved for audit).
        joined = False
        if (
            self.download_tracking_enabled
            and event_type in ("file_create", "file_modify")
        ):
            joined = self._try_join_download(
                path, actor_pid=actor_pid, actor_name=actor_name,
            )

        # Only emit events that are interesting:
        # 1. Any access to sensitive paths
        # 2. Executable file creation
        # 3. Events attributed to AI processes
        is_ai = self._is_ai_process(actor_name, actor_pid)

        if not (is_sensitive or is_executable or is_ai):
            return False

        # Suppress non-sensitive joined events to reduce noise — the
        # agent_download line now tells the same story (ADR 0002 §D3).
        if joined and not is_sensitive:
            return False

        # ADR 0007 §D3 — `SecurityEvent.detail` is `dict[str, Any]`; mixing
        # bool flags with a project_meta dict requires the explicit annotation
        # so mypy doesn't lock it down to `dict[str, bool]` from the first
        # assignment.
        detail: dict[str, object] = {"actor_evidence": "writable_fd" if actor_pid else "unknown"}
        if arrival is not None:
            detail.update(rename_into=True, path_after=arrival)
        if event_type == "file_delete":
            try:
                info = os.lstat(path)
                detail["path_after"] = "present"
                if incoming == (info.st_dev, info.st_ino):
                    detail["rename_into"] = True
            except FileNotFoundError:
                detail["path_after"] = "absent"
            except OSError:
                detail["path_after"] = "unknown"
        if is_sensitive:
            detail["sensitive"] = True
        if is_executable:
            detail["executable"] = True
        if is_ai:
            detail["ai_process"] = True
        if joined:
            detail["joined_to_download"] = True

        # ADR 0007 D3+D5 — derive project_meta from the file's parent
        # directory. session is intentionally not set (D5: fs_watcher
        # has no session attribution path).
        detail["project_meta"] = self._lookup_project_meta_for_path(path)

        event = SecurityEvent(
            timestamp=observed,
            source="fs_watcher",
            actor_pid=actor_pid,
            actor_name=actor_name,
            event_type=event_type,
            target=path,
            detail=detail,
        )

        try:
            self._event_queue.put_nowait(event)
            return True
        except queue.Full:
            logger.warning("FSWatcher: event queue full, dropping event")
            return False

    def _try_join_download(
        self, path: str, *, actor_pid: int, actor_name: str,
    ) -> bool:
        """Match an fs event to a pending download and rewrite the JSONL.

        Returns True when a join happened (caller decides whether to
        suppress the standalone fs_event), False otherwise.
        """
        now_epoch = int(time.time())
        entry = self._consume_pending_download(path, now_epoch=now_epoch)
        if entry is None:
            return False

        # Build the joined_fs_event payload (ADR 0002 §D2 sub-keys).
        try:
            size_bytes = os.path.getsize(path)
        except OSError:
            size_bytes = 0

        joined_fs_event = {
            "ts": datetime.now().isoformat(),
            "actor_pid": actor_pid,
            "actor_name": actor_name,
            "size_bytes": size_bytes,
        }

        # Only attempt the JSONL rewrite when an EventLogger is attached.
        # Without it (e.g., unit tests that exercise FSWatcher in
        # isolation) the join is still considered "happened" so the
        # caller can apply the suppression policy uniformly.
        if self._event_logger is not None:
            try:
                # v0.9 Track 1 (2026-05-03): use the single-shot detail
                # patch API. Previously this site called
                # _merge_joined_detail (which read the JSONL OUTSIDE the
                # logger lock to surface the existing detail dict) and
                # then update_event_by_id with a wholesale ``{"detail": …}``
                # replacement — leaving a window where a concurrent join
                # on the same event_id could last-write-wins. The new
                # update_event_detail_by_id reads + merges + rewrites
                # under the same lock as write_event, so additive keys
                # set by other consumers (e.g. future Pro tooling) are
                # preserved without a second read pass on our side.
                self._event_logger.update_event_detail_by_id(
                    entry.event_id,
                    {"joined_fs_event": joined_fs_event},
                    date=entry.date,
                )
            except Exception as exc:  # pragma: no cover — best-effort
                logger.debug(
                    "FSWatcher: download join rewrite failed for %s: %s",
                    entry.event_id, exc,
                )
        return True

    def _should_ignore(self, path: str) -> bool:
        """Check if path matches any ignore pattern."""
        basename = os.path.basename(path)
        for pattern in self._ignore_patterns:
            if fnmatch.fnmatch(basename, pattern):
                return True
            if pattern in path:
                return True
        return False

    def _is_sensitive_path(self, path: str) -> bool:
        """Check if path is under a sensitive directory or matches sensitive patterns."""
        if agent_file_kind(path):
            return True
        for sensitive in self._sensitive_patterns:
            # Direct match or child path
            if path.startswith(sensitive):
                return True
            # .env file matching (e.g. .env, .env.local, .env.production)
            basename = os.path.basename(path)
            sens_basename = os.path.basename(sensitive)
            if sens_basename.startswith(".env") and basename.startswith(".env"):
                return True
        return False

    def _is_executable(self, path: str, event_type: str) -> bool:
        """Check if a newly created/modified file is executable."""
        if event_type not in ("file_create", "file_modify"):
            return False
        ext = Path(path).suffix.lower()
        if ext in (".sh", ".bash", ".zsh", ".command"):
            return True
        # Check actual execute permission for files without extension
        try:
            if (
                os.path.exists(path)
                and os.access(path, os.X_OK)
                and (ext == "" or ext in _EXECUTABLE_EXTENSIONS)
            ):
                return True
        except OSError:
            pass
        return False

    def _identify_actor(self, path: str) -> tuple[int, str]:
        """Best-effort identification of which process has the file open.

        Uses lsof with a per-path TTL cache to avoid excessive subprocess
        calls. Both positive results (a process holds the file) and
        negative results (no holder found) are cached — fs_events mostly
        land on files with no holder, so caching the negative case is
        what actually moves the perf needle.

        Returns (pid, process_name) or (0, "unknown") if not identifiable.
        """
        now = time.time()

        cached = self._lsof_cache.get(path)
        if cached is not None:
            pid, name, cached_at = cached
            if now - cached_at < self._lsof_cache_ttl:
                self._lsof_cache.move_to_end(path)
                return pid, name
            # stale — fall through to refresh

        pid, name = 0, "unknown"
        try:
            result = subprocess.run(
                ["/usr/sbin/lsof", "-nP", "-F", "pcfa", "--", path],
                capture_output=True, text=True, timeout=2,
            )
            if result.returncode == 0 and result.stdout.strip():
                holders: set[tuple[int, str]] = set()
                current, command = 0, ""
                for line in result.stdout.splitlines():
                    if line.startswith("p"):
                        current, command = int(line[1:]), ""
                    elif line.startswith("c"):
                        command = line[1:]
                    elif line in ("aw", "au") and current > 0 and command:
                        holders.add((current, command))
                if len(holders) == 1:
                    pid, name = holders.pop()
        except (subprocess.TimeoutExpired, ValueError, OSError):
            pass

        # Cache both positive and negative results — same TTL.
        self._lsof_cache[path] = (pid, name, now)
        self._lsof_cache.move_to_end(path)
        if len(self._lsof_cache) > self._lsof_cache_max:
            self._lsof_cache.popitem(last=False)
        return pid, name

    def _is_ai_process(self, name: str, pid: int) -> bool:
        """Check if a process name/pid belongs to an AI agent."""
        if name == "unknown" or pid == 0:
            return False

        lower_name = name.lower()

        # Tier 1: known AI process names
        if lower_name in self.AI_PROCESS_NAMES:
            return True

        # Tier 2: generic name — check cmdline
        if lower_name in self.GENERIC_PROCESS_NAMES:
            cmdline = self._get_process_cmdline(pid)
            if any(kw in cmdline for kw in self.AI_CMDLINE_KEYWORDS):
                return True

        return False

    def _get_process_cmdline(self, pid: int) -> str:
        """Get command line of a process by PID."""
        try:
            result = subprocess.run(
                ["ps", "-p", str(pid), "-o", "command="],
                capture_output=True, text=True, timeout=2,
            )
            return result.stdout.strip().lower()
        except (subprocess.TimeoutExpired, OSError):
            return ""

    def _track_bulk(self, path: str, event_type: str) -> None:
        """Track recent events for bulk change detection."""
        now = time.time()
        with self._bulk_lock:
            self._recent_events.append((now, path))
            # Prune old events
            cutoff = now - self._bulk_window
            self._recent_events = [(t, p) for t, p in self._recent_events if t > cutoff]

            count = len(self._recent_events)
            if (count >= self._bulk_threshold
                    and now - self._last_bulk_alert_time > self._bulk_window):
                self._last_bulk_alert_time = now

                # Analyze affected paths for forensic context
                paths = [p for _, p in self._recent_events]
                top_dirs = self._analyze_bulk_paths(paths)
                source_project = self._guess_project_name(paths)
                suspect_pid, suspect_name = self._identify_bulk_actor(top_dirs)

                detail = {
                    "count": count,
                    "top_directories": top_dirs[:5],
                }
                # NOTE — `detail["project"]` (string) is the legacy
                # bulk_change-only field preserved verbatim for
                # backward compatibility (ADR 0007 §D3 naming note +
                # ADR 0004 §D3 additive). The new structured field is
                # `detail["project_meta"]` (dict | None) below.
                if source_project:
                    detail["project"] = source_project
                if suspect_name != "unknown":
                    detail["suspect_process"] = suspect_name
                    detail["suspect_pid"] = suspect_pid

                # ADR 0007 D3+D5 — structured project_meta derived from
                # the common path of affected files (or the first file's
                # dir as a fallback).
                source_cwd = self._bulk_source_cwd(paths)
                detail["project_meta"] = (
                    self._lookup_project_meta_for_cwd(source_cwd)
                )

                event = SecurityEvent(
                    timestamp=datetime.now(),
                    source="fs_watcher",
                    actor_pid=suspect_pid,
                    actor_name=suspect_name,
                    event_type="bulk_change",
                    target=f"{count} files in {self._bulk_window}s",
                    detail=detail,
                )
                with contextlib.suppress(queue.Full):
                    self._event_queue.put_nowait(event)

    # ── ADR 0007 D3+D5 — project_meta enrichment helpers ────────────

    def _lookup_project_meta_for_path(self, file_path: str) -> Optional[dict]:
        """Return the project_meta dict for ``file_path``'s parent dir.

        Returns None when no ProjectContext is wired or no project
        boundary is found within the walk depth cap.
        """
        if self._project_ctx is None:
            return None
        try:
            parent = str(Path(file_path).parent)
        except (TypeError, ValueError):
            return None
        return self._project_ctx.lookup(parent)

    def _lookup_project_meta_for_cwd(self, cwd: Optional[str]) -> Optional[dict]:
        """Return the project_meta dict for ``cwd``. Mirrors the lookup
        used by _lookup_project_meta_for_path but skips the ``Path(...)
        .parent`` derivation since ``cwd`` is already a directory.
        """
        if self._project_ctx is None:
            return None
        return self._project_ctx.lookup(cwd)

    @staticmethod
    def _bulk_source_cwd(paths: list[str]) -> Optional[str]:
        """Pick a representative source directory for a bulk_change event.

        Uses ``os.path.commonpath`` when paths share a non-trivial prefix,
        otherwise falls back to the first file's parent dir. Returns None
        when ``paths`` is empty.
        """
        if not paths:
            return None
        try:
            common = os.path.commonpath(paths)
            if common and common != "/":
                return common
        except (ValueError, OSError):
            pass
        try:
            return str(Path(paths[0]).parent)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _analyze_bulk_paths(paths: list[str]) -> list[str]:
        """Find the most common parent directories from a list of paths."""
        dir_counts: dict[str, int] = {}
        for p in paths:
            # Use 2-level parent for meaningful grouping
            parts = Path(p).parts
            # e.g. /Users/user/projects/myapp when deep enough; else parent dir.
            key = (
                str(Path(*parts[:5]))
                if len(parts) >= 4
                else str(Path(p).parent)
            )
            dir_counts[key] = dir_counts.get(key, 0) + 1

        # `dict.get` returns Optional[int]; mypy can't prove sortability. The
        # keys originate from this same dict, so __getitem__ is total here.
        return sorted(dir_counts, key=lambda k: dir_counts[k], reverse=True)

    @staticmethod
    def _guess_project_name(paths: list[str]) -> str:
        """Try to identify the project name from common path prefix."""
        if not paths:
            return ""
        try:
            common = os.path.commonpath(paths)
            # Walk up until we find a likely project root (has .git, package.json, etc.)
            current = Path(common)
            for _ in range(5):
                if any((current / marker).exists()
                       for marker in (".git", "package.json", "pyproject.toml", "Cargo.toml", "go.mod")):
                    return current.name
                if current.parent == current:
                    break
                current = current.parent
        except (ValueError, OSError):
            pass
        return ""

    def _identify_bulk_actor(self, top_dirs: list[str]) -> tuple[int, str]:
        """Try to find the process responsible for bulk changes via lsof on top directories."""
        for d in top_dirs[:2]:
            try:
                result = subprocess.run(
                    ["lsof", "+D", d, "-F", "pcn", "-t"],
                    capture_output=True, text=True, timeout=3,
                )
                if result.returncode == 0 and result.stdout.strip():
                    # Parse first PID from lsof -t output
                    for pid_str in result.stdout.strip().splitlines()[:5]:
                        try:
                            pid = int(pid_str.strip())
                            # Get process name
                            ps_result = subprocess.run(
                                ["ps", "-p", str(pid), "-o", "comm="],
                                capture_output=True, text=True, timeout=2,
                            )
                            name = ps_result.stdout.strip()
                            if name and name not in ("lsof", "sentinel", "python3", "Python"):
                                return pid, os.path.basename(name)
                        except (ValueError, OSError):
                            continue
            except (subprocess.TimeoutExpired, OSError):
                continue
        return 0, "unknown"
