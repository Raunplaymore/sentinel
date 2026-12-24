"""Read-only diagnostics for the local pipx LaunchAgent. Never open watched files."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import sys

import yaml


def read_local(path, limit=1024 * 1024, tail=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid():
            raise ValueError("Unexpected metadata")
        if meta.st_size > limit:
            if not tail:
                raise ValueError("Oversized file")
            stream.seek(-limit, os.SEEK_END)
            stream.readline(limit)
        return stream.read(limit)


def registrations(log, started, paths):
    # A partial log, changed config, or a failed reload cannot prove registration.
    registered, skipped = [], []
    result = None
    for line in log.splitlines():
        match = re.fullmatch(r"(.{23}) \[(?:WARNING|INFO)\] FSWatcher: (.*)", line)
        if not match:
            continue
        stamp, msg = match.groups()
        try:
            ts = datetime.datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S,%f").timestamp()
        except ValueError:
            continue
        if ts < started - 0.002:
            continue
        if msg == "stopped" or msg.startswith("no valid watch paths"):
            result = None
            registered, skipped = [], []
        elif msg.startswith("monitoring "):
            result = None
            registered.append(msg[len("monitoring "):])
        elif msg.startswith("watch path does not exist, skipping: "):
            result = None
            skipped.append(msg.split("skipping: ", 1)[1])
        elif msg.startswith("started ("):
            valid = (msg == f"started ({len(registered)} paths)"
                     and sorted(paths) == sorted(registered + skipped))
            result = set(registered) if valid else None
            registered, skipped = [], []
    return result


def probe(path):
    try:
        info = os.stat(path)
    except FileNotFoundError:
        return "broken" if os.path.islink(path) else "missing"
    except PermissionError:
        return "denied"
    except (OSError, ValueError):
        return "unknown"
    mode = os.R_OK | (os.X_OK if stat.S_ISDIR(info.st_mode) else 0)
    return "readable" if os.access(path, mode) else "denied"


def known_daemon(home, executable):
    binary = Path(executable)
    stable = home / ".local/bin/sentinel"
    if stable.is_file() and binary.is_file() and binary.samefile(stable):
        return True
    try:
        relative = binary.relative_to(home / ".local/share/sentinel-dev")
    except ValueError:
        return False
    return bool(re.fullmatch(r"0[.]14[.]0[.]dev[0-9]+/venv/bin/sentinel", str(relative))
                and binary.is_file() and binary.resolve() == binary)


def diagnose(home, pid, started, current):
    data = home / ".local/share/sentinel"
    config = home / ".config/sentinel/config.yaml"
    agent = home / "Library/LaunchAgents/com.sentinel.agent.plist"
    args = plistlib.loads(read_local(agent))["ProgramArguments"]
    if args[1:] != ["--config", str(config)] or not known_daemon(home,args[0]):
        raise ValueError("Unknown configuration")
    security = yaml.safe_load(read_local(config))["security"]
    fs = security.get("fs_watcher", {})
    raw = fs.get("watch_paths", ["~"])
    if not isinstance(raw, list) or len(raw) > 512 or not all(isinstance(s, str) for s in raw):
        raise ValueError("Invalid watch paths")
    paths = [os.path.expanduser(s) for s in raw]
    live = None
    scheduled = None
    if current and pid and started:
        try:
            state = json.loads(read_local(data / "health.json"))
            if state["pid"] == pid and state["process_started"] == started:
                sample = state.get("checks",{}).get("fs_watcher",{})
                if "path_key" in sample:
                    key = hashlib.sha256("\0".join(paths).encode()).hexdigest()
                    if sample["path_key"] == key and len(sample["paths"]) == len(paths):
                        live = sample["paths"]
                else:
                    log = read_local(data / "sentinel.log",tail=True).decode(errors="replace")
                    scheduled = registrations(log,started,paths)
        except (KeyError, OSError, ValueError):
            pass
    rows = []
    for i,path in enumerate(paths):
        label = "~" + path[len(str(home)):] if path.startswith(str(home)+"/") or path == str(home) else path
        local = os.path.isabs(path) and path.startswith(str(home)+"/") and ".." not in Path(path).parts
        status = live[i] if live is not None else None
        registered = status == "active" if status else (None if scheduled is None else path in scheduled)
        rows.append(dict(label=label, registered=registered, status=status,
                         state=probe(path) if local else "unknown"))
    return dict(rows=rows, enabled=bool(security.get("enabled",False) and fs.get("enabled",True)))


if __name__ == "__main__":
    print(json.dumps(diagnose(Path.home(),int(sys.argv[1]),float(sys.argv[2]),sys.argv[3]=="current")))
