"""Three independent checks. Never run a command read from an agent configuration."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import psutil

from sentinel_mac import __version__
from sentinel_mac.installer import paths

PREFIX = "echo SENTINEL_VERIFY_"


def registration(settings: Path) -> tuple[str, Path | None]:
    if not settings.is_file():
        return "absent", None
    state = "absent"
    try:
        obj = json.loads(settings.read_text())
        if obj.get("disableAllHooks"):
            return "disabled", None
        for rule in obj.get("hooks", {}).get("PreToolUse", []):
            for hook in rule.get("hooks", []):
                command = hook.get("command", "")
                if "hook-check" not in command:
                    continue
                state = "unverified"
                if rule.get("matcher") != "Bash" or hook.get("type") != "command" or hook.get("async"):
                    continue
                argv = shlex.split(command)
                if len(argv) != 2 or argv[1] != "hook-check" or Path(argv[0]).name != "sentinel":
                    continue
                binary = Path(argv[0])
                if binary.is_absolute() and binary.is_file() and os.access(binary, os.X_OK):
                    return "registered", binary
        return state, None
    except (ValueError, OSError, AttributeError, TypeError, RecursionError):
        return "invalid", None


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _identity(settings: Path, project: Path) -> str:
    _, binary = registration(settings)
    if not binary:
        raise ValueError("No verifiable Bash registration")
    info = binary.stat()
    return _hash(
        repr(
            (
                __version__,
                str(binary.resolve()),
                info.st_mtime_ns,
                info.st_ino,
                settings.read_bytes(),
                str(project.resolve()),
            )
        )
    )


def _store(name: str, data: dict) -> None:
    folder = paths.resolve_data_dir()
    if paths.unsafe_path(folder):
        raise OSError("Unsafe state path")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=folder, delete=False) as f:
        try:
            json.dump(data, f)
            f.flush()
            os.replace(f.name, folder / name)
        finally:
            Path(f.name).unlink(missing_ok=True)


def _read(name: str) -> dict:
    path = paths.resolve_data_dir() / name
    if paths.unsafe_path(path) or not path.is_file() or path.stat().st_size > 4096:
        return {}
    data = json.loads(path.read_text())
    return data if isinstance(data, dict) else {}


def begin(settings: Path) -> dict:
    identity = _identity(settings, Path.cwd())
    moment = time.time()
    challenge = dict(session_id=str(uuid.uuid4()), command=PREFIX + secrets.token_hex(16), expires=moment + 180)
    _store("hook-challenge.json", dict(challenge, identity=identity, created=moment))
    return challenge


def _claude_parent() -> bool:
    # Exclude manual CLI invocations. This is corroboration, not attestation.
    for parent in psutil.Process().parents()[:4]:
        if parent.name().lower() in ("claude", "claude-code", "claude.exe"):
            return True
        if parent.name().lower() not in ("sh", "zsh", "bash", "dash"):
            return False
    return False


def receive(settings: Path, payload: dict) -> None:
    """Only consume the exact echo from the requested new session and project."""
    try:
        challenge = _read("hook-challenge.json")
        now = time.time()
        if not challenge or not challenge["created"] <= now < challenge["expires"]:
            return
        if payload.get("hook_event_name") != "PreToolUse" or payload.get("session_id") != challenge["session_id"]:
            return
        if payload["tool_input"]["command"] != challenge["command"] or not _claude_parent():
            return
        cwd = Path(payload["cwd"])
        _, binary = registration(settings)
        if (
            not binary
            or binary.resolve() != Path(sys.argv[0]).resolve()
            or not cwd.is_absolute()
            or _identity(settings, cwd) != challenge["identity"]
        ):
            return
        # Claim a challenge exactly once, including across CLI processes.
        path = paths.resolve_data_dir() / "hook-challenge.json"
        claim = path.with_name("hook-claim-" + uuid.uuid4().hex)
        path.rename(claim)
        try:
            if json.loads(claim.read_text()) == challenge:
                _store(
                    "hook-receipt.json",
                    dict(
                        identity=challenge["identity"],
                        session=challenge["session_id"],
                        tool=_hash(str(payload.get("tool_use_id", ""))),
                        checked=now,
                    ),
                )
        finally:
            claim.unlink(missing_ok=True)
    except (KeyError, psutil.Error, OSError, ValueError, AttributeError, TypeError, RecursionError):
        return


def _result_seen(settings: Path, receipt: dict) -> bool:
    """Correlate only the bounded tail of the opt-in, random test session."""
    session = str(uuid.UUID(receipt["session"]))
    base = settings.parent / "projects"
    if paths.unsafe_path(base):
        return False
    for log in base.glob("*/" + session + ".jsonl"):
        if paths.unsafe_path(log) or not log.is_file():
            continue
        with log.open("rb") as stream:
            stream.seek(max(0, os.fstat(stream.fileno()).st_size - 65536))
            for row in stream:
                try:
                    event = json.loads(row)
                    if event.get("sessionId") != session:
                        continue
                    for item in event.get("message", {}).get("content", []):
                        if (
                            isinstance(item, dict)
                            and item.get("type") == "tool_result"
                            and item.get("tool_use_id")
                            and _hash(item["tool_use_id"]) == receipt["tool"]
                        ):
                            return True
                except (TypeError, AttributeError, ValueError, RecursionError):
                    continue
    return False


def probe() -> dict:
    """Pass stdin to the installed Python module, never to a shell."""
    checks = []
    for command, expected in (("echo SENTINEL_LOCAL", 0), ("echo 'chmod +x example'", 2)):
        try:
            result = subprocess.run(
                [sys.executable, "-E", "-s", "-m", "sentinel_mac", "hook-check"],
                cwd=Path(__file__).resolve().parent.parent,
                input=json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}),
                text=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            checks.append(result.returncode == expected)
        except (OSError, subprocess.TimeoutExpired):
            checks.append(False)
    data = dict(status="passed" if all(checks) else "failed", checked=time.time(), version=__version__)
    _store("hook-probe.json", data)
    return data


def evidence(settings: Path) -> dict:
    state, _ = registration(settings)
    result: dict = dict(registration=state, local_probe="unknown", invocation="unverified", execution="unverified")
    try:
        test = _read("hook-probe.json")
        if (
            test.get("version") == __version__
            and test.get("status") in ("passed", "failed")
            and 0 <= time.time() - test["checked"] <= 86400
        ):
            result.update(local_probe=test["status"], probe_at=test["checked"])
        receipt = _read("hook-receipt.json")
        if receipt:
            result.update(last_receipt=receipt["checked"], invocation="historical")
            if 0 <= time.time() - receipt["checked"] <= 86400 and receipt["identity"] == _identity(
                settings, Path.cwd()
            ):
                result["invocation"] = "received"
                if _result_seen(settings, receipt):
                    result["execution"] = "result_observed"
    except (KeyError, OSError, ValueError, TypeError, RecursionError, AttributeError):
        pass
    return result
