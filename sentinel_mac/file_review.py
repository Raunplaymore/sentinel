"""File roles and conservative repeat grouping for local review."""
from __future__ import annotations

import os
import re

from sentinel_mac.agent_files import agent_file_kind


def file_kind(target: str, flags: dict) -> str:
    """A role hint from the recorded path, never a read, stat or safety verdict."""
    *directories, name = target.casefold().split("/")
    parents = set(directories)
    suffix = os.path.splitext(name)[1]
    if (
        name
        in {
            ".env",
            ".secret",
            ".secrets",
            "credential",
            "credentials",
            "credentials.json",
            "auth.json",
            ".netrc",
            ".npmrc",
            ".pypirc",
            ".git-credentials",
        }
        or name.startswith((".env.", "id_rsa", "id_ed25519", "id_dsa", "id_ecdsa"))
        or suffix in {".pem", ".key", ".p12", ".pfx", ".keychain", ".keychain-db"}
        or parents & {".gnupg", "keychains", ".secrets"}
    ):
        return "credential"
    if (
        name
        in {
            ".zshrc",
            ".zprofile",
            ".zshenv",
            ".bashrc",
            ".bash_profile",
            ".profile",
            ".gitconfig",
            "authorized_keys",
            "known_hosts",
            "sudoers",
            "sshd_config",
            "hosts",
        }
        or parents & {".ssh", ".aws", "launchagents", "launchdaemons", "sudoers.d"}
        or (".git" in parents and ("hooks" in parents or name == "config"))
        or (".claude" in parents and name in {"settings.json", "settings.local.json"})
        or (".codex" in parents and name == "config.toml")
        or ("sentinel" in parents and name == "config.yaml")
    ):
        return "security_config"
    agent_kind = agent_file_kind(target)
    if agent_kind:
        return agent_kind
    if name in {
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "pyproject.toml",
        "requirements.txt",
        "poetry.lock",
        "uv.lock",
        "cargo.toml",
        "cargo.lock",
        "package.swift",
        "package.resolved",
        "project.pbxproj",
        "makefile",
        "dockerfile",
        "go.mod",
        "go.sum",
        ".gitignore",
        ".gitmodules",
    } or (".github" in parents and "workflows" in parents):
        return "project_config"
    if parents & {"build", ".build", "deriveddata", "dist", ".next", ".gradle"}:
        return "build"
    if flags.get("executable") or suffix in {".sh", ".bash", ".zsh", ".command", ".dylib", ".so", ".app"}:
        return "executable"
    if suffix in {
        ".swift",
        ".m",
        ".h",
        ".c",
        ".cpp",
        ".py",
        ".rb",
        ".rs",
        ".go",
        ".kt",
        ".java",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".css",
        ".html",
        ".sql",
    }:
        return "source"
    if suffix in {".md", ".txt", ".rtf", ".pdf", ".doc", ".docx", ".pages", ".numbers", ".csv", ".xlsx", ".pptx"}:
        return "document"
    if "telemetry" in parents and suffix in {".json", ".jsonl"}:
        return "telemetry"
    if parents & {".cache", "cache", "caches", "__pycache__"} or suffix == ".pyc":
        return "cache"
    if ".config" in parents or suffix in {".json", ".toml", ".yaml", ".yml", ".plist", ".ini", ".conf", ".cfg"}:
        return "config"
    return "other"


def repeat_key(raw: dict, severity: str) -> tuple | None:
    """Only coalesce the same activity. Do not alter the event, score or alerts."""
    path = raw.get("target")
    detail = raw.get("detail") or {}
    operation = raw.get("event_type")
    if (severity == "critical" or not isinstance(path, str) or not os.path.isabs(path)
            or os.path.normpath(path) != path or operation not in ("file_create", "file_modify", "file_delete")
            or detail.get("boundary") in ("unknown", "outside") or detail.get("allowed") is False
            or detail.get("ai_process") or detail.get("custom_rule")):
        return None
    role = file_kind(path, detail)
    name = os.path.basename(path).lower()
    if re.search(r"secret|token|password|credential|auth|config|settings|private|keychain|\.env", name):
        return None
    if role == "telemetry":
        if detail.get("executable") or (detail.get("sensitive") and name not in ("today.json", "usage.json", "stats.json")):
            return None
    elif role in ("build", "cache"):
        if detail.get("sensitive") or name.endswith((".sh", ".command", ".py", ".js", ".plist", ".dylib", ".so")):
            return None
        if detail.get("executable") and (role != "build" or operation == "file_delete"):
            return None
    else:
        return None
    return (path, operation, severity, str(raw.get("actor_name")), bool(detail.get("executable")),
            bool(detail.get("rename_into")), str(detail.get("path_after")), str(detail.get("actor_evidence")))
