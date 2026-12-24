"""Path-only classification shared by file collection and Monitor."""
from __future__ import annotations

import os


def agent_file_kind(path: str) -> str | None:
    parts = path.casefold().split("/")
    name = parts[-1]
    if name in {"agents.md", "agents.override.md", "claude.md", "gemini.md", ".cursorrules"} or (
        "/.cursor/rules/" in path.casefold() and os.path.splitext(name)[1] in {".mdc", ".md"}
    ):
        return "agent_rules"
    if name == ".mcp.json" or (name == "mcp.json" and len(parts) > 1 and parts[-2] in {".cursor", ".vscode"}):
        return "tool_config"
    return None
