"""Managed install paths never depend on the caller's working directory."""

from pathlib import Path


def resolve_config_path() -> Path:
    return Path.home() / ".config/sentinel/config.yaml"


def resolve_data_dir() -> Path:
    return Path.home() / ".local/share/sentinel"


def unsafe_path(path: Path) -> bool:
    for item in (path, *path.parents):
        if item == Path.home():
            break
        if item in (Path("/tmp"), Path("/var")) and item.resolve() == Path("/private") / item.name:
            break
        if item.is_symlink():
            return True
    return False
