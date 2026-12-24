"""Build a transient, bounded comparison from one matched Desktop receipt."""

from __future__ import annotations

import re
import unicodedata
from itertools import zip_longest

HEADER = re.compile(r"@@ -([0-9]{1,9})(?:,([0-9]{1,9}))? \+([0-9]{1,9})(?:,([0-9]{1,9}))? @@.*")
SENSITIVE = re.compile(
    r"(?i)(?:password|passwd|authorization|api[_-]?key|access[_-]?key|token|secret|bearer\s|"
    r"sk-[\w-]{16,}|gh[pousr]_[\w]{20,}|AKIA[A-Z0-9]{16}|://[^/\s]+:[^/\s]+@)"
)
MAX_LINES = 1600
MAX_BYTES = 256 * 1024


def _cell(number: int, text: str) -> dict:
    if SENSITIVE.search(text):
        return {"number": number, "text": "••• 민감 정보 가능성 · 이 줄은 숨김", "masked": True}
    clean = "".join(
        c if c == "\t" or unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Zp", "Zl") else "�" for c in text
    )
    return {"number": number, "text": clean}


def _patch(lines: list[str]) -> list[dict]:
    rows: list[dict] = []
    old: list[dict] = []
    new: list[dict] = []

    def flush() -> None:
        rows.extend(dict(before=a, after=b, changed=True) for a, b in zip_longest(old, new))
        old.clear()
        new.clear()

    left = right = left_end = right_end = 0
    started = False
    for line in lines:
        header = HEADER.fullmatch(line)
        if header:
            if (left, right) != (left_end, right_end):
                return []
            flush()
            left = int(header[1])
            right = int(header[3])
            left_end = left + int(header[2] or 1)
            right_end = right + int(header[4] or 1)
            started = True
            rows.append(dict(hunk=True, changed=False))
        elif not started:
            if not line.startswith(("--- ", "+++ ", "diff --git ", "index ")):
                return []
        elif line.startswith(" "):
            flush()
            rows.append(dict(before=_cell(left, line[1:]), after=_cell(right, line[1:]), changed=False))
            left += 1
            right += 1
        elif line.startswith("-"):
            old.append(_cell(left, line[1:]))
            left += 1
        elif line.startswith("+"):
            new.append(_cell(right, line[1:]))
            right += 1
        elif line != r"\ No newline at end of file":
            return []
    flush()
    return rows if (left, right) == (left_end, right_end) else []


def comparison(change: dict, *, sensitive: bool = False) -> dict:
    if sensitive:
        return {"state": "protected"}
    kind = change.get("type")
    body = change.get("content" if kind in ("add", "delete") else "unified_diff")
    if not isinstance(body, str):
        return {"state": "missing"}
    if "\0" in body or re.search(r"-----BEGIN [^-\n]*PRIVATE KEY-----", body):
        return {"state": "protected"}
    if len(body.encode("utf-8", "replace")) > MAX_BYTES:
        return {"state": "large"}
    lines = body.replace("\r\n", "\n").split("\n")
    if lines[-1] == "":
        lines.pop()
    if len(lines) > MAX_LINES or any(len(line) > 4096 for line in lines):
        return {"state": "large"}
    if kind in ("add", "delete"):
        side = "after" if kind == "add" else "before"
        rows = [{side: _cell(i, line), "changed": True} for i, line in enumerate(lines, 1)]
        if not rows:
            return {"state": "empty"}
    elif kind == "update":
        if not lines and change.get("move_path"):
            return {"state": "moved"}
        rows = _patch(lines)
        if not rows:
            return {"state": "missing"}
    else:
        return {"state": "missing"}
    return {"state": "ready", "rows": rows}
