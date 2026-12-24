"""Compare a packaged monitor reader with the installed 0.13.1 CLI on local logs."""

import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from sentinel_mac.commands.sessions import review
from sentinel_mac.installer.paths import resolve_data_dir

archive = Path(sys.argv[1]).resolve()
sentinel = Path.home() / ".local/bin/sentinel"
for hours in (1, 6, 12, 24):
    body = json.loads(
        subprocess.check_output(
            [sys.executable, "-I", "-B", str(archive), "--json", "--since", f"{hours}h", "--page-size", "37"]
        )
    )
    assert body["kind"] == "monitor_snapshot" and body["version"] == 1
    data = body["data"]
    start, end = (data["review"]["window"][key] for key in ("since", "until"))
    old = json.loads(subprocess.check_output([str(sentinel), "--report", "--since", f"{hours + 1}h", "--json"]))
    expected = {
        row["event_id"]: row["severity"]
        for row in old["data"]["events"]
        if start <= datetime.fromisoformat(row["ts"].replace("Z", "+00:00")).timestamp() <= end
    }
    actual = {row["event_id"]: row["severity"] for page in data["pages"] for row in page["events"]}
    previous = review(resolve_data_dir(), hours * 3600, end)
    assert expected == actual and len(actual) == data["total"]
    assert previous["summary"] == data["review"]["summary"]

    def candidates(report):
        entries = report["unassigned"] + [e for s in report["sessions"] for e in s["review"]]
        return {e["event_id"]: (e["stage"], e["reasons"]) for e in entries}

    assert candidates(previous) == candidates(data["review"])
    print(hours, len(actual), len(candidates(previous)), len(data["pages"]), data["health"]["runtime"]["pid"])
