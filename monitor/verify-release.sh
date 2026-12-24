#!/bin/bash
# Exercise only the extracted package, with a private pipx installation and fixture HOME.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
version=$(python3 -c 'from sentinel_mac import __version__; print(__version__)')
arch=$(uname -m)
archive="Sentinel-$version-macos-$arch.zip"
(cd "$repo/dist" && shasum -a 256 -c "$archive.sha256")
tmp=$(mktemp -d "${TMPDIR:-/tmp}/sentinel-verify.XXXXXXXX")
tmp=$(cd "$tmp" && pwd -P)
trap 'cd "$repo" && rm -rf -- "$tmp"' EXIT
echo "Isolated install: $tmp"
ditto -x -k "$repo/dist/$archive" "$tmp"
out="$tmp/v$version-$arch"
(cd "$out" && shasum -a 256 -c SHA256SUMS)
python=$(python3 -c 'import sys;print(sys.executable)')
mkdir -p "$tmp/home/Applications"
cd "$tmp"
export HOME="$tmp/home" PIPX_HOME="$tmp/pipx" PIPX_BIN_DIR="$tmp/home/.local/bin" PIPX_MAN_DIR="$tmp/man"
export PIP_DISABLE_PIP_VERSION_CHECK=1
unset PYTHONPATH
pipx install --python "$python" "$out/sentinel_mac-$version-py3-none-any.whl"
cli="$PIPX_BIN_DIR/sentinel"
"$cli" --version | grep -Fx "sentinel-mac $version"
"$cli" snapshot --since 1h --json | "$python" -c 'import json,sys; d=json.load(sys.stdin); assert (d["version"],d["kind"],d["data"]["total"])==(1,"monitor_snapshot",0)'
ditto -x -k "$out/Sentinel-Monitor-$version-macos-$arch.zip" "$HOME/Applications"
app="$HOME/Applications/Sentinel Monitor.app"
codesign --verify --strict --deep "$app"
test "$(plutil -extract SentinelVersion raw "$app/Contents/Info.plist")" = "$version"
test "$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")" = "${version%rc*}"
test "$(plutil -extract CFBundleIdentifier raw "$app/Contents/Info.plist")" = org.raunplaymore.sentinel.monitor
lipo "$app/Contents/MacOS/SentinelMonitor" -verify_arch "$arch"
py="$PIPX_HOME/venvs/sentinel-mac/bin/python"
"$py" -I - "$app" "$version" <<'PY'
import sys,zipfile
from pathlib import Path
import sentinel_mac
from sentinel_mac.notifier import MacOSNotifier
app = Path(sys.argv[1])
assert sentinel_mac.__version__ == sys.argv[2]
assert MacOSNotifier._monitor_binary() == app / "Contents/MacOS/SentinelMonitor"
base = Path(sentinel_mac.__file__).parent
with zipfile.ZipFile(app / "Contents/Resources/snapshot.pyz") as z:
    bundled = {name for name in z.namelist() if name.startswith("sentinel_mac/")}
    assert bundled == {f.relative_to(base.parent).as_posix() for f in base.rglob("*.py")}
    for name in bundled:
        assert (base.parent / name).read_bytes() == z.read(name), name
print("PASS wheel and bundled reader match")
PY
# Foundation and the Python subprocess must both see the isolated account.
CFFIXED_USER_HOME="$HOME" "$app/Contents/MacOS/SentinelMonitor" --verify-install |
    grep -Fx "Sentinel Monitor $version snapshot v1 0 events"
"$py" -I -B "$repo/monitor/check_fresh_install.py" "${1:-}"
export MONITOR_FIXTURE_CLI="$cli" MONITOR_FIXTURE_ARCHIVE="$app/Contents/Resources/snapshot.pyz"
"$py" "$repo/monitor/test_watch_paths.py"
"$repo/monitor/check.sh" --fixture
if [[ "${1:-}" == --live ]]; then
    "$py" -I "$repo/monitor/check_continuity.py" "$repo/build/monitor/check"
    "$py" -I "$repo/monitor/check_auto_paths.py"
    "$py" -I "$repo/monitor/check_alert_targets.py"
fi
