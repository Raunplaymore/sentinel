#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
app="${1:-dist/Sentinel Monitor.app}"
version=$(python3 -c 'from sentinel_mac import __version__; print(__version__)')
short=${version%rc*}
identifier=org.raunplaymore.sentinel.monitor.preview
if [[ $# -gt 0 ]]; then
    identifier=org.raunplaymore.sentinel.monitor
    [[ ! -e "$app" && ! -L "$app" ]] || { echo "Use a new output path" >&2; exit 1; }
fi
mkdir -p "$app/Contents/MacOS" build/monitor/cache
swiftc -O -swift-version 5 -parse-as-library -target "$(uname -m)-apple-macosx14.0" -module-cache-path "$PWD/build/monitor/cache" monitor/Sources/*.swift -o "$app/Contents/MacOS/SentinelMonitor"
mkdir -p "$app/Contents/Resources"
python3 monitor/package_snapshot.py "$app/Contents/Resources/snapshot.pyz"
cp monitor/watch_paths.py "$app/Contents/Resources/watch_paths.py"
swift -module-cache-path "$PWD/build/monitor/cache" monitor/Icon.swift
iconutil -c icns build/monitor/Sentinel.iconset -o "$app/Contents/Resources/Sentinel.icns"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>SentinelMonitor</string>
<key>CFBundleIconFile</key><string>Sentinel.icns</string>
<key>CFBundleName</key><string>Sentinel Monitor</string>
<key>CFBundleIdentifier</key><string>$identifier</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$short</string>
<key>SentinelVersion</key><string>$version</string>
<key>CFBundleGetInfoString</key><string>Sentinel Monitor $version</string>
<key>CFBundleVersion</key><string>8</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
codesign --force --sign - "$app"
codesign --verify --strict "$app"
