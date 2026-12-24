#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
mkdir -p build/monitor/cache
swiftc -swift-version 5 -parse-as-library -module-cache-path "$PWD/build/monitor/cache" monitor/Sources/Delivery.swift monitor/CheckDelivery.swift -o build/monitor/check-delivery
build/monitor/check-delivery
python3 monitor/package_snapshot.py build/monitor/snapshot.pyz
swiftc -O -swift-version 5 -parse-as-library -D MONITOR_TEST -module-cache-path "$PWD/build/monitor/cache" monitor/Sources/*.swift monitor/Check.swift -o build/monitor/check
build/monitor/check "$@"
