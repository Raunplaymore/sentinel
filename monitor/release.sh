#!/bin/bash
# Local artifacts only. Run from a clean checkout with build, setuptools and wheel.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(python3 -c 'from sentinel_mac import __version__; print(__version__)')
arch=$(uname -m)
output="$PWD/dist/v$version-$arch"
archive="Sentinel-$version-macos-$arch.zip"
for target in "$output" "dist/$archive" "dist/$archive.sha256"; do
    [[ ! -e "$target" && ! -L "$target" ]] || { echo "Output exists: $target" >&2; exit 1; }
done
mkdir -p dist
stage=$(mktemp -d "$PWD/dist/.stage.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
mkdir "$stage/artifacts" "$stage/source"
out="$stage/artifacts"
cp -R sentinel_mac README.md LICENSE pyproject.toml "$stage/source/"
(cd "$stage/source" && python3 -m build --no-isolation --outdir "$out")
test -f "$out/sentinel_mac-$version-py3-none-any.whl"
test -f "$out/sentinel_mac-$version.tar.gz"
app="$stage/Sentinel Monitor.app"
./monitor/build.sh "$app"
ditto -c -k --norsrc --keepParent "$app" "$out/Sentinel-Monitor-$version-macos-$arch.zip"
cp monitor/INSTALL.md LICENSE "$out/"
(cd "$out" && shasum -a 256 *.whl *.tar.gz *.zip INSTALL.md LICENSE > SHA256SUMS)
mv "$out" "$output"
(cd dist && ditto -c -k --norsrc --keepParent "v$version-$arch" "$archive" &&
    shasum -a 256 "$archive" > "$archive.sha256")
echo "Built $output and dist/$archive"
