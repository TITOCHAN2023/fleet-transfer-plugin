#!/usr/bin/env sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dist=${FLEET_PLUGIN_DIST:-"$root/dist"}
mkdir -p "$dist"

for target in \
  darwin/amd64 darwin/arm64 \
  linux/amd64 linux/arm64 \
  windows/amd64 windows/arm64
do
  goos=${target%/*}
  goarch=${target#*/}
  suffix=""
  if [ "$goos" = "windows" ]; then suffix=".exe"; fi
  output="$dist/fleet-transfer-plugin-$goos-$goarch$suffix"
  (cd "$root" && GOOS=$goos GOARCH=$goarch CGO_ENABLED=0 \
    go build -trimpath -buildvcs=false -ldflags "-s -w" -o "$output" .)
done

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$dist" && sha256sum fleet-transfer-plugin-*) > "$dist/checksums.txt"
else
  (cd "$dist" && shasum -a 256 fleet-transfer-plugin-*) > "$dist/checksums.txt"
fi
