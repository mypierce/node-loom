#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
dist="$PWD/dist"
mkdir -p "$dist"
staging=$(mktemp -d "$dist/.build.XXXXXX")
trap 'rm -rf -- "$staging"' EXIT

manifest="$staging/manifest.txt"
printf 'OS\tARCH\tCOMPONENT\tFILE\tBYTES\n' > "$manifest"
for platform in linux/amd64 linux/arm64 darwin/arm64; do
    os=${platform%/*}
    arch=${platform#*/}
    for component in server agent; do
        binary="pulserelay-$component-$os-$arch"
        printf 'Building %s\n' "$binary"
        CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags '-s -w' \
            -o "$staging/$binary" "./cmd/$component"
        size=$(wc -c < "$staging/$binary")
        printf '%s\t%s\t%s\t%s\t%d\n' "$os" "$arch" "$component" "$binary" "$size" >> "$manifest"
    done
done
mv "$staging"/pulserelay-* "$dist/"
mv "$manifest" "$dist/"
printf '\nBuild manifest (%s)\n' "$dist/manifest.txt"
cat "$dist/manifest.txt"
