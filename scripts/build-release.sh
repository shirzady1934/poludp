#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail

if [[ $# != 2 || ! $1 =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    printf 'Usage: %s vMAJOR.MINOR.PATCH OUTPUT_DIRECTORY\n' "$0" >&2
    exit 2
fi
version=$1
output=$(realpath -m -- "$2")
project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
[[ ! -e $output ]] || { printf 'Output directory must be new: %s\n' "$output" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
source="$work/poludp-$version"
mkdir -- "$source" "$work/assets" "$work/binary"

cd -- "$project"
cp -R -- ./*.go go.mod go.sum LICENSE README.md examples licenses scripts tests "$source/"
cd -- "$source"
go mod vendor

bundle="$work/binary"
cp -- LICENSE README.md scripts/generate-credentials.sh examples/{server,client}.yaml "$bundle/"
cp -R -- licenses "$bundle/"
while IFS= read -r -d '' notice; do
    install -D -m 0644 "$notice" "$bundle/licenses/${notice#vendor/}"
done < <(find vendor -type f \( -iname LICENSE -o -iname 'LICENSE.*' -o -iname NOTICE -o \
    -iname 'NOTICE.*' -o -iname COPYING -o -iname PATENTS \) -print0)
for arch in amd64 arm64; do
    CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -mod=vendor -buildvcs=false -trimpath \
        -ldflags '-s -w' -o "$bundle/poludp" .
    tar -C "$bundle" -czf "$work/assets/poludp-$version-linux-$arch.tar.gz" .
done
tar -C "$work" -czf "$work/assets/poludp-$version-source.tar.gz" "poludp-$version"
sed "s/^version=v[0-9][0-9.]*$/version=$version/" scripts/install.sh > "$work/assets/install.sh"
chmod 0755 "$work/assets/install.sh"
(
    cd -- "$work/assets"
    sha256sum -- ./*.tar.gz ./install.sh | sed 's@  \./@  @' > SHA256SUMS
)
mkdir -p -- "$(dirname -- "$output")"
mkdir -- "$output"
cp -a -- "$work/assets/." "$output/"
printf 'Release files written to %s\n' "$output"
