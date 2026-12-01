#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Build the security-critical binaries twice in two different directories and
# compare SHA-256 hashes.
#   scripts/reproducible-build.sh
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d)
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1700000000}
export CARGO_INCREMENTAL=0
for i in 1 2; do
    mkdir -p "$W/b$i"
    tar -C "$HERE" --exclude=./target -cf - . | tar -C "$W/b$i" -xf -
    (cd "$W/b$i" && RUSTFLAGS="--remap-path-prefix=$W/b$i=/build --remap-path-prefix=$HOME=/home" \
        cargo build --release --locked -q -p audioguard-cli -p audioguard-priv)
done
for b in audioguard audioguard-priv; do
    h1=$(sha256sum "$W/b1/target/release/$b" | cut -d' ' -f1)
    h2=$(sha256sum "$W/b2/target/release/$b" | cut -d' ' -f1)
    echo "$b  $h1  $h2"
    [ "$h1" = "$h2" ] || { echo "NOT REPRODUCIBLE: $b"; rm -rf "$W"; exit 1; }
done
rm -rf "$W"
echo "REPRODUCIBLE (same toolchain: $(rustc --version))"
