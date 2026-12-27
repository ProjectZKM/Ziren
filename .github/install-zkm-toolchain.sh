#!/usr/bin/env bash
# Installs the zkm toolchain the CI builds guests with, at a fixed version.
#
# The public installer asks GitHub's API for the latest release. Without a login the API
# answers 60 requests an hour per address, which hosted runners share, so it fails there
# for minutes at a time. A release download has no such limit.
set -euo pipefail

version=20260917
name="rust-toolchain-x86-64-unknown-linux-gnu-$version"
dir="$HOME/.zkm-toolchain"

mkdir -p "$dir/bin"
fetch() { curl --proto '=https' --tlsv1.2 -sSfL --retry 8 --retry-all-errors "$1" -o "$2"; }
fetch https://raw.githubusercontent.com/ProjectZKM/toolchain/refs/heads/main/zkmup "$dir/bin/zkmup"
chmod +x "$dir/bin/zkmup"
if [ ! -d "$dir/$name" ]; then
    fetch "https://github.com/ProjectZKM/toolchain/releases/download/$version/$name.tar.xz" "$dir/$name.tar.xz"
    tar -C "$dir" -xf "$dir/$name.tar.xz"
    rm "$dir/$name.tar.xz"
fi
"$dir/bin/zkmup" setup -v "$version" < /dev/null
test -f "$dir/env"
