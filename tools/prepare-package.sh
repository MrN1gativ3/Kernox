#!/bin/sh
set -eu

object=$1 directory=$2 abi=$3 id=$4 version=$5 mode=$6
# Reserve a fresh directory so a stale signature cannot accompany rebuilt bytes.
mkdir -p "$(dirname "$directory")"
mkdir "$directory"
cp "$object" "$directory/sensor.bpf.o"
digest=$(sha256sum "$directory/sensor.bpf.o")
printf '%s\nid=%s\nversion=%s\nmode=%s\nsha256=%s\n' \
    "$abi" "$id" "$version" "$mode" "${digest%% *}" > "$directory/manifest"
