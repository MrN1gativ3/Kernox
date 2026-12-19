#!/bin/sh
set -eu

case "$#" in
    6|8) ;;
    *) echo 'Expected object, directory, ABI, ID, version and mode, with optional description and potential text' >&2; exit 2 ;;
esac

object=$1 directory=$2 abi=$3 id=$4 version=$5 mode=$6
# Reserve a fresh directory so a stale signature cannot accompany rebuilt bytes.
mkdir -p "$(dirname "$directory")"
mkdir "$directory"
cp "$object" "$directory/sensor.bpf.o"
digest=$(sha256sum "$directory/sensor.bpf.o")
printf '%s\nid=%s\nversion=%s\nmode=%s\nsha256=%s\n' \
    "$abi" "$id" "$version" "$mode" "${digest%% *}" > "$directory/manifest"
if [ "$#" -eq 8 ]; then
    printf 'description=%s\npotential=%s\n' "$7" "$8" >> "$directory/manifest"
fi
