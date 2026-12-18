#!/bin/sh
set -eu

kernox=$1
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
file="$work/protected file"
expected=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
changed=cb8379ac2098aa165029e3938a51da0bcecfc008fd6795f401178647f96c5b34

check() {
    status=0
    "$kernox" integrity --sha256 "$1" "$2" > "$work/out" 2> "$work/err" || status=$?
    if [ "$status" -ne "$3" ]; then
        cat "$work/out" "$work/err" >&2
        echo "Expected integrity exit $3, got $status" >&2
        exit 1
    fi
}

printf abc > "$file"
check "$expected" "$file" 0
test "$(cat "$work/out")" = "{\"event\":\"file_integrity_check\",\"classification\":\"telemetry\",\"status\":\"match\",\"path\":\"$file\",\"expected_sha256\":\"$expected\",\"observed_sha256\":\"$expected\"}"
test ! -s "$work/err"

printf def > "$file"
check "$expected" "$file" 3
test "$(cat "$work/out")" = "{\"event\":\"file_integrity_check\",\"classification\":\"alert\",\"status\":\"mismatch\",\"path\":\"$file\",\"expected_sha256\":\"$expected\",\"observed_sha256\":\"$changed\"}"
test ! -s "$work/err"

check "$expected" "$work/missing" 1
test ! -s "$work/out"
grep -Fq 'Integrity check failed' "$work/err"

mkfifo "$work/fifo"
ln -s "$file" "$work/link"
for path in "$work" "$work/fifo" "$work/link"; do
    check "$expected" "$path" 1
    test ! -s "$work/out"
done

check "invalid-digest" "$file" 2
test ! -s "$work/out"
grep -Fq 'Expected SHA-256' "$work/err"
