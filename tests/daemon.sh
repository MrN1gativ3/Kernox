#!/bin/sh
set -eu

kernox=$1
object=$2
work=$(mktemp -d /tmp/kernox-test.XXXXXX)
daemon=
cleanup() {
    if [ -n "$daemon" ]; then
        kill "$daemon" 2>/dev/null || :
        wait "$daemon" || :
    fi
    if [ -d "$work/keys" ]; then
        gpgconf --homedir "$work/keys" --kill gpg-agent || :
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
umask 077
mkdir "$work/keys" "$work/control" "$work/status"
gpg_cmd() {
    gpg --homedir "$work/keys" --batch --quiet "$@"
}
gpg_cmd --passphrase '' --quick-generate-key 'Kernox Test Trusted' ed25519 sign 1d
gpg_cmd --passphrase '' --quick-generate-key 'Kernox Test Unknown' ed25519 sign 1d
gpg_cmd --export 'Kernox Test Trusted' > "$work/trusted.gpg"
test -s "$work/trusted.gpg"
digest=$(sha256sum "$object")
digest=${digest%% *}

package() {
    mkdir "$work/$1"
    cp "$object" "$work/$1/sensor.bpf.o"
    printf 'kernox-ktls-v1\nid=%s\nversion=%s\nmode=%s\nsha256=%s\n' "$2" "$3" "$4" "$digest" > "$work/$1/manifest"
    gpg_cmd --yes --pinentry-mode loopback --passphrase '' --local-user "$5" \
        --detach-sign --output "$work/$1/manifest.sig" "$work/$1/manifest"
}
package first first 1 telemetry 'Kernox Test Trusted'
package second second 1 privilege 'Kernox Test Trusted'
package next next 1 telemetry 'Kernox Test Trusted'
package duplicate first 2 telemetry 'Kernox Test Trusted'
package fail attach-failure 1 telemetry 'Kernox Test Trusted'
package invalid-alert invalid-alert 1 telemetry 'Kernox Test Trusted'
package unknown unknown 1 telemetry 'Kernox Test Unknown'
package bad-bytes bad-bytes 1 telemetry 'Kernox Test Trusted'
package bad-manifest bad-manifest 1 telemetry 'Kernox Test Trusted'
printf x >> "$work/bad-bytes/sensor.bpf.o"
printf x >> "$work/bad-manifest/manifest"

"$kernox" daemon "$work/control" "$work/trusted.gpg" "$work/status" > "$work/daemon.log" 2>&1 &
daemon=$!
for try in 1 2 3 4 5; do
    if "$kernox" dashboard "$work/status" > "$work/snapshot" 2>/dev/null; then break; fi
    sleep 0.1
done
grep -Fq 'Active sensors (0)' "$work/snapshot"

load() { "$kernox" load "$work/control" "$@"; }
reject() {
    reason=$1
    shift
    if load "$@" > "$work/load.out" 2>&1; then
        echo "Unexpected batch success" >&2
        exit 1
    fi
    cat "$work/load.out"
    grep -Fq "$reason" "$work/load.out"
}

if [ "${3:-}" = real ]; then
    reject 'BPF load failed' "$work/first"
    "$kernox" dashboard "$work/status" > "$work/snapshot"
    grep -Fq 'Active sensors (0)' "$work/snapshot"
    grep -Fq 'BPF load failed' "$work/snapshot"
    exit 0
fi

load "$work/first"
"$kernox" dashboard "$work/status" --snapshot > "$work/snapshot"
grep -q '^kernox-alerts-v1' "$work/snapshot"
grep -q '^coverage[[:space:]]0[[:space:]]' "$work/snapshot"
if grep -Eq '^(alert|event|sensor)[[:space:]]|first' "$work/snapshot"; then exit 1; fi
reject 'signature verification failed' "$work/next" "$work/unknown"
reject 'signature verification failed' "$work/bad-manifest"
reject 'sensor digest mismatch' "$work/bad-bytes"
reject 'duplicate detection ID' "$work/duplicate"
reject 'simulated attachment failure' "$work/next" "$work/fail"
"$kernox" dashboard "$work/status" > "$work/snapshot"
grep -Fq 'Active sensors (1)' "$work/snapshot"
grep -Fq 'first v1' "$work/snapshot"
grep -Fq 'simulated attachment failure' "$work/snapshot"
load "$work/next" "$work/second"
"$kernox" dashboard "$work/status" > "$work/snapshot"
grep -Fq 'Active sensors (3)' "$work/snapshot"
grep -Fq 'second: Privilege change after kTLS' "$work/snapshot"
grep -Fq 'Latest kTLS attempt:' "$work/snapshot"
load "$work/invalid-alert"
"$kernox" dashboard "$work/status" > "$work/snapshot"
grep -Fq 'invalid-alert: event read failed' "$work/snapshot"
if grep -Fq 'invalid-alert: Privilege change' "$work/snapshot"; then exit 1; fi
"$kernox" events "$work/status" > "$work/events"
test "$(grep -c '"classification":"alert"' "$work/events")" -eq 1
test "$(grep -c '"classification":"telemetry"' "$work/events")" -eq 2
"$kernox" dashboard "$work/status" --snapshot > "$work/alerts"
python3 - "$work/alerts" <<'PY'
import sys

rows = [line.split("\t") for line in open(sys.argv[1]).read().splitlines()]
assert {row[0] for row in rows} == {"kernox-alerts-v1", "coverage", "load-gap", "alert"}
assert next(row for row in rows if row[0] == "coverage")[1] == "1"
[alert] = [row for row in rows if row[0] == "alert"]
assert alert[1:5] == ["1", "second", "1", "200"]
assert int(alert[5]) > 0
assert alert[6:] == ["12", "12", "1000", "0", "100"]
PY

# A peer that can reach the status socket can only request a snapshot.
python3 - "$work/status/status.sock" <<'PY'
import socket
import struct
import sys

with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
    client.connect(sys.argv[1])
    client.sendall(struct.pack("=II", 2, 0))
    status, message = struct.unpack("=i16384s", client.recv(16388))
    assert status == 0 and message.startswith(b"Invalid request\n")
PY
kill "$daemon"
wait "$daemon"
daemon=
test ! -e "$work/control/control.sock"
test ! -e "$work/status/status.sock"
