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
prepare_fault_fixtures() (
    output=$1
    for header in detections/CVE-*/fault.h; do
        directory=$(dirname "$header")
        id=$(basename "$directory")
        bundle="$output/$id"
        {
            IFS= read -r description
            IFS= read -r potential
        } < "$directory/fault.txt"
        sh tools/prepare-package.sh "build/$id.fault.bpf.o" "$bundle" \
            kernox-x86-fault-v1 "$id" 1 alert "$description" "$potential"
        gpg_cmd --detach-sign --local-user 'Kernox Test Trusted' \
            --output "$bundle/manifest.sig" "$bundle/manifest"
    done
)
gpg_cmd --passphrase '' --quick-generate-key 'Kernox Test Trusted' ed25519 sign 1d
gpg_cmd --passphrase '' --quick-generate-key 'Kernox Test Unknown' ed25519 sign 1d
gpg_cmd --export 'Kernox Test Trusted' > "$work/trusted.gpg"
gpg_cmd --export "Kernox Test Unknown" > "$work/other.gpg"
test -s "$work/trusted.gpg"
if [ "${3:-}" = signing ]; then
    guard=$4
    alert_object=$object
    afalg_object=$5
    mkdir "$work/esp" "$work/rxrpc"
    cp detections/CVE-2026-43284/esp.policy "$work/esp/manifest"
    cp detections/CVE-2026-43500/rxrpc.policy "$work/rxrpc/manifest"
    enforce_package() {
        sh tools/prepare-package.sh "$2" "$work/$1" "$4" "$5" 1 "$3"
    }
    sign_package() {
        gpg_cmd --detach-sign --local-user 'Kernox Test Trusted' \
            --output "$work/$1/manifest.sig" "$work/$1/manifest"
    }
    reject_enforcement() {
        reason=$1
        shift
        if "$guard" --verify-package "$@" > "$work/error" 2>&1; then
            echo 'Unexpected enforcement verification success' >&2
            exit 1
        fi
        grep -F "$reason" "$work/error"
    }

    module_policy() {
        python3 -B tools/kernox-module-policy "$@"
    }
    if module_policy --keyring "$work/trusted.gpg" "$work/esp" > "$work/error" 2>&1; then exit 1; fi
    sign_package esp
    sign_package rxrpc
    test "$(module_policy --keyring "$work/trusted.gpg" "$work/esp")" = module_blacklist=esp4,esp6
    test "$(module_policy --keyring "$work/trusted.gpg" "$work/rxrpc")" = module_blacklist=rxrpc
    test "$(module_policy --keyring "$work/trusted.gpg" "$work/esp" "$work/rxrpc")" = module_blacklist=esp4,esp6,rxrpc
    mkdir "$work/shared-policy"
    cp "$work/esp/manifest" "$work/shared-policy/manifest"
    {
        printf 'kernox-bundle-v1\n'
        sha256sum "$work/esp/manifest" "$work/rxrpc/manifest" | cut -d ' ' -f 1
    } > "$work/shared-policy/catalog"
    gpg_cmd --detach-sign --local-user 'Kernox Test Trusted' \
        --output "$work/shared-policy/manifest.sig" "$work/shared-policy/catalog"
    test "$(module_policy --keyring "$work/trusted.gpg" "$work/shared-policy")" = module_blacklist=esp4,esp6
    printf x >> "$work/shared-policy/manifest"
    if module_policy --keyring "$work/trusted.gpg" "$work/shared-policy" > "$work/error" 2>&1; then exit 1; fi
    grep -Fq 'boot policy is absent from the catalog' "$work/error"
    if module_policy --keyring "$work/other.gpg" "$work/esp" > "$work/error" 2>&1; then exit 1; fi
    grep -F 'signature verification failed' "$work/error"
    printf x >> "$work/esp/manifest"
    if module_policy --keyring "$work/trusted.gpg" "$work/esp" > "$work/error" 2>&1; then exit 1; fi
    grep -F 'signature verification failed' "$work/error"
    mv "$work/esp/manifest.sig" "$work/esp/old.sig"
    sign_package esp
    if module_policy --keyring "$work/trusted.gpg" "$work/esp" > "$work/error" 2>&1; then exit 1; fi
    grep -F 'unrecognized boot policy' "$work/error"

    enforce_package retired-ktls "$afalg_object" enforce kernox-ktls-deny-v1 ktls-deny
    sign_package retired-ktls
    reject_enforcement 'kTLS prevention is retired' "$work/trusted.gpg" "$work/retired-ktls"
    enforce_package retired-scope "$afalg_object" enforce kernox-ktls-policy-v1 ktls-scope
    sign_package retired-scope
    reject_enforcement 'kTLS prevention is retired' "$work/trusted.gpg" "$work/retired-scope"

    enforce_package afalg "$afalg_object" enforce kernox-afalg-deny-v1 afalg-deny
    reject_enforcement 'missing or invalid package member' "$work/trusted.gpg" "$work/afalg"
    sign_package afalg
    "$guard" --verify-package "$work/trusted.gpg" "$work/afalg"
    reject_enforcement 'signature verification failed' "$work/other.gpg" "$work/afalg"
    if "$kernox" verify-package "$work/trusted.gpg" "$work/afalg" > "$work/error" 2>&1; then exit 1; fi
    grep -F 'unsupported mode' "$work/error"
    enforce_package afalg-wrong-object "$alert_object" enforce kernox-afalg-deny-v1 afalg-deny
    sign_package afalg-wrong-object
    reject_enforcement 'unsupported enforcement object ABI' "$work/trusted.gpg" "$work/afalg-wrong-object"
    cp -R "$work/afalg" "$work/afalg-tampered"
    printf x >> "$work/afalg-tampered/sensor.bpf.o"
    reject_enforcement 'sensor digest mismatch' "$work/trusted.gpg" "$work/afalg-tampered"
    for metadata in detections/CVE-*/scope.id; do
        cve=$(basename "$(dirname "$metadata")")
        id=$(cat "$metadata")
        profile="scoped-$cve"
        enforce_package "$profile" "build/$cve.scope.bpf.o" enforce kernox-scoped-v1 "$id"
        reject_enforcement 'missing or invalid package member' "$work/trusted.gpg" "$work/$profile"
        sign_package "$profile"
        "$guard" --verify-package "$work/trusted.gpg" "$work/$profile"
        reject_enforcement 'signature verification failed' "$work/other.gpg" "$work/$profile"
        if "$kernox" verify-package "$work/trusted.gpg" "$work/$profile" > "$work/error" 2>&1; then exit 1; fi
        grep -F 'unsupported mode' "$work/error"
        printf x >> "$work/$profile/sensor.bpf.o"
        reject_enforcement 'sensor digest mismatch' "$work/trusted.gpg" "$work/$profile"
    done
    enforce_package scoped-wrong-hook build/CVE-2026-81000.scope.bpf.o enforce kernox-scoped-v1 tcp-filter-deny
    sign_package scoped-wrong-hook
    reject_enforcement 'unsupported enforcement object ABI' "$work/trusted.gpg" "$work/scoped-wrong-hook"

    enforce_package catalog-prevention build/CVE-2026-53236.scope.bpf.o enforce kernox-scoped-v1 tcp-filter-deny
    sh tools/prepare-package.sh build/alert-fixture.bpf.o "$work/catalog-alert" kernox-alert-v1 catalog-alert 1 alert
    {
        printf 'kernox-bundle-v1\n'
        sha256sum "$work/catalog-prevention/manifest" "$work/catalog-alert/manifest" | cut -d ' ' -f 1
    } > "$work/catalog"
    gpg_cmd --detach-sign --local-user 'Kernox Test Trusted' --output "$work/catalog.sig" "$work/catalog"
    for bundle in catalog-prevention catalog-alert; do
        cp "$work/catalog" "$work/$bundle/catalog"
        cp "$work/catalog.sig" "$work/$bundle/manifest.sig"
    done
    "$kernox" verify-package "$work/trusted.gpg" "$work/catalog-alert"
    "$guard" --verify-package "$work/trusted.gpg" "$work/catalog-prevention"
    reject_enforcement 'signature verification failed' "$work/other.gpg" "$work/catalog-prevention"
    reject_enforcement 'unsupported mode' "$work/trusted.gpg" "$work/catalog-alert"
    if "$kernox" verify-package "$work/trusted.gpg" "$work/catalog-prevention" > "$work/error" 2>&1; then exit 1; fi
    grep -F 'unsupported mode' "$work/error"
    cp -R "$work/catalog-prevention" "$work/catalog-unlisted"
    sed -i 's/^version=1$/version=2/' "$work/catalog-unlisted/manifest"
    reject_enforcement 'manifest is not listed' "$work/trusted.gpg" "$work/catalog-unlisted"
    cp -R "$work/catalog-prevention" "$work/catalog-tampered"
    printf x >> "$work/catalog-tampered/sensor.bpf.o"
    reject_enforcement 'sensor digest mismatch' "$work/trusted.gpg" "$work/catalog-tampered"

    if [ -x build/kernox-dashboard ]; then
        mkdir "$work/unified-alerts" "$work/unified-prevention" "$work/unpacked" "$work/unified-install"
        cp -R "$work/catalog-alert" "$work/unified-alerts/"
        cp -R "$work/catalog-prevention" "$work/unified-prevention/"
        python3 -B tools/kernox-release "$work/trusted.gpg" "$work/unified-alerts" "$work/unified.tar.gz" \
            --prevention "$work/unified-prevention"
        tar -xf "$work/unified.tar.gz" -C "$work/unpacked"
        extracted="$work/unpacked/Kernox"
        cmp "$extracted/bundles/1/manifest.sig" "$extracted/prevention-bundles/1/manifest.sig"
        (cd "$work" && sha256sum --check unified-SHA256SUMS)
        (cd "$extracted" && DESTDIR="$work/unified-install" sh manage.sh install)
        cmp "$work/trusted.gpg" "$work/unified-install/etc/kernox/maintainers.gpg"
        test -f "$work/unified-install/etc/systemd/system/kernox-prevention@.service"
        grep -Fxq tcp-filter-deny "$work/unified-install/etc/kernox/prevention.allow"
        : > "$work/unified-install/etc/kernox/prevention.allow"
        (cd "$extracted" && DESTDIR="$work/unified-install" sh manage.sh install)
        test ! -s "$work/unified-install/etc/kernox/prevention.allow"
        printf x >> "$extracted/prevention-bundles/1/sensor.bpf.o"
        if (cd "$extracted" && DESTDIR="$work/unified-install" sh manage.sh install); then exit 1; fi
        test ! -s "$work/unified-install/etc/kernox/prevention.allow"
        cmp "$work/catalog-prevention/sensor.bpf.o" "$work/unified-install/etc/kernox/prevention/tcp-filter-deny/sensor.bpf.o"

        mkdir "$work/install"
        staged_install() {
            DESTDIR="$work/install" sh manage.sh install --prevention-bundle "$work/$1" "${2:-$work/trusted.gpg}"
        }
        for invalid in retired-ktls retired-scope afalg-tampered catalog-unlisted; do
            if staged_install "$invalid" > "$work/error" 2>&1; then exit 1; fi
        done
        test ! -e "$work/install/etc/systemd/system/kernox-prevention@.service"
        test ! -e "$work/install/etc/kernox/enforcement.gpg"
        mkdir -p "$work/install/etc/kernox/ktls-prevention" "$work/install/etc/kernox/prevention/ktls-deny"
        printf '%s\n' afalg-deny ktls-deny ktls-scope > "$work/install/etc/kernox/prevention.allow"
        staged_install catalog-prevention
        test ! -e "$work/install/etc/kernox/ktls-prevention"
        test ! -e "$work/install/etc/kernox/prevention/ktls-deny"
        grep -Fxq 'afalg-deny' "$work/install/etc/kernox/prevention.allow"
        if grep -Eqx 'ktls-deny|ktls-scope' "$work/install/etc/kernox/prevention.allow"; then exit 1; fi
        DESTDIR="$work/install" sh manage.sh load --prevention "$work/afalg"
        cmp "$work/trusted.gpg" "$work/install/etc/kernox/maintainers.gpg"
        test ! -e "$work/install/etc/kernox/enforcement.gpg"
        cmp "$work/catalog-prevention/sensor.bpf.o" "$work/install/etc/kernox/prevention/tcp-filter-deny/sensor.bpf.o"
        cmp "$work/catalog" "$work/install/etc/kernox/prevention/tcp-filter-deny/catalog"
        grep -Fxq 'tcp-filter-deny' "$work/install/etc/kernox/prevention.allow"
        test -f "$work/install/etc/systemd/system/kernox-prevention@.service"
        mkdir -p "$work/install/var/lib/kernox/bundles/batch"
        sh tools/prepare-package.sh "$alert_object" "$work/installed-alert" kernox-ktls-v1 CVE-2026-145930 3 telemetry
        sign_package installed-alert
        cp -R "$work/installed-alert" "$work/install/var/lib/kernox/bundles/batch/"
        DESTDIR="$work/install" sh manage.sh status --signatures > "$work/status.out"
        grep -Fq 'Alert-only signatures' "$work/status.out"
        grep -Fq 'Verified CVE-2026-145930 v3 (telemetry)' "$work/status.out"
        grep -Fq 'Prevention signatures' "$work/status.out"
        grep -Fq 'Verified enforcement package tcp-filter-deny v1' "$work/status.out"
        if DESTDIR="$work/install" sh manage.sh load --prevention "$work/retired-ktls" > "$work/error" 2>&1; then exit 1; fi
        grep -Fq 'kTLS prevention is retired' "$work/error"
        if DESTDIR="$work/install" sh manage.sh load --prevention "$work/catalog-tampered" > "$work/error" 2>&1; then exit 1; fi
        grep -Fq 'sensor digest mismatch' "$work/error"
        cmp "$work/catalog-prevention/sensor.bpf.o" "$work/install/etc/kernox/prevention/tcp-filter-deny/sensor.bpf.o"
        printf x >> "$work/install/etc/kernox/prevention/tcp-filter-deny/manifest"
        if DESTDIR="$work/install" sh manage.sh status --signatures > "$work/error" 2>&1; then exit 1; fi
        grep -Fq 'manifest is not listed' "$work/error"
    fi
    exit 0
fi
if [ "${3:-}" = cves ]; then
    rule="$work/dirty-wrap"
    sh tools/prepare-package.sh "$object" "$rule" kernox-ktls-v1 CVE-2026-145930 3 privilege \
        'Observe a change to effective UID 0 after a recent kTLS configuration attempt in the same process.' \
        'Potential privilege escalation. Authorized transitions can also match.'
    gpg_cmd --detach-sign --local-user 'Kernox Test Trusted' \
        --output "$rule/manifest.sig" "$rule/manifest"
    "$kernox" verify-package "$work/trusted.gpg" "$rule" --identity | grep -Fq CVE-2026-145930

    mkdir -m 0700 "$work/history"
    "$kernox" daemon "$work/control" "$work/trusted.gpg" "$work/status" "$work/history" > "$work/cve-daemon.log" 2>&1 &
    daemon=$!
    for try in 1 2 3 4 5; do
        if "$kernox" inventory "$work/status" >/dev/null 2>&1; then break; fi
        sleep 0.1
    done
    "$kernox" load "$work/control" "$rule"
    cp -R "$rule" "$work/changed-description"
    sed -i 's/^description=.*/description=Modified rule wording/' "$work/changed-description/manifest"
    if "$kernox" verify-package "$work/trusted.gpg" "$work/changed-description" > "$work/error" 2>&1; then
        exit 1
    fi
    grep -Fq 'signature verification failed' "$work/error"
    "$kernox" rules "$work/status" > "$work/cve.rules"
    grep -Fq 'Watches: Observe a change to effective UID 0 after a recent kTLS configuration attempt in the same process.' "$work/cve.rules"
    grep -Fq 'May indicate: Potential privilege escalation.' "$work/cve.rules"
    grep -Fq 'Events observed: 2' "$work/cve.rules"
    test "$(grep -Fc 'Alerts retained: 1' "$work/cve.rules")" -eq 1
    "$kernox" events "$work/status" > "$work/cve.events"
    "$kernox" dashboard "$work/status" --snapshot > "$work/cve.snapshot"
    python3 -B tests/cve_alerts.py "$work/cve.events" "$work/cve.snapshot"
    prepare_fault_fixtures "$work/fault-signatures"
    "$kernox" load "$work/control" "$work/fault-signatures/"*
    "$kernox" dashboard "$work/status" --snapshot > "$work/all-alert-fixtures.tsv"
    python3 -B tests/cve_alerts.py --faults "$work/all-alert-fixtures.tsv" "$work/fault-signatures/"*/manifest
    cp "$work/all-alert-fixtures.tsv" build/alert-fixtures.tsv
    if [ "${4:-}" = cve-preview ]; then
        printf '%s\n' 'The isolated dashboard will show six test alerts. Close the window to finish.'
        ./build/kernox-dashboard --isolated "$work/status"
    fi
    test "$(stat -c %a "$work/history/alerts.v2")" = 600
    kill "$daemon"
    wait "$daemon"
    "$kernox" daemon "$work/control" "$work/trusted.gpg" "$work/status" "$work/history" > "$work/history-restart.log" 2>&1 &
    daemon=$!
    for try in 1 2 3 4 5; do
        if "$kernox" dashboard "$work/status" --snapshot > "$work/restarted.snapshot" 2>/dev/null; then break; fi
        sleep 0.1
    done
    grep '^alert[[:space:]]' "$work/cve.snapshot" > "$work/before"
    grep '^alert[[:space:]]' "$work/restarted.snapshot" > "$work/after"
    cmp "$work/before" "$work/after"
    test -z "$("$kernox" inventory "$work/status")"
    echo 'PASS: alerts and captured process context survived a daemon restart.'
    kill "$daemon"
    wait "$daemon"
    daemon=
    python3 - "$work/history" <<'PYTHON'
from pathlib import Path
import sys

history = Path(sys.argv[1])
snapshot = history / "alerts.v2"
data = snapshot.read_bytes()
assert data.startswith(b"KXALRT2\0")
# The v1 format is the same fixed records without the 16 process trailers.
(history / "alerts.v1").write_bytes(b"KXALRT1\0" + data[8:-(16 * 48)])
snapshot.unlink()
PYTHON
    "$kernox" daemon "$work/control" "$work/trusted.gpg" "$work/status" "$work/history" > "$work/history-legacy.log" 2>&1 &
    daemon=$!
    for try in 1 2 3 4 5; do
        if "$kernox" dashboard "$work/status" --snapshot > "$work/legacy.snapshot" 2>/dev/null; then break; fi
        sleep 0.1
    done
    cut -f 1-13 "$work/before" > "$work/expected-legacy"
    grep '^alert[[:space:]]' "$work/legacy.snapshot" > "$work/legacy"
    cmp "$work/expected-legacy" "$work/legacy"
    echo 'PASS: existing v1 history restored without invented process context.'
    exit 0
fi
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
reject 'attach-failure v1: simulated attachment failure' "$work/next" "$work/fail"
"$kernox" rules "$work/status" | grep -Fq 'Last rule operation failure: attach-failure v1: simulated attachment failure'
"$kernox" dashboard "$work/status" --snapshot | grep -Fq 'attach-failure v1: simulated attachment failure'
"$kernox" dashboard "$work/status" > "$work/snapshot"
grep -Fq 'Active sensors (1)' "$work/snapshot"
grep -Fq 'first | telemetry |' "$work/snapshot"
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
assert alert[6:11] == ["12", "12", "1000", "0", "100"]
assert alert[11] == "A process changed to effective UID 0 after a recent kTLS configuration attempt."
assert alert[12].startswith("Potential privilege escalation.")
PY

# A peer that can reach the status socket can only request a snapshot.
python3 - "$work/status/status.sock" <<'PY'
import socket
import struct
import sys

for operation in (2, 6, 7):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.connect(sys.argv[1])
        client.sendall(struct.pack("=II", operation, 0))
        status, message = struct.unpack("=i32768s", client.recv(32772))
        assert status == 0 and message.startswith(b"Invalid request\n")
PY

rule() { "$kernox" rule "$work/control" "$@"; }
rules() { "$kernox" rules "$work/status"; }
alert_count() { "$kernox" events "$work/status" | grep -c '"classification":"alert"'; }
rules | grep -Fq 'second  ·  Privilege correlation  ·  Enabled'
if rule enable unknown > "$work/rule.err" 2>&1; then exit 1; fi
grep -Fq 'no verified rule with that ID' "$work/rule.err"
rule disable second | grep -Fxq 'Rule disabled'
rules | grep -Fq 'second  ·  Privilege correlation  ·  Disabled'
rules | grep -Fq 'first  ·  Telemetry  ·  Enabled'
rules | grep -Fq 'Watches: Records attempts to configure kernel TLS transmit or receive.'
rules | grep -Fq 'Output: Telemetry only'
rules | grep -Fq 'Alerts retained: 0'
"$kernox" dashboard "$work/status" --snapshot | grep -q '^coverage[[:space:]]0[[:space:]]'
test "$(alert_count)" -eq 1
rule enable second | grep -Fxq 'Rule enabled'
rules | grep -Fq 'second  ·  Privilege correlation  ·  Enabled'
test "$(alert_count)" -eq 2
rule disable second
if rule enable second > "$work/rule.err" 2>&1; then exit 1; fi
grep -Fq 'second v1: simulated reattachment failure' "$work/rule.err"
rules | grep -Fq 'Last rule operation failure: second v1: simulated reattachment failure'
rules | grep -Fq 'second  ·  Privilege correlation  ·  Disabled'
rules | grep -Fq 'first  ·  Telemetry  ·  Enabled'
test "$(alert_count)" -eq 2
package sync-good sync-good 1 telemetry 'Kernox Test Trusted'
package sync-next sync-next 1 telemetry 'Kernox Test Trusted'
mkdir -m 0700 "$work/sync-state" "$work/sync-input"
sync_rules() {
    python3 -B tools/kernox-sync --kernox "$kernox" --keyring "$work/trusted.gpg" \
        --state "$work/sync-state" --control "$work/control" --dashboard "$work/status" "$@"
}
cp -R "$work/sync-good" "$work/sync-input/"
sync_rules --check --state "$work/absent-state" --dashboard "$work/absent-dashboard" \
    "$work/sync-good" | grep -Fxq 'Verified sync-good v1 (telemetry)'
test ! -e "$work/absent-state"
test ! -e "$work/sync-state/bundles"
if "$kernox" inventory "$work/status" | grep -q '^sync-good[[:space:]]'; then exit 1; fi
if sync_rules --check "$work/bad-bytes" > "$work/sync.err" 2>&1; then exit 1; fi
grep -Fq 'sensor digest mismatch' "$work/sync.err"
if sync_rules --check "$work/unknown" > "$work/sync.err" 2>&1; then exit 1; fi
grep -Fq 'signature verification failed' "$work/sync.err"
mkdir "$work/empty-bundles"
if sync_rules "$work/empty-bundles" > "$work/sync.err" 2>&1; then exit 1; fi
grep -Fq 'no signed bundles in source directory' "$work/sync.err"
if sync_rules "$work/bad-bytes" > "$work/sync.err" 2>&1; then exit 1; fi
grep -Fq 'sensor digest mismatch' "$work/sync.err"
sync_rules "$work/sync-good" | grep -Fq 'Loaded 1 detection(s)'
sync_rules "$work/sync-good" | grep -Fq 'No signed rules needed loading.'
sync_rules "$work/sync-input" | grep -Fq 'No signed rules needed loading.'
cp -R "$work/sync-next" "$work/fail" "$work/sync-input/"
if sync_rules "$work/sync-input" > "$work/sync.err" 2>&1; then exit 1; fi
grep -Fq 'simulated attachment failure' "$work/sync.err"
if rules | grep -Fq sync-next; then exit 1; fi
rm -r -- "$work/sync-input/fail"
cp -R "$work/bad-bytes" "$work/sync-input/"
if sync_rules "$work/sync-input" > "$work/sync.err" 2>&1; then exit 1; fi
grep -Fq 'sensor digest mismatch' "$work/sync.err"
mkdir "$work/sync-version"
cp -R "$work/duplicate" "$work/sync-version/"
if sync_rules "$work/sync-version" > "$work/sync.err" 2>&1; then exit 1; fi
grep -Fq 'running rule conflicts' "$work/sync.err"
rule disable sync-good
rules | grep -Fq 'sync-good  ·  Telemetry  ·  Disabled'
kill "$daemon"
wait "$daemon"
daemon=
test ! -e "$work/control/control.sock"
test ! -e "$work/status/status.sock"

"$kernox" daemon "$work/control" "$work/trusted.gpg" "$work/status" > "$work/restart.log" 2>&1 &
daemon=$!
sync_rules --startup | grep -Fq 'Loaded 1 detection(s)'
rules | grep -Fq 'sync-good  ·  Telemetry  ·  Enabled'
if rules | grep -Fq sync-next; then exit 1; fi

if [ -x build/kernox-dashboard ]; then
    mkdir "$work/install"
    if DESTDIR="$work/install" sh manage.sh install --bundles "$work/sync-input" > "$work/install.err" 2>&1; then exit 1; fi
    grep -Fq 'requires a local rule archive or bundle directory and a system installation' "$work/install.err"
    DESTDIR="$work/install" sh manage.sh install </dev/null
    test -x "$work/install/usr/local/bin/kernox"
    test -x "$work/install/usr/local/bin/kernox-network"
    test ! -e "$work/install/etc/systemd/system/kernox-ktls-prevention.service"
    test ! -e "$work/install/etc/kernox/maintainers.gpg"
    mkdir -p "$work/unsafe/etc" "$work/config-target"
    ln -s "$work/config-target" "$work/unsafe/etc/kernox"
    if DESTDIR="$work/unsafe" sh manage.sh install "$work/trusted.gpg" > "$work/install.err" 2>&1; then exit 1; fi
    grep -Fq 'configuration directory must be trusted' "$work/install.err"
    DESTDIR="$work/install" sh manage.sh install "$work/trusted.gpg"
    DESTDIR="$work/install" sh manage.sh install "$work/trusted.gpg"
    test -x "$work/install/usr/local/bin/kernox-sync"
    test -f "$work/install/usr/share/gnome-shell/extensions/kernox-panel@local.kernox/extension.js"
    DESTDIR="$work/install" sh manage.sh install </dev/null
    cmp "$work/trusted.gpg" "$work/install/etc/kernox/maintainers.gpg"
    grep -Fxq "DASHBOARD_GROUP=$(id -g)" "$work/install/etc/kernox/service.conf"
    if DESTDIR="$work/install" sh manage.sh install "$work/other.gpg" > "$work/install.err" 2>&1; then exit 1; fi
    grep -Fq 'Existing trust differs' "$work/install.err"
    DESTDIR="$work/install" sh manage.sh uninstall
    test ! -e "$work/install/usr/local/bin/kernox"
    test ! -e "$work/install/usr/local/bin/kernox-network"
    test ! -e "$work/install/usr/local/bin/kernox-ktls-guard"
    test ! -e "$work/install/etc/systemd/system/kernox-ktls-prevention.service"
    test ! -e "$work/install/usr/share/gnome-shell/extensions/kernox-panel@local.kernox"
    test -s "$work/install/etc/kernox/maintainers.gpg"
fi

# A signed retired package cannot load directly or through synchronization.
sh tools/prepare-package.sh build/alert-fixture.bpf.o "$work/web" kernox-web-shell-v1 web-shell 1 behavior
gpg_cmd --detach-sign --local-user 'Kernox Test Trusted' \
    --output "$work/web/manifest.sig" "$work/web/manifest"
reject 'web-shell rule is retired' "$work/web"
mkdir "$work/web-input"
cp -R "$work/web" "$work/web-input/"
if sync_rules "$work/web-input" > "$work/web.err" 2>&1; then exit 1; fi
grep -Fq 'web-shell rule is retired' "$work/web.err"
if "$kernox" inventory "$work/status" | grep -q '^web-shell'; then exit 1; fi

sh tools/prepare-package.sh build/alert-fixture.bpf.o "$work/retired-review" \
    kernox-alert-v1 candidate-CVE-2026-98532 1 alert
gpg_cmd --detach-sign --local-user 'Kernox Test Trusted' \
    --output "$work/retired-review/manifest.sig" "$work/retired-review/manifest"
reject '2026 review candidate rules are retired' "$work/retired-review"
if sync_rules "$work/retired-review" > "$work/retired-review.err" 2>&1; then exit 1; fi
grep -Fq '2026 review candidate rules are retired' "$work/retired-review.err"
if "$kernox" inventory "$work/status" | grep -q '^candidate-CVE-2026-'; then exit 1; fi

# Old approved stores can carry this rule after its signer has been rotated out.
mkdir "$work/sync-state/bundles/retired"
cp -R "$work/web" "$work/retired-review" "$work/sync-state/bundles/retired/"
gpg_cmd --yes --detach-sign --local-user 'Kernox Test Unknown' \
    --output "$work/sync-state/bundles/retired/web/manifest.sig" "$work/web/manifest"

package extra extra 1 telemetry 'Kernox Test Trusted'
load "$work/extra"

# A 16-bundle approved set must still be restored as one signed batch.
mkdir "$work/capacity"
for index in $(seq 1 15); do
    package "capacity-$index" "capacity-$index" 1 telemetry 'Kernox Test Trusted'
    mv "$work/capacity-$index" "$work/capacity/"
done
# The running daemon has a manually loaded rule, so the complete 16-rule set cannot
# fit until restart. Rejected sync must not persist or partly activate it.
if sync_rules "$work/capacity" > "$work/capacity.err" 2>&1; then exit 1; fi
grep -Fq 'combined running and approved set exceeds the 16-bundle limit' "$work/capacity.err"
if rules | grep -Fq 'capacity-'; then exit 1; fi
kill "$daemon"
wait "$daemon"
daemon=
"$kernox" daemon "$work/control" "$work/trusted.gpg" "$work/status" > "$work/capacity.log" 2>&1 &
daemon=$!
sync_rules --startup | grep -Fq 'Loaded 1 detection(s)'
sync_rules "$work/capacity" | grep -Fq 'Loaded 15 detection(s)'
test "$("$kernox" inventory "$work/status" | wc -l)" -eq 16
mkdir "$work/capacity-overflow"
cp -R "$work/sync-next" "$work/capacity-overflow/"
if sync_rules "$work/capacity-overflow" > "$work/capacity.err" 2>&1; then exit 1; fi
grep -Fq '16-bundle atomic startup limit' "$work/capacity.err"
printf "Capacity checks passed\n"
kill "$daemon"
wait "$daemon"
daemon=
"$kernox" daemon "$work/control" "$work/trusted.gpg" "$work/status" > "$work/capacity-restart.log" 2>&1 &
daemon=$!
sync_rules --startup | grep -Fq 'Loaded 16 detection(s)'
test "$("$kernox" inventory "$work/status" | wc -l)" -eq 16

kill "$daemon"
wait "$daemon"
daemon=
sh tools/prepare-package.sh build/alert-fixture.bpf.o "$work/signed-alert" kernox-alert-v1 fixture-exec 1 alert
gpg_cmd --detach-sign --local-user 'Kernox Test Trusted' \
    --output "$work/signed-alert/manifest.sig" "$work/signed-alert/manifest"
"$kernox" daemon "$work/control" "$work/trusted.gpg" "$work/status" > "$work/alert.log" 2>&1 &
daemon=$!
mkdir "$work/alert-sync"
mv "$work/signed-alert" "$work/alert-sync/"
# Use a fresh approved set so this test does not consume the capacity fixture.
mv "$work/sync-state" "$work/capacity-state"
mkdir -m 0700 "$work/sync-state"
sync_rules --startup
sync_rules "$work/alert-sync" | grep -Fq 'Loaded 1 detection(s)'
"$kernox" events "$work/status" | grep -Fq '"source":"fixture-exec","monotonic_ns":400'
"$kernox" dashboard "$work/status" --snapshot | grep -q '^signed-alert[[:space:]]'


if [ -x build/kernox-dashboard ]; then
    prepare_fault_fixtures "$work/fault-signatures"
    # Unrelated files in a bundle must never be included in a release archive.
    cp "$work/trusted.gpg" "$work/alert-sync/signed-alert/extra.gpg"
    python3 -B tools/kernox-release "$work/trusted.gpg" "$work/alert-sync" "$work/release.tar.gz" \
        --ebpf-faults "$work/fault-signatures"
    (cd "$work" && sha256sum --check release-SHA256SUMS)
    mkdir "$work/checksums"
    cp "$work/release-SHA256SUMS" "$work/release-rules.tar.gz" "$work/checksums/"
    (cd "$work/checksums" && sha256sum --check --ignore-missing release-SHA256SUMS)
    printf x >> "$work/checksums/release-rules.tar.gz"
    if (cd "$work/checksums" && sha256sum --check --ignore-missing release-SHA256SUMS); then exit 1; fi
    tar -tzf "$work/release.tar.gz" > "$work/release-members"
    grep -Fxq 'Kernox/packaging/runtime-deps.sh' "$work/release-members"
    test "$(grep -Ec '^Kernox/bundles/[0-9]+/manifest.sig$' "$work/release-members")" -eq 6
    grep -Fxq 'Kernox/manage.sh' "$work/release-members"
    test "$(grep -E '\.gpg$' "$work/release-members")" = Kernox/packaging/release-maintainers.gpg
    if grep -Eq '/tests/|/diagnostics/|kernox-diagnostics' "$work/release-members"; then exit 1; fi
    tar -tzf "$work/release-rules.tar.gz" > "$work/rule-members"
    sed -n 's|^Kernox/\(bundles/.*\)|\1|p' "$work/release-members" > "$work/expected-rule-members"
    cmp "$work/expected-rule-members" "$work/rule-members"
    sync_rules --check "$work/release-rules.tar.gz" > "$work/verified-rules"
    test "$(grep -c '^Verified ' "$work/verified-rules")" -eq 6
    mkdir "$work/extract" "$work/release-install"
    tar -xzf "$work/release.tar.gz" -C "$work/extract"
    legacy="$work/release-install"
    mkdir -p "$legacy/etc/systemd/system" "$legacy/usr/local/bin" \
        "$legacy/var/lib/kernox/diagnostics" "$legacy/var/lib/kernox/bundles" "$legacy/run/kernox-diagnostics"
    touch "$legacy/etc/systemd/system/kernox-diagnostics.service" \
        "$legacy/usr/local/bin/kernox-diagnostics" "$legacy/var/lib/kernox/diagnostics/active.json" \
        "$legacy/var/lib/kernox/bundles/preserve"
    test -x "$work/extract/Kernox/manage.sh"
    "$work/extract/Kernox/manage.sh" load --help | grep -Fq 'RULE_ARCHIVE_OR_DIRECTORY'
    (cd "$work/extract/Kernox" && DESTDIR="$work/release-install" sh manage.sh install)
    cmp "$work/trusted.gpg" "$work/release-install/etc/kernox/maintainers.gpg"
    test -x "$work/release-install/usr/local/bin/kernox"
    test -x "$work/release-install/usr/local/bin/kernox-network"
    DESTDIR="$work/release-install" "$work/release-install/usr/local/bin/kernox-manage" \
        update --check "$work/release-rules.tar.gz" > "$work/installed-verified-rules"
    cmp "$work/verified-rules" "$work/installed-verified-rules"
    test ! -e "$legacy/etc/systemd/system/kernox-diagnostics.service"
    test ! -e "$legacy/usr/local/bin/kernox-diagnostics"
    test ! -e "$legacy/var/lib/kernox/diagnostics"
    test ! -e "$legacy/run/kernox-diagnostics"
    test -f "$legacy/var/lib/kernox/bundles/preserve"
    cp "$work/other.gpg" "$work/extract/Kernox/packaging/release-maintainers.gpg"
    (cd "$work/extract/Kernox" && DESTDIR="$work/release-install" sh manage.sh install)
    cmp "$work/trusted.gpg" "$work/release-install/etc/kernox/maintainers.gpg"
    mkdir "$work/wrong-release-trust"
    if (cd "$work/extract/Kernox" && DESTDIR="$work/wrong-release-trust" sh manage.sh install) \
        > "$work/release.err" 2>&1; then exit 1; fi
    grep -Fq 'signature verification failed' "$work/release.err"
    test ! -e "$work/wrong-release-trust/etc/kernox/maintainers.gpg"

    gpg_cmd --pinentry-mode loopback --passphrase '' --export-secret-keys 'Kernox Test Trusted' > "$work/secret.gpg"
    if python3 -B tools/kernox-release "$work/secret.gpg" "$work/alert-sync" \
        "$work/secret-release.tar.gz" > "$work/release.err" 2>&1; then exit 1; fi
    grep -Fq 'use a public-key export only' "$work/release.err"
    test ! -e "$work/secret-release.tar.gz"
    test ! -e "$work/secret-release-rules.tar.gz"
    test ! -e "$work/secret-release-SHA256SUMS"

    printf x >> "$work/alert-sync/signed-alert/sensor.bpf.o"
    if python3 -B tools/kernox-release "$work/trusted.gpg" "$work/alert-sync" \
        "$work/rejected.tar.gz" > "$work/release.err" 2>&1; then exit 1; fi
    grep -Fq 'sensor digest mismatch' "$work/release.err"
    test ! -e "$work/rejected.tar.gz"
    test ! -e "$work/rejected-rules.tar.gz"
fi

package sync-good-v2 sync-good 2 telemetry 'Kernox Test Trusted'
package sync-good-v3 sync-good 3 telemetry 'Kernox Test Trusted'
package sync-good-conflict sync-good 2 privilege 'Kernox Test Trusted'
python3 -B - "$kernox" "$work" <<'PY'
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
from types import SimpleNamespace

kernox, work = sys.argv[1], Path(sys.argv[2])
sync = runpy.run_path("tools/kernox-sync")
state = work / "upgrade"
state.mkdir(mode=0o700)
control, dashboard = state / "control", state / "status"
control.mkdir(mode=0o700)
dashboard.mkdir(mode=0o700)
keyring = work / "trusted.gpg"
args = SimpleNamespace(kernox=kernox, keyring=str(keyring), state=state,
                       control=str(control), dashboard=str(dashboard), startup=False, update=True)
daemon = None
restarts = 0


def stop():
    if daemon is not None and daemon.poll() is None:
        daemon.terminate()
        daemon.wait(timeout=5)


def restart():
    global daemon, restarts
    stop()
    restarts += 1
    daemon = subprocess.Popen([kernox, "daemon", control, keyring, dashboard],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run([sys.executable, "-B", "tools/kernox-sync", "--startup",
                    "--kernox", kernox, "--keyring", keyring, "--state", state,
                    "--control", control, "--dashboard", dashboard],
                   check=True, capture_output=True, text=True)


def update(source):
    args.source = source
    sync["synchronize"](args)


def version():
    return sync["installed"](args)["sync-good"][0]


sync["synchronize"].__globals__["restart_service"] = restart
try:
    restart()
    update(work / "sync-good")
    assert version() == "1" and restarts == 1
    archive = work / "upgrade-rules.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(work / "sync-good-v2", arcname="bundles/1")
    update(archive)
    assert version() == "2" and restarts == 2
    update(archive)
    assert version() == "2" and restarts == 2
    for package in ("sync-good", "sync-good-conflict"):
        try:
            update(work / package)
        except ValueError as error:
            assert "requires a higher signed version" in str(error), error
        else:
            raise AssertionError("downgrade or same-version change accepted")
    rejected = work / "rejected-update.tar.gz"
    with tarfile.open(rejected, "w:gz") as tar:
        tar.add(work / "sync-good-v3", arcname="bundles/1")
        tar.add(work / "fail", arcname="bundles/2")
    try:
        update(rejected)
    except subprocess.CalledProcessError as error:
        assert "simulated attachment failure" in error.stderr, error.stderr
    else:
        raise AssertionError("unattachable rule set was accepted")
    assert version() == "2" and restarts == 4
    assert not (state / "bundles.rollback").exists()
    restart()
    assert version() == "2"
    bad_archive = work / "unexpected-update.tar.gz"
    with tarfile.open(bad_archive, "w:gz") as tar:
        tar.add(work / "sync-good-v2", arcname="unexpected")
    try:
        update(bad_archive)
    except ValueError as error:
        assert "unexpected rule archive path" in str(error), error
    else:
        raise AssertionError("unexpected archive member accepted")
    assert version() == "2" and restarts == 5
    print("PASS: release rule update, idempotency, version checks and rollback.")
finally:
    stop()
PY
