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
gpg_cmd --export "Kernox Test Unknown" > "$work/other.gpg"
test -s "$work/trusted.gpg"
if [ "${3:-}" = signing ]; then
    guard=$4
    alert_object=$5
    enforce_package() {
        sh tools/prepare-package.sh "$2" "$work/$1" kernox-ktls-policy-v1 ktls-scope 1 "$3"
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

    enforce_package unsigned "$object" enforce
    reject_enforcement 'missing or invalid package member' "$work/trusted.gpg" "$work/unsigned"
    enforce_package valid "$object" enforce
    sign_package valid
    "$guard" --verify-package "$work/trusted.gpg" "$work/valid"
    reject_enforcement 'signature verification failed' "$work/other.gpg" "$work/valid"
    if "$kernox" verify-package "$work/trusted.gpg" "$work/valid" > "$work/error" 2>&1; then
        echo 'Unexpected alert-lane verification success for enforcement package' >&2
        exit 1
    fi
    grep -F 'unsupported mode' "$work/error"

    cp -R "$work/valid" "$work/tampered"
    printf x >> "$work/tampered/sensor.bpf.o"
    reject_enforcement 'sensor digest mismatch' "$work/trusted.gpg" "$work/tampered"
    enforce_package wrong-mode "$object" telemetry
    sign_package wrong-mode
    reject_enforcement 'unsupported mode' "$work/trusted.gpg" "$work/wrong-mode"
    enforce_package wrong-object "$alert_object" enforce
    sign_package wrong-object
    reject_enforcement 'unsupported enforcement object ABI' "$work/trusted.gpg" "$work/wrong-object"
    exit 0
fi
if [ "${3:-}" = cves ]; then
    set --
    # Verify the actual candidate object bytes with disposable test trust.
    for candidate in CVE-2026-99513 CVE-2026-99362 CVE-2026-143152; do
        directory="$work/candidate-$candidate"
        sh tools/prepare-package.sh "build/fault-rules/$candidate/sensor.bpf.o" "$directory" \
            kernox-alert-v1 "candidate-$candidate" 1 alert \
            "A synthetic diagnostic matched the candidate evidence." \
            'Potential kernel fault consistent with the advisory; confirm before attributing it.'
        gpg_cmd --detach-sign --local-user 'Kernox Test Trusted' \
            --output "$directory/manifest.sig" "$directory/manifest"
        "$kernox" verify-package "$work/trusted.gpg" "$directory" --identity | grep -Fq "candidate-$candidate"
        set -- "$@" "$directory"
    done

    mkdir -m 0700 "$work/history"
    "$kernox" daemon "$work/control" "$work/trusted.gpg" "$work/status" "$work/history" > "$work/cve-daemon.log" 2>&1 &
    daemon=$!
    for try in 1 2 3 4 5; do
        if "$kernox" inventory "$work/status" >/dev/null 2>&1; then break; fi
        sleep 0.1
    done
    "$kernox" load "$work/control" "$@"
    cp -R "$1" "$work/changed-description"
    sed -i 's/^description=.*/description=Modified rule wording/' "$work/changed-description/manifest"
    if "$kernox" verify-package "$work/trusted.gpg" "$work/changed-description" > "$work/error" 2>&1; then
        exit 1
    fi
    grep -Fq 'signature verification failed' "$work/error"
    "$kernox" events "$work/status" > "$work/cve.events"
    "$kernox" dashboard "$work/status" --snapshot > "$work/cve.snapshot"
    python3 -B tests/cve_alerts.py "$work/cve.events" "$work/cve.snapshot"
    if [ "${SHOW_CVE_DASHBOARD:-}" = 1 ]; then
        ./build/kernox-dashboard --synthetic "$work/status"
    else
        test "$(stat -c %a "$work/history/alerts.v1")" = 600
        kill "$daemon"
        wait "$daemon"
        "$kernox" daemon "$work/control" "$work/trusted.gpg" "$work/status" "$work/history" > "$work/history-restart.log" 2>&1 &
        daemon=$!
        for try in 1 2 3 4 5; do
            if "$kernox" dashboard "$work/status" --snapshot > "$work/restarted.snapshot" 2>/dev/null; then break; fi
            sleep 0.1
        done
        grep '^signed-alert[[:space:]]' "$work/cve.snapshot" > "$work/before"
        grep '^signed-alert[[:space:]]' "$work/restarted.snapshot" > "$work/after"
        cmp "$work/before" "$work/after"
        test -z "$("$kernox" inventory "$work/status")"
        echo 'PASS: all three alerts survived a daemon restart before any rules were reloaded.'
    fi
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
rules | grep -Fq 'second  ·  v1  ·  Privilege correlation  ·  Enabled'
if rule enable unknown > "$work/rule.err" 2>&1; then exit 1; fi
grep -Fq 'no verified rule with that ID' "$work/rule.err"
rule disable second | grep -Fxq 'Rule disabled'
rules | grep -Fq 'second  ·  v1  ·  Privilege correlation  ·  Disabled'
rules | grep -Fq 'first  ·  v1  ·  Telemetry  ·  Enabled'
"$kernox" dashboard "$work/status" --snapshot | grep -q '^coverage[[:space:]]0[[:space:]]'
test "$(alert_count)" -eq 1
rule enable second | grep -Fxq 'Rule enabled'
rules | grep -Fq 'second  ·  v1  ·  Privilege correlation  ·  Enabled'
test "$(alert_count)" -eq 2
rule disable second
if rule enable second > "$work/rule.err" 2>&1; then exit 1; fi
grep -Fq 'simulated reattachment failure' "$work/rule.err"
rules | grep -Fq 'second  ·  v1  ·  Privilege correlation  ·  Disabled'
rules | grep -Fq 'first  ·  v1  ·  Telemetry  ·  Enabled'
test "$(alert_count)" -eq 2
package sync-good sync-good 1 telemetry 'Kernox Test Trusted'
package sync-next sync-next 1 telemetry 'Kernox Test Trusted'
mkdir -m 0700 "$work/sync-state" "$work/sync-input"
sync_rules() {
    python3 -B tools/kernox-sync --kernox "$kernox" --keyring "$work/trusted.gpg" \
        --state "$work/sync-state" --control "$work/control" --dashboard "$work/status" "$@"
}
cp -R "$work/sync-good" "$work/sync-input/"
sync_rules "$work/sync-input" | grep -Fq 'Loaded 1 detection(s)'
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
rules | grep -Fq 'sync-good  ·  v1  ·  Telemetry  ·  Disabled'
kill "$daemon"
wait "$daemon"
daemon=
test ! -e "$work/control/control.sock"
test ! -e "$work/status/status.sock"

"$kernox" daemon "$work/control" "$work/trusted.gpg" "$work/status" > "$work/restart.log" 2>&1 &
daemon=$!
sync_rules --startup | grep -Fq 'Loaded 1 detection(s)'
rules | grep -Fq 'sync-good  ·  v1  ·  Telemetry  ·  Enabled'
if rules | grep -Fq sync-next; then exit 1; fi

if [ -x build/kernox-dashboard ]; then
    mkdir "$work/install"
    if DESTDIR="$work/install" sh install.sh --bundles "$work/sync-input" > "$work/install.err" 2>&1; then exit 1; fi
    grep -Fq 'requires a local bundle directory and a system installation' "$work/install.err"
    DESTDIR="$work/install" sh install.sh </dev/null
    test -x "$work/install/usr/local/bin/kernox"
    test ! -e "$work/install/etc/kernox/maintainers.gpg"
    mkdir -p "$work/unsafe/etc" "$work/config-target"
    ln -s "$work/config-target" "$work/unsafe/etc/kernox"
    if DESTDIR="$work/unsafe" sh install.sh "$work/trusted.gpg" > "$work/install.err" 2>&1; then exit 1; fi
    grep -Fq 'configuration directory must be trusted' "$work/install.err"
    DESTDIR="$work/install" sh install.sh "$work/trusted.gpg"
    DESTDIR="$work/install" sh install.sh "$work/trusted.gpg"
    test -x "$work/install/usr/local/bin/kernox-sync"
    test -f "$work/install/usr/share/gnome-shell/extensions/kernox-panel@local.kernox/extension.js"
    DESTDIR="$work/install" sh install.sh </dev/null
    cmp "$work/trusted.gpg" "$work/install/etc/kernox/maintainers.gpg"
    grep -Fxq "DASHBOARD_GROUP=$(id -g)" "$work/install/etc/kernox/service.conf"
    if DESTDIR="$work/install" sh install.sh "$work/other.gpg" > "$work/install.err" 2>&1; then exit 1; fi
    grep -Fq 'Existing trust differs' "$work/install.err"
    DESTDIR="$work/install" sh uninstall.sh
    test ! -e "$work/install/usr/local/bin/kernox"
    test ! -e "$work/install/usr/share/gnome-shell/extensions/kernox-panel@local.kernox"
    test -s "$work/install/etc/kernox/maintainers.gpg"
fi

# Signed behavior is a separate sensor ABI and never claims a CVE.
sh tools/prepare-package.sh build/web_shell.bpf.o "$work/web" kernox-web-shell-v1 web-shell 1 behavior
gpg_cmd --detach-sign --local-user 'Kernox Test Trusted' \
    --output "$work/web/manifest.sig" "$work/web/manifest"
sh tools/prepare-package.sh build/web_shell.bpf.o "$work/web-fake" kernox-web-shell-v1 CVE-2026-12345 1 behavior
gpg_cmd --detach-sign --local-user 'Kernox Test Trusted' \
    --output "$work/web-fake/manifest.sig" "$work/web-fake/manifest"
reject 'unsupported mode' "$work/web-fake"
load "$work/web"
reject 'duplicate detection ID' "$work/web"
"$kernox" dashboard "$work/status" --snapshot > "$work/web.snapshot"
grep -q '^web-alert[[:space:]]' "$work/web.snapshot"
"$kernox" events "$work/status" > "$work/web.events"
python3 - "$work/web.events" <<'PY'
import json
import sys

with open(sys.argv[1]) as events:
    hits = [event for line in events if (event := json.loads(line))["event"] == "web_service_shell_exec"]
assert hits == [{
    "event": "web_service_shell_exec",
    "classification": "alert",
    "source": "web-shell",
    "monotonic_ns": 300,
    "pid": 23, "tid": 23, "uid": 33, "ppid": 21,
    "parent_family": "php-fpm", "shell_name": "dash",
    "description": "A shell executed with an immediate parent that matched a web service task name.",
    "potential": "Potential unexpected shell activity. Legitimate application tasks can also match.",
}]
PY

# A 16-bundle approved set must still be restored as one signed batch.
mkdir "$work/capacity"
for index in $(seq 1 15); do
    package "capacity-$index" "capacity-$index" 1 telemetry 'Kernox Test Trusted'
    mv "$work/capacity-$index" "$work/capacity/"
done
# The running daemon still has web-shell, so the complete 16-rule set cannot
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

mkdir "$work/diagnostic"
python3 -B tests/diagnostics.py "$work/diagnostic/rule.json"
gpg_cmd --detach-sign --local-user 'Kernox Test Trusted' \
    --output "$work/diagnostic/rule.json.sig" "$work/diagnostic/rule.json"
python3 -B tests/diagnostics.py "$work/diagnostic" "$work/trusted.gpg" "$work/other.gpg"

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
    # Unrelated files in a bundle must never be included in a release archive.
    cp "$work/trusted.gpg" "$work/alert-sync/signed-alert/extra.gpg"
    python3 -B tools/kernox-release "$work/trusted.gpg" "$work/alert-sync" "$work/release.tar.gz"
    tar -tzf "$work/release.tar.gz" > "$work/release-members"
    grep -Fxq 'Kernox/bundles/1/manifest.sig' "$work/release-members"
    if grep -Eq '\.gpg$|/tests/' "$work/release-members"; then exit 1; fi
    mkdir "$work/extract" "$work/release-install"
    tar -xzf "$work/release.tar.gz" -C "$work/extract"
    (cd "$work/extract/Kernox" && DESTDIR="$work/release-install" sh install.sh </dev/null)
    test -x "$work/release-install/usr/local/bin/kernox"
    printf x >> "$work/alert-sync/signed-alert/sensor.bpf.o"
    if python3 -B tools/kernox-release "$work/trusted.gpg" "$work/alert-sync" \
        "$work/rejected.tar.gz" > "$work/release.err" 2>&1; then exit 1; fi
    grep -Fq 'sensor digest mismatch' "$work/release.err"
    test ! -e "$work/rejected.tar.gz"
fi
