#!/bin/sh
set -eu

prevention=no
if [ "${1:-}" = --prevention ]; then
    prevention=yes
    shift
fi
fingerprint=
if [ "$#" -ne 0 ]; then
    if [ "$#" -ne 3 ] || [ "$1" != --sign ]; then
        echo 'Usage: bundle.sh [--prevention] [--sign SIGNER_FINGERPRINT VERIFIED_PUBLIC_KEYRING]' >&2
        exit 2
    fi
    fingerprint=$2
    case "$fingerprint" in
        ''|*[!0-9A-Fa-f]*) echo 'Use the full signing key fingerprint.' >&2; exit 2 ;;
    esac
    if [ "${#fingerprint}" -ne 40 ] && [ "${#fingerprint}" -ne 64 ]; then
        echo 'Use the full signing key fingerprint.' >&2
        exit 2
    fi
    keyring=$(realpath -e -- "$3")
fi
cd -- "$(dirname -- "$0")"

kind=signatures
object=build/ktls.bpf.o
verifier=build/kernox
build_hint=./build.sh
if [ "$prevention" = yes ]; then
    kind=prevention
    object=build/ktls_deny.bpf.o
    verifier=build/kernox-ktls-guard
    build_hint='./build.sh --prevention'
fi
if [ ! -f "$object" ] || { [ -n "$fingerprint" ] && [ ! -x "$verifier" ]; }; then
    printf 'Build the required binaries and sensors with %s first.\n' "$build_hint" >&2
    exit 1
fi
mkdir -p bundle-output
exec 9>bundle-output/.lock
flock 9
output="$PWD/bundle-output/$kind"
stage=$(mktemp -d "$PWD/bundle-output/.staging.XXXXXX")
cleanup=yes
trap 'if [ "$cleanup" = yes ]; then rm -rf -- "$stage"; fi' EXIT
candidate="$stage/bundle"

if [ "$prevention" = yes ]; then
    bundle="$candidate"
    sh tools/prepare-package.sh "$object" "$bundle" kernox-ktls-deny-v1 ktls-deny 1 enforce
else
    bundle="$candidate/dirty-wrap"
    sh tools/prepare-package.sh "$object" "$bundle" \
        kernox-ktls-v1 CVE-2026-145930 3 privilege \
        'Observe a change to effective UID 0 after a recent kTLS configuration attempt in the same process.' \
        'Potential privilege escalation. Authorized transitions can also match.'
fi

if [ -n "$fingerprint" ]; then
    gpg --batch --local-user "$fingerprint" --detach-sign \
        --output "$bundle/manifest.sig" "$bundle/manifest"
    if [ "$prevention" = yes ]; then
        "$verifier" --verify-package "$keyring" "$bundle" >/dev/null
        echo 'Prevention bundle signature and contents verified.'
    else
        "$verifier" verify-package "$keyring" "$bundle"
    fi
else
    echo 'Bundles prepared unsigned. The live installer requires a trusted signature.'
fi

if [ -L "$output" ] || { [ -e "$output" ] && [ ! -d "$output" ]; }; then
    echo "Expected a regular bundle directory at $output" >&2
    exit 1
fi
if [ -d "$output" ]; then
    archive="$PWD/bundle-archive/$kind"
    mkdir -p -- "$archive"
    number=1
    while [ -e "$archive/$number" ] || [ -L "$archive/$number" ]; do
        number=$((number + 1))
    done
    mv -T --exchange --no-copy -- "$candidate" "$output"
    cleanup=no
    if ! mv -T --no-copy -- "$candidate" "$archive/$number"; then
        if mv -T --exchange --no-copy -- "$candidate" "$output"; then
            cleanup=yes
        else
            printf 'Previous bundle preserved at %s\n' "$candidate" >&2
        fi
        exit 1
    fi
    cleanup=yes
    printf 'Previous bundle archived: %s\n' "$archive/$number"
else
    mv -T -- "$candidate" "$output"
fi
if [ "$prevention" = yes ]; then
    printf 'Prevention bundle: %s\n' "$output"
else
    printf 'Alert bundles: %s\n' "$output"
fi
