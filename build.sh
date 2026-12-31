#!/bin/sh
set -eu

usage() {
    cat <<'HELP'
Usage: build.sh [--prevention] [MAKE_ARGS]
       build.sh bundle [--prevention] [--sign SIGNER_FINGERPRINT PUBLIC_KEYRING]
       build.sh bundle --unified --sign SIGNER_FINGERPRINT PUBLIC_KEYRING
       build.sh bundle --ebpf-faults [--sign SIGNER_FINGERPRINT PUBLIC_KEYRING]
       build.sh bundle --scoped-prevention [--sign SIGNER_FINGERPRINT PUBLIC_KEYRING]
       build.sh policies [--sign SIGNER_FINGERPRINT PUBLIC_KEYRING]
       build.sh release [--alerts-only | --ebpf-faults] PUBLIC_KEYRING [OUTPUT_ARCHIVE]
       build.sh test [--prevention]

The release command writes the application, a separate -rules.tar.gz asset, and SHA-256 checksums.
HELP
}

missing_signing_values() {
    printf '%s\n' "$1" >&2
    if [ -f .local-signing/signing.env ]; then
        printf '%s\n' 'Load your saved values with: . ./.local-signing/signing.env' >&2
    fi
    exit 2
}

signing_options() {
    fingerprint=
    if [ "$#" -ne 0 ]; then
        if [ "$#" -ne 3 ] || [ "$1" != --sign ]; then
            usage >&2
            exit 2
        fi
        fingerprint=$2
        if [ -z "$fingerprint" ] || [ -z "$3" ]; then
            missing_signing_values 'A signing fingerprint and public keyring are required.'
        fi
        case "$fingerprint" in
            *[!0-9A-Fa-f]*) echo 'Use the full signing key fingerprint.' >&2; exit 2 ;;
        esac
        if [ "${#fingerprint}" -ne 40 ] && [ "${#fingerprint}" -ne 64 ]; then
            echo 'Use the full signing key fingerprint.' >&2
            exit 2
        fi
        keyring=$(realpath -e -- "$3")
    fi
}

stage_bundles() {
    mkdir -p bundle-output
    exec 9>bundle-output/.lock
    flock 9
    stage=$(mktemp -d "$PWD/bundle-output/.staging.XXXXXX")
    cleanup=yes
    trap 'if [ "$cleanup" = yes ]; then rm -rf -- "$stage"; fi' EXIT
}

sign_manifest() {
    gpg --batch --local-user "$fingerprint" --detach-sign \
        --output "$1/manifest.sig" "$1/manifest"
}

publish_bundle() {
    kind=$1
    candidate=$2
    output="$PWD/bundle-output/$kind"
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
}

compile_command() (
cd -- "$(dirname -- "$0")"

if [ "${1:-}" = --prevention ]; then
    shift
    set -- "$@" scoped-prevention build/afalg_deny.bpf.o
fi
exec make "$@" all dashboard
)

prepare_privilege_alert() {
    sh tools/prepare-package.sh build/ktls.bpf.o "$1" \
        kernox-ktls-v1 CVE-2026-145930 3 privilege \
        'Observe a change to effective UID 0 after a recent kTLS configuration attempt in the same process.' \
        'Potential privilege escalation. Authorized transitions can also match.'
}

prepare_fault_alert() {
    directory=$1 destination=$2
    cve=$(basename "$directory")
    {
        IFS= read -r description
        IFS= read -r potential
    } < "$directory/fault.txt"
    sh tools/prepare-package.sh "build/$cve.fault.bpf.o" "$destination" \
        kernox-x86-fault-v1 "$cve" 1 alert "$description" "$potential"
}

bundle_command() (
    signing_options "$@"
    cd -- "$(dirname -- "$0")"
    if [ ! -f build/ktls.bpf.o ] || { [ -n "$fingerprint" ] && [ ! -x build/kernox ]; }; then
        echo 'Run ./build.sh first.' >&2
        exit 1
    fi
    stage_bundles
    candidate="$stage/bundle"
    bundle="$candidate/dirty-wrap"
    prepare_privilege_alert "$bundle"
    if [ -n "$fingerprint" ]; then
        sign_manifest "$bundle"
        build/kernox verify-package "$keyring" "$bundle"
    else
        echo 'Bundles prepared unsigned. The live installer requires a trusted signature.'
    fi
    publish_bundle signatures "$candidate"
    printf 'Alert bundles: %s\n' "$output"
)

fault_bundles_command() (
    signing_options "$@"
    cd -- "$(dirname -- "$0")"
    make build/kernox fault-signatures
    stage_bundles
    candidate="$stage/fault-signatures"
    mkdir "$candidate"
    for header in detections/CVE-*/fault.h; do
        directory=$(dirname "$header")
        id=$(basename "$directory")
        bundle="$candidate/$id"
        prepare_fault_alert "$directory" "$bundle"
        if [ -n "$fingerprint" ]; then
            sign_manifest "$bundle"
            build/kernox verify-package "$keyring" "$bundle"
        fi
    done
    publish_bundle fault-signatures "$candidate"
    printf 'eBPF fault bundles: %s\n' "$output"
)

policies_command() (
    signing_options "$@"
    cd -- "$(dirname -- "$0")"
    stage_bundles
    make "POLICY_OUTPUT=$stage" package-copy-fail-prevention package-esp-prevention package-rxrpc-prevention
    if [ -n "$fingerprint" ]; then
        for policy in copy-fail-prevention esp-prevention rxrpc-prevention; do
            sign_manifest "$stage/$policy"
        done
        build/kernox-ktls-guard --verify-package "$keyring" "$stage/copy-fail-prevention"
        tools/kernox-module-policy --keyring "$keyring" "$stage/esp-prevention" "$stage/rxrpc-prevention" >/dev/null
        echo 'ESP and RxRPC policy signatures verified.'
    else
        echo 'Prevention policies prepared unsigned.'
    fi
    # Finish signing and verifying every candidate before publishing any of them.
    for policy in copy-fail-prevention esp-prevention rxrpc-prevention; do
        publish_bundle "$policy" "$stage/$policy"
        printf 'Prevention bundle: %s\n' "$output"
    done
)

scoped_bundles_command() (
    signing_options "$@"
    cd -- "$(dirname -- "$0")"
    make scoped-prevention
    stage_bundles
    candidate="$stage/scoped-prevention"
    mkdir "$candidate"
    for header in detections/CVE-*/scope.h; do
        directory=$(dirname "$header")
        cve=$(basename "$directory")
        IFS= read -r id < "$directory/scope.id"
        bundle="$candidate/$cve"
        sh tools/prepare-package.sh "build/$cve.scope.bpf.o" "$bundle" kernox-scoped-v1 "$id" 1 enforce
        if [ -n "$fingerprint" ]; then
            sign_manifest "$bundle"
            build/kernox-ktls-guard --verify-package "$keyring" "$bundle"
        fi
    done
    publish_bundle scoped-prevention "$candidate"
    printf 'Scoped prevention bundles: %s\n' "$output"
)

unified_bundles_command() (
    signing_options "$@"
    if [ -z "$fingerprint" ]; then usage >&2; exit 2; fi
    cd -- "$(dirname -- "$0")"
    make all dashboard fault-signatures scoped-prevention build/afalg_deny.bpf.o
    stage_bundles
    candidate="$stage/unified"
    alerts="$candidate/alerts"
    prevention="$candidate/prevention"
    prepare_privilege_alert "$alerts/dirty-wrap"
    for header in detections/CVE-*/fault.h; do
        directory=$(dirname "$header")
        prepare_fault_alert "$directory" "$alerts/$(basename "$directory")"
    done
    sh tools/prepare-package.sh build/afalg_deny.bpf.o "$prevention/afalg-deny" kernox-afalg-deny-v1 afalg-deny 1 enforce
    for header in detections/CVE-*/scope.h; do
        directory=$(dirname "$header")
        IFS= read -r id < "$directory/scope.id"
        sh tools/prepare-package.sh "build/$(basename "$directory").scope.bpf.o" "$prevention/$id" \
            kernox-scoped-v1 "$id" 1 enforce
    done

    {
        printf 'kernox-bundle-v1\n'
        sha256sum "$alerts"/*/manifest "$prevention"/*/manifest | cut -d ' ' -f 1 | LC_ALL=C sort -u
    } > "$stage/catalog"
    gpg --batch --local-user "$fingerprint" --detach-sign --output "$stage/catalog.sig" "$stage/catalog"
    for bundle in "$alerts"/* "$prevention"/*; do
        cp "$stage/catalog" "$bundle/catalog"
        cp "$stage/catalog.sig" "$bundle/manifest.sig"
    done
    for bundle in "$alerts"/*; do build/kernox verify-package "$keyring" "$bundle"; done
    for bundle in "$prevention"/*; do build/kernox-ktls-guard --verify-package "$keyring" "$bundle"; done
    publish_bundle unified "$candidate"
    printf 'One signed catalog covers the alert and prevention bundles in %s\n' "$output"
)

case "${1:-}" in
    bundle)
        shift
        if [ "${1:-}" = --ebpf-faults ]; then
            shift
            fault_bundles_command "$@"
        elif [ "${1:-}" = --scoped-prevention ] || [ "${1:-}" = --prevention ]; then
            shift
            scoped_bundles_command "$@"
        elif [ "${1:-}" = --unified ]; then
            shift
            unified_bundles_command "$@"
        else
            bundle_command "$@"
        fi
        ;;
    policies)
        shift
        policies_command "$@"
        ;;
    release)
        shift
        release_mode=auto
        case "${1:-}" in
            --alerts-only|--ebpf-faults) release_mode=$1; shift ;;
        esac
        if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then usage >&2; exit 2; fi
        if [ -z "$1" ]; then
            missing_signing_values 'A public verification keyring is required to package a release.'
        fi
        keyring=$(realpath -e -- "$1")
        output=
        if [ "$#" -eq 2 ]; then
            output=$(realpath -m -- "$2")
        fi
        cd -- "$(dirname -- "$0")"
        release_alerts=bundle-output/signatures
        if [ "$release_mode" = auto ] && [ -d bundle-output/unified/alerts ]; then
            release_alerts=bundle-output/unified/alerts
        fi
        if [ -z "$output" ]; then
            version=$(build/kernox --version)
            mkdir -p release-staging
            output="release-staging/kernox-${version#Kernox }-$(uname -m).tar.gz"
        fi
        set -- "$keyring" "$release_alerts" "$output"
        if [ "$release_mode" = --ebpf-faults ]; then
            set -- "$@" --ebpf-faults bundle-output/fault-signatures
        elif [ "$release_alerts" = bundle-output/unified/alerts ]; then
            set -- "$@" --prevention bundle-output/unified/prevention
        fi
        exec python3 -B tools/kernox-release "$@"
        ;;
    test)
        shift
        if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != --prevention ]; }; then
            usage >&2
            exit 2
        fi
        cd -- "$(dirname -- "$0")"
        if [ "$#" -eq 1 ]; then
            exec make dashboard test dashboard-test afalg-policy-test enforcement-signing-test
        fi
        exec make dashboard test dashboard-test
        ;;
    -h|--help) usage ;;
    *) compile_command "$@" ;;
esac
