#!/bin/sh
set -eu

usage() {
    cat <<'HELP'
Usage: build.sh [--prevention] [MAKE_ARGS]
       build.sh bundle [--unified | --ebpf-faults | --scoped-prevention]
       build.sh policies
       build.sh release prepare
       build.sh release package CATALOG_ATTESTATION
       build.sh test [--prevention]

Bundle preparation is local. The tagged GitHub workflow attests release catalogs.
HELP
}

stage_bundles() {
    mkdir -p bundle-output
    exec 9>bundle-output/.lock
    flock 9
    stage=$(mktemp -d "$PWD/bundle-output/.staging.XXXXXX")
    cleanup=yes
    trap 'if [ "$cleanup" = yes ]; then rm -rf -- "$stage"; fi' EXIT
}

exchange_bundles() {
    python3 -B -c 'import runpy, sys; runpy.run_path("tools/kernox-sync")["exchange"](*sys.argv[1:])' "$@"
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
        exchange_bundles "$candidate" "$output"
        cleanup=no
        if ! python3 -B -c 'import os, sys; os.rename(*sys.argv[1:])' "$candidate" "$archive/$number"; then
            if exchange_bundles "$candidate" "$output"; then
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
    [ "$#" -eq 0 ] || { usage >&2; exit 2; }
    cd -- "$(dirname -- "$0")"
    if [ ! -f build/ktls.bpf.o ] || { [ -n "$fingerprint" ] && [ ! -x build/kernox ]; }; then
        echo 'Run ./build.sh first.' >&2
        exit 1
    fi
    stage_bundles
    candidate="$stage/bundle"
    bundle="$candidate/dirty-wrap"
    prepare_privilege_alert "$bundle"
    publish_bundle signatures "$candidate"
    printf 'Alert bundles: %s\n' "$output"
)

fault_bundles_command() (
    [ "$#" -eq 0 ] || { usage >&2; exit 2; }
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
    done
    publish_bundle fault-signatures "$candidate"
    printf 'eBPF fault bundles: %s\n' "$output"
)

policies_command() (
    [ "$#" -eq 0 ] || { usage >&2; exit 2; }
    cd -- "$(dirname -- "$0")"
    stage_bundles
    make "POLICY_OUTPUT=$stage" package-copy-fail-prevention package-esp-prevention package-rxrpc-prevention
    for policy in copy-fail-prevention esp-prevention rxrpc-prevention; do
        publish_bundle "$policy" "$stage/$policy"
        printf 'Prevention bundle: %s\n' "$output"
    done
)

scoped_bundles_command() (
    [ "$#" -eq 0 ] || { usage >&2; exit 2; }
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
    done
    publish_bundle scoped-prevention "$candidate"
    printf 'Scoped prevention bundles: %s\n' "$output"
)

unified_bundles_command() (
    [ "$#" -eq 0 ] || { usage >&2; exit 2; }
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

    policies="$candidate/module-policies"
    mkdir -p "$policies/esp" "$policies/rxrpc"
    cp detections/CVE-2026-43284/esp.policy "$policies/esp/manifest"
    cp detections/CVE-2026-43500/rxrpc.policy "$policies/rxrpc/manifest"
    {
        printf 'kernox-bundle-v1\n'
        sha256sum "$alerts"/*/manifest "$prevention"/*/manifest "$policies"/*/manifest |
            cut -d ' ' -f 1 | LC_ALL=C sort -u
    } > "$candidate/catalog"
    publish_bundle unified "$candidate"
    printf 'Prepared unified rule catalog in %s\n' "$output"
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
        exec "$(dirname -- "$0")/release.sh" "$@"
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
