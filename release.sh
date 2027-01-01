#!/bin/sh
set -eu

usage() {
    cat <<'HELP'
Usage: ./release.sh prepare
       ./release.sh package CATALOG_ATTESTATION

Prepare builds and tests the application and writes one rule catalog.
The tagged GitHub release workflow attests that catalog before packaging.
HELP
}

cd -- "$(dirname -- "$0")"
case "${1:-}" in
    prepare)
        [ "$#" -eq 1 ] || { usage >&2; exit 2; }
        ./build.sh test --prevention
        exec ./build.sh bundle --unified
        ;;
    package)
        [ "$#" -eq 2 ] || { usage >&2; exit 2; }
        proof=$(realpath -e -- "$2")
        bundle=bundle-output/unified
        version=$(build/kernox --version)
        base="release-staging/kernox-${version#Kernox }-$(uname -m)"
        work=$(mktemp -d)
        trap 'rm -rf -- "$work"' EXIT
        gh attestation trusted-root --hostname github.com > "$work/roots.jsonl"
        python3 -B - "$bundle/catalog" "$proof" "$work/roots.jsonl" <<'PYTHON'
import runpy
import sys
runpy.run_path("tools/kernox-sync")["github_attestation"](*sys.argv[1:])
PYTHON
        for package in "$bundle"/alerts/* "$bundle"/prevention/* "$bundle"/module-policies/*; do
            cp -- "$bundle/catalog" "$package/catalog"
            cp -- "$proof" "$package/attestation.jsonl"
        done
        tools/kernox-module-policy --trust "$work/roots.jsonl" \
            "$bundle/module-policies/esp" "$bundle/module-policies/rxrpc" >/dev/null
        mkdir -p release-staging
        python3 -B tools/kernox-release "$work/roots.jsonl" "$bundle/alerts" "$base.tar.gz" \
            --attested --prevention "$bundle/prevention"
        tar -czf "$base-module-policies.tar.gz" -C "$bundle" module-policies
        ;;
    ''|-h|--help) usage ;;
    *) usage >&2; exit 2 ;;
esac
