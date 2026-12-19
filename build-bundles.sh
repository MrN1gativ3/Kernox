#!/bin/sh
set -eu

fingerprint=
if [ "$#" -ne 0 ]; then
    if [ "$#" -ne 3 ] || [ "$1" != --sign ]; then
        echo 'Usage: build-bundles.sh [--sign MAINTAINER_FINGERPRINT VERIFIED_PUBLIC_KEYRING]' >&2
        exit 2
    fi
    fingerprint=$2
    case "$fingerprint" in
        ''|*[!0-9A-Fa-f]*) echo 'Use the full maintainer fingerprint.' >&2; exit 2 ;;
    esac
    if [ "${#fingerprint}" -ne 40 ] && [ "${#fingerprint}" -ne 64 ]; then
        echo 'Use the full maintainer fingerprint.' >&2
        exit 2
    fi
    keyring=$(realpath -e -- "$3")
fi
cd -- "$(dirname -- "$0")"
./build.sh

output=$(mktemp -d "$PWD/build/beta-bundles.XXXXXX")
complete=no
trap '[ "$complete" = yes ] || rm -rf -- "$output"' EXIT

sh tools/prepare-package.sh build/web_shell.bpf.o "$output/bundles/web-shell" \
    kernox-web-shell-v1 web-shell 2 behavior \
    'Observe shell execution with an immediate parent matching a web service task name.' \
    'Potential unexpected shell activity. Legitimate application tasks can also match.'
sh tools/prepare-package.sh build/ktls.bpf.o "$output/bundles/dirty-wrap" \
    kernox-ktls-v1 CVE-2026-145930 2 privilege \
    'Observe a change to effective UID 0 after a recent kTLS configuration attempt in the same process.' \
    'Potential privilege escalation. Authorized transitions can also match.'
for candidate in CVE-2026-99513 CVE-2026-99362 CVE-2026-143152; do
    case "$candidate" in
        CVE-2026-99513) observed='Observe a KASAN read fault in the NFS lock retry path.' ;;
        CVE-2026-99362) observed='Observe a KASAN write fault in the NFS reply path.' ;;
        CVE-2026-143152) observed='Observe a KASAN read fault in the software kTLS receive path.' ;;
    esac
    sh tools/prepare-package.sh "build/fault-rules/$candidate/sensor.bpf.o" \
        "$output/candidates/$candidate" kernox-alert-v1 "candidate-$candidate" 1 alert \
        "$observed" 'Potential kernel fault consistent with the advisory. Investigate before attributing exploitation.'
done

if [ -n "$fingerprint" ]; then
    # The KASAN candidates stay unsigned and outside the beta archive.
    for bundle in "$output"/bundles/*; do
        gpg --batch --local-user "$fingerprint" --detach-sign \
            --output "$bundle/manifest.sig" "$bundle/manifest"
        ./build/kernox verify-package "$keyring" "$bundle"
    done
    version=$(./build/kernox --version)
    archive="$output/Kernox-${version#Kernox }-beta-$(uname -m).tar.gz"
    python3 -B tools/kernox-release "$keyring" "$output/bundles" "$archive"
else
    echo 'Bundles prepared unsigned. The live installer requires a trusted signature.'
fi

complete=yes
printf 'Bundle output: %s\n' "$output"
