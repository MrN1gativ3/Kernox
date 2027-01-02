#!/bin/sh
set -eu

usage() {
    cat <<'HELP'
Usage: ./release.sh
       ./release.sh prepare

Set SIGNER_FINGERPRINT and PUBLIC_KEYRING to build, test, sign, and package
a release locally. Use prepare to build and test without signing.
HELP
}

case "$#" in 0|1) ;; *) usage >&2; exit 2 ;; esac
case "${1:-}" in
    prepare)
        cd -- "$(dirname -- "$0")"
        ./build.sh test --prevention
        exec ./build.sh bundle --unified
        ;;
    -h|--help) usage; exit 0 ;;
    '') ;;
    *) usage >&2; exit 2 ;;
esac

fingerprint=${SIGNER_FINGERPRINT:-}
case "$fingerprint" in
    ''|*[!0-9A-Fa-f]*) echo 'Set SIGNER_FINGERPRINT to the full fingerprint.' >&2; exit 2 ;;
esac
if [ "${#fingerprint}" -ne 40 ] && [ "${#fingerprint}" -ne 64 ]; then
    echo 'Set SIGNER_FINGERPRINT to the full fingerprint.' >&2
    exit 2
fi
keyring=$(realpath -e -- "${PUBLIC_KEYRING:?Set PUBLIC_KEYRING to the public verification keyring}")
cd -- "$(dirname -- "$0")"
version=$(sed -n 's/^#define KERNOX_VERSION "\([^"]*\)"$/\1/p' src/version.h)
printf '%s\n' "$version" | LC_ALL=C grep -Exq 'v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$' ||
    { echo 'Set a valid release version in src/version.h.' >&2; exit 2; }
base="kernox-$version-$(uname -m)"
output="release-staging/$base"
mkdir -p release-staging
exec 8>release-staging/.lock
flock 8
if [ -e "$output" ] || [ -L "$output" ]; then
    printf 'Release output already exists: %s\n' "$output" >&2
    exit 1
fi
work=$(mktemp -d release-staging/.kernox-release.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
python3 -B - "$keyring" "$work/verification.gpg" <<'PYTHON'
from pathlib import Path
import runpy
import sys

runpy.run_path("tools/kernox-sync")["stage_public_key"](sys.argv[1], Path(sys.argv[2]))
PYTHON
keyring="$PWD/$work/verification.gpg"
./release.sh prepare
test "$(build/kernox --version)" = "Kernox $version"

# Snapshot the prepared catalog and packages under the bundle writer's lock.
(
    flock 9
    cp -R bundle-output/unified "$work/bundle"
) 9>bundle-output/.lock
bundle="$work/bundle"
sign() {
    gpg --batch --local-user "$fingerprint" --detach-sign --output "$2" "$1"
}
sign "$bundle/catalog" "$work/catalog.sig"
gpgv --keyring "$keyring" "$work/catalog.sig" "$bundle/catalog"
for package in "$bundle"/alerts/* "$bundle"/prevention/* "$bundle"/module-policies/*; do
    cp -- "$bundle/catalog" "$package/catalog"
    cp -- "$work/catalog.sig" "$package/manifest.sig"
done
tools/kernox-module-policy --keyring "$keyring" \
    "$bundle/module-policies/esp" "$bundle/module-policies/rxrpc" >/dev/null

assets="$work/assets"
mkdir "$assets"
python3 -B tools/kernox-release "$keyring" "$bundle/alerts" "$assets/$base.tar.gz" \
    --external-keyring --prevention "$bundle/prevention"
tar -czf "$assets/$base-module-policies.tar.gz" -C "$bundle" module-policies
(
    cd "$assets"
    sha256sum "$base-module-policies.tar.gz" >> "$base-SHA256SUMS"
    sign "$base-SHA256SUMS" "$base-SHA256SUMS.sig"
    gpgv --keyring "$keyring" "$base-SHA256SUMS.sig" "$base-SHA256SUMS"
    sha256sum --check "$base-SHA256SUMS"
)
mv --no-clobber -T -- "$assets" "$output"
test ! -e "$assets" || { echo 'Release output changed during packaging.' >&2; exit 1; }
printf 'Release assets ready in %s\n' "$output"
