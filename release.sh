#!/bin/sh
set -eu

usage() {
    cat <<'HELP'
Usage: ./release.sh [--with-prevention]

Set SIGNER_FINGERPRINT and PUBLIC_KEYRING on the signing machine first.
The script builds and tests Kernox, signs the rules, and creates the
application archive, rule archive, and checksums in release-staging/.
HELP
}

case "${1:-}" in
    -h|--help) usage; exit 0 ;;
    ''|--with-prevention) ;;
    *) usage >&2; exit 2 ;;
esac
if [ "$#" -gt 1 ]; then
    usage >&2
    exit 2
fi
if [ -z "${SIGNER_FINGERPRINT:-}" ] || [ -z "${PUBLIC_KEYRING:-}" ]; then
    usage >&2
    exit 2
fi
keyring=$(realpath -e -- "$PUBLIC_KEYRING")
cd -- "$(dirname -- "$0")"

if [ "${1:-}" = --with-prevention ]; then
    ./build.sh test --prevention
    ./build.sh bundle --unified --sign "$SIGNER_FINGERPRINT" "$keyring"
    exec ./build.sh release "$keyring"
fi

./build.sh test
./build.sh bundle --sign "$SIGNER_FINGERPRINT" "$keyring"
exec ./build.sh release --alerts-only "$keyring"
