#!/bin/sh
set -eu

usage() {
    echo 'Usage: update.sh [--check] [BUNDLE_OR_DIRECTORY]'
    echo 'Load signed rules into the running Kernox service.'
    echo 'Use --check to verify signatures and digests without loading.'
    echo 'The default source is bundles/ or bundle-output/signatures beside this script.'
}

check=
case "${1:-}" in
    -h|--help) usage; exit 0 ;;
    --check) check=--check; shift ;;
esac
if [ "$#" -gt 1 ]; then
    usage >&2
    exit 2
fi

source=${1:-}
if [ "$#" -eq 0 ]; then
    script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
    source="$script_dir/bundles"
    if [ ! -d "$source" ]; then
        source="$script_dir/bundle-output/signatures"
    fi
fi
if [ ! -d "$source" ]; then
    echo 'Provide a signed bundle directory or a directory containing signed bundles.' >&2
    exit 2
fi
if [ "$(id -u)" -ne 0 ]; then
    echo 'Run update.sh with sudo to access the installed trust settings.' >&2
    exit 1
fi
if [ ! -x /usr/local/bin/kernox-sync ] || [ ! -s /etc/kernox/maintainers.gpg ]; then
    echo 'Install Kernox and configure the trusted maintainer keyring before loading rules.' >&2
    exit 1
fi
if [ -n "$check" ]; then
    exec /usr/local/bin/kernox-sync --check -- "$source"
fi
if [ ! -S /run/kernox/control/control.sock ]; then
    echo 'Start kernox.service before loading rules with update.sh.' >&2
    exit 1
fi

exec /usr/local/bin/kernox-sync -- "$source"
