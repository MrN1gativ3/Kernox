#!/bin/sh
set -eu

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
root="$work/root"
mkdir -p "$root/etc/kernox/ktls-prevention" "$root/var/lib/kernox/bundles" \
    "$root/run/kernox" "$root/usr/local/bin" "$root/var/lib/other" "$work/source"
touch "$root/etc/kernox/maintainers.gpg" "$root/etc/kernox/enforcement.gpg" \
    "$root/etc/kernox/ktls-prevention/manifest" "$root/var/lib/kernox/bundles/approved" \
    "$root/var/lib/kernox/alerts.v2" "$root/run/kernox/state" "$root/usr/local/bin/kernox" \
    "$root/var/lib/other/keep" "$work/source/signing.key"

if DESTDIR="$root" sh uninstall.sh --purge extra >/dev/null 2>&1; then exit 1; fi
test -f "$root/usr/local/bin/kernox"
DESTDIR="$root" sh uninstall.sh
test ! -e "$root/usr/local/bin/kernox"
test -f "$root/etc/kernox/enforcement.gpg"
test -f "$root/var/lib/kernox/bundles/approved"
test -f "$root/var/lib/kernox/alerts.v2"

mkdir -p "$work/unsafe" "$work/outside/kernox"
touch "$work/outside/kernox/keep"
ln -s "$work/outside" "$work/unsafe/etc"
if DESTDIR="$work/unsafe" sh uninstall.sh --purge >/dev/null 2>&1; then exit 1; fi
test -f "$work/outside/kernox/keep"

DESTDIR="$root" sh uninstall.sh --purge
DESTDIR="$root" sh uninstall.sh --purge
test ! -e "$root/etc/kernox"
test ! -e "$root/var/lib/kernox"
test ! -e "$root/run/kernox"
test -f "$root/var/lib/other/keep"
test -f "$work/source/signing.key"
