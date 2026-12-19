#!/bin/sh
set -eu
if [ "$#" -ne 0 ]; then
    echo 'Usage: uninstall.sh (keeps trusted keys, configuration and approved bundles)' >&2
    exit 2
fi
root=${DESTDIR:-}
if [ -n "$root" ]; then
    test -d "$root"
    root=$(realpath -- "$root")
    test "$root" != /
elif [ "$(id -u)" -ne 0 ]; then
    echo 'System removal requires an administrator.' >&2
    exit 1
elif [ -f /etc/systemd/system/kernox.service ]; then
    systemctl disable --now kernox.service
fi
rm -f -- "$root/usr/local/bin/kernox" "$root/usr/local/bin/kernox-dashboard" \
    "$root/usr/local/bin/kernox-sync" "$root/usr/local/bin/kernox-exposure" \
    "$root/usr/local/bin/kernox-diagnostics" \
    "$root/usr/local/share/kernox/exposure.tsv" \
    "$root/usr/local/share/applications/local.kernox.Dashboard.desktop" \
    "$root/usr/local/share/icons/hicolor/scalable/apps/local.kernox.Dashboard.svg" \
    "$root/etc/systemd/system/kernox.service"
if [ -z "$root" ]; then
    sh packaging/notify-desktop.sh uninstall
fi
panel="$root/usr/share/gnome-shell/extensions/kernox-panel@local.kernox"
if [ -d "$panel" ] && [ ! -L "$panel" ]; then
    rm -f -- "$panel/extension.js" "$panel/metadata.json" "$panel/panel-symbolic.svg"
    rmdir -- "$panel" 2>/dev/null || :
fi
if [ -z "$root" ]; then
    systemctl daemon-reload
fi
echo 'Kernox removed. Trusted keys, configuration and approved bundles were kept.'
