#!/bin/sh
set -eu
purge=no
if [ "${1:-}" = --purge ]; then
    purge=yes
    shift
fi
if [ "$#" -ne 0 ]; then
    echo 'Usage: uninstall.sh [--purge]' >&2
    exit 2
fi
root=${DESTDIR:-}
if [ -n "$root" ]; then
    test -d "$root"
    root=$(realpath -- "$root")
    test "$root" != /
    if [ "$purge" = yes ]; then
        # A staging tree must not redirect recursive removal outside DESTDIR.
        for parent in etc var var/lib run; do
            if [ -L "$root/$parent" ]; then
                printf 'Cannot purge through a symbolic link: %s\n' "$root/$parent" >&2
                exit 1
            fi
        done
    fi
elif [ "$(id -u)" -ne 0 ]; then
    echo 'System removal requires an administrator.' >&2
    exit 1
else
    if [ -f /etc/systemd/system/kernox-ktls-prevention.service ]; then
        systemctl stop kernox-ktls-prevention.service
    fi
    if [ -f /etc/systemd/system/kernox.service ]; then
        systemctl disable --now kernox.service
    fi
fi
rm -f -- "$root/usr/local/bin/kernox" "$root/usr/local/bin/kernox-dashboard" \
    "$root/usr/local/bin/kernox-sync" "$root/usr/local/bin/kernox-exposure" \
    "$root/usr/local/bin/kernox-diagnostics" \
    "$root/usr/local/bin/kernox-ktls-guard" \
    "$root/usr/local/share/kernox/exposure.tsv" \
    "$root/usr/local/share/applications/local.kernox.Dashboard.desktop" \
    "$root/usr/local/share/icons/hicolor/scalable/apps/local.kernox.Dashboard.svg" \
    "$root/etc/systemd/system/kernox.service" \
    "$root/etc/systemd/system/kernox-ktls-prevention.service"
if [ -z "$root" ]; then
    sh packaging/notify-desktop.sh uninstall
fi
panel="$root/usr/share/gnome-shell/extensions/kernox-panel@local.kernox"
if [ -d "$panel" ] && [ ! -L "$panel" ]; then
    rm -f -- "$panel/extension.js" "$panel/alert-snapshot.js" "$panel/metadata.json" "$panel/panel-symbolic.svg"
    rmdir -- "$panel" 2>/dev/null || :
fi
if [ -z "$root" ]; then
    systemctl daemon-reload
fi
if [ "$purge" = yes ]; then
    rm -rf --one-file-system -- "$root/etc/kernox" "$root/var/lib/kernox" "$root/run/kernox"
    rmdir -- "$root/usr/local/share/kernox" 2>/dev/null || :
    scope=/sys/fs/cgroup/kernox-protect-ktls
    if [ -z "$root" ] && [ -d "$scope" ] && ! rmdir -- "$scope"; then
        echo 'Kernox data purged. Empty the prevention cgroup and rerun to remove it.' >&2
        exit 1
    fi
    echo 'Kernox and its installed configuration, keyrings, bundles and alert history were purged.'
else
    echo 'Kernox removed. Trusted keys, configuration and approved bundles were kept.'
fi
