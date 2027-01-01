#!/bin/sh
set -eu
case "${SUDO_UID:-}" in ''|*[!0-9]*|0) exit 0 ;; esac
account=$(getent passwd "$SUDO_UID" | cut -d: -f1)
[ -n "$account" ] || exit 0
runtime="/run/user/$SUDO_UID"
if [ -S "$runtime/bus" ] && [ "$(stat -c %u "$runtime")" = "$SUDO_UID" ]; then
    exec runuser -u "$account" -- env XDG_RUNTIME_DIR="$runtime" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=$runtime/bus" sh packaging/desktop-session.sh "$1"
elif command -v dbus-run-session >/dev/null 2>&1; then
    exec runuser -u "$account" -- env -u XDG_RUNTIME_DIR -u DBUS_SESSION_BUS_ADDRESS \
        dbus-run-session -- sh packaging/desktop-session.sh "$1"
fi
