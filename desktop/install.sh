#!/bin/sh
set -eu

if [ "$(id -u)" -eq 0 ]; then
    echo 'Install the Kernox dashboard as your normal user' >&2
    exit 1
fi
case "$HOME" in
    /*) ;;
    *) echo 'HOME must be an absolute path' >&2; exit 1 ;;
esac
case "$HOME" in
    *[!A-Za-z0-9_./\ -]*) echo 'HOME has unsupported desktop launcher characters' >&2; exit 1 ;;
esac

data=${XDG_DATA_HOME:-"$HOME/.local/share"}
bin=$HOME/.local/bin
install -d "$bin" "$data/applications" "$data/icons/hicolor/scalable/apps"
install -m 0755 build/kernox build/kernox-dashboard "$bin"
install -m 0644 assets/kernox.svg "$data/icons/hicolor/scalable/apps/local.kernox.Dashboard.svg"
sed "s|@DASHBOARD@|$bin/kernox-dashboard|" desktop/local.kernox.Dashboard.desktop.in \
    > build/local.kernox.Dashboard.desktop
install -m 0644 build/local.kernox.Dashboard.desktop "$data/applications"
