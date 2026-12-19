#!/bin/sh
set -eu
uuid=kernox-panel@local.kernox
desktop=local.kernox.Dashboard.desktop
case "$1" in
    install|uninstall|retire) ;;
    *) exit 2 ;;
esac

# The system installer delegates desktop changes to the invoking desktop user.
case "$(id -u)" in 0) exit 1 ;; esac
launcher="$HOME/.local/share/applications/$desktop"
bin="$HOME/.local/bin"
if [ -f "$launcher" ] && [ ! -L "$launcher" ] &&
    sed "s|@DASHBOARD@|$bin/kernox-dashboard|" desktop/local.kernox.Dashboard.desktop.in | cmp -s - "$launcher"; then
    rm -f -- "$launcher" "$bin/kernox" "$bin/kernox-dashboard"         "$HOME/.local/share/icons/hicolor/scalable/apps/local.kernox.Dashboard.svg"
fi

[ "$1" != retire ] || exit 0

if [ -x /usr/bin/gnome-extensions ] && [ -S "${XDG_RUNTIME_DIR:-/nonexistent}/bus" ]; then
    if [ "$1" = uninstall ]; then
        /usr/bin/gnome-extensions disable "$uuid" >/dev/null 2>&1 || :
        /usr/bin/gnome-extensions uninstall "$uuid" >/dev/null 2>&1 || :
    else
        # A manual user-local installation shadows the system extension.
        /usr/bin/gnome-extensions uninstall "$uuid" >/dev/null 2>&1 || :
        if ! /usr/bin/gnome-extensions enable "$uuid" >/dev/null 2>&1; then
            echo 'GNOME may need a new login before the Kernox panel can be enabled.'
        fi
    fi
fi
