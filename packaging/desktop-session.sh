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
if [ -r desktop/local.kernox.Dashboard.desktop.in ] && [ -f "$launcher" ] && [ ! -L "$launcher" ] &&
    sed "s|@DASHBOARD@|$bin/kernox-dashboard|" desktop/local.kernox.Dashboard.desktop.in | cmp -s - "$launcher"; then
    rm -f -- "$launcher" "$bin/kernox" "$bin/kernox-dashboard"         "$HOME/.local/share/icons/hicolor/scalable/apps/local.kernox.Dashboard.svg"
fi

[ "$1" != retire ] || exit 0

command -v gjs >/dev/null 2>&1 || exit 0
# Queue the panel for login even when the running Shell has not discovered it yet.
gjs -c '
    const {Gio} = imports.gi;
    const schema = Gio.SettingsSchemaSource.get_default()?.lookup("org.gnome.shell", true);
    if (schema) {
        const [operation, uuid] = ARGV;
        const settings = new Gio.Settings({settings_schema: schema});
        const key = "enabled-extensions";
        const enabled = settings.get_strv(key);
        const disabled = settings.get_strv("disabled-extensions");
        let next = enabled;
        if (operation === "uninstall")
            next = enabled.filter(id => id !== uuid);
        else if (!enabled.includes(uuid) && !disabled.includes(uuid))
            next = [...enabled, uuid];
        if (next.length !== enabled.length) {
            if (!settings.set_strv(key, next))
                imports.system.exit(1);
            Gio.Settings.sync();
            if (operation === "install")
                print("Kernox panel enabled. GNOME may show it after you sign in again.");
        }
    }
' "$1" "$uuid"
