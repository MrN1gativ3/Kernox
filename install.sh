#!/bin/sh
set -eu
prevention=
prevention_bundle=
case "${1:-}" in
    --with-prevention)
        prevention=1
        prevention_bundle=./bundle-output/prevention
        shift
        ;;
    --prevention-bundle)
        if [ "$#" -lt 2 ]; then
            echo '--prevention-bundle requires a signed prevention bundle directory' >&2
            exit 2
        fi
        prevention=1
        prevention_bundle=$2
        shift 2
        ;;
esac
if [ -n "$prevention" ] && [ ! -d "$prevention_bundle" ]; then
    echo 'Create the signed prevention bundle with ./bundle.sh --prevention --sign first.' >&2
    exit 2
fi
bundles=
if [ "${1:-}" = --bundles ]; then
    if [ "$#" -lt 2 ] || [ ! -d "$2" ] || [ -n "${DESTDIR:-}" ]; then
        echo '--bundles requires a local bundle directory and a system installation' >&2
        exit 2
    fi
    bundles=$(realpath -- "$2")
    shift 2
fi
if [ "$#" -gt 1 ]; then
    echo 'Usage: install.sh [--with-prevention | --prevention-bundle DIRECTORY] [--bundles DIRECTORY] [VERIFIED_PUBLIC_KEYRING]' >&2
    exit 2
fi
root=${DESTDIR:-}
if [ -n "$root" ]; then
    test -d "$root"
    root=$(realpath -- "$root")
    test "$root" != /
elif [ "$(id -u)" -ne 0 ]; then
    echo 'System installation requires an administrator. Build first as a regular user.' >&2
    exit 1
fi

# Released bundles sit beside the installer. The staging path never starts a service.
if [ -z "$bundles" ] && [ -z "$root" ] && { [ -e ./bundles ] || [ -L ./bundles ]; }; then
    if [ ! -d ./bundles ] || [ -L ./bundles ]; then
        echo 'Expected a regular bundles directory alongside install.sh' >&2
        exit 2
    fi
    bundles=$(realpath -- ./bundles)
elif [ -z "$bundles" ] && [ -z "$root" ] && [ -d ./bundle-output/signatures ]; then
    bundles=$(realpath -- ./bundle-output/signatures)
fi

if [ -n "$bundles" ] && [ "$#" -eq 0 ] &&
    { [ ! -s /etc/kernox/maintainers.gpg ] || [ ! -s /etc/kernox/service.conf ]; }; then
    echo 'Supply a verified public keyring for the first bundle install' >&2
    exit 2
fi

test -x build/kernox && test -x build/kernox-dashboard
if [ -n "$prevention" ]; then
    test -x build/kernox-ktls-guard && test -f packaging/kernox-ktls-prevention.service || {
        echo 'Build prevention support with ./build.sh --prevention first.' >&2
        exit 1
    }
fi
test -x /usr/bin/gpgv
work=$(mktemp -d)
prevention_stage=
trap 'rm -rf -- "$work"; if [ -n "$prevention_stage" ]; then
    rm -rf --one-file-system -- "$prevention_stage"
fi' EXIT
config_dir="$root/etc/kernox"
if [ "$#" -eq 1 ] || [ -n "$prevention" ]; then
    if [ -e "$config_dir" ] || [ -L "$config_dir" ]; then
        if [ -L "$config_dir" ] || [ ! -d "$config_dir" ] ||
            [ "$(stat -c '%u' "$config_dir")" != "$(id -u)" ] ||
            [ "$((0$(stat -c '%a' "$config_dir") & 022))" -ne 0 ]; then
            echo 'Kernox configuration directory must be trusted and owned by the installer' >&2
            exit 1
        fi
    fi
fi
if [ "$#" -eq 1 ]; then
    python3 - "$1" "$work/maintainers.gpg" <<'PY'
import os
from pathlib import Path
import stat
import sys

fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
with os.fdopen(fd, "rb") as source:
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        raise SystemExit("Use a regular public-key export file")
    data = source.read(65537)
if not 0 < len(data) <= 65536:
    raise SystemExit("Public-key export must contain at most 65536 bytes")
Path(sys.argv[2]).write_bytes(data)
PY
    mkdir -m 0700 "$work/gnupg"
    LC_ALL=C gpg --no-options --homedir "$work/gnupg" --batch --no-tty --list-packets "$work/maintainers.gpg" </dev/null > "$work/packets"
    grep -q '^:public key packet:' "$work/packets"
    if grep -q '^:secret' "$work/packets"; then
        echo 'Use a public-key export only' >&2
        exit 1
    fi

    if [ ! -d "$config_dir" ]; then
        mkdir -p "$root/etc"
        mkdir -m 0700 "$config_dir"
    fi
    trust="$config_dir/maintainers.gpg"
    config="$config_dir/service.conf"
    if [ -L "$trust" ] || { [ -e "$trust" ] && ! cmp -s "$trust" "$work/maintainers.gpg"; }; then
        echo 'Existing trust differs. Review the keyring before reinstalling.' >&2
        exit 1
    fi
    if [ -L "$config" ] || { [ -e "$config" ] && [ ! -f "$config" ]; }; then
        echo 'Expected a regular Kernox service configuration' >&2
        exit 1
    fi
    if [ ! -s "$config" ]; then
        if [ -n "$root" ]; then
            dashboard_gid=$(id -g)
        else
            case "${SUDO_UID:-}" in
                ''|*[!0-9]*|0)
                    echo 'Run the first install with sudo from your regular user account.' >&2
                    exit 2
                    ;;
            esac
            dashboard_gid=$(id -g -- "$SUDO_UID")
        fi
        printf 'DASHBOARD_GROUP=%s\n' "$dashboard_gid" > "$work/service.conf"
        install -m 0644 "$work/service.conf" "$config"
    fi
    install -m 0600 "$work/maintainers.gpg" "$trust"
fi

if [ -n "$prevention" ]; then
    if [ ! -s "$config_dir/maintainers.gpg" ] || [ ! -s "$config_dir/service.conf" ]; then
        echo 'Supply the verified public keyring for the first install.' >&2
        exit 1
    fi
    if [ -z "$root" ] && [ -f /etc/systemd/system/kernox-ktls-prevention.service ]; then
        case "$(systemctl show --property=ActiveState --value kernox-ktls-prevention.service)" in
            inactive|failed) ;;
            *) echo 'Disable blocking in Rules before installing a prevention bundle.' >&2; exit 1 ;;
        esac
    fi
    enforcement_key="$config_dir/enforcement.gpg"
    verification_key="$enforcement_key"
    if [ ! -e "$enforcement_key" ] && [ ! -L "$enforcement_key" ]; then
        verification_key="$config_dir/maintainers.gpg"
    fi
    target="$config_dir/ktls-prevention"
    if [ -L "$target" ] || { [ -e "$target" ] && [ ! -d "$target" ]; }; then
        echo 'Expected a regular prevention bundle directory under /etc/kernox.' >&2
        exit 1
    fi
    # Verify exactly the staged bytes before publishing on the same filesystem.
    prevention_stage=$(mktemp -d "$config_dir/.prevention-install.XXXXXX")
    python3 -B - "$prevention_bundle" "$prevention_stage/bundle" <<'PY'
from pathlib import Path
import runpy
import sys

snapshot = runpy.run_path("tools/kernox-sync")["snapshot"]
try:
    snapshot(Path(sys.argv[1]), Path(sys.argv[2]))
except (ValueError, OSError) as error:
    sys.exit(f"Cannot stage prevention bundle: {error}")
PY
    build/kernox-ktls-guard --verify-package "$verification_key" "$prevention_stage/bundle"
    if ! grep -Fxq 'id=ktls-deny' "$prevention_stage/bundle/manifest"; then
        echo 'Expected a signed ktls-deny prevention bundle.' >&2
        exit 1
    fi
    if [ "$verification_key" != "$enforcement_key" ]; then
        install -m 0600 "$verification_key" "$enforcement_key"
    fi
    if [ -d "$target" ]; then
        mv -T --exchange --no-copy -- "$prevention_stage/bundle" "$target"
    else
        mv -T -- "$prevention_stage/bundle" "$target"
    fi
fi

mkdir -p "$root/usr/local/bin" "$root/usr/local/share/kernox" \
    "$root/usr/local/share/applications" "$root/usr/local/share/icons/hicolor/scalable/apps" \
    "$root/etc/systemd/system"
install -m 0755 build/kernox build/kernox-dashboard tools/kernox-sync tools/kernox-exposure tools/kernox-diagnostics "$root/usr/local/bin/"
install -m 0644 detections/exposure.tsv "$root/usr/local/share/kernox/exposure.tsv"
sed 's|@DASHBOARD@|/usr/local/bin/kernox-dashboard|' desktop/local.kernox.Dashboard.desktop.in > "$work/launcher.desktop"
install -m 0644 "$work/launcher.desktop" "$root/usr/local/share/applications/local.kernox.Dashboard.desktop"
install -m 0644 assets/kernox.svg "$root/usr/local/share/icons/hicolor/scalable/apps/local.kernox.Dashboard.svg"
install -m 0644 packaging/kernox.service "$root/etc/systemd/system/kernox.service"
if [ -n "$prevention" ]; then
    install -m 0755 build/kernox-ktls-guard "$root/usr/local/bin/"
    install -m 0644 packaging/kernox-ktls-prevention.service "$root/etc/systemd/system/"
    echo 'Signed prevention bundle installed. Enable blocking from Rules when ready.'
fi
panel="$root/usr/share/gnome-shell/extensions/kernox-panel@local.kernox"
if [ -L "$panel" ]; then
    echo 'Unexpected symbolic link at the Kernox panel installation path' >&2
    exit 1
fi
install -d -m 0755 "$panel"
install -m 0644 desktop/panel/extension.js desktop/panel/alert-snapshot.js desktop/panel/metadata.json desktop/panel/panel-symbolic.svg "$panel/"
if [ -z "$root" ]; then
    systemctl daemon-reload
    sh packaging/notify-desktop.sh install
fi
echo 'Kernox files installed.'
if [ ! -s "$root/etc/kernox/maintainers.gpg" ] || [ ! -s "$root/etc/kernox/service.conf" ]; then
    echo 'Before starting the service, configure explicit signer trust.'
elif [ -z "$root" ]; then
    # Reload the installed binary and restore the signed approved set enabled.
    systemctl disable kernox.service
    systemctl restart kernox.service
    if [ -n "$bundles" ]; then
        /usr/local/bin/kernox-sync "$bundles"
    else
        echo 'Restored previously approved alert rules. No bundled rules were supplied.'
    fi
fi
