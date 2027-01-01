#!/bin/sh
set -eu

usage() {
    cat <<'HELP'
Usage: manage.sh COMMAND [ARGS]
  install [--attestation-roots ROOTS] [--with-prevention | --prevention-bundle DIRECTORY] [--bundles RULE_ARCHIVE_OR_DIRECTORY]
  update [RULE_ARCHIVE_OR_DIRECTORY]
  load [--check] [RULE_ARCHIVE_OR_DIRECTORY]
  load [--check] --prevention [BUNDLE_DIRECTORY]
  revoke-prevention PROFILE_ID
  start
  status [--events | --signatures]
  uninstall [--purge]
HELP
}

package_trust() {
    if [ -e "$1/attestation-roots.jsonl" ] || [ -L "$1/attestation-roots.jsonl" ]; then
        printf '%s\n' "$1/attestation-roots.jsonl"
    else
        printf '%s\n' "$1/maintainers.gpg"
    fi
}

check_config_directory() (
    config_dir=$1
    if [ -e "$config_dir" ] || [ -L "$config_dir" ]; then
        if [ -L "$config_dir" ] || [ ! -d "$config_dir" ] ||
            [ "$(stat -c '%u' "$config_dir")" != "$(id -u)" ] ||
            [ "$((0$(stat -c '%a' "$config_dir") & 022))" -ne 0 ]; then
            echo 'Kernox configuration directory must be trusted and owned by the installer' >&2
            exit 1
        fi
    fi
)

check_prevention_allowlist() {
    if [ -L "$1" ] || { [ -e "$1" ] && {
        [ ! -f "$1" ] || [ "$(stat -c '%u' "$1")" != "$(id -u)" ] ||
        [ "$((0$(stat -c '%a' "$1") & 022))" -ne 0 ]
    }; }; then
        echo 'Expected an administrator-owned prevention allowlist.' >&2
        return 1
    fi
}

retire_journal_rules() (
    root=$1
    if [ -z "$root" ] && [ -f /etc/systemd/system/kernox-diagnostics.service ]; then
        systemctl stop kernox-diagnostics.service
    fi
    for parent in etc etc/systemd etc/systemd/system usr usr/local usr/local/bin var var/lib var/lib/kernox run; do
        if [ -n "$root" ] && [ -L "$root/$parent" ]; then
            printf 'Cannot retire journal rules through a symbolic link: %s\n' "$parent" >&2
            exit 1
        fi
    done
    rm -f -- "$root/etc/systemd/system/kernox-diagnostics.service" \
        "$root/usr/local/bin/kernox-diagnostics"
    rm -rf --one-file-system -- "$root/var/lib/kernox/diagnostics" "$root/run/kernox-diagnostics"
)

retire_ktls_prevention() (
    root=$1
    systemd="$root/etc/systemd/system"
    legacy="$systemd/kernox-ktls-prevention.service"
    if [ -z "$root" ]; then
        if [ -f "$systemd/kernox-prevention@.service" ]; then
            case "$(systemctl show --property=ActiveState --value kernox-prevention@ktls-deny.service)" in
                inactive|failed) ;;
                *) systemctl stop kernox-prevention@ktls-deny.service ;;
            esac
        fi
        if [ -f "$legacy" ]; then systemctl stop kernox-ktls-prevention.service; fi
    fi
    if [ -n "$root" ]; then
        for parent in etc etc/systemd etc/systemd/system; do
            [ ! -L "$root/$parent" ] || exit 1
        done
    fi
    config_dir="$root/etc/kernox"
    check_config_directory "$config_dir"
    if [ -d "$config_dir" ]; then
        check_config_directory "$config_dir/prevention"
        exec 9> "$config_dir/.prevention.lock"
        flock 9
        allowlist="$config_dir/prevention.allow"
        check_prevention_allowlist "$allowlist"
        if [ -f "$allowlist" ] && grep -Eqx 'ktls-deny|ktls-scope' "$allowlist"; then
            temporary=$(mktemp "$config_dir/.prevention-allow.XXXXXX")
            trap 'rm -f -- "$temporary"' EXIT
            grep -Evx 'ktls-deny|ktls-scope' "$allowlist" > "$temporary" || [ "$?" -eq 1 ]
            mv -T -- "$temporary" "$allowlist"
        fi
        rm -rf --one-file-system -- "$config_dir/ktls-prevention" \
            "$config_dir/prevention/ktls-deny" "$config_dir/prevention/ktls-scope"
    fi
    rm -f -- "$legacy"
)

prevention_bundle_command() (
    root=$1 prevention_bundle=$2 guard=$3 check=$4 alerts=${5:-}
    config_dir="$root/etc/kernox"
    check_config_directory "$config_dir"
    if [ ! -s "$(package_trust "$config_dir")" ] || [ ! -s "$config_dir/service.conf" ]; then
        echo 'Install with verified release trust before loading prevention rules.' >&2
        exit 1
    fi
    check_prevention_allowlist "$config_dir/prevention.allow"
    check_config_directory "$config_dir/prevention"
    exec 9> "$config_dir/.prevention.lock"
    flock 9
    sync_tool=tools/kernox-sync
    if [ ! -f "$sync_tool" ]; then sync_tool="$root/usr/local/bin/kernox-sync"; fi
    python3 -B - "$config_dir" "$prevention_bundle" "$guard" "$check" "$root" "$alerts" "$sync_tool" <<'PYTHON'
from pathlib import Path
import os
import re
import runpy
import stat
import subprocess
import sys
import tempfile

config, source, guard, check, root, alerts, sync_tool = sys.argv[1:]
config, source = Path(config), Path(source)
sync = runpy.run_path(sync_tool)
roots = config / "attestation-roots.jsonl"
keyring = roots if os.path.lexists(roots) else config / "maintainers.gpg"
allowlist = config / "prevention.allow"
store = config / "prevention"
if source.is_symlink():
    sys.exit("Expected a regular prevention bundle directory")
paths = sync["directories"](source) if alerts else [source]
if not paths:
    sys.exit("No signed prevention profiles supplied")


def verify(package):
    return subprocess.run(
        [guard, "--verify-package", keyring, package, "--identity"],
        check=True, text=True, stdout=subprocess.PIPE,
    ).stdout.strip()


try:
    with tempfile.TemporaryDirectory(prefix=".prevention-install.", dir=config) as temporary:
        work = Path(temporary)
        expected = None
        if alerts:
            for index, package in enumerate(sync["directories"](Path(alerts))):
                reference = work / f"alert-{index}"
                sync["snapshot"](package, reference)
                subprocess.run(["build/kernox", "verify-package", keyring, reference],
                               check=True, stdout=subprocess.DEVNULL)
                proof = "attestation.jsonl" if (reference / "attestation.jsonl").is_file() else "manifest.sig"
                evidence = (proof, (reference / "catalog").read_bytes(), (reference / proof).read_bytes())
                if expected and evidence != expected:
                    raise ValueError("All alert packages must share the same signed catalog")
                expected = evidence
            if expected is None:
                raise ValueError("No signed alert packages supplied")
        candidates = {}
        for index, package in enumerate(paths):
            staged = work / str(index)
            sync["snapshot"](package, staged)
            if expected and (expected[0], (staged / "catalog").read_bytes(),
                             (staged / expected[0]).read_bytes()) != expected:
                raise ValueError("Alert and prevention packages must share the same signed catalog")
            profile = verify(staged)
            if not re.fullmatch(r"[a-z0-9-]{1,63}", profile) or profile in candidates:
                raise ValueError("Invalid or duplicate prevention profile")
            candidates[profile] = staged
        if check:
            for profile in candidates:
                print(f"Verified prevention bundle {profile}")
            sys.exit(0)

        approved = set(allowlist.read_text().splitlines()) if allowlist.exists() else set()
        store.mkdir(mode=0o700, exist_ok=True)
        replacements = []
        for profile, staged in candidates.items():
            target = store / profile
            exists = target.exists() or target.is_symlink()
            if exists:
                info = target.lstat()
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
                    raise ValueError(f"Unsafe installed prevention directory for {profile}")
            if not alerts or not exists:
                approved.add(profile)
            if exists:
                # Re-signing the same bytes need not replace an attached guard.
                try:
                    same = verify(target) == profile and all(
                        (staged / member).read_bytes() == (target / member).read_bytes()
                        for member in ("manifest", "sensor.bpf.o")
                    )
                except (OSError, subprocess.CalledProcessError):
                    same = False
                if same:
                    continue
                if not root:
                    status = subprocess.run(
                        ["systemctl", "show", "--property=ActiveState", "--value",
                         f"kernox-prevention@{profile}.service"],
                        check=True, text=True, stdout=subprocess.PIPE,
                    ).stdout.strip()
                    if status not in ("inactive", "failed"):
                        raise ValueError(f"Disable {profile} before replacing its bundle")
            replacements.append((staged, target, exists))

        updated = work / "allowlist"
        updated.write_text("".join(f"{profile}\n" for profile in sorted(approved)))
        updated.chmod(0o600)
        applied = []
        try:
            for staged, target, exists in replacements:
                if exists:
                    sync["exchange"](staged, target)
                else:
                    staged.rename(target)
                applied.append((staged, target, exists))
            os.replace(updated, allowlist)
        except (OSError, subprocess.CalledProcessError):
            for staged, target, exists in reversed(applied):
                if exists:
                    sync["exchange"](staged, target)
                else:
                    target.rename(staged)
            raise
        print(f"Verified {len(candidates)} prevention profiles. {len(approved.intersection(candidates))} approved for Rules.")
except (OSError, ValueError, subprocess.CalledProcessError) as error:
    sys.exit(f"Prevention install failed: {error}")
PYTHON
)

revoke_prevention() (
    if [ "$#" -ne 1 ] || [ "$(id -u)" -ne 0 ]; then
        echo 'Usage: sudo ./manage.sh revoke-prevention PROFILE_ID' >&2
        exit 2
    fi
    id=$1
    case "$id" in ''|*[!a-z0-9-]*) exit 2 ;; esac
    config_dir=/etc/kernox
    check_config_directory "$config_dir"
    allowlist="$config_dir/prevention.allow"
    exec 9> "$config_dir/.prevention.lock"
    flock 9
    check_prevention_allowlist "$allowlist"
    if [ ! -f "$allowlist" ]; then
        echo 'No administrator prevention allowlist installed.' >&2
        exit 1
    fi
    temporary=$(mktemp "$config_dir/.prevention-allow.XXXXXX")
    trap 'rm -f -- "$temporary"' EXIT
    grep -Fxv -- "$id" "$allowlist" > "$temporary" || [ "$?" -eq 1 ]
    mv -T -- "$temporary" "$allowlist"
    systemctl stop "kernox-prevention@$id.service"
    printf 'Revoked prevention approval for %s.\n' "$id"
)

# Install
install_command() (
prevention=
prevention_bundle=
roots=
keyless=no
if [ "${1:-}" = --attestation-roots ]; then
    if [ "$#" -lt 2 ]; then usage >&2; exit 2; fi
    roots=$(realpath -e -- "$2")
    keyless=yes
    shift 2
fi
if [ -f packaging/release-keyless ]; then keyless=yes; fi
case "${1:-}" in
    --with-prevention)
        prevention=1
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
if [ -n "$prevention_bundle" ] && [ ! -d "$prevention_bundle" ]; then
    echo 'Provide a signed prevention bundle directory.' >&2
    exit 2
fi
bundles=
if [ "${1:-}" = --bundles ]; then
    if [ "$#" -lt 2 ] || { [ ! -d "$2" ] && [ ! -f "$2" ]; } || [ -n "${DESTDIR:-}" ]; then
        echo '--bundles requires a local rule archive or bundle directory and a system installation' >&2
        exit 2
    fi
    bundles=$(realpath -- "$2")
    shift 2
fi
if [ "$#" -gt 1 ]; then
    usage >&2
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
if [ -e "$root/etc/kernox/attestation-roots.jsonl" ] || [ -L "$root/etc/kernox/attestation-roots.jsonl" ]; then
    keyless=yes
fi
unified_alerts=
if [ -z "$prevention_bundle" ] && [ -z "$bundles" ]; then
    if [ -d ./bundles ] && [ -d ./prevention-bundles ]; then
        unified_alerts=./bundles
        prevention_bundle=./prevention-bundles
    elif [ -z "$root" ] && [ -d ./bundle-output/unified/alerts ] && [ -d ./bundle-output/unified/prevention ]; then
        unified_alerts=./bundle-output/unified/alerts
        prevention_bundle=./bundle-output/unified/prevention
    fi
    if [ -n "$unified_alerts" ]; then prevention=1; fi
fi
if [ -z "$bundles" ] && { [ -e ./bundles ] || [ -L ./bundles ]; }; then
    if [ ! -d ./bundles ] || [ -L ./bundles ]; then
        echo 'Expected a regular bundles directory alongside manage.sh' >&2
        exit 2
    fi
    bundles=$(realpath -- ./bundles)
elif [ -z "$bundles" ] && [ -z "$root" ] && [ -d ./bundle-output/unified/alerts ]; then
    bundles=$(realpath -- ./bundle-output/unified/alerts)
elif [ -z "$bundles" ] && [ -z "$root" ] && [ -d ./bundle-output/signatures ]; then
    bundles=$(realpath -- ./bundle-output/signatures)
fi

if [ "$keyless" = yes ] && [ "$#" -ne 0 ]; then
    echo 'Attested releases use GitHub verification roots.' >&2
    exit 2
fi
if [ "$keyless" = yes ] && [ -e "$root/etc/kernox/maintainers.gpg" ] &&
    [ ! -e "$root/etc/kernox/attestation-roots.jsonl" ]; then
    echo 'This system has a legacy trust installation. Use a clean VM to test the attested release.' >&2
    exit 2
fi
if [ "$keyless" = no ] && [ -n "$bundles" ] && [ "$#" -eq 0 ] &&
    [ ! -e "$root/etc/kernox/maintainers.gpg" ] && [ ! -L "$root/etc/kernox/maintainers.gpg" ] &&
    [ -f packaging/release-maintainers.gpg ]; then
    set -- packaging/release-maintainers.gpg
fi
if [ "$keyless" = no ] && [ "$#" -eq 0 ] && [ -n "$bundles" ] &&
    { [ ! -s "$root/etc/kernox/maintainers.gpg" ] || [ ! -s "$root/etc/kernox/service.conf" ]; }; then
    echo 'Supply a verified public keyring for the first bundle install' >&2
    exit 2
fi

if [ ! -x build/kernox ] || [ ! -x build/kernox-dashboard ] || [ ! -x build/kernox-network ]; then
    echo 'Run manage.sh from an extracted Kernox application release or run ./build.sh in a source checkout first.' >&2
    exit 1
fi
if [ -n "$prevention" ]; then
    test -x build/kernox-ktls-guard && test -f packaging/kernox-prevention@.service || {
        echo 'Build prevention support with ./build.sh --prevention first.' >&2
        exit 1
    }
fi
if [ -z "$root" ]; then
    guard=
    if [ -n "$prevention" ]; then guard=build/kernox-ktls-guard; fi
    sh packaging/runtime-deps.sh "--trust=$keyless" ${prevention:+--with-prevention} build/kernox build/kernox-dashboard \
        build/kernox-network ${guard:+"$guard"}
fi
if [ "$keyless" = no ]; then test -x /usr/bin/gpgv; fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
config_dir="$root/etc/kernox"
if [ "$keyless" = yes ] || [ "$#" -eq 1 ] || [ -n "$prevention" ]; then
    check_config_directory "$config_dir"
fi
if [ "$keyless" = no ] && [ -n "$bundles" ] && [ "$#" -eq 0 ]; then
    tools/kernox-sync --check --kernox build/kernox --keyring "$config_dir/maintainers.gpg" -- "$bundles"
fi
if [ "$keyless" = yes ]; then
    trust="$config_dir/attestation-roots.jsonl"
    if [ -L "$trust" ]; then
        echo 'Expected a regular attestation trust file.' >&2
        exit 1
    fi
    if [ -n "$roots" ]; then
        python3 -B - "$roots" "$work/attestation-roots.jsonl" <<'PYTHON'
from pathlib import Path
import runpy
import sys
read_trust = runpy.run_path("tools/kernox-sync")["read_trust_file"]
try:
    Path(sys.argv[2]).write_bytes(read_trust(sys.argv[1]))
except (OSError, ValueError) as error:
    sys.exit(f"Invalid verification roots: {error}")
PYTHON
    elif [ -f "$trust" ]; then
        cp -- "$trust" "$work/attestation-roots.jsonl"
    elif [ -z "$root" ]; then
        env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN \
            GH_CONFIG_DIR="$work/gh" GH_PROMPT_DISABLED=1 GH_TELEMETRY=false \
            /usr/bin/gh attestation trusted-root --hostname github.com > "$work/attestation-roots.jsonl"
    else
        echo 'Staged attested installs require --attestation-roots.' >&2
        exit 2
    fi
    if [ "$(head -c 1 "$work/attestation-roots.jsonl")" != '{' ] ||
        [ "$(wc -c < "$work/attestation-roots.jsonl")" -gt 65536 ]; then
        echo 'Expected bounded GitHub CLI trusted roots in JSONL format.' >&2
        exit 2
    fi
    if [ -n "$bundles" ]; then
        tools/kernox-sync --check --kernox build/kernox --trust "$work/attestation-roots.jsonl" -- "$bundles"
    fi
    if [ ! -d "$config_dir" ]; then mkdir -p "$root/etc"; mkdir -m 0700 "$config_dir"; fi
    config="$config_dir/service.conf"
    if [ -L "$config" ] || { [ -e "$config" ] && [ ! -f "$config" ]; }; then
        echo 'Expected a regular Kernox service configuration.' >&2
        exit 1
    fi
    if [ ! -s "$config" ]; then
        if [ -n "$root" ]; then dashboard_gid=$(id -g); else
            case "${SUDO_UID:-}" in ''|*[!0-9]*|0) echo 'Run first install with sudo from your desktop account.' >&2; exit 2 ;; esac
            dashboard_gid=$(id -g -- "$SUDO_UID")
        fi
        printf 'DASHBOARD_GROUP=%s\n' "$dashboard_gid" > "$work/service.conf"
    else
        sed '/^PACKAGE_TRUST=/d' "$config" > "$work/service.conf"
    fi
    printf 'PACKAGE_TRUST=/etc/kernox/attestation-roots.jsonl\n' >> "$work/service.conf"
    install -m 0600 "$work/attestation-roots.jsonl" "$trust"
    install -m 0644 "$work/service.conf" "$config"
elif [ "$#" -eq 1 ]; then
    python3 -B - "$1" "$work/maintainers.gpg" <<'PY'
from pathlib import Path
import runpy
import subprocess
import sys

stage = runpy.run_path("tools/kernox-sync")["stage_public_key"]
try:
    stage(sys.argv[1], Path(sys.argv[2]))
except (OSError, ValueError, subprocess.SubprocessError) as error:
    sys.exit(f"Invalid maintainer keyring: {error}")
PY
    if [ -n "$bundles" ]; then
        tools/kernox-sync --check --kernox build/kernox --keyring "$work/maintainers.gpg" -- "$bundles"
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

if [ -n "$prevention_bundle" ]; then
    prevention_bundle_command "$root" "$prevention_bundle" build/kernox-ktls-guard "" "$unified_alerts"
fi

retire_ktls_prevention "$root"
retire_journal_rules "$root"

mkdir -p "$root/usr/local/bin" "$root/usr/local/share/kernox" \
    "$root/usr/local/share/applications" "$root/usr/local/share/icons/hicolor/scalable/apps" \
    "$root/etc/systemd/system"
install -m 0755 build/kernox build/kernox-dashboard build/kernox-network tools/kernox-sync tools/kernox-exposure \
    tools/kernox-module-policy "$root/usr/local/bin/"
install -m 0755 manage.sh "$root/usr/local/share/kernox/manage.sh"
ln -sfnT ../share/kernox/manage.sh "$root/usr/local/bin/kernox-manage"
install -d "$root/usr/local/share/kernox/packaging"
install -m 0644 packaging/notify-desktop.sh packaging/desktop-session.sh "$root/usr/local/share/kernox/packaging/"
install -m 0644 detections/exposure.tsv "$root/usr/local/share/kernox/exposure.tsv"
sed 's|@DASHBOARD@|/usr/local/bin/kernox-dashboard|' desktop/local.kernox.Dashboard.desktop.in > "$work/launcher.desktop"
install -m 0644 "$work/launcher.desktop" "$root/usr/local/share/applications/local.kernox.Dashboard.desktop"
install -m 0644 assets/kernox.svg "$root/usr/local/share/icons/hicolor/scalable/apps/local.kernox.Dashboard.svg"
install -m 0644 packaging/kernox.service "$root/etc/systemd/system/kernox.service"
if [ -n "$prevention" ]; then
    install -m 0755 build/kernox-ktls-guard "$root/usr/local/bin/"
    install -m 0644 packaging/kernox-prevention@.service "$root/etc/systemd/system/"
    echo 'Prevention support installed. Manage approved profiles in Rules.'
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
    sh packaging/notify-desktop.sh install || echo 'Could not update the GNOME panel preference.' >&2
fi
echo 'Kernox files installed.'
if [ ! -s "$(package_trust "$root/etc/kernox")" ] || [ ! -s "$root/etc/kernox/service.conf" ]; then
    echo 'Before starting the service, configure explicit signer trust.'
elif [ -z "$root" ]; then
    # Reload the installed binary and restore the signed approved set enabled.
    systemctl disable kernox.service
    systemctl restart kernox.service
    if [ -n "$bundles" ]; then
        /usr/local/bin/kernox-sync --update "$bundles"
    else
        echo 'Restored previously approved alert rules. No bundled rules were supplied.'
    fi
fi
)

# Load verified bundles
load_command() (
operation=$1
shift
usage() {
    echo 'Usage: kernox-manage load|update [--check] [--prevention] [RULE_ARCHIVE_OR_DIRECTORY]'
    echo 'Load signed alert rules or stage an explicit signed prevention profile.'
    echo 'Use --check to verify signatures and digests without loading.'
}

check=
prevention=
while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --check) check=--check ;;
        --prevention) prevention=1 ;;
        --) shift; break ;;
        -*) usage >&2; exit 2 ;;
        *) break ;;
    esac
    shift
done
if [ "$#" -gt 1 ]; then usage >&2; exit 2; fi

source=${1:-}
if [ "$#" -eq 0 ]; then
    if [ -n "$prevention" ]; then
        echo 'Provide the signed prevention bundle directory to approve.' >&2
        exit 2
    elif [ -d "$script_dir/bundles" ]; then
        source="$script_dir/bundles"
    else
        source="$script_dir/bundle-output/signatures"
        if [ -d "$script_dir/bundle-output/unified/alerts" ]; then
            source="$script_dir/bundle-output/unified/alerts"
        fi
    fi
fi
if [ ! -d "$source" ] && { [ -n "$prevention" ] || [ ! -f "$source" ]; }; then
    echo 'Provide a signed rule archive or bundle directory.' >&2
    exit 2
fi

root=${DESTDIR:-}
if [ -n "$root" ]; then
    test -d "$root"
    root=$(realpath -- "$root")
    test "$root" != /
elif [ "$(id -u)" -ne 0 ]; then
    echo 'Run manage.sh load with sudo to access the installed trust settings.' >&2
    exit 1
fi

if [ -n "$prevention" ]; then
    guard="$root/usr/local/bin/kernox-ktls-guard"
    if [ ! -x "$guard" ] || [ ! -f "$root/etc/systemd/system/kernox-prevention@.service" ]; then
        echo 'Install prevention support with manage.sh install --with-prevention first.' >&2
        exit 1
    fi
    case "$source" in /*) ;; *) source="$PWD/$source" ;; esac
    cd -- "$script_dir"
    prevention_bundle_command "$root" "$source" "$guard" "$check"
    if [ -z "$check" ]; then
        echo 'Enable the allowlisted bundle in Prevention rules.'
    fi
    exit 0
fi
sync_tool="$root/usr/local/bin/kernox-sync"
keyring=$(package_trust "$root/etc/kernox")
if [ ! -x "$sync_tool" ] || [ ! -s "$keyring" ]; then
    echo 'Install Kernox and configure release verification before loading rules.' >&2
    exit 1
fi
if [ -n "$check" ]; then
    exec "$sync_tool" --check --kernox "$root/usr/local/bin/kernox" --keyring "$keyring" -- "$source"
fi
if [ -n "$root" ]; then
    echo 'Alert loading requires the running system service.' >&2
    exit 2
fi
if [ ! -S /run/kernox/control/control.sock ]; then
    if [ "$operation" != update ]; then
        echo 'Start kernox.service before loading alert rules.' >&2
        exit 1
    fi
    "$sync_tool" --check -- "$source"
    systemctl start kernox.service
fi
if [ "$operation" = update ]; then
    exec "$sync_tool" --update -- "$source"
fi
exec "$sync_tool" -- "$source"
)

signature_status() (
    root=${DESTDIR:-}
    if [ -n "$root" ]; then
        test -d "$root"
        root=$(realpath -- "$root")
        test "$root" != /
    elif [ "$(id -u)" -ne 0 ]; then
        echo 'Run manage.sh status --signatures with sudo to read installed bundles.' >&2
        exit 1
    fi
    config_dir="$root/etc/kernox"
    check_config_directory "$config_dir"
    result=0
    found=
    printf 'Alert-only signatures (approved bundles)\n'
    for batch in "$root/var/lib/kernox/bundles"/*; do
        [ -d "$batch" ] || continue
        found=yes
        "$root/usr/local/bin/kernox-sync" --check --kernox "$root/usr/local/bin/kernox" \
            --trust "$(package_trust "$config_dir")" -- "$batch" || result=1
    done
    if [ -z "$found" ]; then echo 'No approved alert bundles.'; fi

    printf '\nPrevention signatures (administrator allowlist)\n'
    check_prevention_allowlist "$config_dir/prevention.allow"
    if [ -f "$config_dir/prevention.allow" ]; then
        while IFS= read -r id; do
            case "$id" in ''|*[!a-z0-9-]*) continue ;; esac
            "$root/usr/local/bin/kernox-ktls-guard" --verify-package "$(package_trust "$config_dir")" \
                "$config_dir/prevention/$id" || result=1
        done < "$config_dir/prevention.allow"
    else
        echo 'No allowlisted prevention bundles.'
    fi
    exit "$result"
)

# Uninstall
uninstall_command() (
purge=no
if [ "${1:-}" = --purge ]; then
    purge=yes
    shift
fi
if [ "$#" -ne 0 ]; then
    echo 'Usage: manage.sh uninstall [--purge]' >&2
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
    if [ -f /etc/systemd/system/kernox-prevention@.service ]; then
        systemctl stop 'kernox-prevention@*.service'
    fi
    if [ -f /etc/systemd/system/kernox.service ]; then
        systemctl disable --now kernox.service
    fi
fi
retire_ktls_prevention "$root"
retire_journal_rules "$root"
rm -f -- "$root/usr/local/bin/kernox" "$root/usr/local/bin/kernox-dashboard" \
    "$root/usr/local/bin/kernox-network" \
    "$root/usr/local/bin/kernox-sync" "$root/usr/local/bin/kernox-exposure" "$root/usr/local/bin/kernox-module-policy" \
    "$root/usr/local/bin/kernox-ktls-guard" \
    "$root/usr/local/share/kernox/exposure.tsv" \
    "$root/usr/local/share/applications/local.kernox.Dashboard.desktop" \
    "$root/usr/local/share/icons/hicolor/scalable/apps/local.kernox.Dashboard.svg" \
    "$root/etc/systemd/system/kernox.service" \
    "$root/etc/systemd/system/kernox-ktls-prevention.service" \
    "$root/etc/systemd/system/kernox-prevention@.service"
if [ -z "$root" ]; then
    sh packaging/notify-desktop.sh uninstall || echo 'Could not clear the GNOME panel preference.' >&2
fi
rm -f -- "$root/usr/local/bin/kernox-manage" "$root/usr/local/share/kernox/manage.sh" \
    "$root/usr/local/share/kernox/packaging/notify-desktop.sh" "$root/usr/local/share/kernox/packaging/desktop-session.sh"
rmdir -- "$root/usr/local/share/kernox/packaging" 2>/dev/null || :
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
)

script_dir=$(dirname -- "$(readlink -f -- "$0")")
case "${1:-}" in
    install)
        shift
        cd -- "$script_dir"
        install_command "$@"
        ;;
    load|update)
        load_command "$@"
        ;;
    revoke-prevention)
        shift
        revoke_prevention "$@"
        ;;
    start)
        if [ "$#" -ne 1 ]; then usage >&2; exit 2; fi
        exec systemctl start kernox.service
        ;;
    status)
        view=rules
        if [ "$#" -eq 2 ] && [ "$2" = --signatures ]; then
            signature_status
            exit
        elif [ "$#" -eq 2 ] && [ "$2" = --events ]; then
            view=events
        elif [ "$#" -ne 1 ]; then
            usage >&2
            exit 2
        fi
        if [ "$view" = rules ]; then printf 'Alert-only rules\n'; fi
        systemctl is-active kernox.service || :
        if [ "$view" = events ]; then
            exec /usr/local/bin/kernox events /run/kernox/dashboard
        fi
        result=0
        /usr/local/bin/kernox rules /run/kernox/dashboard || result=$?
        exit "$result"
        ;;
    uninstall)
        shift
        cd -- "$script_dir"
        uninstall_command "$@"
        ;;
    ''|-h|--help) usage ;;
    *) usage >&2; exit 2 ;;
esac
