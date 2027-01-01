#!/bin/sh
set -efu

missing_tools() {
    for utility in python3 flock runuser $verification_tools; do
        command -v "$utility" >/dev/null 2>&1 || printf '%s\n' "$utility"
    done
    if [ "$prevention" = yes ] && ! command -v pkexec >/dev/null 2>&1; then
        printf '%s\n' pkexec
    fi
}

missing_libraries() {
    for binary do
        if ! report=$(env -u LD_PRELOAD -u LD_LIBRARY_PATH -u LD_AUDIT LC_ALL=C ldd "$binary" 2>&1) ||
            printf '%s\n' "$report" | grep -q 'version .*not found'; then
            printf 'Incompatible Kernox binary: %s\n%s\nUse an archive built for this system or build from source.\n' \
                "$binary" "$report" >&2
            return 1
        fi
        printf '%s\n' "$report" | awk '$2 == "=>" && $3 == "not" && $4 == "found" { print $1 }'
    done
}

apt_package() {
    case "$1" in
        python3|gpg|gpgv|gh|pkexec) set -- "$1" ;;
        flock|runuser) set -- util-linux ;;
        libcrypto.so.4|libssl.so.4) set -- libssl4 ;;
        libcrypto.so.3|libssl.so.3) set -- libssl3t64 libssl3 ;;
        libbpf.so.1) set -- libbpf1 ;;
        libgtk-4.so.1) set -- libgtk-4-1 ;;
        libgtk-3.so.0|libgdk-3.so.0) set -- libgtk-3-0t64 libgtk-3-0 ;;
        libglib-2.0.so.0|libgio-2.0.so.0|libgobject-2.0.so.0|libgmodule-2.0.so.0)
            set -- libglib2.0-0t64 libglib2.0-0 ;;
        libgdk_pixbuf-2.0.so.0) set -- libgdk-pixbuf-2.0-0 ;;
        libpango-1.0.so.0) set -- libpango-1.0-0 ;;
        libpangocairo-1.0.so.0) set -- libpangocairo-1.0-0 ;;
        libcairo.so.2) set -- libcairo2 ;;
        libatk-1.0.so.0) set -- libatk1.0-0t64 libatk1.0-0 ;;
        libsystemd.so.0) set -- libsystemd0 ;;
        libelf.so.1) set -- libelf1t64 libelf1 ;;
        libz.so.1) set -- zlib1g ;;
        *) return 1 ;;
    esac
    for package do
        if LC_ALL=C apt-cache policy "$package" | awk '$1 == "Candidate:" && $2 != "(none)" { found=1 } END { exit !found }'; then
            printf '%s\n' "$package"
            return 0
        fi
    done
    return 1
}

install_dependencies() (
    tools=$1
    libraries=$2
    set --
    if command -v apt-get >/dev/null 2>&1 && command -v apt-cache >/dev/null 2>&1; then
        apt-get update || exit 1
        for dependency in $tools $libraries; do
            package=$(apt_package "$dependency") || {
                printf 'No package for %s in the configured repositories. Use a compatible Kernox build or install this dependency first.\n' \
                    "$dependency" >&2
                exit 1
            }
            set -- "$@" "$package"
        done
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --no-remove "$@"
    elif command -v dnf >/dev/null 2>&1; then
        for utility in $tools; do
            case "$utility" in
                python3|gh) set -- "$@" "$utility" ;;
                gpg|gpgv) set -- "$@" gnupg2 ;;
                flock|runuser) set -- "$@" util-linux ;;
                pkexec) set -- "$@" /usr/bin/pkexec ;;
            esac
        done
        suffix=
        [ "$(getconf LONG_BIT)" != 64 ] || suffix='()(64bit)'
        for library in $libraries; do
            case "$library" in
                lib[A-Za-z0-9]*.so.*) set -- "$@" "$library$suffix" ;;
                *) printf 'Unrecognized shared library requirement: %s\n' "$library" >&2; exit 1 ;;
            esac
        done
        dnf -y --setopt=install_weak_deps=False install "$@"
    else
        printf 'Install the required utilities and libraries with your package manager:\n%s\n%s\n' "$tools" "$libraries" >&2
        exit 1
    fi
)

prevention=no
verification_tools='gpg gpgv'
case "${1:-}" in
    --trust=yes) verification_tools=gh; shift ;;
    --trust=no) shift ;;
esac
if [ "${1:-}" = --with-prevention ]; then
    prevention=yes
    shift
fi
if ! command -v systemctl >/dev/null 2>&1 || ! command -v ldd >/dev/null 2>&1; then
    echo 'The Kernox system installer requires systemd and a compatible Linux dynamic loader.' >&2
    exit 1
fi
tools=$(missing_tools)
libraries=$(missing_libraries "$@")
if [ -n "$tools$libraries" ]; then
    echo 'Installing missing Kernox runtime dependencies.'
    install_dependencies "$tools" "$libraries"
    tools=$(missing_tools)
    libraries=$(missing_libraries "$@")
    if [ -n "$tools$libraries" ]; then
        printf 'Kernox dependencies are still missing:\n%s\n%s\n' "$tools" "$libraries" >&2
        exit 1
    fi
fi
if [ "$verification_tools" = gh ] &&
    { ! /usr/bin/gh attestation trusted-root --help >/dev/null 2>&1 ||
      ! /usr/bin/gh attestation verify --help 2>/dev/null | grep -q -- --deny-self-hosted-runners; }; then
    echo 'Update the system GitHub CLI for release attestation support. See https://cli.github.com/manual/installation' >&2
    exit 1
fi
