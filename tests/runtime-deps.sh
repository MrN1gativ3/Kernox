#!/bin/sh
set -eu
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export TEST_PACKAGE_LOG="$work/apt.log" TEST_INSTALLED="$work/installed"
export PATH="$work:$PATH"

cat > "$work/ldd" <<'SH'
#!/bin/sh
case "${TEST_ABI:-}" in
    incompatible)
        echo 'kernel: /lib/libbpf.so.1: version LIBBPF_1.5.0 not found'
        exit 1 ;;
    unavailable)
        echo 'libcrypto.so.4 => not found'
        exit 0 ;;
esac
if [ ! -e "$TEST_INSTALLED" ]; then
    echo 'libbpf.so.1 => not found'
    echo 'libgtk-3.so.0 => not found'
fi
SH
cat > "$work/apt-get" <<'SH'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_PACKAGE_LOG"
if [ "$1" = install ]; then
    touch "$TEST_INSTALLED"
fi
SH
cat > "$work/apt-cache" <<'SH'
#!/bin/sh
case "$2" in
    libssl4|libgtk-3-0t64) echo 'Candidate: (none)' ;;
    *) echo 'Candidate: 1' ;;
esac
SH
chmod +x "$work/ldd" "$work/apt-get" "$work/apt-cache"

for utility in python3 gpg gpgv flock runuser systemctl; do
    printf '%s\n' '#!/bin/sh' 'exit 0' > "$work/$utility"
    chmod +x "$work/$utility"
done

sh packaging/runtime-deps.sh build/kernox
grep -Fxq update "$TEST_PACKAGE_LOG"
grep -Fxq 'install -y --no-install-recommends --no-remove libbpf1 libgtk-3-0' "$TEST_PACKAGE_LOG"
rm "$TEST_PACKAGE_LOG"
sh packaging/runtime-deps.sh build/kernox
test ! -e "$TEST_PACKAGE_LOG"

if TEST_ABI=incompatible sh packaging/runtime-deps.sh build/kernox > "$work/error" 2>&1; then exit 1; fi
grep -Fq 'LIBBPF_1.5.0' "$work/error"
test ! -e "$TEST_PACKAGE_LOG"

if TEST_ABI=unavailable sh packaging/runtime-deps.sh build/kernox > "$work/error" 2>&1; then exit 1; fi
grep -Fq 'No package for libcrypto.so.4' "$work/error"
test "$(cat "$TEST_PACKAGE_LOG")" = update
printf '%s\n' 'PASS: runtime dependency provisioning and incompatible archive checks.'
