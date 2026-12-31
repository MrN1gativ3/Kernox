#!/bin/sh
set -eu

kernox=$1
version=$(sed -n 's/^#define KERNOX_VERSION "\(.*\)"$/\1/p' src/version.h)
test -n "$version"
test "$("$kernox" --version)" = "Kernox $version"
cve=CVE-2026-145930

expect_usage_error() {
    status=0
    "$kernox" "$@" >/dev/null 2>&1 || status=$?
    test "$status" -eq 2
}

expect_usage_error monitor
expect_usage_error monitor --enable unknown
expect_usage_error monitor --enable "$cve"
expect_usage_error daemon
expect_usage_error load
"$kernox" --help | grep -q 'daemon STATE_DIR'
"$kernox" --help | grep -Fq 'dashboard DASHBOARD_DIR'
report=$("$kernox" exposure "$cve")
printf '%s\n' "$report" | grep -Fq '"assessment":"unknown"'
printf '%s\n' "$report" | grep -Fq "\"running_kernel\":\"$(uname -r)\""
printf '%s\n' "$report" | grep -Fq 'https://ubuntu.com/security/CVE-2026-145930'
printf '%s\n' "$report" | grep -Fq 'https://access.redhat.com/security/cve/cve-2026-145930'
printf '%s\n' "$report" | grep -Fq '"runtime_attribution":"unavailable"'

expect_ubuntu_assessment() {
    report=$("$kernox" exposure "$cve" --ubuntu-source "$1" "$2")
    printf '%s\n' "$report" | grep -Fq '"assessment":"unknown"'
    printf '%s\n' "$report" | grep -Fq "\"ubuntu_source_assessment\":\"$3\""
    printf '%s\n' "$report" | grep -Fq '"basis":"operator_supplied_ubuntu_source"'
    printf '%s\n' "$report" | grep -Fq '"advisory_checked":"2026-12-18"'
}

expect_ubuntu_assessment 24.04 linux affected
expect_ubuntu_assessment 18.04 linux not_affected
expect_ubuntu_assessment 18.04 linux-hwe-5.4 affected
expect_ubuntu_assessment 18.04 linux-generic unknown
expect_ubuntu_assessment 24.04 linux-hwe-5.4 unknown
expect_ubuntu_assessment 99.04 linux unknown
expect_usage_error exposure "$cve" --ubuntu-source 24.04
