#!/bin/sh
set -eu
cd -- "$(dirname -- "$0")"

if [ "${1:-}" = --prevention ]; then
    shift
    set -- "$@" build/kernox-ktls-guard build/ktls_deny.bpf.o
fi
make "$@" all dashboard
