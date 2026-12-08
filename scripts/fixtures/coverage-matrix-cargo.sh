#!/usr/bin/env bash
set -euo pipefail

case "${FAKE_MATRIX_CARGO_MODE:-pass}" in
    pass) passed=1 ;;
    zero) passed=0 ;;
    fail)
        printf 'fixture cargo failure\n' >&2
        exit 1
        ;;
    *)
        printf 'unknown FAKE_MATRIX_CARGO_MODE\n' >&2
        exit 1
        ;;
esac
printf 'test result: ok. %s passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n' "$passed"
