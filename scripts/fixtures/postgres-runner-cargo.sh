#!/usr/bin/env bash
set -euo pipefail

case "${FAKE_CARGO_MODE:-}" in
    fail)
        printf 'test result: FAILED. 0 passed; 1 failed; 0 ignored\n'
        exit 1
        ;;
    zero)
        printf 'test result: ok. 0 passed; 0 failed; 0 ignored\n'
        ;;
    *)
        printf 'unknown FAKE_CARGO_MODE=%s\n' "${FAKE_CARGO_MODE:-<unset>}" >&2
        exit 64
        ;;
esac
