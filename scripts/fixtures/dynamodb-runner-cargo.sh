#!/usr/bin/env bash
set -euo pipefail

if [ "${FAKE_DYNAMO_CARGO_MODE:-pass}" = "fail" ]; then
    exit 1
fi
if [ "${1:-}" = "clippy" ]; then
    exit 0
fi
if [ "${FAKE_DYNAMO_CARGO_MODE:-pass}" = "zero" ]; then
    printf 'test result: ok. 0 passed; 0 failed; 0 ignored\n'
else
    printf 'test result: ok. 1 passed; 0 failed; 0 ignored\n'
fi
