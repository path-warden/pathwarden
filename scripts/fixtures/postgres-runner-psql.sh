#!/usr/bin/env bash
set -euo pipefail

if [ "${FAKE_PSQL_MODE:-pass}" = "fail" ]; then
    exit 1
fi
printf '1\n'
