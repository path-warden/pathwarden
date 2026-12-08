#!/usr/bin/env bash
set -euo pipefail

if [ "${FAKE_DYNAMO_CURL_MODE:-pass}" = "fail" ]; then
    exit 1
fi
exit 0
