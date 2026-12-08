#!/usr/bin/env bash
# Shared status contract for required CI steps. Source this file from a Bash runner.

if [ -z "${CI_STATUS_FILE:-}" ]; then
    printf 'ERROR: CI_STATUS_FILE must be set before sourcing ci-status.sh\n' >&2
    return 2
fi
: >"$CI_STATUS_FILE"

record_ci_status() {
    local name="$1"
    local status="$2"
    local code="$3"
    printf '%s\t%s\t%s\n' "$name" "$status" "$code" >>"$CI_STATUS_FILE"
    printf 'CI_STATUS name=%s status=%s exit=%s\n' "$name" "$status" "$code"
}

run_required() {
    local name="$1"
    shift
    if [ "$#" -eq 0 ] || ! type "$1" >/dev/null 2>&1; then
        record_ci_status "$name" blocked 127
        return 127
    fi

    record_ci_status "$name" running 0
    local code=0
    if "$@"; then
        record_ci_status "$name" pass 0
        return 0
    else
        code=$?
    fi
    record_ci_status "$name" fail "$code"
    return "$code"
}

require_executed() {
    local name="$1"
    local status
    status="$(awk -F '\t' -v name="$name" '$1 == name { value = $2 } END { print value }' "$CI_STATUS_FILE")"
    if [ "$status" = "pass" ]; then
        return 0
    fi
    if [ -z "$status" ]; then
        record_ci_status "$name" blocked 125
    fi
    return 1
}
