#!/usr/bin/env bash
set -euo pipefail

mode="${FAKE_SSH_CLI_CARGO_MODE:-pass}"
case "$mode" in
    fail)
        printf 'fixture cargo failure\n' >&2
        exit 1
        ;;
    zero)
        passed=0
        ;;
    pass)
        case " $* " in
            *" -p pw-ssh "*) passed=25 ;;
            *" -p pathward "*) passed=8 ;;
            *)
                printf 'unexpected fixture cargo arguments: %s\n' "$*" >&2
                exit 1
                ;;
        esac
        ;;
    *)
        printf 'unknown FAKE_SSH_CLI_CARGO_MODE: %s\n' "$mode" >&2
        exit 1
        ;;
esac

printf 'test result: ok. %s passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n' "$passed"
