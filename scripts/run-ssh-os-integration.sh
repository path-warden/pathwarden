#!/usr/bin/env bash
# A03: run the real SSH server as a root daemon in a private PID/filesystem namespace.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
cargo_bin="${CARGO_BIN:-cargo}"
docker_bin="${DOCKER_BIN:-docker}"
image="${SSH_OS_IMAGE:-debian:bookworm-slim}"
blocked() { printf 'SSH-OS-INTEGRATION: BLOCKED: %s\n' "$*" >&2; exit 2; }
for tool in "$cargo_bin" "$docker_bin" jq; do
    command -v "$tool" >/dev/null 2>&1 || blocked "missing prerequisite: $tool"
done
for tool in bash setpriv setsid env touch id cat; do
    [ -x "/usr/bin/$tool" ] || blocked "required launcher utility unavailable: /usr/bin/$tool"
done
[ "$(uname -s)" = Linux ] || blocked 'Linux process/session isolation is required'
"$docker_bin" info >/dev/null 2>&1 || blocked 'Docker is unavailable'
"$docker_bin" image inspect "$image" >/dev/null 2>&1 || "$docker_bin" pull "$image"

fixture="$(mktemp -d "${TMPDIR:-/tmp}/pathwarden-ssh-os.XXXXXX")"
trap 'rm -rf "$fixture"' EXIT
"$cargo_bin" test -p pw-ssh --no-run --message-format=json > "$fixture/build.json"
binary="$(jq -r 'select(.reason == "compiler-artifact" and .target.name == "pw_ssh" and .profile.test and .executable != null) | .executable' "$fixture/build.json")"
[ -f "$binary" ] && [ -x "$binary" ] || blocked 'Cargo did not produce one executable SSH test target'
cat > "$fixture/passwd" <<'PASSWD'
root:x:0:0:root:/root:/bin/bash
alice:x:1001:1001:Alice:/home/alice:/bin/bash
bob:x:1002:2002:Bob:/home/bob:/bin/bash
nogroup:x:1003:1999:Missing group:/home/nogroup:/bin/bash
badhome:x:1004:1004:Inaccessible home:/root/private-dir:/bin/bash
badshell:x:1005:1005:Invalid shell:/home/badshell:/no-such-shell
PASSWD
cat > "$fixture/group" <<'GROUP'
root:x:0:
alice:x:1001:
bob:x:2002:
badhome:x:1004:
badshell:x:1005:
alice-extra:x:3001:alice
daemon-extra:x:4000:
GROUP
printf 'passwd: files\ngroup: files\nshadow: files\nhosts: files\n' > "$fixture/nsswitch.conf"
printf '/bin/bash\n/usr/bin/bash\n/bin/sh\n/usr/bin/sh\n' > "$fixture/shells"
cat > "$fixture/setup" <<'SETUP'
set -eu
mkdir -p /home/alice /home/bob /home/nogroup /home/badshell /root/private-dir
chown 1001:1001 /home/alice
chown 1002:2002 /home/bob
chmod 700 /home/alice /home/bob /root/private-dir
printf root-private > /root/private
printf alice-private > /home/alice/private
printf bob-private > /home/bob/private
chown 1001:1001 /home/alice/private
chown 1002:2002 /home/bob/private
chmod 600 /root/private /home/alice/private /home/bob/private
printf '/usr/bin/touch /root/ssh-startup-executed\n' > /root/ssh-startup
export USER=alice LOGNAME=daemon HOME=/root SHELL=/bin/false PATHWARD_TEST_DAEMON_SECRET=must-not-leak
export BASH_ENV=/root/ssh-startup ENV=/root/ssh-startup
export PW_SSH_FAILURE_LOGIN="${PW_SSH_FAILURE_LOGIN:-nogroup}"
SETUP

run_case() {
    local label="$1" omitted_cap="$2" login="$3" missing_setpriv="$4"
    shift 4
    local -a caps=() extra=()
    local cap entry=/usr/bin/bash prefix='' line passed=false
    for cap in CHOWN DAC_OVERRIDE FOWNER SETUID SETGID SETPCAP KILL; do
        [ "$cap" = "$omitted_cap" ] || caps+=(--cap-add "$cap")
    done
    if [ "$missing_setpriv" = yes ]; then
        entry=/host-usr/bin/bash
        extra=(-v /usr:/host-usr:ro --tmpfs /usr/bin:rw,exec,mode=755)
        prefix='export PATH=/host-usr/bin; for tool in bash env setsid id cat touch; do /host-usr/bin/ln -s /host-usr/bin/$tool /usr/bin/$tool; done; '
    fi
    # Never mount host homes, credentials, /proc, or devices. /usr supplies matching host ABI only.
    # exec retains PID 1/session leadership, exposing accidental parent controlling-TTY capture.
    "$docker_bin" run --rm --network none --read-only --user 0 --workdir / \
        --cap-drop ALL "${caps[@]}" --group-add 4000 \
        --tmpfs /home:rw,exec,mode=755 --tmpfs /root:rw,mode=700 --tmpfs /tmp:rw,exec,mode=1777 \
        -v /usr:/usr:ro -v "$binary:/ssh-tests:ro" -v "$fixture:/fixture:ro" \
        -v "$fixture/passwd:/etc/passwd:ro" -v "$fixture/group:/etc/group:ro" \
        -v "$fixture/nsswitch.conf:/etc/nsswitch.conf:ro" -v "$fixture/shells:/etc/shells:ro" \
        -e "PW_SSH_FAILURE_LOGIN=$login" "${extra[@]}" --entrypoint "$entry" "$image" \
        --noprofile --norc -c "${prefix}source /fixture/setup; exec /ssh-tests \"\$@\"" -- "$@" \
        2>&1 | tee "$fixture/$label.log"
    local result_pattern='^test result: ok\. ([1-9][0-9]*) passed; 0 failed; 0 ignored;'
    while IFS= read -r line; do
        if [[ "$line" =~ $result_pattern ]]; then
            if [ "$label" = all ]; then
                [[ "$line" = *'; 0 filtered out;'* ]] && passed=true
            elif [ "${BASH_REMATCH[1]}" = 1 ]; then
                passed=true
            fi
        fi
    done < "$fixture/$label.log"
    [ "$passed" = true ] || { printf 'SSH-OS-INTEGRATION: FAIL: incomplete scenario %s\n' "$label" >&2; exit 1; }
    printf 'SSH-OS-INTEGRATION: PASS: %s\n' "$label"
}

run_case all '' nogroup no --include-ignored --test-threads=1 --nocapture
failure=(tests::failed_account_setup_never_runs_user_code --exact --ignored --nocapture)
for login in missing-account badshell badhome root; do
    run_case "$login" '' "$login" no "${failure[@]}"
done
run_case uid-transition SETUID alice no "${failure[@]}"
run_case gid-transition SETGID alice no "${failure[@]}"
run_case missing-setpriv '' alice yes "${failure[@]}"
printf 'SSH-OS-INTEGRATION: PASS: isolated host qualification (real guest qualification remains separate)\n'
