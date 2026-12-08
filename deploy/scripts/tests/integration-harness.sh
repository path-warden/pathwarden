#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/../../.." && pwd)"
work="$(mktemp -d)"
trap '[ "${PW_TEST_KEEP:-0}" = 1 ] || rm -rf "$work"' EXIT
printf '%s\n' "$work" >"${PW_TEST_WORK_FILE:-/dev/null}"
mkdir -p "$work/bin" "$work/state" "$work/artifacts"

cat >"$work/bin/k3d" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-} ${2:-}" in
  'version ') printf 'k3d version v5.9.0\n' ;;
  'cluster list') [ -f "$FAKE_STATE/cluster" ] && cat "$FAKE_STATE/cluster" || true ;;
  'cluster create') printf '%s 1/1\n' "$3" >"$FAKE_STATE/cluster" ;;
  'cluster delete') rm -f "$FAKE_STATE/cluster" ;;
  'kubeconfig get') printf 'apiVersion: v1\nclusters: []\n' ;;
  'image import') ;;
  *) printf 'unexpected k3d command: %s\n' "$*" >&2; exit 1 ;;
esac
EOF

cat >"$work/bin/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  version) printf '27.0.0\n' ;;
  image) exit 0 ;;
  ps) [ -f "$FAKE_STATE/cluster" ] && printf 'fake-node\n' || true ;;
  inspect) printf 'rancher/k3s:v1.36.4-k3s1\n' ;;
  *) exit 0 ;;
esac
EOF

cat >"$work/bin/helm" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
for arg in "$@"; do
  [ "$arg" = version ] && { printf 'v3.19.0\n'; exit 0; }
done
if [ "${FAKE_HELM_SLEEP_SECONDS:-0}" -gt 0 ] && [[ " $* " == *" upgrade "* ]]; then
  sleep "$FAKE_HELM_SLEEP_SECONDS"
fi
if [ "${FAKE_HELM_FAIL:-0}" = 1 ] && [[ " $* " == *" upgrade "* ]]; then
  printf 'synthetic helm failure containing token=%s\n' "${JOIN_TOKEN:-fixture-secret}" >&2
  exit 42
fi
case " $* " in
  *' status '*) printf 'STATUS: deployed token=%s\n' "${JOIN_TOKEN:-none}" ;;
  *) exit 0 ;;
esac
EOF

cat >"$work/bin/kubectl" <<EOF
#!/usr/bin/env bash
set -euo pipefail
case " \$* " in
  *' version --client -o json '*) printf '%s\n' '{"clientVersion":{"gitVersion":"v1.36.4"}}' ;;
  *' port-forward '*|*' rollout status '*)
    printf 'unexpected workload operation in failure-only fixture\n' >&2
    exit 1
    ;;
  *' get '*) exit 0 ;;
  *) exit 0 ;;
esac
EOF

chmod +x "$work/bin/"*
export PATH="$work/bin:$PATH"
export FAKE_STATE="$work/state"
export PW_IT_ARTIFACT_ROOT="$work/artifacts"
export PW_IT_TIMEOUT_SECONDS=10

export PW_IT_RUN_ID="harness-failure"
if FAKE_HELM_FAIL=1 JOIN_TOKEN="fixture-secret" \
    "$root/deploy/scripts/integration.sh" all --no-build --provider k3d >/dev/null 2>&1; then
    printf 'synthetic lifecycle failure unexpectedly succeeded\n' >&2
    exit 1
fi
failure_dir="$work/artifacts/harness-failure"
jq -e '.schemaVersion == 1 and .status == "failed"' "$failure_dir/result.json" >/dev/null || {
    printf 'failure result contract missing\n' >&2
    exit 1
}
[ -s "$failure_dir/versions.txt" ] || {
    printf 'failure diagnostics were not collected\n' >&2
    exit 1
}
if grep -q 'fixture-secret' "$failure_dir/helm-status.txt"; then
    printf 'failure diagnostics leaked a secret\n' >&2
    exit 1
fi
grep -q '<redacted>' "$failure_dir/helm-status.txt" || {
    printf 'failure diagnostics did not redact the secret\n' >&2
    exit 1
}
[ ! -f "$work/state/cluster" ] || { printf 'failed cluster was not removed\n' >&2; exit 1; }
[ ! -f "$work/artifacts/current" ] || {
    printf 'failed run pointer was not removed\n' >&2
    exit 1
}

export PW_IT_RUN_ID="harness-interrupt"
FAKE_HELM_SLEEP_SECONDS=30 setsid \
    "$root/deploy/scripts/integration.sh" all --no-build --provider k3d >/dev/null 2>&1 &
interrupt_pid=$!
for _ in $(seq 1 100); do
    [ -f "$work/state/cluster" ] && break
    sleep 0.05
done
[ -f "$work/state/cluster" ] || { printf 'interrupt fixture never created cluster\n' >&2; exit 1; }
kill -TERM -- "-$interrupt_pid"
set +e
wait "$interrupt_pid"
interrupt_status=$?
set -e
[ "$interrupt_status" -ne 0 ] || { printf 'interrupted lifecycle succeeded\n' >&2; exit 1; }
[ ! -f "$work/state/cluster" ] || { printf 'interrupted cluster was not removed\n' >&2; exit 1; }
[ ! -f "$work/artifacts/current" ] || {
    printf 'interrupted run pointer was not removed\n' >&2
    exit 1
}

if "$root/deploy/scripts/integration.sh" invalid >/dev/null 2>&1; then
    printf 'invalid command unexpectedly succeeded\n' >&2
    exit 1
fi
if PW_IT_TIMEOUT_SECONDS=0 "$root/deploy/scripts/integration.sh" setup >/dev/null 2>&1; then
    printf 'zero timeout unexpectedly succeeded\n' >&2
    exit 1
fi

printf 'integration failure, interruption, redaction and input contracts: pass\n'
