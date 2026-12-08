#!/usr/bin/env bash
# Public Kubernetes integration entrypoint. All mutable state is scoped to one artifact directory.
set -euo pipefail
# shellcheck source=lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

ARTIFACT_ROOT="${PW_IT_ARTIFACT_ROOT:-$REPO_ROOT/target/pathwarden-integration}"
TIMEOUT_SECONDS="${PW_IT_TIMEOUT_SECONDS:-300}"
COMMAND="${1:-}"
[ -n "$COMMAND" ] || die "usage: integration.sh all|setup|run|collect|teardown|measure"
shift

NO_BUILD=false
KEEP=false
REQUESTED_PROVIDER="${PW_IT_PROVIDER:-k3d}"
REQUESTED_RUN_ID="${PW_IT_RUN_ID:-}"
MEASURE_RUNS=3
SCENARIO=baseline
LOG_LIMIT_BYTES="${PW_IT_LOG_LIMIT_BYTES:-1048576}"
MEASURING="${PW_IT_MEASURING:-false}"
RELAY_CONFIG_CHART_DIR="$DEPLOY_DIR/helm/pathwarden-integration-relay-config"
while [ "$#" -gt 0 ]; do
    case "$1" in
        --no-build) NO_BUILD=true ;;
        --keep) KEEP=true ;;
        --provider)
            [ "$#" -ge 2 ] || die "--provider requires k3d or kind"
            REQUESTED_PROVIDER="$2"
            shift
            ;;
        --runs)
            [ "$#" -ge 2 ] || die "--runs requires a positive integer"
            MEASURE_RUNS="$2"
            shift
            ;;
        --run-id)
            [ "$#" -ge 2 ] || die "--run-id requires a value"
            REQUESTED_RUN_ID="$2"
            shift
            ;;
        baseline) SCENARIO=baseline ;;
        restart) SCENARIO=restart ;;
        *) die "unknown argument: $1" ;;
    esac
    shift
done

case "$COMMAND" in
    all|setup|run|collect|teardown|measure) ;;
    *) die "unknown command '$COMMAND'; expected all, setup, run, collect, teardown, or measure" ;;
esac
case "$TIMEOUT_SECONDS" in
    ''|*[!0-9]*) die "PW_IT_TIMEOUT_SECONDS must be a positive integer" ;;
esac
[ "$TIMEOUT_SECONDS" -gt 0 ] || die "PW_IT_TIMEOUT_SECONDS must be a positive integer"
case "$LOG_LIMIT_BYTES" in
    ''|*[!0-9]*) die "PW_IT_LOG_LIMIT_BYTES must be a positive integer" ;;
esac
[ "$LOG_LIMIT_BYTES" -gt 0 ] || die "PW_IT_LOG_LIMIT_BYTES must be a positive integer"
case "$MEASURE_RUNS" in
    ''|*[!0-9]*) die "--runs must be a positive integer" ;;
esac
[ "$MEASURE_RUNS" -gt 0 ] || die "--runs must be a positive integer"
provider_validate "$REQUESTED_PROVIDER"

CURRENT_FILE="$ARTIFACT_ROOT/current"
PF_PID=""
MEMORY_PID=""
AUTO_TEARDOWN_ON_SIGNAL=false
cleanup_port_forward() {
    if [ -n "$PF_PID" ]; then
        kill "$PF_PID" 2>/dev/null || true
        wait "$PF_PID" 2>/dev/null || true
        PF_PID=""
    fi
}
cleanup_background() {
    cleanup_port_forward
    if [ -n "$MEMORY_PID" ]; then
        kill "$MEMORY_PID" 2>/dev/null || true
        wait "$MEMORY_PID" 2>/dev/null || true
        MEMORY_PID=""
    fi
}
cleanup_on_signal() {
    trap - INT TERM
    cleanup_background
    if [ "$AUTO_TEARDOWN_ON_SIGNAL" = true ] && [ "$KEEP" = false ] &&
        [ -n "${CLUSTER_NAME:-}" ] && provider_cluster_exists 2>/dev/null; then
        provider_cluster_delete || true
    fi
    if [ -n "${RUN_ID:-}" ] && [ -f "$CURRENT_FILE" ] &&
        [ "$(cat "$CURRENT_FILE")" = "$RUN_ID" ]; then
        rm -f "$CURRENT_FILE"
    fi
    exit 130
}
trap cleanup_background EXIT
trap cleanup_on_signal INT TERM

utc_now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
epoch_ms() { date +%s%3N; }
new_run_id() { printf '%s-%s\n' "$(date -u +%Y%m%dT%H%M%SZ)" "$$"; }

write_atomically() {
    local destination="$1"
    local temporary="$destination.tmp.$$"
    cat >"$temporary"
    mv "$temporary" "$destination"
}

write_context() {
    umask 077
    {
        printf 'RUN_ID=%q\n' "$RUN_ID"
        printf 'RUN_DIR=%q\n' "$RUN_DIR"
        printf 'PW_IT_PROVIDER=%q\n' "$PW_IT_PROVIDER"
        printf 'CLUSTER_NAME=%q\n' "$CLUSTER_NAME"
        printf 'KUBECONFIG_PATH=%q\n' "$KUBECONFIG_PATH"
        printf 'IMAGE_PREFIX=%q\n' "$IMAGE_PREFIX"
        printf 'IMAGE_TAG=%q\n' "$IMAGE_TAG"
        printf 'NAMESPACE=%q\n' "$NAMESPACE"
        printf 'RELEASE=%q\n' "$RELEASE"
        printf 'STARTED_AT=%q\n' "$STARTED_AT"
        printf 'STARTED_EPOCH_MS=%q\n' "$STARTED_EPOCH_MS"
        printf 'READY_MS=%q\n' "${READY_MS:-0}"
    } | write_atomically "$RUN_DIR/context.env"
    printf '%s\n' "$RUN_ID" | write_atomically "$CURRENT_FILE"
}

create_context() {
    local cluster_hash
    RUN_ID="${REQUESTED_RUN_ID:-$(new_run_id)}"
    case "$RUN_ID" in
        *[!A-Za-z0-9_-]*|'') die "run id may contain only letters, digits, underscore, and hyphen" ;;
    esac
    require_tools sha256sum
    RUN_DIR="$ARTIFACT_ROOT/$RUN_ID"
    mkdir -p "$RUN_DIR"
    PW_IT_PROVIDER="$REQUESTED_PROVIDER"
    cluster_hash="$(printf '%s' "$RUN_ID" | sha256sum)"
    cluster_hash="${cluster_hash%% *}"
    # k3d limits cluster names to 32 characters; retain a readable prefix and a collision-resistant
    # suffix while keeping the full run identifier in the artifact context.
    CLUSTER_NAME="pathwarden-it-${RUN_ID:0:8}-${cluster_hash:0:8}"
    KUBECONFIG_PATH="$RUN_DIR/kubeconfig"
    IMAGE_TAG="${MEASURE_IMAGE_TAG:-it-${RUN_ID}}"
    STARTED_AT="$(utc_now)"
    STARTED_EPOCH_MS="$(epoch_ms)"
    READY_MS=0
    export RUN_ID RUN_DIR PW_IT_PROVIDER CLUSTER_NAME KUBECONFIG_PATH IMAGE_TAG
    configure_image_refs
    write_context
}

load_context() {
    local selected="$REQUESTED_RUN_ID"
    if [ -z "$selected" ]; then
        [ -f "$CURRENT_FILE" ] || die "no active integration run; run setup first or pass --run-id"
        selected="$(cat "$CURRENT_FILE")"
    fi
    RUN_DIR="$ARTIFACT_ROOT/$selected"
    [ -f "$RUN_DIR/context.env" ] || die "run context not found: $RUN_DIR/context.env"
    # The harness is the sole writer and permits only validated values in this file.
    # shellcheck disable=SC1090
    source "$RUN_DIR/context.env"
    [ "$RUN_ID" = "$selected" ] || die "run context id does not match $selected"
    [ "$PW_IT_PROVIDER" = "$REQUESTED_PROVIDER" ] ||
        die "run $RUN_ID uses provider $PW_IT_PROVIDER, not $REQUESTED_PROVIDER"
    export RUN_ID RUN_DIR PW_IT_PROVIDER CLUSTER_NAME KUBECONFIG_PATH IMAGE_TAG KUBECONFIG
    KUBECONFIG="$KUBECONFIG_PATH"
    configure_image_refs
}

kc() { kubectl --kubeconfig "$KUBECONFIG_PATH" -n "$NAMESPACE" "$@"; }
hm() { helm --kubeconfig "$KUBECONFIG_PATH" "$@"; }

assert_tool_version() {
    local name="$1" expected="$2" actual="$3"
    [ "$actual" = "$expected" ] || die "$name version $actual does not match required $expected"
}

verify_tools() {
    provider_require_tools "$PW_IT_PROVIDER"
    require_tools docker kubectl helm jq curl openssl
    local provider_actual kubectl_actual helm_actual
    provider_actual="$(provider_versions | awk -F= '$1 == "tool" { print $2 }')"
    kubectl_actual="$(kubectl version --client -o json | jq -r '.clientVersion.gitVersion')"
    helm_actual="$(helm version --template '{{.Version}}')"
    case "$PW_IT_PROVIDER" in
        k3d) assert_tool_version k3d "$K3D_VERSION" "$provider_actual" ;;
        kind) assert_tool_version kind "$KIND_VERSION" "$provider_actual" ;;
    esac
    assert_tool_version kubectl "$KUBECTL_VERSION" "$kubectl_actual"
    assert_tool_version helm "$HELM_VERSION" "$helm_actual"
}

write_tool_versions() {
    {
        provider_versions
        printf 'kubectl=%s\n' "$(kubectl version --client -o json | jq -r '.clientVersion.gitVersion')"
        printf 'helm=%s\n' "$(helm version --template '{{.Version}}')"
        printf 'docker=%s\n' "$(docker version --format '{{.Client.Version}}')"
        printf 'nodeImage=%s\n' "$(provider_node_image "$PW_IT_PROVIDER")"
        printf 'serverImage=%s\nrelayImage=%s\nconnectorImage=%s\nmockImage=%s\nctlImage=%s\n' \
            "$IMG_SERVER" "$IMG_RELAY" "$IMG_CONNECTOR" "$IMG_MOCK" "$IMG_CTL"
    } | write_atomically "$RUN_DIR/versions.txt"
}

write_values() {
    local join_token encryption_key admin_password
    join_token="$(openssl rand -hex 24)"
    encryption_key="$(openssl rand -hex 32)"
    admin_password="$(openssl rand -hex 24)"
    umask 077
    cat >"$RUN_DIR/relay.yaml" <<EOF
proxy_addr: "${RELEASE}-server:${PROXY_PORT}"
proxy_sni: "${RELEASE}-server"
node_name: integration-relay
apps:
  - name: echo
    uri: tcp://127.0.0.1:9000
  - name: echo-alt
    uri: tcp://127.0.0.1:9000
EOF
    cat >"$RUN_DIR/values.private.yaml" <<EOF
image:
  prefix: ${IMAGE_PREFIX}
  tag: ${IMAGE_TAG}
  pullPolicy: Never
cluster:
  name: ${CLUSTER_NAME}
  joinRoles: "app,bot,relay,node"
  impersonateRoles: "echo-access"
secrets:
  joinToken: "${join_token}"
  encryptionKey: "${encryption_key}"
  webAdminPassword: "${admin_password}"
server:
  dev: false
  pathways:
    enabled: false
  service:
    type: ClusterIP
    nodePort: 30443
relay:
  replicas: 1
  config:
    existingConfigMap: ${RELEASE}-relay-config
    key: relay.yaml
connector:
  replicas: 1
  botName: integration-connector
  apps:
    - "echo:echo-access"
    - "echo-alt:echo-access"
  forwards:
    - app: echo
      port: 9100
    - app: echo-alt
      port: 9101
mock:
  responder:
    enabled: true
    port: 9000
    healthPort: 8080
  initiator:
    connectTimeoutMs: ${TIMEOUT_SECONDS}000
    responseTimeoutMs: ${TIMEOUT_SECONDS}000
    healthPort: 8080
roleSetup:
  enabled: true
  role:
    name: echo-access
    allow:
      - "app:read"
EOF
    cat >"$RUN_DIR/phase-one.yaml" <<EOF
relay:
  replicas: 0
  persistence:
    enabled: false
connector:
  enabled: false
  persistence:
    enabled: false
mock:
  responder:
    enabled: false
  initiator:
    enabled: false
EOF
    cat >"$RUN_DIR/phase-two.yaml" <<EOF
relay:
  replicas: 1
connector:
  enabled: true
mock:
  responder:
    enabled: true
  initiator:
    enabled: false
EOF
    cat >"$RUN_DIR/phase-three.yaml" <<EOF
relay:
  replicas: 1
connector:
  enabled: true
mock:
  responder:
    enabled: true
  initiator:
    enabled: true
    correlation: setup-${RUN_ID}
    body: pathwarden-setup
EOF
}

ensure_images() {
    if [ "$NO_BUILD" = false ]; then
        IMAGE_PREFIX="$IMAGE_PREFIX" IMAGE_TAG="$IMAGE_TAG" "$LIB_DIR/build-images.sh"
    else
        local image
        for image in "$IMG_SERVER" "$IMG_RELAY" "$IMG_CONNECTOR" "$IMG_MOCK" "$IMG_CTL"; do
            docker image inspect "$image" >/dev/null || die "--no-build image is missing: $image"
        done
    fi
    provider_import_images \
        "$IMG_SERVER" "$IMG_RELAY" "$IMG_CONNECTOR" "$IMG_MOCK" "$IMG_CTL"
}

install_relay_config_fixture() {
    hm upgrade --install "${RELEASE}-relay-config" "$RELAY_CONFIG_CHART_DIR" \
        --namespace "$NAMESPACE" --create-namespace \
        --set-string "configMap.name=${RELEASE}-relay-config" \
        --set-file "relayYaml=$RUN_DIR/relay.yaml" \
        --wait --timeout "${TIMEOUT_SECONDS}s"
}

helm_converge() {
    local phase_file="$1"
    hm upgrade --install "$RELEASE" "$CHART_DIR" \
        --namespace "$NAMESPACE" --create-namespace \
        --values "$RUN_DIR/values.private.yaml" --values "$phase_file" \
        --wait --wait-for-jobs --timeout "${TIMEOUT_SECONDS}s"
}

wait_for_log() {
    local resource="$1" container="$2" pattern="$3" deadline=$((SECONDS + TIMEOUT_SECONDS))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if kc logs "$resource" -c "$container" --tail=-1 2>/dev/null | grep -qF "$pattern"; then
            return 0
        fi
        sleep 2
    done
    die "timed out waiting for '$pattern' in $resource/$container"
}

wait_for_connector_ready() {
    local resource="$1" container="$2" deadline=$((SECONDS + TIMEOUT_SECONDS))
    local logs
    while [ "$SECONDS" -lt "$deadline" ]; do
        logs="$(kc logs "$resource" -c "$container" --tail=-1 2>/dev/null || true)"
        logs="$(printf '%s\n' "$logs" | sed $'s/\033\\[[0-9;]*[[:alpha:]]//g')"
        if grep -qF 'connection="connected"' <<<"$logs" &&
            grep -qF 'credential="valid"' <<<"$logs" &&
            grep -qF 'readiness="ready"' <<<"$logs"; then
            return 0
        fi
        sleep 2
    done
    return 1
}

start_port_forward() {
    local resource="$1" remote_port="$2" deadline=$((SECONDS + TIMEOUT_SECONDS))
    PF_LOCAL_PORT=""
    cleanup_port_forward
    : >"$RUN_DIR/port-forward.log"
    kubectl --kubeconfig "$KUBECONFIG_PATH" -n "$NAMESPACE" \
        port-forward "$resource" ":${remote_port}" >"$RUN_DIR/port-forward.log" 2>&1 &
    PF_PID=$!
    while [ "$SECONDS" -lt "$deadline" ]; do
        PF_LOCAL_PORT="$(grep -m1 -oE '127\.0\.0\.1:[0-9]+' "$RUN_DIR/port-forward.log" 2>/dev/null |
            cut -d: -f2 || true)"
        [ -n "$PF_LOCAL_PORT" ] && return 0
        kill -0 "$PF_PID" 2>/dev/null || return 1
        sleep 1
    done
    cleanup_port_forward
    return 1
}

poll_generator_result() {
    local output="$1" deadline=$((SECONDS + TIMEOUT_SECONDS)) status=""
    start_port_forward "deployment/${RELEASE}-connector" 8080 || return 1
    while [ "$SECONDS" -lt "$deadline" ]; do
        if curl --silent --output "$output.tmp" "http://127.0.0.1:${PF_LOCAL_PORT}/result"; then
            status="$(jq -r '.status // empty' "$output.tmp" 2>/dev/null || true)"
            if [ -n "$status" ] && [ "$status" != pending ]; then
                mv "$output.tmp" "$output"
                cleanup_port_forward
                [ "$status" = passed ] || return 1
                return 0
            fi
        fi
        sleep 1
    done
    cleanup_port_forward
    return 1
}

poll_target_observation() {
    local correlation="$1" output="$2" deadline=$((SECONDS + TIMEOUT_SECONDS))
    start_port_forward "deployment/${RELEASE}-relay" 8080 || return 1
    while [ "$SECONDS" -lt "$deadline" ]; do
        if curl --fail --silent --output "$output.tmp" \
            "http://127.0.0.1:${PF_LOCAL_PORT}/observations/${correlation}"; then
            mv "$output.tmp" "$output"
            cleanup_port_forward
            return 0
        fi
    done
    cleanup_port_forward
    return 1
}
component_pod() {
    local component="$1"
    kc get pods \
        -l "app.kubernetes.io/instance=${RELEASE},app.kubernetes.io/component=${component}" \
        -o json |
        jq -r '[.items[] | select(.status.phase == "Running")][0].metadata.name // empty'
}

component_host_pid() {
    local component="$1" container="$2" pod pod_json container_id node
    pod="$(component_pod "$component")"
    [ -n "$pod" ] || return 1
    pod_json="$(kc get pod "$pod" -o json)"
    container_id="$(jq -r --arg container "$container" \
        '.status.containerStatuses[] | select(.name == $container) | .containerID // empty' <<<"$pod_json")"
    [ -n "$container_id" ] || return 1
    container_id="${container_id#*://}"
    node="$(jq -r '.spec.nodeName' <<<"$pod_json")"
    # Kubernetes containers belong to the node's containerd, not the host Docker daemon.
    # Attribute the host PID by its exact cgroup component, never by process name.
    python3 - "$container_id" "$(docker top "$node" -eo pid)" <<'PY'
from pathlib import Path
import sys
container_id, processes = sys.argv[1:]
matches = []
for row in processes.splitlines()[1:]:
    pid = row.strip()
    try:
        cgroup = Path("/proc", pid, "cgroup").read_text()
    except (FileNotFoundError, ProcessLookupError):
        continue
    components = cgroup.strip().split("/")
    if container_id in components or f"cri-containerd-{container_id}.scope" in components:
        matches.append(pid)
if len(matches) != 1:
    sys.exit("expected exactly one host process for the Kubernetes container")
print(matches[0])
PY
}

exercise_connector_forward() {
    local correlation="$1" body="$2" observation="$3"
    start_port_forward "service/${RELEASE}-connector" 9101 || return 1
    if ! curl --fail --silent --show-error \
        --request POST \
        --header "x-pathwarden-correlation: ${correlation}" \
        --header "x-pathwarden-scenario: restart" \
        --data-binary "$body" \
        "http://127.0.0.1:${PF_LOCAL_PORT}/integration/${correlation}" \
        >"$RUN_DIR/${correlation}-response.txt"; then
        cleanup_port_forward
        return 1
    fi
    cleanup_port_forward
    poll_target_observation "$correlation" "$observation"
}
assert_forward_observation() {
    local correlation="$1" body="$2" observation="$3" digest
    digest="$(printf '%s' "$body" | sha256sum | awk '{print $1}')"
    jq -e --arg correlation "$correlation" --arg digest "$digest" '
        .method == "POST" and
        .path == ("/integration/" + $correlation) and
        .correlationId == $correlation and
        .bodySha256 == $digest and
        .observationCount == 1
    ' "$observation" >/dev/null
}

converge_stages() {
    helm_converge "$RUN_DIR/phase-one.yaml"
    kc rollout status "deployment/${RELEASE}-server" --timeout="${TIMEOUT_SECONDS}s"
    helm_converge "$RUN_DIR/phase-two.yaml"
    kc rollout status "deployment/${RELEASE}-relay" --timeout="${TIMEOUT_SECONDS}s"
    wait_for_log "deployment/${RELEASE}-server" pathward-server "relay tunnel registered"
    kc rollout status "deployment/${RELEASE}-connector" --timeout="${TIMEOUT_SECONDS}s"
    wait_for_connector_ready "deployment/${RELEASE}-connector" connector ||
        die "timed out waiting for connector credentials/readiness"
    helm_converge "$RUN_DIR/phase-three.yaml"
    poll_generator_result "$RUN_DIR/setup-generator.json" || die "setup generator did not complete successfully"
    READY_MS=$(( $(epoch_ms) - READY_STARTED_EPOCH_MS ))
    write_context
}

memory_sample() {
    local ids total container_ids
    if [ "$PW_IT_PROVIDER" = k3d ]; then
        # The approved k3d topology has one server and no agents. Transient image/bootstrap
        # helpers are not cluster workload nodes and can disappear during a stats query.
        container_ids="$(provider_runtime_container_ids --filter label=k3d.role=server)" || return
    else
        container_ids="$(provider_runtime_container_ids)" || return
    fi
    if [ -z "$container_ids" ]; then
        total=0
    else
        mapfile -t ids <<<"$container_ids"
        total="$(timeout --kill-after=1s "${TIMEOUT_SECONDS}s" docker stats --no-stream --format '{{.MemUsage}}' "${ids[@]}" |
            python3 "$LIB_DIR/measurement.py" memory-total)" || return
    fi
    printf '{"timestampMs":%s,"totalBytes":%s}\n' "$(epoch_ms)" "$total" \
        >>"$RUN_DIR/memory-samples.ndjson"
}

memory_sampler() {
    local sampling=true
    # Finish the owned foreground pipeline before exiting; killing its reader mid-sample
    # otherwise leaves the producer writing to a closed command-substitution pipe.
    trap 'sampling=false' TERM INT
    while [ "$sampling" = true ]; do
        memory_sample
        sleep 0.5
    done
}

start_memory_sampler() {
    : >"$RUN_DIR/memory-samples.ndjson"
    memory_sample
    memory_sampler &
    MEMORY_PID=$!
}

stop_memory_sampler() {
    if [ -n "$MEMORY_PID" ]; then
        kill "$MEMORY_PID" 2>/dev/null || true
        wait "$MEMORY_PID"
        MEMORY_PID=""
    fi
    python3 "$LIB_DIR/measurement.py" peak-incremental \
        <"$RUN_DIR/memory-samples.ndjson" >"$RUN_DIR/peak-incremental-bytes.txt"
}

measure_image_sizes() {
    require_tools gzip
    local image compressed temporary="$RUN_DIR/image-sizes.ndjson"
    : >"$temporary"
    for image in "$IMG_SERVER" "$IMG_RELAY" "$IMG_CONNECTOR" "$IMG_MOCK" "$IMG_CTL"; do
        compressed="$(docker image save "$image" | gzip -c | wc -c)"
        jq -n --arg name "$image" --argjson compressedBytes "$compressed" \
            '{name: $name, compressedBytes: $compressedBytes}' >>"$temporary"
    done
    jq -s '.' "$temporary" >"$RUN_DIR/image-sizes.json.tmp"
    mv "$RUN_DIR/image-sizes.json.tmp" "$RUN_DIR/image-sizes.json"
    rm -f "$temporary"
}

setup_environment() {
    verify_tools
    write_tool_versions
    READY_STARTED_EPOCH_MS="$(epoch_ms)"
    if [ "$MEASURING" = true ]; then
        start_memory_sampler
    fi
    if provider_cluster_exists; then
        provider_assert_matching_cluster
    else
        provider_cluster_create
    fi
    provider_write_kubeconfig "$KUBECONFIG_PATH"
    export KUBECONFIG="$KUBECONFIG_PATH"
    if [ ! -f "$RUN_DIR/values.private.yaml" ]; then
        write_values
    fi
    ensure_images
    install_relay_config_fixture
    if [ "$MEASURING" = true ]; then
        measure_image_sizes
    fi
    converge_stages
}

run_baseline() {
    [ "$SCENARIO" = baseline ] || die "unsupported scenario: $SCENARIO"
    provider_assert_matching_cluster
    [ -s "$KUBECONFIG_PATH" ] || die "run kubeconfig is missing"
    local correlation="baseline-${RUN_ID}-$(date -u +%H%M%S)"
    local scenario_started
    scenario_started="$(epoch_ms)"
    cat >"$RUN_DIR/scenario.yaml" <<EOF
connector:
  forwards:
    - app: echo-alt
      port: 9101
  enabled: true
mock:
  responder:
    enabled: true
  initiator:
    enabled: true
    correlation: ${correlation}
    body: pathwarden-baseline
EOF
    helm_converge "$RUN_DIR/scenario.yaml"
    kc rollout status "deployment/${RELEASE}-connector" --timeout="${TIMEOUT_SECONDS}s"
    poll_generator_result "$RUN_DIR/generator-result.json" || die "baseline generator failed"
    poll_target_observation "$correlation" "$RUN_DIR/target-observation.json" ||
        die "target did not record correlation $correlation"

    local digest
    digest="$(printf 'pathwarden-baseline' | sha256sum | awk '{print $1}')"
    jq -e --arg correlation "$correlation" --arg digest "$digest" '
        .status == "passed" and
        .result.status == "passed" and
        .result.correlationId == $correlation and
        .result.requestDigest == $digest and
        .result.responseStatus == 200 and
        .result.responseTarget == "received" and
        .result.responseCorrelationId == $correlation and
        .result.responseDigest == $digest
    ' "$RUN_DIR/generator-result.json" >/dev/null || die "generator result assertions failed"
    jq -e --arg correlation "$correlation" --arg digest "$digest" '
        .method == "POST" and
        .path == ("/integration/" + $correlation) and
        .correlationId == $correlation and
        .bodySha256 == $digest and
        .bodyLength == 19 and
        .selectedHeaders["x-pathwarden-correlation"] == $correlation and
        .selectedHeaders["x-pathwarden-scenario"] == "baseline" and
        .observationCount == 1
    ' "$RUN_DIR/target-observation.json" >/dev/null || die "target observation assertions failed"
    SCENARIO_MS=$(( $(epoch_ms) - scenario_started ))
    printf '%s\n' "$correlation" >"$RUN_DIR/correlation.txt"
    printf '%s\n' "$SCENARIO_MS" >"$RUN_DIR/scenario-ms.txt"
    if [ "$MEASURING" = true ]; then
        stop_memory_sampler
    fi
    write_result passed
}

run_restart() {
    [ "$SCENARIO" = restart ] || die "unsupported scenario: $SCENARIO"
    provider_assert_matching_cluster
    [ -s "$KUBECONFIG_PATH" ] || die "run kubeconfig is missing"
    local scenario_started pre_correlation post_a post_b
    local relay_pid_before relay_pid_after connector_pid_before connector_pid_after
    local server_pod_before server_pod_after server_ip_before server_ip_after
    local recovery_started recovery_ms curl_a curl_b
    scenario_started="$(epoch_ms)"
    pre_correlation="restart-before-${RUN_ID}"
    post_a="restart-after-a-${RUN_ID}"
    post_b="restart-after-b-${RUN_ID}"

    exercise_connector_forward \
        "$pre_correlation" "pathwarden-before-restart" "$RUN_DIR/restart-before-observation.json" ||
        die "traffic before server restart failed"
    assert_forward_observation \
        "$pre_correlation" "pathwarden-before-restart" "$RUN_DIR/restart-before-observation.json" ||
        die "traffic before server restart was not observed"

    relay_pid_before="$(component_host_pid relay relay)" ||
        die "could not record relay operating-system process id"
    connector_pid_before="$(component_host_pid connector connector)" ||
        die "could not record connector operating-system process id"
    server_pod_before="$(component_pod server)"
    [ -n "$server_pod_before" ] || die "could not locate server pod"
    server_ip_before="$(kc get pod "$server_pod_before" -o jsonpath='{.status.podIP}')"
    recovery_started="$(epoch_ms)"
    kc delete pod "$server_pod_before" --wait=true --timeout="${TIMEOUT_SECONDS}s"
    kc rollout status "deployment/${RELEASE}-server" --timeout="${TIMEOUT_SECONDS}s"
    server_pod_after="$(component_pod server)"
    [ -n "$server_pod_after" ] || die "replacement server pod did not start"
    [ "$server_pod_after" != "$server_pod_before" ] || die "server pod was not replaced"
    server_ip_after="$(kc get pod "$server_pod_after" -o jsonpath='{.status.podIP}')"
    [ "$server_ip_after" != "$server_ip_before" ] ||
        die "server restart did not exercise a changed DNS target address"
    wait_for_log "deployment/${RELEASE}-server" pathward-server "relay tunnel registered"

    relay_pid_after="$(component_host_pid relay relay)" ||
        die "could not read relay process id after restart"
    connector_pid_after="$(component_host_pid connector connector)" ||
        die "could not read connector process id after restart"
    [ "$relay_pid_after" = "$relay_pid_before" ] || die "relay process restarted"
    [ "$connector_pid_after" = "$connector_pid_before" ] || die "connector process restarted"

    start_port_forward "service/${RELEASE}-connector" 9101 ||
        die "connector forward did not become reachable after server restart"
    curl --fail --silent --show-error --request POST \
        --header "x-pathwarden-correlation: ${post_a}" \
        --header "x-pathwarden-scenario: restart" \
        --data-binary "pathwarden-after-restart-a" \
        "http://127.0.0.1:${PF_LOCAL_PORT}/integration/${post_a}" \
        >"$RUN_DIR/${post_a}-response.txt" &
    curl_a=$!
    curl --fail --silent --show-error --request POST \
        --header "x-pathwarden-correlation: ${post_b}" \
        --header "x-pathwarden-scenario: restart" \
        --data-binary "pathwarden-after-restart-b" \
        "http://127.0.0.1:${PF_LOCAL_PORT}/integration/${post_b}" \
        >"$RUN_DIR/${post_b}-response.txt" &
    curl_b=$!
    wait "$curl_a" || die "first concurrent client failed after restart"
    wait "$curl_b" || die "second concurrent client failed after restart"
    cleanup_port_forward
    poll_target_observation "$post_a" "$RUN_DIR/restart-after-a-observation.json" ||
        die "first post-restart request was not observed"
    poll_target_observation "$post_b" "$RUN_DIR/restart-after-b-observation.json" ||
        die "second post-restart request was not observed"
    assert_forward_observation \
        "$post_a" "pathwarden-after-restart-a" "$RUN_DIR/restart-after-a-observation.json" ||
        die "first post-restart observation was invalid"
    assert_forward_observation \
        "$post_b" "pathwarden-after-restart-b" "$RUN_DIR/restart-after-b-observation.json" ||
        die "second post-restart observation was invalid"
    recovery_ms=$(( $(epoch_ms) - recovery_started ))
    [ "$recovery_ms" -le $((TIMEOUT_SECONDS * 1000)) ] || die "restart recovery exceeded bound"
    if kc get pod "$server_pod_before" >/dev/null 2>&1; then
        die "replaced server pod was not cleaned up"
    fi
    jq -n \
        --argjson relayPid "$relay_pid_before" \
        --argjson connectorPid "$connector_pid_before" \
        --arg serverPodBefore "$server_pod_before" \
        --arg serverPodAfter "$server_pod_after" \
        --arg serverIpBefore "$server_ip_before" \
        --arg serverIpAfter "$server_ip_after" \
        --argjson recoveryMs "$recovery_ms" \
        '{
          relayPid: $relayPid,
          connectorPid: $connectorPid,
          serverPodBefore: $serverPodBefore,
          serverPodAfter: $serverPodAfter,
          serverIpBefore: $serverIpBefore,
          serverIpAfter: $serverIpAfter,
          recoveryMs: $recoveryMs
        }' >"$RUN_DIR/restart-proof.json"
    SCENARIO_MS=$(( $(epoch_ms) - scenario_started ))
    printf '%s\n' "$SCENARIO_MS" >"$RUN_DIR/scenario-ms.txt"
    write_result passed
}

write_result() {
    local status="$1"
    local finished_ms duration_ms scenario_ms peak_bytes tool_version node_image images_json assertions_json
    finished_ms="$(epoch_ms)"
    duration_ms=$((finished_ms - STARTED_EPOCH_MS))
    scenario_ms="$(cat "$RUN_DIR/scenario-ms.txt" 2>/dev/null || printf '0')"
    peak_bytes="$(cat "$RUN_DIR/peak-incremental-bytes.txt" 2>/dev/null || printf '0')"
    tool_version="$(provider_versions | awk -F= '$1 == "tool" { print $2 }')"
    node_image="$(provider_node_image)"
    images_json="$(cat "$RUN_DIR/image-sizes.json" 2>/dev/null || printf '[]')"
    if [ "$status" = passed ] && [ "$SCENARIO" = restart ]; then
        assertions_json='[
          {"name":"relay-process-unchanged","passed":true,"expected":"same pid","actual":"same pid"},
          {"name":"connector-process-unchanged","passed":true,"expected":"same pid","actual":"same pid"},
          {"name":"server-process-replaced","passed":true,"expected":"new pod","actual":"new pod"},
          {"name":"durable-server-state","passed":true,"expected":"traffic restored","actual":"traffic restored"},
          {"name":"dns-address-changed","passed":true,"expected":"new address","actual":"new address"},
          {"name":"bounded-recovery","passed":true,"expected":"within timeout","actual":"within timeout"},
          {"name":"concurrent-new-traffic","passed":true,"expected":2,"actual":2},
          {"name":"resource-cleanup","passed":true,"expected":"old server removed","actual":"old server removed"}
        ]'
    elif [ "$status" = passed ]; then
        assertions_json='[
          {"name":"response-status","passed":true,"expected":200,"actual":200},
          {"name":"response-target-header","passed":true,"expected":"received","actual":"received"},
          {"name":"response-correlation","passed":true,"expected":"matching","actual":"matching"},
          {"name":"response-body-digest","passed":true,"expected":"matching","actual":"matching"},
          {"name":"generator-terminal-result","passed":true,"expected":"passed","actual":"passed"},
          {"name":"target-request-shape","passed":true,"expected":"matching","actual":"matching"},
          {"name":"target-observed-once","passed":true,"expected":1,"actual":1},
          {"name":"relay-registration","passed":true,"expected":"registered","actual":"registered"},
          {"name":"connector-credential-forward-readiness","passed":true,"expected":"ready","actual":"ready"}
        ]'
    else
        assertions_json='[{"name":"lifecycle","passed":false,"expected":"passed","actual":"failed"}]'
    fi
    jq -n \
        --arg runId "$RUN_ID" \
        --arg scenario "$SCENARIO" \
        --arg status "$status" \
        --arg startedAt "$STARTED_AT" \
        --arg provider "$PW_IT_PROVIDER" \
        --arg toolVersion "$tool_version" \
        --arg nodeImage "$node_image" \
        --argjson durationMs "$duration_ms" \
        --argjson assertions "$assertions_json" \
        --argjson images "$images_json" \
        --argjson readyMs "${READY_MS:-0}" \
        --argjson scenarioMs "$scenario_ms" \
        --argjson peakIncrementalBytes "$peak_bytes" \
        '{
          schemaVersion: 1,
          runId: $runId,
          scenario: $scenario,
          status: $status,
          startedAt: $startedAt,
          durationMs: $durationMs,
          cluster: {provider: $provider, toolVersion: $toolVersion, nodeImage: $nodeImage},
          assertions: $assertions,
          images: $images,
          metrics: {
            readyMs: $readyMs,
            scenarioMs: $scenarioMs,
            peakIncrementalBytes: $peakIncrementalBytes
          },
          artifacts: {
            helmStatus: "helm-status.txt",
            events: "events.txt",
            logs: "logs/"
          }
        }' >"$RUN_DIR/result.json.tmp"
    mv "$RUN_DIR/result.json.tmp" "$RUN_DIR/result.json"
}

run_selected_scenario() {
    case "$SCENARIO" in
        baseline) run_baseline ;;
        restart) run_restart ;;
    esac
}

setup_command() {
    create_context
    setup_environment
    log "integration environment ready: $RUN_ID"
}

run_command() {
    load_context
    verify_tools
    if (run_selected_scenario); then
        log "integration scenario passed: $RUN_ID"
    else
        local failed=$?
        collect_command || true
        write_result failed
        return "$failed"
    fi
}

teardown_command() {
    load_context
    verify_tools
    local failed=0
    hm uninstall "$RELEASE" --namespace "$NAMESPACE" >/dev/null 2>&1 || true
    hm uninstall "${RELEASE}-relay-config" --namespace "$NAMESPACE" >/dev/null 2>&1 || true
    if provider_cluster_exists; then
        provider_cluster_delete || failed=1
    fi
    if provider_cluster_exists; then
        log "remaining provider resources:"
        provider_runtime_container_ids >&2 || true
        failed=1
    fi
    if [ -f "$CURRENT_FILE" ] && [ "$(cat "$CURRENT_FILE")" = "$RUN_ID" ]; then
        rm -f "$CURRENT_FILE"
    fi
    [ "$failed" -eq 0 ] || die "teardown left provider resources for $CLUSTER_NAME"
    log "integration environment removed: $RUN_ID"
}

all_command() {
    create_context
    AUTO_TEARDOWN_ON_SIGNAL=true
    local failed=0 teardown_failed=0
    set +e
    (
        set -e
        setup_environment
        run_selected_scenario
        collect_command
    )
    failed=$?
    set -e
    if [ "$failed" -ne 0 ]; then
        collect_command || true
        write_result failed
    fi
    if [ "$KEEP" = false ]; then
        (teardown_command) || teardown_failed=$?
    fi
    [ "$teardown_failed" -eq 0 ] || failed="$teardown_failed"
    [ "$failed" -eq 0 ] || return "$failed"
}

redact_capture() {
    local destination="$1"
    shift
    local raw="$RUN_DIR/.capture.$$" result=0
    "$@" >"$raw" 2>&1 || true
    python3 "$LIB_DIR/redact-artifacts.py" "$raw" "$destination" \
        --values "$RUN_DIR/values.private.yaml" --limit "$LOG_LIMIT_BYTES" || result=$?
    rm -f "$raw"
    case "$result" in
        0) ;;
        3) printf '%s\n' "${destination#"$RUN_DIR/"}" >>"$RUN_DIR/truncation.txt" ;;
        *) return "$result" ;;
    esac
}

collect_command() {
    load_context
    require_tools python3
    mkdir -p "$RUN_DIR/logs"
    : >"$RUN_DIR/truncation.txt"
    if [ -s "$KUBECONFIG_PATH" ] && provider_cluster_exists; then
        redact_capture "$RUN_DIR/helm-status.txt" hm status "$RELEASE" --namespace "$NAMESPACE"
        redact_capture "$RUN_DIR/rendered-values.yaml" hm get values "$RELEASE" \
            --namespace "$NAMESPACE" --all
        redact_capture "$RUN_DIR/rendered-manifests.yaml" hm get manifest "$RELEASE" \
            --namespace "$NAMESPACE"
        redact_capture "$RUN_DIR/workloads.txt" kc get all -o wide
        redact_capture "$RUN_DIR/events.txt" kc get events --sort-by=.metadata.creationTimestamp
        redact_capture "$RUN_DIR/descriptions.txt" kc describe pods,deployments,jobs

        local pod_rows pod container
        if pod_rows="$(kc get pods -o json 2>/dev/null |
            jq -r '.items[] | .metadata.name as $pod | .spec.containers[].name |
                [$pod, .] | @tsv' 2>/dev/null)"; then
            while IFS=$'\t' read -r pod container; do
                [ -n "$pod" ] || continue
                redact_capture "$RUN_DIR/logs/${pod}-${container}.log" \
                    kc logs "$pod" -c "$container" --tail=-1
                redact_capture "$RUN_DIR/logs/${pod}-${container}-previous.log" \
                    kc logs "$pod" -c "$container" --previous --tail=-1
            done <<<"$pod_rows"
        fi
    fi
    write_tool_versions
    log "integration artifacts collected: $RUN_DIR"
}

measure_command() {
    require_tools python3
    AUTO_TEARDOWN_ON_SIGNAL=true
    local stamp iteration failed teardown_failed
    local -a results=()
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    MEASURE_IMAGE_TAG="${PW_IT_MEASURE_IMAGE_TAG:-it-measure-${REQUESTED_PROVIDER}-${stamp}}"
    MEASURING=true

    for iteration in $(seq 1 "$MEASURE_RUNS"); do
        REQUESTED_RUN_ID="measure-${REQUESTED_PROVIDER}-${stamp}-${iteration}"
        NO_BUILD=false
        if [ "$iteration" -gt 1 ]; then
            NO_BUILD=true
        fi
        create_context
        failed=0
        teardown_failed=0
        set +e
        (
            set -e
            setup_environment
            run_baseline
            collect_command
        )
        failed=$?
        set -e
        if [ "$failed" -ne 0 ]; then
            collect_command || true
            write_result failed
        fi
        (teardown_command) || teardown_failed=$?
        [ "$teardown_failed" -eq 0 ] || failed="$teardown_failed"
        [ "$failed" -eq 0 ] || die "measurement run $iteration failed"
        results+=("$RUN_DIR/result.json")
    done

    python3 "$LIB_DIR/measurement.py" summarize \
        --provider "$REQUESTED_PROVIDER" \
        --output "$ARTIFACT_ROOT/measurements-${REQUESTED_PROVIDER}.json" \
        "${results[@]}"
    log "measurement summary: $ARTIFACT_ROOT/measurements-${REQUESTED_PROVIDER}.json"
}

case "$COMMAND" in
    setup) setup_command ;;
    run) run_command ;;
    collect) collect_command ;;
    teardown) teardown_command ;;
    all) all_command ;;
    measure) measure_command ;;
esac
