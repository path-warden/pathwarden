#!/usr/bin/env bash
# Two real Helm releases on an explicitly selected disposable cluster. Never use shell tracing.
# Token mode is default; set PATHWARD_KUBE_AGENT_PROJECTED=1 for WP7 projected enrollment.
 set -euo pipefail
 umask 077
 : "${KUBECONFIG:?point KUBECONFIG at a disposable cluster}"
 : "${2:?usage: kube-agent-install.sh SERVER_IMAGE RELAY_IMAGE [PYTHON_IMAGE]}"
 root=$(cd "$(dirname "$0")/../../.." && pwd)
 fixture=$root/deploy/scripts/tests/kube-agent
 chart=$root/deploy/helm/pathwarden-kube-agent
 projected=${PATHWARD_KUBE_AGENT_PROJECTED:-}
 work=$(mktemp -d); id=$(openssl rand -hex 5)
 control=wp5-control-$id; workload=wp5-app-$id
 host=control.$control.svc.cluster.local
 c=(kubectl -n "$control"); k=(kubectl -n "$workload"); h=(helm -n "$workload")
 namespaces=(); pf=''; phase=setup
cleanup() {
  local rc=$?
  if [[ -n $pf ]]; then kill "$pf" 2>/dev/null || :; wait "$pf" 2>/dev/null || :; fi
  for ns in "${namespaces[@]}"; do
    if ((rc)); then echo "Failed during $phase" >&2; kubectl -n "$ns" get pods,pvc >&2 || :; fi
    kubectl delete namespace "$ns" --wait=false >/dev/null || rc=1
  done
  rm -rf "$work"; exit "$rc"
}
trap cleanup EXIT
for ns in "$control" "$workload"; do kubectl create ns "$ns"; namespaces+=("$ns"); done
for key in sealing-key join-token admin-password wp5-allowed wp5-denied; do
  openssl rand -hex 32 | tr -d '\n' >"$work/$key"
done
"${c[@]}" create secret generic authority --from-file="$work/sealing-key" --from-file="$work/join-token" --from-file="$work/admin-password"
cluster_values=()
agent_sa=app-agent
if [[ -n $projected ]]; then
  audience=pathwarden
  "${k[@]}" create serviceaccount "$agent_sa"
  "${k[@]}" create serviceaccount wrong-agent
  kubectl get --raw /.well-known/openid-configuration | jq -erj .issuer >"$work/issuer"
  kubectl get --raw /openid/v1/jwks >"$work/jwks.json"
  printf '%s\n' "$audience" >"$work/audiences"
  printf '%s:%s\n' "$workload" "$agent_sa" >"$work/subjects"
  jq -n --arg subject "$workload:$agent_sa" '{($subject):"app-agent"}' >"$work/relay-bindings"
  "${c[@]}" create configmap k8s-join --from-file=jwks.json="$work/jwks.json" \
    --from-file=issuer="$work/issuer" --from-file=audiences="$work/audiences" \
    --from-file=subjects="$work/subjects" --from-file=relayBindings="$work/relay-bindings" \
    --dry-run=client -o json | jq '.immutable=true' | "${c[@]}" create -f -
  cluster_values=(--set kubernetesJoin.existingConfigMap=k8s-join)
fi
phase='control plane installation'
helm -n "$control" install control "$root/deploy/helm/pathwarden-cluster" --set-string "image.ref=$1" \
  --set-string "publicAddr=$host:443" --set clusterName=wp5 --set credentials.existingSecret=authority --set workloadIssuer.enabled=false "${cluster_values[@]}" --wait --timeout=2m
"${c[@]}" exec deploy/control -- /usr/local/bin/pathward-server --print-public-ca >"$work/ca.pem"
"${c[@]}" port-forward --address=127.0.0.1 svc/control :443 >"$work/forward" 2>&1 & pf=$!
port=''
for _ in {1..100}; do
  port=$(sed -nE 's/^Forwarding from 127\.0\.0\.1:([0-9]+) ->.*/\1/p' "$work/forward" | head -1)
  [[ -z $port ]] || break; kill -0 "$pf"; sleep .1
done
: "${port:?could not forward control plane}"
web=(curl --silent --show-error --fail --max-time 15 --noproxy '*' --http1.1 --cacert "$work/ca.pem"
  --connect-to "$host:443:127.0.0.1:$port" -b "$work/cookies" -c "$work/cookies" -H 'content-type: application/json')
phase='browser login and policy'
jq -n --rawfile p "$work/admin-password" '{username:"admin",password:$p}' |
  "${web[@]}" --data-binary @- "https://$host/web/auth/login" >/dev/null
"${web[@]}" "https://$host/admin/v1/session" >/dev/null
awk '$6=="csrf"{print "x-csrf-token: "$7}' "$work/cookies" >"$work/csrf-header"; test -s "$work/csrf-header"
post() { "${web[@]}" -H "@$work/csrf-header" --data-binary @- "https://$host/admin/v1/$1"; }
for user in wp5-allowed wp5-denied; do
  jq -n --arg u "$user" '{name:$u,allow:[{resources:["app"],actions:(if $u=="wp5-allowed" then ["read","connect"] else ["read"] end)}]}' | post roles >/dev/null
  jq -n --arg u "$user" --rawfile p "$work/$user" '{username:$u,roles:[$u],password:$p}' | post webusers >/dev/null
done
phase='relay registration'
upstream=upstream.$workload.svc.cluster.local
# JSON is also YAML: derive the registration request from the exact mounted v2 document.
jq -n --arg proxy "$host" --arg upstream "$upstream" '{
  version:"v2",pathwarden:{nodename:"app-agent",proxy_server:($proxy+":443"),proxy_sni:$proxy},
  app_service:{apps:[{name:"web",uri:("http://"+$upstream+":8080")},{name:"metrics",uri:("http://"+$upstream+":8081")}]}}' >"$work/v1"
jq '{node_name:.pathwarden.nodename,roles:["node","app"],apps:[.app_service.apps[] + {required_roles:["wp5-allowed"]}],ttl_secs:3600}' "$work/v1" |
  post relays | jq -ejr '.token | strings | select(length>0)' >"$work/registered-token"
if [[ -z $projected ]]; then
  mv "$work/registered-token" "$work/token"
  "${k[@]}" create secret generic join --from-file="$work/token"
else
  rm -f "$work/registered-token"
fi
immutable() {
  "${k[@]}" create configmap "$1" --from-file="$2=$3" --dry-run=client -o json |
    jq '.immutable=true' | "${k[@]}" create -f -
}
immutable relay-v1 relay.yaml "$work/v1"; immutable trust ca.pem "$work/ca.pem"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=unrelated -keyout "$work/wrong.key" -out "$work/wrong.pem" 2>/dev/null
immutable wrong-trust ca.pem "$work/wrong.pem"
sed -e "s|__RUN_ID__|$id|g" -e "s|__PYTHON_IMAGE__|${3:-python:3.13-alpine}|g" "$fixture/upstreams.yaml" | "${k[@]}" create -f -
if [[ -n $projected ]]; then
  values=(--set-string "image.ref=$2" --set roles=app --set-string "proxyAddr=$host:443"
    --set joinParams.method=kubernetes --set joinParams.existingSecret=
    --set-string joinParams.serviceAccountName=wrong-agent --set-string "joinParams.audience=$audience"
    --set relay.config.key=relay.yaml)
  phase='wrong service account on fresh PVC'
  "${h[@]}" install agent "$chart" "${values[@]}" --set relay.config.existingConfigMap=relay-v1 --set ca.existingConfigMap=trust
  rejected=0
  for _ in {1..45}; do
    if "${k[@]}" logs deploy/agent --pod-running-timeout=2s 2>/dev/null |
        grep -Fq 'PermanentIdentity(DeniedJoin)'; then rejected=1; break; fi
    sleep 1
  done
  ((rejected)) || { echo 'Wrong service account was not rejected' >&2; exit 1; }
  "${h[@]}" uninstall agent --wait
  "${k[@]}" delete pvc agent-identity --wait=true
  values=(--set-string "image.ref=$2" --set roles=app --set-string "proxyAddr=$host:443"
    --set joinParams.method=kubernetes --set joinParams.existingSecret=
    --set-string "joinParams.serviceAccountName=$agent_sa" --set-string "joinParams.audience=$audience"
    --set relay.config.key=relay.yaml)
else
  values=(--set-string "image.ref=$2" --set roles=app --set-string "proxyAddr=$host:443"
    --set joinParams.existingSecret=join --set relay.config.key=relay.yaml)
  phase='wrong CA on fresh PVC'
  "${h[@]}" install agent "$chart" "${values[@]}" --set relay.config.existingConfigMap=relay-v1 --set ca.existingConfigMap=wrong-trust
  rejected=0
  for _ in {1..45}; do
    if "${k[@]}" logs deploy/agent --pod-running-timeout=2s 2>/dev/null | grep -Fq 'PermanentIdentity(InvalidIdentity)'; then rejected=1; break; fi
    sleep 1
  done
  ((rejected)) || { echo 'Fresh join did not report a rejected TLS identity' >&2; exit 1; }
fi
upgrade() {
  "${h[@]}" upgrade --install agent "$chart" "${values[@]}" --set "relay.config.existingConfigMap=$1" --set ca.existingConfigMap=trust --wait --timeout=2m
}
access() {
  python3 "$fixture/access.py" "$host" "$port" "$work/ca.pem" "$work/wp5-allowed" "$work/wp5-denied" web upstream:8080 metrics upstream:8081
}
cert() { "${k[@]}" exec deploy/agent -- /usr/local/bin/relay identity-cert; }
phase='verified join and app access'
upgrade relay-v1
"${k[@]}" rollout status deploy/agent --timeout=2m
if [[ -n $projected ]]; then
  "${k[@]}" get deploy agent -o json | jq -e '
    (.spec.template.spec.volumes // []) | any(.[]?;
      (.projected.sources // []) | any(.[]?;
        .serviceAccountToken.path == "token" and .serviceAccountToken.expirationSeconds == 600))' >/dev/null
  "${k[@]}" get deploy agent -o json | jq -e '
    [.spec.template.spec.containers[].env[]?.name] | index("PATHWARD_JOIN_TOKEN") | not' >/dev/null
fi
"${k[@]}" rollout status deploy/upstream --timeout=2m
access
phase='durable restart'
cert >"$work/before.pem"
"${k[@]}" rollout restart deploy/agent; "${k[@]}" rollout status deploy/agent --timeout=2m
cert >"$work/restart.pem"; cmp "$work/before.pem" "$work/restart.pem"
phase='authenticated renewal'
"${k[@]}" set env deploy/agent PATHWARD_RENEW_ON_START=true
"${k[@]}" rollout status deploy/agent --timeout=2m
for _ in {1..45}; do cert >"$work/renewed.pem"; cmp -s "$work/restart.pem" "$work/renewed.pem" || break; sleep 1; done
if cmp -s "$work/restart.pem" "$work/renewed.pem"; then echo 'No fresh certificate' >&2; exit 1; fi
openssl verify -CAfile "$work/ca.pem" "$work/renewed.pem"
subject() { openssl x509 -in "$1" -noout -subject -nameopt RFC2253; }
[[ $(subject "$work/before.pem") == "$(subject "$work/renewed.pem")" ]]
phase='immutable configuration rollout'
# Reverse declaration order without changing the registered destinations or their permissions.
jq '.app_service.apps |= reverse' "$work/v1" >"$work/v2"; immutable relay-v2 relay.yaml "$work/v2"
upgrade relay-v2
"${k[@]}" get deploy agent -o json | jq -e 'any(.spec.template.spec.volumes[]; .configMap.name=="relay-v2")' >/dev/null
access
if [[ -n $projected ]]; then denial='wrong ServiceAccount'; else denial='wrong CA'; fi
printf 'PASS: two app routes, access denial, %s, durable restart, renewal and immutable config rollout\n' "$denial"
