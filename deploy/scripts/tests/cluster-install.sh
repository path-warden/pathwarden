#!/usr/bin/env bash
# Run only against an explicitly selected disposable cluster with DNS and a default StorageClass.
set -euo pipefail
umask 077
: "${KUBECONFIG:?point KUBECONFIG at a disposable cluster}"
: "${1:?usage: cluster-install.sh SERVER_IMAGE [PYTHON_CLIENT_IMAGE]}"
root=$(cd "$(dirname "$0")/../../.." && pwd)
image=$1
client_image=${2:-$(grep '^python:' "$root/test/okta/images.lock")}
chart=$root/deploy/helm/pathwarden-cluster
work=$(mktemp -d); ns=wp4-$(openssl rand -hex 5); release=control
host=$release.$ns.svc.cluster.local
k=(kubectl -n "$ns"); h=(helm -n "$ns"); pf=''; created=0
stop_forward() { if [[ -n $pf ]]; then kill "$pf" 2>/dev/null || :; wait "$pf" 2>/dev/null || :; pf=''; fi; }
cleanup() {
  local rc=$?
  stop_forward
  if ((created)); then
    if ((rc)); then "${k[@]}" get pods,pvc,events >&2 || :; fi
    kubectl delete namespace "$ns" --wait --timeout=120s >/dev/null || rc=1
  fi
  rm -rf "$work"; exit "$rc"
}
trap cleanup EXIT
kubectl create namespace "$ns"; created=1
for key in sealing-key join-token admin-password; do openssl rand -hex 32 | tr -d '\n' >"$work/$key"; done
"${k[@]}" create secret generic authority --from-file="$work/sealing-key" --from-file="$work/join-token" --from-file="$work/admin-password"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=WP4 browser test CA' -keyout "$work/ca.key" -out "$work/web-ca.pem" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$host" -keyout "$work/tls.key" -out "$work/web.csr" 2>/dev/null
printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$host" >"$work/extensions"
openssl x509 -req -in "$work/web.csr" -CA "$work/web-ca.pem" -CAkey "$work/ca.key" -CAcreateserial -days 1 -extfile "$work/extensions" -out "$work/tls.crt" 2>/dev/null
"${k[@]}" create secret tls browser --cert="$work/tls.crt" --key="$work/tls.key"
values=(--set-string "image.ref=$image" --set-string "publicAddr=$host:443" --set service.port=443 --set clusterName=wp4 --set credentials.existingSecret=authority --set workloadIssuer.enabled=false)
"${h[@]}" install "$release" "$chart" "${values[@]}" --set tls.existingSecret=browser --wait --timeout=3m
"${k[@]}" run client --image="$client_image" --restart=Never --overrides='{"spec":{"automountServiceAccountToken":false}}' --command -- sleep 1800
"${k[@]}" wait --for=condition=Ready pod/client --timeout=2m
export_ca() { "${k[@]}" exec deploy/"$release" -- /usr/local/bin/pathward-server --print-public-ca; }
export_ca >"$work/cluster.pem"
pod_uid() { "${k[@]}" get pod -l app.kubernetes.io/instance="$release" -o jsonpath='{.items[0].metadata.uid}'; }
probe() {
  local browser_ca=$1
  "${k[@]}" exec -i client -- python -I - "$host" "$(cat "$work/cluster.pem")" "$(cat "$browser_ca")" <<'PY'
import http.client, json, socket, ssl, sys
host, native_ca, web_ca = sys.argv[1:]
for proto, ca, path in [('pathward-auth',native_ca,'/auth/v1/ca/certs'), ('http/1.1',web_ca,'/web/auth/connectors')]:
    context = ssl.create_default_context(cadata=ca)
    context.set_alpn_protocols([proto])
    with socket.create_connection((host,443),timeout=8) as raw, context.wrap_socket(raw,server_hostname=host) as tls:
        assert tls.selected_alpn_protocol() == proto, 'ALPN mismatch'
        tls.sendall(f'GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode())
        response = http.client.HTTPResponse(tls); response.begin()
        assert response.status == 200, (path, response.status)
        data=json.load(response)
        if proto=='pathward-auth': assert any(cert.strip() in native_ca for cert in data['certs'])
        else: assert isinstance(data,list)
        print(host, proto, path, response.status)
PY
}
forward() {
  stop_forward
  "${k[@]}" port-forward --address 127.0.0.1 "service/$release" :443 >"$work/forward" 2>&1 & pf=$!
  local port=''
  for _ in {1..100}; do port=$(sed -n 's/.*127\.0\.0\.1:\([0-9]*\) ->.*/\1/p' "$work/forward"); [[ -n $port ]] && break; kill -0 "$pf" || return 1; sleep 0.1; done
  [[ -n $port ]]
  http=(curl --silent --show-error --fail --noproxy '*' --http1.1 --max-time 10 --connect-to "$host:443:127.0.0.1:$port")
}
probe "$work/web-ca.pem"; forward
jq -n --rawfile password "$work/admin-password" '{username:"admin",password:$password}' | \
  "${http[@]}" --cacert "$work/web-ca.pem" -c "$work/cookies" -H 'Content-Type: application/json' --data-binary @- "https://$host/web/auth/login" >/dev/null
session() { "${http[@]}" --cacert "$1" -b "$work/cookies" "https://$host/admin/v1/session" | jq -e '.username=="admin" and .is_admin==true' >/dev/null; }
session "$work/web-ca.pem"; stop_forward
# Only the unauthenticated CA/read-only connector requests run in the client pod. Admin cookies stay on the operator workstation.
uid=$(pod_uid)
"${k[@]}" rollout restart deploy/"$release"; "${k[@]}" rollout status deploy/"$release" --timeout=2m
[[ $(pod_uid) != "$uid" ]]; export_ca | cmp "$work/cluster.pem" -; forward; session "$work/web-ca.pem"; stop_forward
echo 'Replacement pod retained cluster CA and the existing authenticated session.'
"${h[@]}" upgrade "$release" "$chart" "${values[@]}" --set-string tls.existingSecret='' --wait --timeout=3m
probe "$work/cluster.pem"; forward; session "$work/cluster.pem"; stop_forward
"${h[@]}" rollback "$release" 1 --wait --timeout=3m
probe "$work/web-ca.pem"; forward; session "$work/web-ca.pem"; stop_forward
"${h[@]}" uninstall "$release" --wait; "${k[@]}" get pvc "$release-data" >/dev/null
echo 'Upgrade and rollback changed only browser trust; native trust, session and retained claim verified.'
