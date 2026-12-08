#!/usr/bin/env bash
# Versioned provider qualification runner. Offline fixtures are evidence of the
# local protocol contract only; they never become live-provider claims.
set -euo pipefail
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
catalog=${PATHWARD_PROVIDER_CATALOG:-$root/test/cross-provider/provider-profiles.json}
out=${PATHWARD_QUALIFICATION_OUTPUT:-$root/test/cross-provider/qualification-results.json}
profile=${1:-all}
run_fixture=${PATHWARD_RUN_FIXTURE:-0}
image=${PATHWARD_IMAGE:-}
pathward=${PATHWARD_PATHWARD:-}
pathwardctl=${PATHWARD_PATHWARDCTL:-}
[[ -n "$image" || "$run_fixture" != 1 ]] || { echo 'PATHWARD_IMAGE is required for PATHWARD_RUN_FIXTURE=1' >&2; exit 2; }
[[ -x "$pathward" || "$run_fixture" != 1 ]] || { echo 'PATHWARD_PATHWARD must be an executable local binary' >&2; exit 2; }
[[ -x "$pathwardctl" || "$run_fixture" != 1 ]] || { echo 'PATHWARD_PATHWARDCTL must be an executable local binary' >&2; exit 2; }


tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
lane_log="$tmp/fixture.log"
lane=$(python3 - "$catalog" "$profile" <<'PY'
import json, pathlib, sys
data = json.loads(pathlib.Path(sys.argv[1]).read_text())
wanted = sys.argv[2]
rows = data["profiles"] if wanted == "all" else [p for p in data["profiles"] if p["id"] == wanted]
if wanted != "all" and not rows:
    raise SystemExit(f"unknown provider profile: {wanted}")
if wanted == "all":
    print("all")
elif rows[0].get("fixture") != "generic-keycloak":
    print("none")
else:
    print(rows[0]["protocol"])
PY
)
python3 - "$catalog" "$profile" "$out" "$run_fixture" <<'PY'
import json, pathlib, sys, datetime
catalog_path, wanted, out_path, run_fixture = sys.argv[1:]
data = json.loads(pathlib.Path(catalog_path).read_text())
assert data.get("schema_version") == 1, "unsupported catalog schema"
required = set(data["qualification_policy"]["required_cases"])
profiles = data.get("profiles", [])
if not profiles:
    raise SystemExit("catalog has no profiles")
selected = profiles if wanted == "all" else [p for p in profiles if p["id"] == wanted]
if not selected:
    raise SystemExit(f"unknown provider profile: {wanted}")
def row_for(p):
    if p.get("version") != "v1":
        raise SystemExit(f"{p['id']}: profile version must be pinned")
    missing = required - set(p.get("cases", {}))
    if missing:
        raise SystemExit(f"{p['id']}: missing case declarations: {sorted(missing)}")
    if not p.get("required_fields") or not p.get("negative_cases"):
        raise SystemExit(f"{p['id']}: recipe must declare fields and negative cases")
    if not p.get("operator_recipe") or not p.get("preset"):
        raise SystemExit(f"{p['id']}: missing operator recipe or preset")
    absent = set(p["required_fields"]) - p["preset"].keys()
    if absent:
        raise SystemExit(f"{p['id']}: required fields absent from preset: {sorted(absent)}")
    catalog_status = p.get("status")
    if p.get("advertised", False):
        raise SystemExit(f"{p['id']}: catalog rows cannot be advertised; publish only observed results")
    if catalog_status not in {"offline-fixture", "offline-fixture-only", "recipe-only"}:
        raise SystemExit(f"{p['id']}: invalid qualification status {catalog_status}")
    if catalog_status != "offline-fixture" and p.get("fixture"):
        raise SystemExit(f"{p['id']}: unqualified profile cannot name an executable fixture")
    return {
        "profile": p["id"], "provider": p["provider"], "protocol": p["protocol"],
        "version": p["version"], "status": "not-run", "catalog_status": catalog_status,
        "advertised": False,
        "declared_cases": {k: bool(p["cases"][k]) for k in sorted(required)},
        "observed_cases": {k: False for k in sorted(required)},
        "negative_cases": p["negative_cases"], "live_qualified": False,
        "live_gap": p["live_gap"],
    }
fresh = {p["id"]: row_for(p) for p in profiles}
selected_ids = {p["id"] for p in selected} if run_fixture == "1" else set()
existing = {}
try:
    prior = json.loads(pathlib.Path(out_path).read_text())
    if prior.get("schema_version") == 1 and prior.get("catalog_version") == data["catalog_version"]:
        existing = {r["profile"]: r for r in prior.get("results", []) if r.get("profile") not in selected_ids}
except (FileNotFoundError, json.JSONDecodeError):
    pass
results = [existing.get(p["id"], fresh[p["id"]]) for p in profiles]
pathlib.Path(out_path).write_text(json.dumps({
    "schema_version": 1, "catalog_version": data["catalog_version"],
    "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "live_qualified": False, "results": results,
}, indent=2) + "\n")
print(f"validated {len(results)} profile(s); wrote {out_path}")
PY

if [[ "$run_fixture" == 1 ]]; then
  command -v docker >/dev/null || { echo 'PATHWARD_RUN_FIXTURE=1 requires docker' >&2; exit 2; }
  fixture_ref=$(grep '^quay.io/keycloak/keycloak:' "$root/test/okta/images.lock")
  tested_build=$(docker image inspect --format '{{.Id}}' "$image")
  modes=()
  failed=0
  case "$lane" in
    oidc) modes=(keycloak-oidc) ;;
    saml) modes=(saml-interop) ;;
    all) modes=(keycloak-oidc saml-interop) ;;
    *) echo "No installed generic provider fixture for $profile; catalog remains not-run." ;;
  esac
  for mode in "${modes[@]}"; do
    if [[ "$mode" == saml-interop ]]; then
      run=(bash "$root/scripts/run-okta-integration.sh" "$mode" "$image")
    else
      run=(bash "$root/scripts/run-okta-integration.sh" "$mode" "$image" "$pathward" "$pathwardctl")
    fi
    passed=1
    if ! "${run[@]}" >"$lane_log" 2>&1; then
      echo "fixture lane $mode failed; no qualification status was credited" >&2
      # Only emit fixed-format diagnostics; the runner may have logged callback URLs.
      grep -oE 'OKTA-INTEGRATION: BLOCKED: [A-Za-z -]+|bind: address already in use|port is already allocated|callback audit: [a-z]+|Offline operator fixture failed at line [0-9]+|HTTP [0-9]{3}|stage=(issuer|other origin|callback|portal|other local page)|timeout: [A-Za-z -]+' "$lane_log" | sort -u >&2 || :
      grep -xE 'OIDC: ordinary sign-in authorized mapped user|OIDC: subsequent non-forced login required upstream credentials|OIDC: mapped user reached the callback but was denied the admin resource by RBAC|Keycloak realm signer SHA256: [0-9a-f]{64} -> [0-9a-f]{64}|OIDC callback rejected: (token exchange|signing keys|signature or claims|nonce|username claim)' "$lane_log" >&2 || :
      passed=0
    fi
    python3 - "$out" "$lane_log" "$mode" "$profile" "$fixture_ref" "$tested_build" "$passed" <<'PY' || failed=1
import json, pathlib, re, sys
out, log, mode, wanted, fixture, build, passed = sys.argv[1:]
text = pathlib.Path(log).read_text()
data = json.loads(pathlib.Path(out).read_text())
oidc = mode == "keycloak-oidc"
protocol = "oidc" if oidc else "saml"
row, = [r for r in data["results"] if r["provider"] == "Keycloak" and r["protocol"] == protocol
        and wanted in ("all", r["profile"])]
if oidc:
    allowed = "OIDC: ordinary sign-in authorized mapped user" in text
    denied = "OIDC: mapped user reached the callback but was denied the admin resource by RBAC" in text
    revoked = "OIDC: rendered Log out triggered top-level Keycloak end-session and revoked local session" in text
    upstream = "OIDC: subsequent non-forced login required upstream credentials" in text
    candidate = "Candidate test-oidc:" in text
else:
    allowed = "SAML: HTTP-POST AuthnRequest and signed ACS callback authorized and revoked" in text
    denied = "SAML: mapped user was denied the admin resource by RBAC" in text
    revoked = allowed
    upstream = "SAML: subsequent non-forced login required upstream credentials" in text
    candidate = False
teardown = "Fixture teardown: project containers, networks, volumes and local fixture files removed" in text
rotation = re.search(r"^Keycloak realm signer SHA256: ([0-9a-f]{64}) -> ([0-9a-f]{64})$", text, re.M)
rollover = (rotation is not None and rotation[1] != rotation[2] and
            f"{protocol.upper()}: fresh login and resource authorization passed with the replacement realm signer" in text)
qualified = passed == "1" and allowed and denied and revoked and upstream and teardown and rollover and (not oidc or candidate)
row.update(fixture_mode=mode, fixture_image=fixture, tested_build=build,
           status="observed-offline" if qualified else "failed")
if qualified:
    row["observed_cases"].update(candidate=candidate, ordinary=allowed, allowed=allowed, denied=denied, logout=True, teardown=True, rollover=True)
    row["realm_signer_sha256"] = {"before": rotation[1], "after": rotation[2]}
    row["local_revocation_observed"] = True
pathlib.Path(out).write_text(json.dumps(data, indent=2) + "\n")
if not qualified:
    raise SystemExit(f"{mode}: fixture failed or required browser evidence was absent")
PY
  done
  if (( failed )); then
    exit 1
  fi
else
  echo "No provider qualification was performed; existing evidence was retained."
fi

echo "Qualification results are derived only from fixture command output; no live provider qualification was performed."
