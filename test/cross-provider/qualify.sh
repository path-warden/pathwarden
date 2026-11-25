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

python3 - "$catalog" "$profile" "$out" <<'PY'
import json, pathlib, sys, datetime
catalog_path, wanted, out_path = sys.argv[1:]
data = json.loads(pathlib.Path(catalog_path).read_text())
assert data.get("schema_version") == 1, "unsupported catalog schema"
required = set(data["qualification_policy"]["required_cases"])
profiles = data.get("profiles", [])
if not profiles:
    raise SystemExit("catalog has no profiles")
selected = profiles if wanted == "all" else [p for p in profiles if p["id"] == wanted]
if not selected:
    raise SystemExit(f"unknown provider profile: {wanted}")
results = []
for p in selected:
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
    if catalog_status not in {"offline-fixture", "offline-fixture-only", "recipe-only"}:
        raise SystemExit(f"{p['id']}: invalid qualification status {catalog_status}")
    results.append({
        "profile": p["id"], "provider": p["provider"], "protocol": p["protocol"],
        "version": p["version"], "status": "not-run", "catalog_status": catalog_status,
        "declared_cases": {k: bool(p["cases"][k]) for k in sorted(required)},
        "observed_cases": {k: False for k in sorted(required)},
        "negative_cases": p["negative_cases"],
        "live_qualified": False,
        "live_gap": p["live_gap"],
    })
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
  case "$lane" in
    oidc) modes=(candidates) ;;
    saml|all) modes=(candidates saml-interop) ;;
    *) echo "No installed generic provider fixture for $profile; catalog remains not-run." ;;
  esac
  for mode in "${modes[@]}"; do
    if [[ "$mode" == saml-interop ]]; then
      run=(bash "$root/scripts/run-okta-integration.sh" "$mode" "$image")
    else
      run=(bash "$root/scripts/run-okta-integration.sh" "$mode" "$image" "$pathward" "$pathwardctl")
    fi
    if ! "${run[@]}" >"$lane_log" 2>&1; then
      echo "fixture lane $mode failed; no qualification status was credited" >&2
      python3 - "$out" "$mode" "$profile" <<'PY'
import json, pathlib, sys
path, mode, wanted = sys.argv[1:]
data = json.loads(pathlib.Path(path).read_text())
for row in data["results"]:
    if row["provider"] == "Keycloak" and (mode == "candidates" or row["protocol"] == "saml"):
        row["status"] = "failed"
        row["fixture_mode"] = mode
pathlib.Path(path).write_text(json.dumps(data, indent=2) + "\n")
PY
      exit 1
    fi
    python3 - "$out" "$lane_log" "$mode" "$fixture_ref" "$tested_build" <<'PY'
import json, pathlib, sys
out, log, mode, fixture, build = sys.argv[1:]
text = pathlib.Path(log).read_text()
data = json.loads(pathlib.Path(out).read_text())
matched = False
for row in data["results"]:
    if row["provider"] != "Keycloak":
        continue
    if mode == "candidates":
        marker = f"Candidate test-{row['protocol']}:"
        if marker in text:
            row["observed_cases"]["candidate"] = True
            row["fixture_mode"] = mode
            row["fixture_image"] = fixture
            row["tested_build"] = build
            row["status"] = "observed-offline"
            matched = True
    elif mode == "saml-interop" and row["protocol"] == "saml":
        if ("SAML: two concurrent signed requests" in text and
                "SAML: HTTP-POST AuthnRequest and signed ACS callback authorized and revoked" in text and
                "SAML: subsequent non-forced login required upstream credentials" in text):
            row["fixture_mode"] = mode
            row["fixture_image"] = fixture
            row["tested_build"] = build
            row["observed_cases"]["ordinary"] = True
            row["observed_cases"]["allowed"] = True
            row["observed_cases"]["logout"] = True
            row["local_revocation_observed"] = True
            row["status"] = "observed-offline"
            matched = True
if not matched:
    raise SystemExit(f"{mode}: expected provider-qualified output marker was absent")
pathlib.Path(out).write_text(json.dumps(data, indent=2) + "\n")
PY
  done
else
  echo "No provider qualification was performed; statuses remain not-run."
fi

echo "Qualification results are derived only from fixture command output; no live provider qualification was performed."
