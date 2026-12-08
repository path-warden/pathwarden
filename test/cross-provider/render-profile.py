#!/usr/bin/env python3
"""Render a catalog recipe into a typed, disabled SSO draft.

Only fields understood by SsoConnectorResource are emitted. Vendor-only recipe
hints are printed separately; secrets must be env references.
"""
import argparse, json, pathlib, re, sys

SUPPORTED = {
    "oidc": {"issuer", "client_id", "client_secret", "token_endpoint_auth_method", "redirect_uri", "scopes", "username_claim", "groups_claim", "stable_subject_claim", "trait_allowlist", "verified_email_claim", "mappings", "endpoints", "allowed_signing_algorithms", "required_acr", "callback_uris", "cli_return_uris", "post_logout_redirect_uris", "prompt", "max_age_secs", "test_mode"},
    "saml": {"metadata_url", "metadata_xml", "allow_metadata_other_canonicalization", "issuer", "audience", "assertion_consumer_url", "signing_certificates", "signing_key", "signing_certificate", "signing_key_next", "signing_certificate_next", "signing_key_slot", "decryption_key", "sign_requests", "require_signed_assertions", "binding", "request_binding", "username_attribute", "use_email_name_id", "stable_subject_attribute", "trusted_username_attribute", "verified_email_attribute", "allow_verified_email", "trait_allowlist", "mappings", "required_authn_context", "authn_context_comparison", "test_mode"},
}
NOTES = {"pkce_method", "logout_binding", "logout_url", "request_binding_note", "groups_claim_source", "prompt_note"}
SECRET_KEYS = {"client_secret", "signing_certificates", "signing_key", "signing_certificate", "signing_key_next", "signing_certificate_next", "decryption_key"}

def parse_set(items, preset):
    out = {}
    for item in items:
        if "=" not in item:
            raise SystemExit(f"--set requires KEY=VALUE: {item}")
        key, raw = item.split("=", 1)
        if not key or key in out:
            raise SystemExit(f"invalid or duplicate mapping: {key}")
        if key not in preset or key in NOTES:
            raise SystemExit(f"mapping is not a connector input for this profile: {key}")
        template = preset[key]
        if isinstance(template, bool):
            if raw.lower() not in ("true", "false"):
                raise SystemExit(f"{key} requires true or false")
            value = raw.lower() == "true"
        elif isinstance(template, list):
            if isinstance(template[0] if template else "", dict):
                try:
                    value = json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise SystemExit(f"{key} requires a JSON list") from exc
            else:
                value = raw.split(",") if raw else []
            if not isinstance(value, list) or any(not isinstance(v, str) for v in value):
                raise SystemExit(f"{key} requires a string list")
        elif isinstance(template, dict):
            try:
                value = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise SystemExit(f"{key} requires a JSON object") from exc
            if not isinstance(value, dict):
                raise SystemExit(f"{key} requires a JSON object")
        else:
            value = raw
        out[key] = value
    return out

def reject_placeholders(value, path):
    if isinstance(value, str) and value.startswith("<"):
        raise SystemExit(f"unresolved operator placeholder: {path}")
    if isinstance(value, list):
        for i, item in enumerate(value):
            reject_placeholders(item, f"{path}[{i}]")
    elif isinstance(value, dict):
        for key, item in value.items():
            reject_placeholders(item, f"{path}.{key}")

def validate_secrets(value, path):
    if isinstance(value, str) and path.rsplit(".", 1)[-1].split("[", 1)[0] in SECRET_KEYS:
        if not re.fullmatch(r"env:[A-Za-z_][A-Za-z0-9_]*", value):
            raise SystemExit(f"secret field {path} must use env:NAME; inline or malformed refs are refused")
    elif isinstance(value, list):
        for i, item in enumerate(value):
            validate_secrets(item, f"{path}[{i}]")
    elif isinstance(value, dict):
        for key, item in value.items():
            validate_secrets(item, f"{path}.{key}")

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("profile")
    ap.add_argument("--catalog", default=str(pathlib.Path(__file__).with_name("provider-profiles.json")))
    ap.add_argument("--name", required=True)
    ap.add_argument("--set", dest="mapping", action="append", default=[], metavar="KEY=VALUE")
    args = ap.parse_args()
    data = json.loads(pathlib.Path(args.catalog).read_text())
    rows = [p for p in data["profiles"] if p["id"] == args.profile]
    if len(rows) != 1:
        raise SystemExit(f"unknown profile: {args.profile}")
    p = rows[0]
    protocol = p["protocol"]
    if protocol not in SUPPORTED:
        raise SystemExit(f"unsupported protocol: {protocol}")
    preset = dict(p["preset"])
    unknown = sorted(set(preset) - SUPPORTED[protocol] - NOTES)
    if unknown:
        raise SystemExit(f"preset contains unsupported connector fields: {', '.join(unknown)}")
    supplied = parse_set(args.mapping, preset)
    preset.update(supplied)
    missing = []
    for key in p["required_fields"]:
        value = preset.get(key)
        if value is None or (isinstance(value, str) and value.startswith("<")):
            missing.append(key)
    if missing:
        raise SystemExit("operator mappings required: " + ", ".join(missing))
    for key, value in preset.items():
        if key not in NOTES:
            reject_placeholders(value, key)
        validate_secrets(value, key)
    draft = {"schema_version": 1, "name": args.name, "revision": 0, "enabled": False, "kind": protocol}
    draft.update({k: v for k, v in preset.items() if k in SUPPORTED[protocol]})
    print(json.dumps(draft, sort_keys=True, separators=(",", ":")))
    notes = sorted(set(preset) & NOTES)
    if notes:
        print("operator notes (not emitted): " + ", ".join(notes), file=sys.stderr)

if __name__ == "__main__":
    main()
