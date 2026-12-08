#!/usr/bin/env bash
set -euo pipefail
: "${FIXTURE_DIR:?runner must set FIXTURE_DIR outside the repository}"
root=$(cd "$(dirname "$0")" && pwd)
command -v openssl >/dev/null || { echo 'setup requires openssl' >&2; exit 2; }
for value in "${OKTA_ORG_URL:-}" "${OKTA_ISSUER:-}" "${OKTA_BASE_URL:-}" \
  "${SAML_METADATA_URL:-}" "${SAML_ISSUER:-}"; do
  [[ -z "$value" || "$value" =~ ^https://([A-Za-z0-9-]+\.)*(test|offline\.invalid)(/|$) ]] || {
    echo "refusing non-fixture origin: $value" >&2; exit 1;
  }
done
mkdir -p "$FIXTURE_DIR/certs"
chmod 700 "$FIXTURE_DIR/certs"
ca_key="$FIXTURE_DIR/certs/offline-ca.key"
ca_cert="$FIXTURE_DIR/certs/offline-ca.pem"
if [[ ! -s "$ca_cert" ]]; then
  openssl req -x509 -newkey rsa:3072 -nodes -days 2 \
    -subj '/CN=Pathwarden offline test CA' -keyout "$ca_key" -out "$ca_cert" >/dev/null 2>&1
  chmod 600 "$ca_key"; chmod 644 "$ca_cert"
fi
origins=(idp provider pw)
if [[ ${PATHWARD_OKTA_SCENARIO:-} == candidates ]]; then origins+=(entra); fi
for origin in "${origins[@]}"; do
  key="$FIXTURE_DIR/certs/$origin.key"
  crt="$FIXTURE_DIR/certs/$origin.crt"
  [[ -s "$crt" ]] && continue
  openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$origin.test" \
    -keyout "$key" -out "$FIXTURE_DIR/certs/$origin.csr" >/dev/null 2>&1
  printf 'subjectAltName=DNS:%s.test\n' "$origin" > "$FIXTURE_DIR/certs/$origin.cnf"
  if [[ $origin == entra ]]; then
    printf 'subjectAltName=DNS:login.microsoftonline.com,DNS:graph.microsoft.com\n' >"$FIXTURE_DIR/certs/$origin.cnf"
  fi
  openssl x509 -req -in "$FIXTURE_DIR/certs/$origin.csr" -CA "$ca_cert" -CAkey "$ca_key" \
    -CAcreateserial -days 2 -out "$crt" -extfile "$FIXTURE_DIR/certs/$origin.cnf" >/dev/null 2>&1
  chmod 600 "$key"; chmod 644 "$crt"
  rm -f "$FIXTURE_DIR/certs/$origin.csr" "$FIXTURE_DIR/certs/$origin.cnf" "$FIXTURE_DIR/certs/offline-ca.srl"
done
# Only these individual files are mounted in the non-root Keycloak container.
# Their parent directories are private to the fixture runner.
chmod 444 "$FIXTURE_DIR/certs/idp.key"
assertion_key="$FIXTURE_DIR/saml-assertion.key"
assertion_cert="$FIXTURE_DIR/saml-assertion.crt"
sp_signing_key="$FIXTURE_DIR/saml-sp-signing.key"
sp_signing_cert="$FIXTURE_DIR/saml-sp-signing.crt"
sp_decryption_key="$FIXTURE_DIR/saml-sp-decryption.key"
sp_decryption_cert="$FIXTURE_DIR/saml-sp-decryption.crt"
metadata_key="$FIXTURE_DIR/saml-metadata.key"
metadata_cert="$FIXTURE_DIR/saml-metadata.crt"
metadata_unsigned="$FIXTURE_DIR/saml-metadata-unsigned.xml"
metadata_xml="$FIXTURE_DIR/saml-metadata.xml"
assurance_mode=false
interop_mode=false
if [[ ${PATHWARD_OKTA_SCENARIO:-} == saml-assurance ]]; then assurance_mode=true; fi
if [[ ${PATHWARD_OKTA_SCENARIO:-} == saml-interop ]]; then interop_mode=true; fi
rotation=false
if $interop_mode || [[ ${PATHWARD_KEYCLOAK_QUALIFICATION:-} == 1 || ${PATHWARD_SAML_PILOT:-} == 1 ]]; then rotation=true; fi
next_descriptor=''
if $rotation; then
  next_key="$FIXTURE_DIR/realm-next.key"
  next_cert="$FIXTURE_DIR/realm-next.crt"
  if [[ ! -s "$next_key" || ! -s "$next_cert" ]]; then
    openssl req -x509 -newkey rsa:3072 -nodes -days 2 -subj '/CN=Pathwarden offline next realm signer' \
      -keyout "$next_key" -out "$next_cert" >/dev/null 2>&1
  fi
  next_b64=$(openssl x509 -in "$next_cert" -outform DER | base64 -w0)
  next_descriptor="<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>$next_b64</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
fi
if [[ ! -s "$sp_signing_key" || ! -s "$sp_signing_cert" ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
    -subj '/CN=Pathwarden offline SAML SP' \
    -keyout "$sp_signing_key" -out "$sp_signing_cert" >/dev/null 2>&1
fi
if $assurance_mode && [[ ! -s "$sp_decryption_key" || ! -s "$sp_decryption_cert" ]]; then
  openssl req -x509 -newkey rsa:3072 -nodes -days 2 \
    -subj '/CN=Pathwarden offline SAML assertion decryption' \
    -keyout "$sp_decryption_key" -out "$sp_decryption_cert" >/dev/null 2>&1
fi
if $assurance_mode; then
  chmod 600 "$sp_decryption_key"; chmod 644 "$sp_decryption_cert"
fi
chmod 600 "$sp_signing_key"; chmod 644 "$sp_signing_cert"
if [[ ! -s "$assertion_cert" || ! -s "$metadata_cert" || ! -s "$metadata_xml" ]] ||
   ! grep -q 'WantAuthnRequestsSigned="true"' "$metadata_xml" ||
   ! grep -q 'SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"' "$metadata_xml" ||
   ! grep -q 'SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"' "$metadata_xml"; then
  command -v xmlsec1 >/dev/null || { echo 'setup requires xmlsec1 for signed SAML metadata' >&2; exit 2; }
  openssl req -x509 -newkey rsa:3072 -nodes -days 2 -subj '/CN=Pathwarden offline SAML assertion signer' \
    -keyout "$assertion_key" -out "$assertion_cert" >/dev/null 2>&1
  openssl req -x509 -newkey rsa:3072 -nodes -days 2 -subj '/CN=Pathwarden offline SAML metadata signer' \
    -keyout "$metadata_key" -out "$metadata_cert" >/dev/null 2>&1
  chmod 600 "$assertion_key" "$metadata_key"; chmod 644 "$assertion_cert" "$metadata_cert"
  assertion_b64=$(openssl x509 -in "$assertion_cert" -outform DER | base64 -w0)
  cat >"$metadata_unsigned" <<EOF
<md:EntityDescriptor ID="_pathwarden_offline_metadata" entityID="https://idp.test:8443/realms/pathwarden-offline" xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <ds:Signature><ds:SignedInfo>
    <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
    <ds:Reference URI="#_pathwarden_offline_metadata"><ds:Transforms>
      <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
      <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
    </ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference>
  </ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:KeyName>fixture-metadata</ds:KeyName><ds:X509Data><ds:X509Certificate/></ds:X509Data></ds:KeyInfo></ds:Signature>
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAuthnRequestsSigned="true">
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>$assertion_b64</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    $next_descriptor
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.test:8443/realms/pathwarden-offline/protocol/saml"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.test:8443/realms/pathwarden-offline/protocol/saml"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.test:8443/realms/pathwarden-offline/protocol/saml"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>
EOF
  xmlsec1 --sign --id-attr:ID EntityDescriptor --privkey-pem:fixture-metadata "$metadata_key,$metadata_cert" \
    --output "$metadata_xml" "$metadata_unsigned" >/dev/null
  rm -f "$metadata_unsigned"
fi
chmod 600 "$assertion_key" "$metadata_key"; chmod 644 "$assertion_cert" "$metadata_cert"
decryptcert_file=/dev/null
if $assurance_mode; then decryptcert_file="$sp_decryption_cert"; fi
realm="$FIXTURE_DIR/pathwarden-offline-realm.json"
jq --rawfile key "$assertion_key" --rawfile cert "$assertion_cert" \
  --rawfile spcert "$sp_signing_cert" --rawfile decryptcert "$decryptcert_file" \
  --argjson assurance "$assurance_mode" --argjson interop "$interop_mode" '
  def unpem: split("\n") | map(select(length > 0 and (startswith("-----") | not))) | join("");
  .clients |= map(if .clientId == "https://pw.test/saml" then
    .attributes["saml.client.signature"] = "true" |
    .attributes["saml.signing.certificate"] = ($spcert | unpem) |
    (if $assurance then ., (
      .clientId = "https://pw.test/saml/assurance" |
      .redirectUris = ["https://pw.test/web/sso/saml-assurance/callback"] |
      .attributes["saml.encrypt"] = "true" |
      .attributes["saml.encryption.certificate"] = ($decryptcert | unpem) |
      .attributes["saml.encryption.algorithm"] = "http://www.w3.org/2009/xmlenc11#aes256-gcm" |
      .attributes["saml.encryption.keyAlgorithm"] = "http://www.w3.org/2009/xmlenc11#rsa-oaep" |
      .attributes["saml.encryption.digestMethod"] = "http://www.w3.org/2001/04/xmlenc#sha256" |
      .attributes["saml.encryption.maskGenerationFunction"] = "http://www.w3.org/2009/xmlenc11#mgf1sha256"
    ) else . end)
  else . end) |
  (if $interop then
    .clients += [(.clients[] | select(.clientId == "https://pw.test/saml") |
      .clientId = "https://pw.test/saml-post" |
      .attributes["saml_single_logout_service_url_redirect"] = "https://pw.test/web/sso/saml-post/logout" |
      .attributes["saml.server.signature"] = "true" |
      .attributes["saml.force.post.binding"] = "false" |
      .redirectUris = ["https://pw.test/web/sso/saml-post/callback"])]
  else . end) |
  .components["org.keycloak.keys.KeyProvider"] = [{
    name: "offline-realm-rsa", providerId: "rsa",
    config: {priority:["200"], enabled:["true"], active:["true"], algorithm:["RS256"],
             privateKey:[($key | unpem)], certificate:[($cert | unpem)]}
  }]' "$(dirname "$0")/idp/pathwarden-offline-realm.json" >"$realm.tmp"
chmod 444 "$realm.tmp"
mv "$realm.tmp" "$realm"
# Keycloak signs assertions; Pathwarden pins the separate signer of the metadata
# which authenticates Keycloak's assertion certificate.
printf "SAML_SIGNING_CERT='%s'\nSAML_SP_SIGNING_KEY='%s'\nSAML_SP_SIGNING_CERT='%s'\n" \
  "$(cat "$metadata_cert")" "$(cat "$sp_signing_key")" "$(cat "$sp_signing_cert")" \
  >"$FIXTURE_DIR/saml.env"
if $assurance_mode; then
  printf "SAML_SP_DECRYPTION_KEY='%s'\n" "$(cat "$sp_decryption_key")" >>"$FIXTURE_DIR/saml.env"
fi
# Public, unrelated fixture certificates stand in for inactive metadata keys.
printf "SAML_PREVIOUS_PIN='%s'\nSAML_NEXT_PIN='%s'\n" \
  "$(cat "$assertion_cert")" "$(cat "$sp_signing_cert")" >>"$FIXTURE_DIR/saml.env"
printf "PUBLISH_OIDC_CLIENT_SECRET='%s'\n" "synthetic-publish-oidc-client" >>"$FIXTURE_DIR/saml.env"
# Bind each new project to its own server configuration, not a checkout file
# that can change the accepted session policy of a still-running older lab.
cp "$(dirname "$0")/idp/server.yaml" "$FIXTURE_DIR/server.yaml"
cat >>"$FIXTURE_DIR/server.yaml" <<'YAML'
    - schema_version: 1
      name: publish-oidc
      revision: 0
      enabled: true
      logout_policy: local_only
      kind: oidc
      issuer: https://idp.test:8443/realms/pathwarden-offline
      client_id: publish-oidc
      client_secret: "env:PUBLISH_OIDC_CLIENT_SECRET"
      redirect_uri: https://pw.test/web/sso/publish-oidc/callback
      scopes: [openid, profile, email]
      username_claim: preferred_username
      groups_claim: groups
      required_acr: ["urn:pathwarden:assurance:step-up"]
      mappings:
        - claim: preferred_username
          value: synthetic.publisher
          roles: [admin, okta-publisher-scoped]
YAML
if $assurance_mode; then
  cat >>"$FIXTURE_DIR/server.yaml" <<'YAML'
    - schema_version: 1
      name: saml-assurance
      revision: 0
      enabled: true
      logout_policy: local_only
      kind: saml
      metadata_url: https://provider.test:9443/saml/metadata
      issuer: https://idp.test:8443/realms/pathwarden-offline
      audience: https://pw.test/saml/assurance
      assertion_consumer_url: https://pw.test/web/sso/saml-assurance/callback
      signing_certificates: ["env:SAML_PREVIOUS_PIN", "env:SAML_SIGNING_CERT", "env:SAML_NEXT_PIN"]
      signing_key: "env:SAML_SP_SIGNING_KEY"
      signing_certificate: "env:SAML_SP_SIGNING_CERT"
      decryption_key: "env:SAML_SP_DECRYPTION_KEY"
      sign_requests: true
      require_signed_assertions: true
      required_authn_context: ["urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified"]
      use_email_name_id: true
      binding: http_post
      mappings:
        - claim: username
          value: assured.saml
          roles: [admin]
YAML
fi
if $interop_mode; then
  cat >>"$FIXTURE_DIR/server.yaml" <<'YAML'
    - schema_version: 1
      name: saml-post
      revision: 0
      enabled: true
      logout_policy: saml_single_logout
      kind: saml
      metadata_url: https://provider.test:9443/saml/metadata
      issuer: https://idp.test:8443/realms/pathwarden-offline
      audience: https://pw.test/saml-post
      assertion_consumer_url: https://pw.test/web/sso/saml-post/callback
      signing_certificates: ["env:SAML_PREVIOUS_PIN", "env:SAML_SIGNING_CERT", "env:SAML_NEXT_PIN"]
      signing_key: "env:SAML_SP_SIGNING_KEY"
      signing_certificate: "env:SAML_SP_SIGNING_CERT"
      sign_requests: true
      require_signed_assertions: true
      use_email_name_id: true
      binding: http_post
      request_binding: http_post
      mappings:
        - claim: username
          value: assured.saml
          roles: [admin]
        - claim: username
          value: synthetic.saml.operator
          roles: [parity-status]
YAML
fi
grants=$(jq -cn '["workforce","cli-workforce","assured-workforce"] | map(. as $name | {
  cluster:"okta-offline", tenant:"offline", integration:$name, org_origin:"https://provider.test:9443",
  workforce_app_id:"0oa-workforce", issuer:"https://idp.test:8443/realms/pathwarden-offline",
  relying_party:"https://pw.test/saml", callback:("https://pw.test/web/sso/"+$name+"/callback"),
  metadata_pins:["env:SAML_PREVIOUS_PIN","env:SAML_SIGNING_CERT","env:SAML_NEXT_PIN"],
  signing_key:"env:SAML_SP_SIGNING_KEY", signing_certificate:"env:SAML_SP_SIGNING_CERT"})')
printf "PATHWARD_OKTA_CANDIDATE_SECRET_POLICY='%s'\n" "$grants" >>"$FIXTURE_DIR/saml.env"
if [[ ${PATHWARD_OKTA_SCENARIO:-} == candidates ]]; then
  # Both replicas must start and serve the healthy issuer and local recovery while this issuer is down.
  cat >>"$FIXTURE_DIR/server.yaml" <<'YAML'
    - schema_version: 1
      name: offline-issuer
      revision: 0
      kind: oidc
      issuer: https://provider.test:9444/unavailable
      client_id: fixture-no-client
      client_secret: "env:GENERIC_OIDC_SECRET"
      redirect_uri: https://pw.test/web/sso/offline-issuer/callback
      mappings: [{claim: groups, value: offline, roles: [admin]}]
  routing:
    preference: named_default
    rules:
      - {domain: routing.example, connector: okta, label: Offline workforce}
      - {identifier: withdrawn.example, connector: offline-issuer}
YAML
  # The secret policy accepts the protocol registration, not connector-level login or logout policy.
  registrations=$(jq -c 'map({cluster:"okta-offline",name,registration:del(.schema_version,.name,.revision,.login_rules,.logout_policy)})' "$root/../cross-provider/candidates.json")
  printf "PATHWARD_CANDIDATE_SECRET_POLICY='%s'\nGENERIC_OIDC_SECRET='synthetic-web-client-only'\nGENERIC_GHES_SECRET='synthetic-ghes-only'\n" "$registrations" >>"$FIXTURE_DIR/saml.env"
  printf "ENTRA_LOGIN=synthetic-entra-login\nENTRA_READER=synthetic-graph-reader\n" >>"$FIXTURE_DIR/saml.env"
fi
mkdir -p "$FIXTURE_DIR/keys" "$FIXTURE_DIR/client-keys"
for role in reader writer; do
  if [[ ! -s "$FIXTURE_DIR/keys/$role.pem" ]]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$FIXTURE_DIR/client-keys/$role.key" >/dev/null 2>&1
    openssl pkey -in "$FIXTURE_DIR/client-keys/$role.key" -pubout -out "$FIXTURE_DIR/keys/$role.pem" >/dev/null 2>&1
    chmod 600 "$FIXTURE_DIR/client-keys/$role.key"; chmod 644 "$FIXTURE_DIR/keys/$role.pem"
  fi
done
# Compose validates every profile before launch. check.sh fills this public trust
# anchor from the actual Pathwarden bootstrap after replica A is running.
touch "$FIXTURE_DIR/cluster-ca.pem"
if [[ ! -s "$FIXTURE_DIR/scim-token" ]]; then
  umask 077
  printf '%s' synthetic-scim-token > "$FIXTURE_DIR/scim-token"
fi
