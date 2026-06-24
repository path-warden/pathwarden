//! OIDC ID-token verification: discovery, JWKS, signature/claims validation (Requirement 16.2, 16.4).
//!
//! Authorization-code flow only. The ID token is verified against the IdP's JWKS (discovered from
//! `<issuer>/.well-known/openid-configuration`). Every string/string-array claim is then surfaced
//! into [`Traits`] so [`crate::map_roles`] can map any claim (not just `groups`) to roles.

use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, DecodingKey, Validation};
use pw_errs::{Error, Result};
use pw_identity::Traits;

/// Discover the IdP's `jwks_uri` from its OpenID configuration document.
pub async fn discover_jwks_uri(issuer: &str) -> Result<String> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let doc: serde_json::Value = reqwest::get(&url)
        .await
        .map_err(|e| Error::unavailable(format!("oidc discovery {url}: {e}")))?
        .json()
        .await
        .map_err(|e| Error::bad_parameter(format!("oidc discovery decode: {e}")))?;
    doc.get("jwks_uri")
        .and_then(|x| x.as_str())
        .map(String::from)
        .ok_or_else(|| Error::bad_parameter("oidc discovery: no jwks_uri"))
}

/// The IdP endpoints needed for the authorization-code flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcEndpoints {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

/// Discover the IdP's authorization, token, and JWKS endpoints from its OpenID configuration.
pub async fn discover_endpoints(issuer: &str) -> Result<OidcEndpoints> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let doc: serde_json::Value = reqwest::get(&url)
        .await
        .map_err(|e| Error::unavailable(format!("oidc discovery {url}: {e}")))?
        .json()
        .await
        .map_err(|e| Error::bad_parameter(format!("oidc discovery decode: {e}")))?;
    let field = |name: &str| -> Result<String> {
        doc.get(name)
            .and_then(|x| x.as_str())
            .map(String::from)
            .ok_or_else(|| Error::bad_parameter(format!("oidc discovery: no {name}")))
    };
    Ok(OidcEndpoints {
        authorization_endpoint: field("authorization_endpoint")?,
        token_endpoint: field("token_endpoint")?,
        jwks_uri: field("jwks_uri")?,
    })
}

/// Percent-encode a query-parameter value (RFC 3986 unreserved are left as-is).
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Build the IdP authorization-code redirect URL (`response_type=code`).
pub fn authorization_url(
    authorization_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    scopes: &str,
    state: &str,
    nonce: &str,
) -> String {
    format!(
        "{authorization_endpoint}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}",
        percent_encode(client_id),
        percent_encode(redirect_uri),
        percent_encode(scopes),
        percent_encode(state),
        percent_encode(nonce),
    )
}

/// Exchange an authorization `code` at the token endpoint, returning the raw `id_token`.
pub async fn exchange_code(
    token_endpoint: &str,
    client_id: &str,
    client_secret: &str,
    code: &str,
    redirect_uri: &str,
) -> Result<String> {
    let resp: serde_json::Value = reqwest::Client::new()
        .post(token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id),
            ("client_secret", client_secret),
        ])
        .send()
        .await
        .map_err(|e| Error::unavailable(format!("token exchange: {e}")))?
        .json()
        .await
        .map_err(|e| Error::bad_parameter(format!("token response decode: {e}")))?;
    resp.get("id_token")
        .and_then(|x| x.as_str())
        .map(String::from)
        .ok_or_else(|| Error::access_denied("token response has no id_token"))
}

/// Fetch and parse the IdP's JWK set.
pub async fn fetch_jwks(jwks_uri: &str) -> Result<JwkSet> {
    reqwest::get(jwks_uri)
        .await
        .map_err(|e| Error::unavailable(format!("jwks fetch {jwks_uri}: {e}")))?
        .json()
        .await
        .map_err(|e| Error::bad_parameter(format!("jwks decode: {e}")))
}

/// Verify an ID token's signature and standard claims against `jwks`, returning its claims.
pub fn verify_id_token(
    token: &str,
    jwks: &JwkSet,
    issuer: &str,
    audiences: &[String],
) -> Result<serde_json::Value> {
    let header = decode_header(token)
        .map_err(|e| Error::bad_parameter(format!("id token header: {e}")))?;
    let kid = header
        .kid
        .ok_or_else(|| Error::bad_parameter("id token has no kid"))?;
    let jwk = jwks
        .find(&kid)
        .ok_or_else(|| Error::access_denied("id token kid not in JWKS"))?;
    let key = DecodingKey::from_jwk(jwk)
        .map_err(|e| Error::internal(format!("jwk decoding key: {e}")))?;

    let mut validation = Validation::new(header.alg);
    validation.set_issuer(&[issuer]);
    if audiences.is_empty() {
        validation.validate_aud = false;
    } else {
        validation.set_audience(audiences);
    }
    let data = decode::<serde_json::Value>(token, &key, &validation)
        .map_err(|e| Error::access_denied(format!("id token verify: {e}")))?;
    Ok(data.claims)
}

/// Populate identity traits from every string or string-array claim in `claims`.
pub fn claims_to_traits(claims: &serde_json::Value) -> Traits {
    let mut traits = Traits::new();
    if let Some(map) = claims.as_object() {
        for (key, value) in map {
            match value {
                serde_json::Value::String(s) => {
                    traits.insert(key.clone(), vec![s.clone()]);
                }
                serde_json::Value::Array(arr) => {
                    let strs: Vec<String> = arr
                        .iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect();
                    if !strs.is_empty() {
                        traits.insert(key.clone(), strs);
                    }
                }
                _ => {}
            }
        }
    }
    traits
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use base64::Engine;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const KID: &str = "test-key-1";

    fn b64url(b: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    }

    /// Build (private_pem, jwk_json) for an ES256 key.
    fn make_key() -> (String, serde_json::Value) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let sec1 = key.public_key().as_ref(); // 0x04 || x || y
        let x = b64url(&sec1[1..33]);
        let y = b64url(&sec1[33..65]);
        let private_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref())
        );
        let jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256", "x": x, "y": y,
            "use": "sig", "alg": "ES256", "kid": KID,
        });
        (private_pem, jwk)
    }

    fn sign_token(private_pem: &str, claims: &serde_json::Value) -> String {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some(KID.to_string());
        let key = jsonwebtoken::EncodingKey::from_ec_pem(private_pem.as_bytes()).unwrap();
        jsonwebtoken::encode(&header, claims, &key).unwrap()
    }

    fn now_plus(secs: i64) -> i64 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        now + secs
    }

    #[test]
    fn verify_valid_token_and_map_claims_to_roles() {
        let (priv_pem, jwk) = make_key();
        let jwks: JwkSet = serde_json::from_value(serde_json::json!({"keys": [jwk]})).unwrap();
        let claims = serde_json::json!({
            "sub": "alice", "iss": "https://idp.example.com", "aud": "client-1",
            "exp": now_plus(3600), "groups": ["engineering", "oncall"], "email": "alice@example.com",
        });
        let token = sign_token(&priv_pem, &claims);

        let verified = verify_id_token(
            &token,
            &jwks,
            "https://idp.example.com",
            &["client-1".to_string()],
        )
        .unwrap();
        assert_eq!(verified.get("sub").unwrap(), "alice");

        let traits = claims_to_traits(&verified);
        assert_eq!(traits.get("groups").unwrap(), &vec!["engineering", "oncall"]);
        assert_eq!(traits.get("email").unwrap(), &vec!["alice@example.com"]);

        // The mapping composes with the verified claims.
        let rules = vec![crate::ClaimMapping {
            claim: "groups".into(),
            value: "engineering".into(),
            roles: vec!["dev".into()],
        }];
        assert_eq!(crate::map_roles(&rules, &traits, "groups"), vec!["dev"]);
    }

    #[test]
    fn wrong_issuer_is_rejected() {
        let (priv_pem, jwk) = make_key();
        let jwks: JwkSet = serde_json::from_value(serde_json::json!({"keys": [jwk]})).unwrap();
        let claims = serde_json::json!({
            "sub": "a", "iss": "https://evil.example.com", "aud": "client-1", "exp": now_plus(3600),
        });
        let token = sign_token(&priv_pem, &claims);
        assert!(verify_id_token(&token, &jwks, "https://idp.example.com", &["client-1".into()]).is_err());
    }

    #[test]
    fn unknown_kid_is_rejected() {
        let (priv_pem, _jwk) = make_key();
        let (_p2, other_jwk) = make_key(); // a JWKS that does not contain our signing key's kid... but same KID
        // Force a JWKS with a different kid so lookup fails.
        let mut other = other_jwk.clone();
        other["kid"] = serde_json::json!("different-kid");
        let jwks: JwkSet = serde_json::from_value(serde_json::json!({"keys": [other]})).unwrap();
        let claims = serde_json::json!({"sub":"a","iss":"i","aud":"c","exp":now_plus(60)});
        let token = sign_token(&priv_pem, &claims);
        assert!(verify_id_token(&token, &jwks, "i", &["c".into()]).is_err());
    }

    #[test]
    fn authorization_url_encodes_params() {
        let url = authorization_url(
            "https://idp.example.com/authorize",
            "client-1",
            "https://proxy.example.com/web/sso/oidc/default/callback",
            "openid email groups",
            "state-abc",
            "nonce-xyz",
        );
        assert!(url.starts_with("https://idp.example.com/authorize?response_type=code"));
        assert!(url.contains("client_id=client-1"));
        // redirect_uri and scope are percent-encoded (`:` `/` and space).
        assert!(url.contains("redirect_uri=https%3A%2F%2Fproxy.example.com%2Fweb%2Fsso%2Foidc%2Fdefault%2Fcallback"));
        assert!(url.contains("scope=openid%20email%20groups"));
        assert!(url.contains("state=state-abc"));
        assert!(url.contains("nonce=nonce-xyz"));
    }

    #[tokio::test]
    async fn exchange_code_against_mock_token_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = serde_json::json!({"id_token": "header.payload.sig", "token_type": "Bearer"})
                    .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let token_endpoint = format!("http://127.0.0.1:{port}/token");
        let id_token = exchange_code(&token_endpoint, "client-1", "secret", "auth-code", "https://cb")
            .await
            .unwrap();
        assert_eq!(id_token, "header.payload.sig");
    }

    #[tokio::test]
    async fn discovery_and_jwks_fetch_against_mock_idp() {
        let (_priv, jwk) = make_key();
        let jwks_body = serde_json::json!({"keys": [jwk]}).to_string();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let issuer = format!("http://127.0.0.1:{port}");
        let disco_body =
            serde_json::json!({"issuer": issuer, "jwks_uri": format!("{issuer}/jwks")}).to_string();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let jwks = jwks_body.clone();
                let disco = disco_body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("/jwks") { &jwks } else { &disco };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let jwks_uri = discover_jwks_uri(&issuer).await.unwrap();
        assert!(jwks_uri.ends_with("/jwks"));
        let jwks = fetch_jwks(&jwks_uri).await.unwrap();
        assert!(jwks.find(KID).is_some());
    }
}
