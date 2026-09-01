//! Kubernetes ServiceAccount JWT delegated join (specs/kubernetes-serviceaccount-join; REQ-153..168).
//!
//! A pod's projected ServiceAccount token is an OIDC-shaped JWT signed by the cluster. This module
//! verifies it **offline** against a configured static JWKS — signature, issuer, audience, expiry —
//! then binds the grant to an allowlist of `namespace:serviceaccount` subjects. Two properties matter:
//!
//! - No secret is distributed: the joiner proves its identity cryptographically, and the auth server
//!   makes no network call at join time (no TokenReview, no live discovery).
//! - The accepted signature algorithm is pinned to the **JWK's key type**, never the token header, so
//!   a token whose header selects `HS*` (or any other algorithm) can never be honored — closing the
//!   classic JWKS algorithm-confusion vector (REQ-168).

use crate::{Granted, TokenKind};
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, JwkSet};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use pw_errs::{Error, Result};
use std::time::SystemTime;

/// The prefix every Kubernetes ServiceAccount subject carries: `system:serviceaccount:<ns>:<name>`.
const SA_PREFIX: &str = "system:serviceaccount:";

/// A configured Kubernetes ServiceAccount join token: what a presented SA JWT must satisfy and what
/// it grants. Every field is operator configuration; nothing is minted at runtime.
pub struct K8sJoinToken {
    issuer: String,
    audiences: Vec<String>,
    jwks: JwkSet,
    allowed_subjects: Vec<String>,
    roles: Vec<String>,
    impersonate_roles: Vec<String>,
}

/// The outcome of a successful Kubernetes join: the standard [`Granted`] plus the matched subject
/// (`namespace:serviceaccount`) for the audit trail (REQ-164).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K8sGrant {
    pub granted: Granted,
    pub subject: String,
}

impl K8sJoinToken {
    /// Build a token from the cluster's JWKS and the operator's issuer/audience/subject/role policy.
    pub fn new(
        issuer: impl Into<String>,
        audiences: Vec<String>,
        jwks: JwkSet,
        allowed_subjects: Vec<String>,
        roles: Vec<String>,
    ) -> Self {
        K8sJoinToken {
            issuer: issuer.into(),
            audiences,
            jwks,
            allowed_subjects,
            roles,
            impersonate_roles: Vec::new(),
        }
    }

    /// Build from a JWKS supplied as a JSON document (e.g. the output of
    /// `kubectl get --raw /openid/v1/jwks`). A malformed JWKS is a `bad_parameter` error so the caller
    /// can fail fast at startup rather than silently disabling the method.
    pub fn from_jwks_json(
        issuer: impl Into<String>,
        audiences: Vec<String>,
        jwks_json: &str,
        allowed_subjects: Vec<String>,
        roles: Vec<String>,
    ) -> Result<Self> {
        let jwks: JwkSet = serde_json::from_str(jwks_json)
            .map_err(|e| Error::bad_parameter(format!("k8s join JWKS: {e}")))?;
        Ok(Self::new(issuer, audiences, jwks, allowed_subjects, roles))
    }

    /// Roles a resource joining with this token may later impersonate (parity with the secret path).
    pub fn with_impersonate(mut self, roles: Vec<String>) -> Self {
        self.impersonate_roles = roles;
        self
    }

    /// Verify `jwt` offline and, on success, return the grant and matched subject. Every failure is
    /// an `AccessDenied` with a fixed reason token; the raw JWT never appears in an error (REQ-165).
    pub fn validate(&self, jwt: &str, _now: SystemTime) -> Result<K8sGrant> {
        // 1. kid → JWKS key (REQ-153).
        let header = decode_header(jwt).map_err(|_| Error::access_denied("k8s_jwt_invalid"))?;
        let kid = header
            .kid
            .ok_or_else(|| Error::access_denied("k8s_jwt_invalid"))?;
        let jwk = self
            .jwks
            .find(&kid)
            .ok_or_else(|| Error::access_denied("k8s_jwt_invalid"))?;

        // 2. Algorithm pinned to the key type, not the header (REQ-168).
        let alg = algorithm_for_jwk(jwk)?;
        let key = DecodingKey::from_jwk(jwk)
            .map_err(|e| Error::internal(format!("k8s jwk decoding key: {e}")))?;

        // 3. Signature + issuer + audience + expiry (REQ-154/155/156/157).
        let mut validation = Validation::new(alg);
        validation.algorithms = vec![alg];
        validation.set_issuer(&[self.issuer.as_str()]);
        if self.audiences.is_empty() {
            validation.validate_aud = false;
        } else {
            validation.set_audience(&self.audiences);
        }
        let data = decode::<serde_json::Value>(jwt, &key, &validation)
            .map_err(|_| Error::access_denied("k8s_jwt_invalid"))?;

        // 4. Parse the ServiceAccount subject.
        let sub = data
            .claims
            .get("sub")
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::access_denied("k8s_subject_not_allowed"))?;
        let subject =
            parse_sa_subject(sub).ok_or_else(|| Error::access_denied("k8s_subject_not_allowed"))?;

        // 5. Allowlist match; empty allowlist denies everything (REQ-158/159/160, fail-closed).
        if !self.allowed_subjects.iter().any(|s| s == &subject) {
            return Err(Error::access_denied("k8s_subject_not_allowed"));
        }

        // 6. Grant parity with the secret path (REQ-163). A delegated join is never a bot.
        Ok(K8sGrant {
            granted: Granted {
                roles: self.roles.clone(),
                impersonate_roles: self.impersonate_roles.clone(),
                bot_name: None,
                kind: TokenKind::Node,
            },
            subject,
        })
    }
}

/// Derive the accepted signature algorithm **structurally from the JWK's key type** — never from the
/// token header. Symmetric keys (`oct`) and unsupported curves are rejected, so no HMAC algorithm can
/// ever be in the accepted set (algorithm-confusion defense, REQ-168). Kubernetes signs SA tokens with
/// RS256; EC clusters are also supported.
fn algorithm_for_jwk(jwk: &Jwk) -> Result<Algorithm> {
    match &jwk.algorithm {
        AlgorithmParameters::RSA(_) => Ok(Algorithm::RS256),
        AlgorithmParameters::EllipticCurve(ec) => match ec.curve {
            EllipticCurve::P256 => Ok(Algorithm::ES256),
            EllipticCurve::P384 => Ok(Algorithm::ES384),
            _ => Err(Error::access_denied("k8s_jwt_invalid")),
        },
        _ => Err(Error::access_denied("k8s_jwt_invalid")),
    }
}

/// Parse a Kubernetes ServiceAccount subject `system:serviceaccount:<ns>:<name>` into the canonical
/// `<ns>:<name>`. Returns `None` for any other form (REQ-158).
fn parse_sa_subject(sub: &str) -> Option<String> {
    let rest = sub.strip_prefix(SA_PREFIX)?;
    let (ns, name) = rest.split_once(':')?;
    if ns.is_empty() || name.is_empty() || name.contains(':') {
        return None;
    }
    Some(format!("{ns}:{name}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use pw_test_support::TestResult;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    use std::io;

    const KID: &str = "k8s-key-1";

    fn b64url(b: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    }

    /// Build (private_pem, public_jwk_json) for an ES256 key with the given kid.
    fn make_ec_key(kid: &str) -> TestResult<(String, serde_json::Value)> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| io::Error::other("failed to generate Kubernetes test key"))?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .map_err(|_| io::Error::other("failed to parse Kubernetes test key"))?;
        let sec1 = key.public_key().as_ref(); // 0x04 || x || y
        let x = b64url(&sec1[1..33]);
        let y = b64url(&sec1[33..65]);
        let private_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref())
        );
        let jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256", "x": x, "y": y,
            "use": "sig", "alg": "ES256", "kid": kid,
        });
        Ok((private_pem, jwk))
    }

    fn jwks_of(jwks: &[serde_json::Value]) -> TestResult<JwkSet> {
        Ok(serde_json::from_value(serde_json::json!({ "keys": jwks }))?)
    }

    fn sign_es256(private_pem: &str, kid: &str, claims: &serde_json::Value) -> TestResult<String> {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some(kid.to_string());
        let key = jsonwebtoken::EncodingKey::from_ec_pem(private_pem.as_bytes())?;
        Ok(jsonwebtoken::encode(&header, claims, &key)?)
    }

    fn now_plus(secs: i64) -> TestResult<i64> {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_secs() as i64;
        Ok(now + secs)
    }

    /// A well-formed SA-token claim set for `system:serviceaccount:pathwarden:agent`.
    fn sa_claims(iss: &str, aud: &str, exp: i64) -> serde_json::Value {
        serde_json::json!({
            "iss": iss,
            "aud": [aud],
            "exp": exp,
            "sub": "system:serviceaccount:pathwarden:agent",
        })
    }

    fn token(subjects: &[&str]) -> TestResult<(K8sJoinToken, String)> {
        let (priv_pem, jwk) = make_ec_key(KID)?;
        let jt = K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks_of(&[jwk])?,
            subjects.iter().map(|s| s.to_string()).collect(),
            vec!["node".into(), "app".into()],
        );
        let jwt = sign_es256(
            &priv_pem,
            KID,
            &sa_claims(
                "https://kubernetes.default.svc",
                "pathwarden",
                now_plus(3600)?,
            ),
        )?;
        Ok((jt, jwt))
    }

    #[test]
    fn valid_allowlisted_join_grants_configured_roles() -> TestResult {
        let (jt, jwt) = token(&["pathwarden:agent"])?;
        let grant = jt.validate(&jwt, SystemTime::now())?;
        assert_eq!(grant.granted.roles, vec!["node", "app"]);
        assert_eq!(grant.granted.kind, TokenKind::Node);
        assert_eq!(grant.granted.bot_name, None);
        assert_eq!(grant.subject, "pathwarden:agent");
        Ok(())
    }

    #[test]
    fn subject_not_in_allowlist_is_denied() -> TestResult {
        let (jt, jwt) = token(&["pathwarden:other"])?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_subject_not_allowed")
        );
        Ok(())
    }

    #[test]
    fn empty_allowlist_denies_every_join() -> TestResult {
        let (jt, jwt) = token(&[])?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_subject_not_allowed")
        );
        Ok(())
    }

    #[test]
    fn wrong_issuer_is_denied() -> TestResult {
        let (priv_pem, jwk) = make_ec_key(KID)?;
        let jt = K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks_of(&[jwk])?,
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        let jwt = sign_es256(
            &priv_pem,
            KID,
            &sa_claims("https://evil.example.com", "pathwarden", now_plus(3600)?),
        )?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_jwt_invalid")
        );
        Ok(())
    }

    #[test]
    fn missing_required_audience_is_denied() -> TestResult {
        let (priv_pem, jwk) = make_ec_key(KID)?;
        let jt = K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks_of(&[jwk])?,
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        let jwt = sign_es256(
            &priv_pem,
            KID,
            &sa_claims(
                "https://kubernetes.default.svc",
                "someone-else",
                now_plus(3600)?,
            ),
        )?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_jwt_invalid")
        );
        Ok(())
    }

    #[test]
    fn expired_token_is_denied() -> TestResult {
        let (priv_pem, jwk) = make_ec_key(KID)?;
        let jt = K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks_of(&[jwk])?,
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        let jwt = sign_es256(
            &priv_pem,
            KID,
            &sa_claims(
                "https://kubernetes.default.svc",
                "pathwarden",
                now_plus(-3600)?,
            ),
        )?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_jwt_invalid")
        );
        Ok(())
    }

    #[test]
    fn signature_by_foreign_key_is_denied() -> TestResult {
        // The JWKS advertises key A (kid=KID); the token is signed by a different key that reuses
        // that kid, so the kid resolves but the signature must not verify.
        let (_pem_a, jwk_a) = make_ec_key(KID)?;
        let (pem_b, _jwk_b) = make_ec_key(KID)?;
        let jt = K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks_of(&[jwk_a])?,
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        let jwt = sign_es256(
            &pem_b,
            KID,
            &sa_claims(
                "https://kubernetes.default.svc",
                "pathwarden",
                now_plus(3600)?,
            ),
        )?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_jwt_invalid")
        );
        Ok(())
    }

    #[test]
    fn unknown_kid_is_denied() -> TestResult {
        let (priv_pem, jwk) = make_ec_key(KID)?;
        let jt = K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks_of(&[jwk])?,
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        // Token header names a kid the JWKS does not contain.
        let jwt = sign_es256(
            &priv_pem,
            "some-other-kid",
            &sa_claims(
                "https://kubernetes.default.svc",
                "pathwarden",
                now_plus(3600)?,
            ),
        )?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_jwt_invalid")
        );
        Ok(())
    }

    #[test]
    fn algorithm_confusion_hs256_header_is_denied() -> TestResult {
        // The JWKS key is EC (ES256). An attacker forges an HS256 token using the public key bytes as
        // the HMAC secret and reuses the kid. Because the accepted algorithm is pinned to the key type,
        // the HS256 header is never admitted (REQ-168).
        let (_priv_pem, jwk) = make_ec_key(KID)?;
        let jt = K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks_of(&[jwk])?,
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
        header.kid = Some(KID.to_string());
        let hmac_key = jsonwebtoken::EncodingKey::from_secret(b"public-key-bytes-as-secret");
        let jwt = jsonwebtoken::encode(
            &header,
            &sa_claims(
                "https://kubernetes.default.svc",
                "pathwarden",
                now_plus(3600)?,
            ),
            &hmac_key,
        )?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_jwt_invalid")
        );
        Ok(())
    }

    #[test]
    fn malformed_subject_is_denied() -> TestResult {
        let (priv_pem, jwk) = make_ec_key(KID)?;
        let jt = K8sJoinToken::new(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            jwks_of(&[jwk])?,
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        // A valid signature but a non-ServiceAccount `sub`.
        let claims = serde_json::json!({
            "iss": "https://kubernetes.default.svc",
            "aud": ["pathwarden"],
            "exp": now_plus(3600)?,
            "sub": "alice",
        });
        let jwt = sign_es256(&priv_pem, KID, &claims)?;
        let result = jt.validate(&jwt, SystemTime::now());
        assert!(
            matches!(&result, Err(error) if error.to_string() == "access denied: k8s_subject_not_allowed")
        );
        Ok(())
    }

    #[test]
    fn parse_sa_subject_accepts_canonical_and_rejects_others() {
        assert_eq!(
            parse_sa_subject("system:serviceaccount:ns1:sa1").as_deref(),
            Some("ns1:sa1")
        );
        assert_eq!(parse_sa_subject("alice"), None);
        assert_eq!(parse_sa_subject("system:serviceaccount:ns-only"), None);
        assert_eq!(parse_sa_subject("system:serviceaccount::name"), None);
        assert_eq!(parse_sa_subject("system:serviceaccount:ns:"), None);
    }

    #[test]
    fn from_jwks_json_parses_valid_and_rejects_malformed() -> TestResult {
        let (_pem, jwk) = make_ec_key(KID)?;
        let good = serde_json::json!({ "keys": [jwk] }).to_string();
        let jt = K8sJoinToken::from_jwks_json(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            &good,
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        assert!(jt.is_ok());

        let bad = K8sJoinToken::from_jwks_json(
            "https://kubernetes.default.svc",
            vec!["pathwarden".into()],
            "{not valid json",
            vec!["pathwarden:agent".into()],
            vec!["node".into()],
        );
        assert!(matches!(bad, Err(Error::BadParameter(_))));
        Ok(())
    }

    #[test]
    fn algorithm_for_jwk_pins_by_key_type_and_rejects_symmetric() -> TestResult {
        let rsa: Jwk = serde_json::from_value(serde_json::json!({
            "kty": "RSA", "n": "abc", "e": "AQAB", "use": "sig", "kid": "r1",
        }))?;
        assert_eq!(algorithm_for_jwk(&rsa)?, Algorithm::RS256);

        let ec: Jwk = serde_json::from_value(serde_json::json!({
            "kty": "EC", "crv": "P-256", "x": "abc", "y": "def", "use": "sig", "kid": "e1",
        }))?;
        assert_eq!(algorithm_for_jwk(&ec)?, Algorithm::ES256);

        let oct: Jwk = serde_json::from_value(serde_json::json!({
            "kty": "oct", "k": "c2VjcmV0", "kid": "o1",
        }))?;
        assert!(
            algorithm_for_jwk(&oct).is_err(),
            "symmetric keys must be rejected"
        );
        Ok(())
    }
}
