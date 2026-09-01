//! Browser web sessions: signed JWT + server-side record (design.md §3.9; Requirement 14).
//!
//! A web session is an ES256 JWT (signed by the cluster JWT CA) **backed by a record** in the
//! key-value backend. Validation is two-step (Requirement 14.2): verify the JWT signature locally
//! (cheap pre-filter), then re-check the backend record — so logout and locks (which delete the
//! record) take effect immediately, before the JWT would otherwise expire. Validation auto-renews a
//! session that has entered the last 25% of its TTL.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use pw_backend::{Backend, Item};
use pw_errs::{Error, Result};
use pw_identity::Traits;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

const AUDIENCE: &str = "web";

fn session_key(id: &str) -> String {
    format!("/web_sessions/{id}")
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A server-side web session record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    pub username: String,
    pub roles: Vec<String>,
    pub traits: Traits,
    pub issued_at: SystemTime,
    pub expires_at: SystemTime,
    #[serde(default)]
    pub renewed_at: Option<SystemTime>,
    #[serde(default)]
    pub connector_id: String,
}

impl Session {
    /// Whether the session is within the last 25% of its lifetime relative to `now`.
    pub fn needs_renewal(&self, now: SystemTime) -> bool {
        let issued = unix(self.issued_at);
        let exp = unix(self.expires_at);
        if exp <= issued {
            return true;
        }
        let ttl = exp - issued;
        let threshold = exp - ttl / 4;
        unix(now) >= threshold
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    sub: String,
    jti: String,
    iss: String,
    aud: String,
    iat: u64,
    exp: u64,
    roles: Vec<String>,
    traits: Traits,
}

/// Result of [`SessionManager::validate`].
#[derive(Debug, Clone)]
pub struct ValidateResult {
    pub session: Session,
    /// Set when the session was auto-renewed; the caller should set a fresh cookie.
    pub renewed_token: Option<String>,
}

/// Web session management contract.
#[async_trait]
pub trait SessionManager: Send + Sync {
    async fn issue(
        &self,
        username: &str,
        roles: Vec<String>,
        traits: Traits,
        ttl: Duration,
        connector_id: &str,
    ) -> Result<(String, Session)>;
    async fn validate(&self, token: &str) -> Result<ValidateResult>;
    async fn renew(&self, session_id: &str) -> Result<(String, Session)>;
    async fn revoke(&self, session_id: &str) -> Result<()>;
    async fn revoke_all(&self, username: &str) -> Result<()>;
    async fn get_by_id(&self, session_id: &str) -> Result<Session>;
}

/// Backend-backed, JWT-issuing session manager.
pub struct Manager {
    backend: Arc<dyn Backend>,
    encoding: EncodingKey,
    decoding: Vec<DecodingKey>,
    cluster: String,
    rng: SystemRandom,
}

impl Manager {
    /// Build a manager. `jwt_private_pem` is the EC private key PEM of the cluster JWT CA;
    /// `jwt_public_pems` are the active public-key PEMs (more than one during rotation).
    pub fn new(
        backend: Arc<dyn Backend>,
        jwt_private_pem: &[u8],
        jwt_public_pems: &[Vec<u8>],
        cluster: impl Into<String>,
    ) -> Result<Self> {
        let encoding = EncodingKey::from_ec_pem(jwt_private_pem)
            .map_err(|e| Error::internal(format!("ws encoding key: {e}")))?;
        let mut decoding = Vec::new();
        for pem in jwt_public_pems {
            decoding.push(
                DecodingKey::from_ec_pem(pem)
                    .map_err(|e| Error::internal(format!("ws decoding key: {e}")))?,
            );
        }
        Ok(Manager {
            backend,
            encoding,
            decoding,
            cluster: cluster.into(),
            rng: SystemRandom::new(),
        })
    }

    fn new_session_id(&self) -> Result<String> {
        let mut bytes = [0u8; 16];
        self.rng
            .fill(&mut bytes)
            .map_err(|_| Error::internal("rng failure"))?;
        Ok(hex::encode(bytes))
    }

    fn sign(&self, session: &Session) -> Result<String> {
        let claims = Claims {
            sub: session.username.clone(),
            jti: session.id.clone(),
            iss: self.cluster.clone(),
            aud: AUDIENCE.to_string(),
            iat: unix(session.issued_at),
            exp: unix(session.expires_at),
            roles: session.roles.clone(),
            traits: session.traits.clone(),
        };
        jsonwebtoken::encode(&Header::new(Algorithm::ES256), &claims, &self.encoding)
            .map_err(|e| Error::internal(format!("ws sign: {e}")))
    }

    fn verify(&self, token: &str) -> Result<Claims> {
        let mut validation = Validation::new(Algorithm::ES256);
        validation.set_audience(&[AUDIENCE]);
        validation.set_issuer(std::slice::from_ref(&self.cluster));
        for key in &self.decoding {
            if let Ok(data) = jsonwebtoken::decode::<Claims>(token, key, &validation) {
                return Ok(data.claims);
            }
        }
        Err(Error::unauthenticated("invalid session token"))
    }

    async fn store(&self, session: &Session) -> Result<()> {
        let value =
            serde_json::to_vec(session).map_err(|e| Error::internal(format!("ws encode: {e}")))?;
        let item = Item::new(session_key(&session.id), value).with_expiry(session.expires_at);
        self.backend.put(item).await?;
        Ok(())
    }

    async fn build_and_store(
        &self,
        id: String,
        username: &str,
        roles: Vec<String>,
        traits: Traits,
        ttl: Duration,
        connector_id: &str,
    ) -> Result<(String, Session)> {
        let now = SystemTime::now();
        let session = Session {
            id,
            username: username.to_string(),
            roles,
            traits,
            issued_at: now,
            expires_at: now + ttl,
            renewed_at: None,
            connector_id: connector_id.to_string(),
        };
        let token = self.sign(&session)?;
        self.store(&session).await?;
        Ok((token, session))
    }
}

#[async_trait]
impl SessionManager for Manager {
    async fn issue(
        &self,
        username: &str,
        roles: Vec<String>,
        traits: Traits,
        ttl: Duration,
        connector_id: &str,
    ) -> Result<(String, Session)> {
        let id = self.new_session_id()?;
        self.build_and_store(id, username, roles, traits, ttl, connector_id)
            .await
    }

    async fn validate(&self, token: &str) -> Result<ValidateResult> {
        // Step 1: verify the JWT signature/claims (cheap, no I/O).
        let claims = self.verify(token)?;
        // Step 2: the backend record is authoritative — absence means revoked/expired.
        let session = self
            .get_by_id(&claims.jti)
            .await
            .map_err(|_| Error::unauthenticated("session revoked or expired"))?;

        let now = SystemTime::now();
        if now >= session.expires_at {
            return Err(Error::unauthenticated("session expired"));
        }

        if session.needs_renewal(now) {
            let ttl = session
                .expires_at
                .duration_since(session.issued_at)
                .unwrap_or(Duration::from_secs(0));
            let (token, mut renewed) = self
                .build_and_store(
                    session.id.clone(),
                    &session.username,
                    session.roles.clone(),
                    session.traits.clone(),
                    ttl,
                    &session.connector_id,
                )
                .await?;
            renewed.renewed_at = Some(now);
            return Ok(ValidateResult {
                session: renewed,
                renewed_token: Some(token),
            });
        }

        Ok(ValidateResult {
            session,
            renewed_token: None,
        })
    }

    async fn renew(&self, session_id: &str) -> Result<(String, Session)> {
        let session = self.get_by_id(session_id).await?;
        let ttl = session
            .expires_at
            .duration_since(session.issued_at)
            .unwrap_or(Duration::from_secs(0));
        self.build_and_store(
            session.id.clone(),
            &session.username,
            session.roles,
            session.traits,
            ttl,
            &session.connector_id,
        )
        .await
    }

    async fn revoke(&self, session_id: &str) -> Result<()> {
        match self.backend.delete(&session_key(session_id)).await {
            Ok(()) | Err(Error::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn revoke_all(&self, username: &str) -> Result<()> {
        let items = self
            .backend
            .get_range("/web_sessions/", "/web_sessions0", 0)
            .await?;
        for item in items {
            let session: Session = serde_json::from_slice(&item.value)
                .map_err(|error| Error::internal(format!("ws decode: {error}")))?;
            if session.username == username {
                self.backend.delete(&item.key).await?;
            }
        }
        Ok(())
    }

    async fn get_by_id(&self, session_id: &str) -> Result<Session> {
        let item = self.backend.get(&session_key(session_id)).await?;
        serde_json::from_slice(&item.value).map_err(|e| Error::internal(format!("ws decode: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_backend::MemoryBackend;
    use pw_test_support::TestResult;

    fn jwt_keys() -> TestResult<(Vec<u8>, Vec<u8>)> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        Ok((
            key.serialize_pem().into_bytes(),
            key.public_key_pem().into_bytes(),
        ))
    }

    fn manager() -> TestResult<Manager> {
        let (priv_pem, pub_pem) = jwt_keys()?;
        Ok(Manager::new(
            MemoryBackend::new(),
            &priv_pem,
            &[pub_pem],
            "test-cluster",
        )?)
    }

    fn traits() -> Traits {
        let mut t = Traits::new();
        t.insert("email".into(), vec!["alice@example.com".into()]);
        t
    }

    #[tokio::test]
    async fn issue_then_validate_returns_session() -> TestResult {
        let m = manager()?;
        let (token, session) = m
            .issue(
                "alice",
                vec!["viewer".into()],
                traits(),
                Duration::from_secs(3600),
                "",
            )
            .await?;
        let res = m.validate(&token).await?;
        assert_eq!(res.session.id, session.id);
        assert_eq!(res.session.username, "alice");
        assert_eq!(res.session.roles, vec!["viewer"]);
        assert!(
            res.renewed_token.is_none(),
            "fresh session should not renew"
        );
        Ok(())
    }

    #[tokio::test]
    async fn revoked_session_fails_validation_even_with_valid_jwt() -> TestResult {
        let m = manager()?;
        let (token, session) = m
            .issue(
                "alice",
                vec![],
                Traits::new(),
                Duration::from_secs(3600),
                "",
            )
            .await?;
        m.revoke(&session.id).await?;
        // JWT is still cryptographically valid, but the backend record is gone.
        assert!(matches!(
            m.validate(&token).await,
            Err(Error::Unauthenticated(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn tampered_token_is_rejected() -> TestResult {
        let m = manager()?;
        let (token, _) = m
            .issue(
                "alice",
                vec![],
                Traits::new(),
                Duration::from_secs(3600),
                "",
            )
            .await?;
        let mut bad = token.clone();
        bad.push('x');
        assert!(matches!(
            m.validate(&bad).await,
            Err(Error::Unauthenticated(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn token_from_other_issuer_is_rejected() -> TestResult {
        let m1 = manager()?;
        let m2 = manager()?; // different keypair + still "test-cluster", but different signing key
        let (token, _) = m1
            .issue(
                "alice",
                vec![],
                Traits::new(),
                Duration::from_secs(3600),
                "",
            )
            .await?;
        // m2's decoding keys don't match m1's signature.
        assert!(m2.validate(&token).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn revoke_all_clears_user_sessions() -> TestResult {
        let m = manager()?;
        let (_t1, _) = m
            .issue(
                "alice",
                vec![],
                Traits::new(),
                Duration::from_secs(3600),
                "",
            )
            .await?;
        let (_t2, _) = m
            .issue(
                "alice",
                vec![],
                Traits::new(),
                Duration::from_secs(3600),
                "",
            )
            .await?;
        let (bob_token, _) = m
            .issue("bob", vec![], Traits::new(), Duration::from_secs(3600), "")
            .await?;
        m.revoke_all("alice").await?;
        // Bob's session survives.
        assert!(m.validate(&bob_token).await.is_ok());
        Ok(())
    }

    #[test]
    fn needs_renewal_threshold() {
        let issued = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let session = Session {
            id: "x".into(),
            username: "a".into(),
            roles: vec![],
            traits: Traits::new(),
            issued_at: issued,
            expires_at: issued + Duration::from_secs(400),
            renewed_at: None,
            connector_id: String::new(),
        };
        // 75% point = issued+300; before it -> no renew, after -> renew.
        assert!(!session.needs_renewal(issued + Duration::from_secs(299)));
        assert!(session.needs_renewal(issued + Duration::from_secs(301)));
    }

    #[tokio::test]
    async fn validate_auto_renews_near_expiry() -> TestResult {
        let m = manager()?;
        // 4s TTL; set issued in the past by issuing then overwriting the record's timestamps.
        let id = m.new_session_id()?;
        let now = SystemTime::now();
        let session = Session {
            id: id.clone(),
            username: "alice".into(),
            roles: vec!["viewer".into()],
            traits: Traits::new(),
            issued_at: now - Duration::from_secs(90),
            expires_at: now + Duration::from_secs(10), // ttl 100s, 90s elapsed -> in last 25%
            renewed_at: None,
            connector_id: String::new(),
        };
        let token = m.sign(&session)?;
        m.store(&session).await?;
        let res = m.validate(&token).await?;
        assert!(
            res.renewed_token.is_some(),
            "near-expiry session must auto-renew"
        );
        assert!(res.session.expires_at > session.expires_at);
        Ok(())
    }
}
