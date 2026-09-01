//! Optional OIDC SSO federation for the console (specs/admin-console-completion; Requirement 14).
//!
//! A configured connector drives the authorization-code flow over [`pw_sso`]: redirect to the IdP
//! with a single-use `state`/`nonce`, then on callback verify the returned `state`, exchange the
//! code, verify the ID token (including the `nonce`), map claims → roles, and issue a session. The
//! connector secret never leaves the process; the view-facing [`ConnectorInfo`] is secret-free.

use crate::state::ConnectorInfo;
use pw_backend::{Backend, Item};
use pw_errs::{Error, Result};
use pw_sso::oidc::{self, OidcEndpoints};
use pw_sso::ClaimMapping;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// A configured OIDC connector plus the resolved endpoints it drives.
pub struct OidcConnector {
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub scopes: String,
    pub endpoints: OidcEndpoints,
    pub username_claim: String,
    pub claim_key: String,
    pub claim_mappings: Vec<ClaimMapping>,
}

impl OidcConnector {
    /// The IdP authorization-redirect URL for the login step.
    pub fn login_redirect(&self, state: &str, nonce: &str) -> String {
        oidc::authorization_url(
            &self.endpoints.authorization_endpoint,
            &self.client_id,
            &self.redirect_uri,
            &self.scopes,
            state,
            nonce,
        )
    }

    /// Exchange `code`, verify the ID token (and its `nonce`), and resolve `(username, roles)`.
    pub async fn handle_callback(
        &self,
        code: &str,
        expected_nonce: &str,
    ) -> Result<(String, Vec<String>)> {
        let id_token = oidc::exchange_code(
            &self.endpoints.token_endpoint,
            &self.client_id,
            &self.client_secret,
            code,
            &self.redirect_uri,
        )
        .await?;
        let jwks = oidc::fetch_jwks(&self.endpoints.jwks_uri).await?;
        let claims = oidc::verify_id_token(
            &id_token,
            &jwks,
            &self.issuer,
            std::slice::from_ref(&self.client_id),
        )?;
        // Bind the ID token to this login attempt: the nonce must match the one we stored.
        let nonce_ok = claims
            .get("nonce")
            .and_then(|n| n.as_str())
            .map(|n| n == expected_nonce)
            .unwrap_or(false);
        if !nonce_ok {
            return Err(Error::access_denied("oidc: nonce mismatch"));
        }
        let username = claims
            .get(&self.username_claim)
            .and_then(|x| x.as_str())
            .map(String::from)
            .ok_or_else(|| Error::access_denied("oidc: id token missing username claim"))?;
        let traits = oidc::claims_to_traits(&claims);
        let roles = pw_sso::map_roles(&self.claim_mappings, &traits, &self.claim_key);
        Ok((username, roles))
    }

    /// The secret-free view projection.
    pub fn info(&self) -> ConnectorInfo {
        ConnectorInfo {
            name: self.name.clone(),
            issuer: self.issuer.clone(),
            scopes: self.scopes.clone(),
            username_claim: self.username_claim.clone(),
            claim_key: self.claim_key.clone(),
            login_path: format!("/web/sso/oidc/{}/login", self.name),
            callback_path: format!("/web/sso/oidc/{}/callback", self.name),
        }
    }
}

/// Build connectors from config, resolving endpoints explicitly or via OIDC discovery. A connector
/// whose endpoints can't be resolved is logged and skipped (it must not break login for the rest).
pub async fn build_connectors(
    cfg: &pw_config::SsoConfig,
) -> (Vec<OidcConnector>, Vec<ConnectorInfo>) {
    let mut connectors = Vec::new();
    for c in &cfg.connectors {
        let endpoints = match (
            c.authorization_endpoint.clone(),
            c.token_endpoint.clone(),
            c.jwks_uri.clone(),
        ) {
            (Some(a), Some(t), Some(j)) => OidcEndpoints {
                authorization_endpoint: a,
                token_endpoint: t,
                jwks_uri: j,
            },
            _ => {
                // Bound discovery so an unreachable/slow IdP can't stall startup.
                let discovery = tokio::time::timeout(
                    Duration::from_secs(5),
                    oidc::discover_endpoints(&c.issuer),
                )
                .await;
                match discovery {
                    Ok(Ok(e)) => e,
                    Ok(Err(e)) => {
                        tracing::warn!(
                            "sso connector '{}' endpoint discovery failed: {e}; skipping",
                            c.name
                        );
                        continue;
                    }
                    Err(_) => {
                        tracing::warn!(
                            "sso connector '{}' endpoint discovery timed out; skipping",
                            c.name
                        );
                        continue;
                    }
                }
            }
        };
        connectors.push(OidcConnector {
            name: c.name.clone(),
            issuer: c.issuer.clone(),
            client_id: c.client_id.clone(),
            client_secret: c.client_secret.clone(),
            redirect_uri: c.redirect_uri.clone(),
            scopes: c.scopes.clone(),
            endpoints,
            username_claim: c.username_claim.clone(),
            claim_key: c.claim_key.clone(),
            claim_mappings: c
                .claim_mappings
                .iter()
                .map(|m| ClaimMapping {
                    claim: m.claim.clone(),
                    value: m.value.clone(),
                    roles: m.roles.clone(),
                })
                .collect(),
        });
    }
    let infos = connectors.iter().map(OidcConnector::info).collect();
    (connectors, infos)
}

const STATE_PREFIX: &str = "/login_state/";

#[derive(Serialize, Deserialize)]
struct LoginState {
    nonce: String,
    connector: String,
}

/// Single-use OIDC `state`/`nonce` store (Requirement 14): generated at login, verified+consumed on
/// callback, TTL-bounded so abandoned logins expire.
pub struct LoginStateStore {
    backend: Arc<dyn Backend>,
    ttl: Duration,
}

impl LoginStateStore {
    pub fn new(backend: Arc<dyn Backend>, ttl: Duration) -> Self {
        LoginStateStore { backend, ttl }
    }

    fn rand_token() -> Result<String> {
        let mut bytes = [0u8; 16];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| Error::internal("login state: rng failure"))?;
        Ok(hex::encode(bytes))
    }

    /// Generate and persist a `(state, nonce)` pair for `connector`.
    pub async fn create(&self, connector: &str) -> Result<(String, String)> {
        let state = Self::rand_token()?;
        let nonce = Self::rand_token()?;
        let record = LoginState {
            nonce: nonce.clone(),
            connector: connector.to_string(),
        };
        let value = serde_json::to_vec(&record)
            .map_err(|e| Error::internal(format!("login state encode: {e}")))?;
        let item = Item::new(format!("{STATE_PREFIX}{state}"), value)
            .with_expiry(SystemTime::now() + self.ttl);
        self.backend.put(item).await?;
        Ok((state, nonce))
    }

    /// Verify+consume a `state`, returning `(nonce, connector)` if valid. Deletes it so it can't be
    /// replayed. Returns `None` for unknown/expired state.
    pub async fn consume(&self, state: &str) -> Result<Option<(String, String)>> {
        let key = format!("{STATE_PREFIX}{state}");
        let item = match self.backend.get(&key).await {
            Ok(item) => item,
            Err(Error::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        self.backend.delete(&key).await?;
        let record: LoginState = serde_json::from_slice(&item.value)
            .map_err(|e| Error::internal(format!("login state decode: {e}")))?;
        Ok(Some((record.nonce, record.connector)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_backend::MemoryBackend;
    use pw_test_support::{required, TestResult};

    fn cfg() -> pw_config::SsoConfig {
        pw_config::SsoConfig {
            connectors: vec![pw_config::SsoConnectorConfig {
                name: "okta".into(),
                issuer: "https://okta.example.com".into(),
                client_id: "client-1".into(),
                client_secret: "shhh".into(),
                redirect_uri: "https://proxy/web/sso/oidc/okta/callback".into(),
                scopes: "openid email".into(),
                username_claim: "email".into(),
                claim_key: "groups".into(),
                claim_mappings: vec![],
                // Explicit endpoints avoid a network discovery call in tests.
                authorization_endpoint: Some("https://okta.example.com/authorize".into()),
                token_endpoint: Some("https://okta.example.com/token".into()),
                jwks_uri: Some("https://okta.example.com/jwks".into()),
            }],
        }
    }

    #[tokio::test]
    async fn build_connectors_resolves_explicit_endpoints_without_secret() -> TestResult {
        let (connectors, infos) = build_connectors(&cfg()).await;
        assert_eq!(connectors.len(), 1);
        assert_eq!(
            connectors[0].endpoints.token_endpoint,
            "https://okta.example.com/token"
        );
        // The view info never carries the secret.
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].name, "okta");
        assert_eq!(infos[0].login_path, "/web/sso/oidc/okta/login");
        let json = serde_json::to_string(&infos)?;
        assert!(!json.contains("shhh"));
        assert!(!json.contains("client_secret"));
        Ok(())
    }

    #[tokio::test]
    async fn login_redirect_builds_authorization_url() -> TestResult {
        let cfg = cfg();
        let (connectors, _) = build_connectors(&cfg).await;
        let conn = required(connectors.first(), "configured SSO connector")?;
        let url = conn.login_redirect("st", "no");
        assert!(url.contains("client_id=client-1"));
        assert!(url.contains("state=st"));
        assert!(url.contains("nonce=no"));
        Ok(())
    }

    #[tokio::test]
    async fn login_state_is_single_use_and_rejects_unknown() -> TestResult {
        let store = LoginStateStore::new(MemoryBackend::new(), Duration::from_secs(300));
        let (state, nonce) = store.create("okta").await?;
        // First consume returns the pair...
        let (got_nonce, connector) =
            required(store.consume(&state).await?, "consumed login state")?;
        assert_eq!(got_nonce, nonce);
        assert_eq!(connector, "okta");
        // ...replay is rejected (single-use).
        assert!(store.consume(&state).await?.is_none());
        // An unknown state is rejected.
        assert!(store.consume("bogus").await?.is_none());
        Ok(())
    }
}
