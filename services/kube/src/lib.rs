//! Kubernetes access service (design.md §3.10; Requirement 12).
//!
//! The service derives caller identity from a consumed verified transport or forwarded channel,
//! enforces current role and lock authority, and forwards to the upstream API server ([`forward`])
//! with `Impersonate-User` and de-duplicated role-mapped `Impersonate-Group` headers. One shared
//! session guard owns ordinary HTTP and upgraded I/O. [`serve_kube_transport`] handles co-located
//! TLS; [`relay::KubeChannelHandler`] combines forwarded source authority with local admission.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod forward;
pub mod relay;

use pw_errs::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

/// Compute the de-duplicated union of Kubernetes groups for a caller's roles.
pub fn impersonation_groups(
    roles: impl IntoIterator<Item = impl AsRef<str>>,
    role_kube_groups: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let mut groups: BTreeSet<String> = BTreeSet::new();
    for role in roles {
        if let Some(mapped) = role_kube_groups.get(role.as_ref()) {
            for g in mapped {
                groups.insert(g.clone());
            }
        }
    }
    groups.into_iter().collect()
}

/// Build the impersonation headers to attach to the upstream request.
pub fn impersonation_headers(
    username: &str,
    roles: impl IntoIterator<Item = impl AsRef<str>>,
    role_kube_groups: &BTreeMap<String, Vec<String>>,
) -> Vec<(String, String)> {
    let mut headers = vec![("Impersonate-User".to_string(), username.to_string())];
    for group in impersonation_groups(roles, role_kube_groups) {
        headers.push(("Impersonate-Group".to_string(), group));
    }
    headers
}

/// Current policy and lock authority for a Kubernetes target.
pub struct KubeAuthorizer {
    pub backend: Arc<dyn pw_backend::Backend>,
    pub audit: Arc<dyn pw_audit::Log>,
    pub roles: Arc<dyn pw_rbac::RoleStore>,
    pub locks: Arc<dyn pw_locks::LockStore>,
    pub cluster: pw_rbac::KubeCluster,
    pub role_kube_groups: BTreeMap<String, Vec<String>>,
}

impl KubeAuthorizer {
    /// Authorize the actual downstream certificate before the first upstream dial.
    pub async fn authorize_connection(&self, context: &pw_identity::AuthContext) -> Result<(
        Vec<(String, String)>, pw_backend::authority::AdmissionChecks,
    )> {
        let certificate = context.certificate()
            .ok_or_else(|| Error::unauthenticated("Kubernetes requires a verified certificate"))?;
        if certificate.route_to_app.is_some() || certificate.route_to_database.is_some() || certificate.route_to_cluster.is_some() {
            return Err(Error::access_denied("credential is scoped to another service"));
        }
        self.admission(context.identity(), context.certificate_fingerprint()).await
    }

    async fn admission(
        &self,
        id: &pw_identity::Identity,
        fingerprint: Option<&str>,
    ) -> Result<(
        Vec<(String, String)>,
        pw_backend::authority::AdmissionChecks,
    )> {
        let mut checks = self.locks.check_guarded(&id.username).await?;
        let authority = self.roles.authority(&id.roles).await?;
        let headers =
            impersonation_headers(&id.username, authority.roles.keys(), &self.role_kube_groups);
        use pw_rbac::{Action, ResourceKind::KubeCluster};
        let labels = &self.cluster.labels;
        if authority.requires_step_up(id, KubeCluster, Action::Read, labels)? {
            return Err(Error::mfa_required("Kubernetes Read requires separate approval"));
        }
        let delegated = authority.defines_action(KubeCluster, Action::Connect)
            && authority.requires_step_up(id, KubeCluster, Action::Connect, labels)?;
        if !delegated {
            checks.extend(authority.checks);
            return Ok((headers, checks));
        }
        let policy_digest = hex::encode(authority.policy_digest()?);
        checks.extend(authority.checks);
        let fingerprint = fingerprint.ok_or_else(|| {
            Error::access_denied("delegated Kubernetes Connect requires a verified leaf")
        })?;
        let origin = pw_ca::credential_origin(
            self.backend.as_ref(),
            self.audit.as_ref(),
            fingerprint,
        )
        .await
        .map_err(|_| Error::access_denied("delegated Kubernetes Connect receipt unavailable"))?;
        let target_digest = pw_ca::canonical_digest(&self.cluster.name)?;
        if !origin.kube_connect.as_ref().is_some_and(|scope| {
            scope.target_digest == target_digest && scope.policy_revision == policy_digest
        })
        {
            return Err(Error::access_denied(
                "delegated Kubernetes Connect receipt does not match target",
            ));
        }
        checks.add_conditions(origin.authority_conditions());
        checks.clone().commit(|conditions| async move {
            pw_ca::spend_kube_receipt(self.audit.as_ref(), fingerprint, origin.expires, conditions).await
        }).await?;
        Ok((headers, checks))
    }
}

/// Serve a co-located kube connection after TLS has completed and yielded a verified transport
/// context. The transport context is the sole source of [`AuthContext`]; callers must not construct
/// one from forwarded certificate bytes.
#[allow(clippy::too_many_arguments)]
pub async fn serve_kube_transport<D>(
    downstream: D,
    transport: &pw_identity::TransportContext,
    authorizer: Arc<KubeAuthorizer>,
    runtime: &pw_session::guard::SessionRuntime,
    upstream_addr: String,
    audit: Option<Arc<dyn pw_audit::Log>>,
) -> Result<()>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let context = transport
        .auth_context()
        .cloned()
        .ok_or_else(|| Error::unauthenticated("kube requires a verified client TLS certificate"))?;
    let audit = audit.map(|log| forward::KubeAuditCtx {
        log,
        user: context.identity().username.clone(),
        cluster: authorizer.cluster.name.clone(),
    });
    forward::serve_kube_http_guarded(
        downstream,
        upstream_addr,
        authorizer,
        context,
        runtime,
        audit,
        None,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    fn map(pairs: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(r, gs)| (r.to_string(), gs.iter().map(|s| s.to_string()).collect()))
            .collect()
    }

    fn roles(rs: &[&str]) -> Vec<String> {
        rs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn single_role_maps_to_groups() {
        let m = map(&[("dev", &["developers", "viewers"])]);
        let mut g = impersonation_groups(roles(&["dev"]), &m);
        g.sort();
        assert_eq!(g, vec!["developers", "viewers"]);
    }

    #[test]
    fn multiple_roles_union_and_dedup() {
        let m = map(&[
            ("dev", &["developers", "viewers"]),
            ("ops", &["viewers", "admins"]),
        ]);
        let mut g = impersonation_groups(roles(&["dev", "ops"]), &m);
        g.sort();
        assert_eq!(g, vec!["admins", "developers", "viewers"]);
    }

    #[test]
    fn unmapped_role_contributes_nothing() {
        let m = map(&[("dev", &["developers"])]);
        assert!(impersonation_groups(roles(&["unknown"]), &m).is_empty());
    }

    #[test]
    fn headers_include_user_and_groups() {
        let m = map(&[("dev", &["developers"])]);
        let headers = impersonation_headers("alice", roles(&["dev"]), &m);
        assert!(headers.contains(&("Impersonate-User".to_string(), "alice".to_string())));
        assert!(headers.contains(&("Impersonate-Group".to_string(), "developers".to_string())));
    }

    #[test]
    fn headers_with_no_groups_still_set_user() {
        let m = map(&[]);
        let headers = impersonation_headers("bob", roles(&["x"]), &m);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].0, "Impersonate-User");
    }

    use pw_identity::{Identity, Traits};
    use pw_rbac::{Action, BackendRoleStore, KubeCluster, LabelSelector, ResourceKind, Role, Rule};

    fn kube_role() -> Role {
        Role {
            name: "kube-dev".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::KubeCluster],
                actions: vec![Action::Read],
                labels: LabelSelector::default(),
            }],
            deny: Vec::new(),
            session_ttl: None,
            delegated_step_up: Vec::new(),
            require_mfa: false,
        }
    }

    fn ident(username: &str, rs: &[&str]) -> Identity {
        Identity {
            username: username.into(),
            roles: roles(rs),
            traits: Traits::new(),
            mfa_verified: false,
        }
    }

    fn cluster() -> KubeCluster {
        KubeCluster {
            name: "prod".into(),
            labels: Default::default(),
        }
    }

    pub(crate) async fn authorizer(
        role_kube_groups: BTreeMap<String, Vec<String>>,
    ) -> TestResult<KubeAuthorizer> {
        let backend: Arc<dyn pw_backend::Backend> = pw_backend::MemoryBackend::new();
        let audit: Arc<dyn pw_audit::Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let roles = BackendRoleStore::new(backend.clone(), audit.clone(), vec![kube_role()]).await?;
        let locks = Arc::new(pw_locks::BackendLockStore::new(backend.clone()).await?);
        Ok(KubeAuthorizer {
            backend,
            audit,
            roles,
            locks,
            cluster: cluster(),
            role_kube_groups,
        })
    }
    /// Build a verified transport context from a completed mutual-TLS handshake. Keeping this
    /// fixture here lets protocol tests exercise the public transport entrypoint without
    /// manufacturing an `AuthContext` from certificate bytes.
    pub(crate) async fn authenticated_transport() -> TestResult<pw_identity::TransportContext> {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
        };
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate()?;
        let ca = ca_params.self_signed(&ca_key)?;
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let server_key = KeyPair::generate()?;
        let server = CertificateParams::new(vec!["kube.test".into()])?.signed_by(
            &server_key,
            &issuer,
        )?;
        let client_key = KeyPair::generate()?;
        let mut client_params = CertificateParams::new(Vec::<String>::new())?;
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, "alice");
        client_params.distinguished_name = name;
        client_params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 66208, 1, 6],
                br#"["kube-dev"]"#.to_vec(),
            ));
        client_params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 66208, 1, 12],
                serde_json::to_vec(&[pw_backend::Condition::Absent {
                    key: pw_locks::revocation::subject_key("alice"),
                }])?,
            ));
        let client = client_params.signed_by(&client_key, &issuer)?;

        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca.der().to_vec()))?;
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots.clone()),
            pw_tls::crypto_provider(),
        ).build()?;
        let server = rustls::ServerConfig::builder_with_provider(pw_tls::crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![CertificateDer::from(server.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
            )?;
        let client = rustls::ClientConfig::builder_with_provider(pw_tls::crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![CertificateDer::from(client.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key.serialize_der())),
            )?;
        pw_test_support::transport_context(server, client, "kube.test", None).await
    }

    #[tokio::test]
    async fn authorize_allows_and_returns_impersonation_headers() -> TestResult {
        // Requirement 12.1-12.2: an identity with a kube role passes the RBAC check and gets the
        // Impersonate-User + mapped Impersonate-Group headers.
        let m = map(&[("kube-dev", &["developers", "viewers"])]);
        let authorizer = authorizer(m).await?;
        let (headers, checks) = authorizer.admission(&ident("alice", &["kube-dev"]), None).await?;
        checks
            .commit(|conditions| {
                let backend = &authorizer.backend;
                async move { backend.watermark(&conditions).await }
            })
            .await?;
        assert!(headers.contains(&("Impersonate-User".to_string(), "alice".to_string())));
        assert_eq!(
            headers
                .iter()
                .filter(|(k, _)| k == "Impersonate-Group")
                .count(),
            2
        );
        Ok(())
    }

    #[tokio::test]
    async fn authorize_denies_without_kube_access() -> TestResult {
        // Deny-by-default: an identity lacking the kube role is refused, yielding no headers.
        let m = map(&[("kube-dev", &["developers"])]);
        let authorizer = authorizer(m).await?;
        let res = authorizer.admission(&ident("mallory", &["other"]), None).await;
        assert!(matches!(res, Err(pw_errs::Error::AccessDenied(_))));
        Ok(())
    }
}
