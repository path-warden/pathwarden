//! Leaf-side trusted-cluster tunnel dialer (specs/trusted-clusters; Requirements 3, 5, 7).
//!
//! When this server is a *leaf* (it has enabled `TrustedCluster` records), it dials out to each root
//! and maintains a persistent reverse tunnel. The leaf is the SSH server on that tunnel: the root
//! opens channels to deliver a root user's cross-cluster request. For each such channel the leaf:
//!
//! 1. reads the root-signed user certificate (the channel header);
//! 2. translates the root roles to local roles via the trusted cluster's role map and runs the
//!    leaf's own RBAC ([`pw_federation::map_roles`] + the leaf `Checker`), denying if nothing maps;
//! 3. **re-issues a short-lived leaf-local certificate** carrying the mapped local roles (the
//!    root-signed cert is not valid against the leaf's own relays), and
//! 4. bridges the connection to the leaf's local relay pool using that re-issued cert.
//!
//! The trust boundary is the outer mTLS: the leaf verifies the root proxy against the root host CA
//! stored in the `TrustedCluster`, so it trusts the root's assertion of the user's identity — the
//! same model the app relays already use for the proxy.
//!
//! Dialers are reconciled against the `/trusted_clusters/` keyspace: enabling/adding a root starts a
//! dialer; disabling/deleting one cancels it (Requirement 7.1, 7.4).

use async_trait::async_trait;
use pw_backend::Backend;
use pw_ca::{pem_to_der, Issuer, TlsCertReq};
use pw_errs::{Error, Result};
use pw_federation::{map_roles, RoleMap, TrustStore, TrustedCluster, TRUSTED_PREFIX};
use pw_identity::{parse_cert_der, Identity};
use pw_rbac::{Action, Checker, Labels, ResourceKind};
use pw_tunnel::{generate_host_key, serve_relay_with, ChannelHandler, RelayPool, RwStream};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

const MAX_CERT_LEN: usize = 4096;
const REISSUE_TTL: Duration = Duration::from_secs(300);
const BACKOFF_START: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// How often a leaf re-fetches each root's CA certs to track a root CA rotation (Requirement 9.1).
const CA_REFRESH_INTERVAL: Duration = Duration::from_secs(300);

/// Inputs for a startup federation join, read from the environment (so a leaf can be configured to
/// trust a root declaratively via Helm/config without an admin call).
pub struct BootstrapJoin {
    pub name: String,
    pub root_proxy_addr: String,
    pub tunnel_addr: String,
    pub token: String,
    pub role_map: pw_federation::RoleMap,
}

/// Parse a role map of the form `remote=local1,local2;remote2=local3` into a [`RoleMap`].
pub fn parse_role_map(s: &str) -> pw_federation::RoleMap {
    let entries = s
        .split(';')
        .filter_map(|pair| {
            let (remote, locals) = pair.split_once('=')?;
            let remote = remote.trim();
            if remote.is_empty() {
                return None;
            }
            let local: Vec<String> = locals
                .split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect();
            Some(pw_federation::RoleMapEntry {
                remote: remote.to_string(),
                local,
            })
        })
        .collect();
    pw_federation::RoleMap(entries)
}

/// Perform the leaf side of the trusted-cluster handshake once, at startup. Idempotent: if a trusted
/// cluster of that name already exists, it is left untouched. Used to declaratively establish trust
/// from config/env (specs/trusted-clusters; Requirement 2).
pub async fn bootstrap_join(
    ca: &Arc<dyn Issuer>,
    trust: &Arc<TrustStore>,
    leaf_cluster: &str,
    join: BootstrapJoin,
) -> Result<()> {
    if trust.get_trusted(&join.name).await?.is_some() {
        tracing::info!(root = %join.name, "federation: trust already established; skipping bootstrap join");
        return Ok(());
    }
    // 1. TOFU-fetch the root CA bundle.
    let bootstrap = pw_authclient::Client::new(&join.root_proxy_addr, None, None)?;
    let resp = bootstrap
        .do_req(http::Method::GET, "/auth/v1/ca/certs", &[])
        .await?;
    let root_ca: pw_auth::CaCertsResp = serde_json::from_slice(&resp.into_result()?)
        .map_err(|e| Error::internal(format!("root ca decode: {e}")))?;
    if root_ca.certs.is_empty() {
        return Err(Error::unavailable("root returned no CA certificates"));
    }
    let root_ca_pem = root_ca.certs.join("\n");

    // 2. Post the leaf host CA + token, verifying the root against its fetched CA.
    let client =
        pw_authclient::Client::new(&join.root_proxy_addr, None, Some(root_ca_pem.as_bytes()))?;
    let leaf_host_ca_pems = ca.ca_certs(pw_ca::CaType::Tls).await?;
    let join_req = pw_federation::JoinRequest {
        leaf_name: leaf_cluster.to_string(),
        leaf_host_ca_pems,
    };
    let body = serde_json::to_vec(&join_req)
        .map_err(|e| Error::internal(format!("join req encode: {e}")))?;
    let resp = client
        .do_with_headers(
            http::Method::POST,
            "/auth/v1/federation/join",
            &body,
            &[
                ("x-federation-token", join.token.as_str()),
                ("content-type", "application/json"),
            ],
        )
        .await?;
    let accepted: pw_federation::JoinAccepted = serde_json::from_slice(&resp.into_result()?)
        .map_err(|e| Error::internal(format!("join accepted decode: {e}")))?;

    // 3. Persist the local trusted-cluster record.
    pw_federation::complete_trusted(
        trust,
        pw_federation::TrustedClusterInput {
            name: join.name.clone(),
            root_proxy_addr: join.root_proxy_addr,
            tunnel_addr: join.tunnel_addr,
            role_map: join.role_map,
        },
        accepted,
        SystemTime::now(),
    )
    .await?;
    tracing::info!(root = %join.name, "federation: trust established via bootstrap join");
    Ok(())
}

/// Shared dependencies for the leaf tunnel subsystem.
pub struct LeafTunnels {
    pub ca: Arc<dyn Issuer>,
    pub checker: Arc<dyn Checker>,
    pub trust: Arc<TrustStore>,
    /// The leaf's own local relay pool (where its apps/hosts are registered).
    pub pool: Arc<RelayPool>,
    pub backend: Arc<dyn Backend>,
    /// This (leaf) cluster's name.
    pub cluster: String,
}

impl LeafTunnels {
    /// Spawn the reconcile loop: keep one dialer per enabled trusted cluster, reacting to changes.
    pub fn spawn(self: Arc<Self>, shutdown: CancellationToken) {
        tokio::spawn(async move {
            self.manage(shutdown).await;
        });
    }

    async fn manage(&self, shutdown: CancellationToken) {
        let mut running: HashMap<String, CancellationToken> = HashMap::new();
        self.reconcile(&mut running).await;

        let mut watcher = match self.backend.watch(TRUSTED_PREFIX).await {
            Ok(w) => w,
            Err(e) => {
                tracing::warn!("federation: cannot watch trusted clusters: {e}");
                // Without a watcher we keep whatever dialers we started; just wait for shutdown.
                shutdown.cancelled().await;
                for (_, tok) in running {
                    tok.cancel();
                }
                return;
            }
        };
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                ev = watcher.next() => {
                    if ev.is_none() { break; }
                    self.reconcile(&mut running).await;
                }
            }
        }
        for (_, tok) in running {
            tok.cancel();
        }
    }

    /// Start dialers for newly-enabled roots and cancel dialers for disabled/removed ones.
    async fn reconcile(&self, running: &mut HashMap<String, CancellationToken>) {
        let trusted = match self.trust.list_trusted().await {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!("federation: listing trusted clusters failed: {e}");
                return;
            }
        };
        let enabled: HashMap<String, TrustedCluster> = trusted
            .into_iter()
            .filter(|t| t.enabled)
            .map(|t| (t.name.clone(), t))
            .collect();

        // Cancel dialers that are no longer enabled (Requirement 7.1, 7.4).
        running.retain(|name, tok| {
            if !enabled.contains_key(name) {
                tracing::info!(root = %name, "federation: stopping leaf tunnel (disabled/removed)");
                tok.cancel();
                false
            } else {
                true
            }
        });

        // Start dialers for newly-enabled roots.
        for (name, tc) in enabled {
            if running.contains_key(&name) {
                continue;
            }
            let tok = CancellationToken::new();
            running.insert(name.clone(), tok.clone());
            let dialer = Dialer {
                ca: self.ca.clone(),
                checker: self.checker.clone(),
                pool: self.pool.clone(),
                cluster: self.cluster.clone(),
                tc: tc.clone(),
            };
            tracing::info!(root = %name, "federation: starting leaf tunnel dialer");
            let dial_tok = tok.clone();
            tokio::spawn(async move {
                dialer.run(dial_tok).await;
            });
            // Periodic CA refresh to track a root CA rotation (Requirement 9.1).
            let trust = self.trust.clone();
            tokio::spawn(async move {
                run_ca_refresh(trust, name, tok).await;
            });
        }
    }
}

/// One root's dialer: maintains a single outbound tunnel with bounded exponential backoff.
struct Dialer {
    ca: Arc<dyn Issuer>,
    checker: Arc<dyn Checker>,
    pool: Arc<RelayPool>,
    cluster: String,
    tc: TrustedCluster,
}

impl Dialer {
    async fn run(&self, shutdown: CancellationToken) {
        let mut backoff = BACKOFF_START;
        loop {
            if shutdown.is_cancelled() {
                return;
            }
            tokio::select! {
                _ = shutdown.cancelled() => return,
                result = self.dial_and_serve() => {
                    match result {
                        Ok(()) => {
                            tracing::info!(root = %self.tc.name, "federation: leaf tunnel closed; reconnecting");
                            backoff = BACKOFF_START;
                        }
                        Err(e) => {
                            tracing::warn!(root = %self.tc.name, "federation: leaf tunnel error: {e}");
                        }
                    }
                }
            }
            // Wait for the backoff or an early cancel, then retry.
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(BACKOFF_MAX);
        }
    }

    /// Issue a leaf tunnel cert, dial the root, and run the leaf SSH server until the tunnel ends.
    async fn dial_and_serve(&self) -> Result<()> {
        // The leaf authenticates to the root with a cert signed by the leaf's own CA, carrying the
        // `leaf` role and CN = this leaf's cluster name (the root keys the tunnel as `leaf/<cn>`).
        let tunnel_cert = self
            .ca
            .issue_tls(TlsCertReq {
                username: self.cluster.clone(),
                roles: vec!["leaf".to_string()],
                traits: Default::default(),
                cluster: self.cluster.clone(),
                ttl: Duration::from_secs(24 * 3600),
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: None,
                route_to_cluster: None,
            })
            .await?;

        let config = build_client_config(
            &self.tc.root_host_ca_pems,
            &tunnel_cert.cert_pem,
            &tunnel_cert.key_pem,
        )?;
        let (host, _) = split_host_port(&self.tc.tunnel_addr);
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|e| Error::bad_parameter(format!("tunnel server name: {e}")))?;

        let tcp = TcpStream::connect(&self.tc.tunnel_addr)
            .await
            .map_err(|e| Error::unavailable(format!("dial {}: {e}", self.tc.tunnel_addr)))?;
        let connector = TlsConnector::from(Arc::new(config));
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| Error::unavailable(format!("tunnel tls: {e}")))?;

        let handler: Arc<dyn ChannelHandler> = Arc::new(LeafChannelHandler {
            ca: self.ca.clone(),
            checker: self.checker.clone(),
            pool: self.pool.clone(),
            cluster: self.cluster.clone(),
            role_map: self.tc.role_map.clone(),
        });
        let host_key = generate_host_key()?;
        serve_relay_with(tls, host_key, handler).await
    }
}

/// Periodically re-fetch a root's CA certs and merge them into the trusted-cluster record so a root
/// CA rotation propagates to the leaf while the old key is retained for the grace period
/// (Requirement 9.1, 9.3). Re-reads the record each cycle so it verifies the root against the
/// latest known host CAs.
async fn run_ca_refresh(trust: Arc<TrustStore>, root_name: String, shutdown: CancellationToken) {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(CA_REFRESH_INTERVAL) => {}
        }
        if let Err(e) = refresh_root_cas(&trust, &root_name).await {
            tracing::debug!(root = %root_name, "federation: CA refresh failed: {e}");
        }
    }
}

async fn refresh_root_cas(trust: &TrustStore, root_name: &str) -> Result<()> {
    let tc = match trust.get_trusted(root_name).await? {
        Some(tc) => tc,
        None => return Ok(()),
    };
    if tc.root_host_ca_pems.is_empty() {
        return Ok(());
    }
    let ca_pem = tc.root_host_ca_pems.join("\n");
    let client = pw_authclient::Client::new(&tc.root_proxy_addr, None, Some(ca_pem.as_bytes()))?;
    let resp = client
        .do_req(http::Method::GET, "/auth/v1/ca/certs", &[])
        .await?;
    let body = resp.into_result()?;
    let parsed: pw_auth::CaCertsResp = serde_json::from_slice(&body)
        .map_err(|e| Error::internal(format!("ca certs decode: {e}")))?;
    let changed = trust.merge_root_cas(root_name, &parsed.certs).await?;
    if changed {
        tracing::info!(root = %root_name, "federation: merged rotated root CA cert(s)");
    }
    Ok(())
}

/// Per-channel handler on the leaf side of a root↔leaf tunnel.
struct LeafChannelHandler {
    ca: Arc<dyn Issuer>,
    checker: Arc<dyn Checker>,
    pool: Arc<RelayPool>,
    cluster: String,
    role_map: RoleMap,
}

#[async_trait]
impl ChannelHandler for LeafChannelHandler {
    async fn handle(&self, mut stream: Box<dyn RwStream>) -> Result<()> {
        // 1. Read the root-signed user certificate from the channel header.
        let der = read_cert_header(&mut stream).await?;
        let cert = parse_cert_der(&der)?;

        // 2. Role-map the root roles to local roles and run the leaf's RBAC (Requirement 5.4, 4.5).
        let local_roles = map_roles(&self.role_map, &cert.identity.roles);
        if local_roles.is_empty() {
            return Err(Error::access_denied(
                "no leaf-local roles mapped from the root user's roles",
            ));
        }
        let local = Identity {
            username: cert.identity.username.clone(),
            roles: local_roles,
            traits: cert.identity.traits.clone(),
        };
        self.checker
            .check_access(&local, ResourceKind::App, Action::Read, &Labels::new())?;

        // 3. Re-issue a short-lived leaf-local cert with the mapped roles, preserving the app route.
        let reissued = self
            .ca
            .issue_tls(TlsCertReq {
                username: local.username.clone(),
                roles: local.roles.clone(),
                traits: local.traits.clone(),
                cluster: self.cluster.clone(),
                ttl: REISSUE_TTL,
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: cert.route_to_app.clone(),
                route_to_cluster: None,
            })
            .await?;
        let local_der = pem_to_der(&reissued.cert_pem)?;

        // 4. Bridge to the leaf's local relay pool using the re-issued cert.
        let relay_id = self
            .pool
            .any()
            .ok_or_else(|| Error::unavailable("leaf has no local relay tunnels available"))?;
        let local_chan = self.pool.open(&relay_id, &local_der).await?;
        let mut local_stream = local_chan.into_stream();
        tokio::io::copy_bidirectional(&mut *stream, &mut local_stream)
            .await
            .map_err(|e| Error::unavailable(format!("leaf bridge: {e}")))?;
        Ok(())
    }
}

/// Read a `[u32 big-endian len][len bytes cert]` header (mirrors the relay's framing).
async fn read_cert_header(stream: &mut Box<dyn RwStream>) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| Error::bad_parameter(format!("tunnel header len: {e}")))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_CERT_LEN {
        return Err(Error::bad_parameter("tunnel: invalid cert header length"));
    }
    let mut cert = vec![0u8; len];
    stream
        .read_exact(&mut cert)
        .await
        .map_err(|e| Error::bad_parameter(format!("tunnel header cert: {e}")))?;
    Ok(cert)
}

/// Build a rustls client config: trust the root host CA(s) for the server cert; present the leaf
/// tunnel cert for client auth; offer the tunnel ALPN.
fn build_client_config(
    root_host_ca_pems: &[String],
    leaf_cert_pem: &str,
    leaf_key_pem: &str,
) -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for pem in root_host_ca_pems {
        let mut reader = std::io::BufReader::new(pem.as_bytes());
        for cert in rustls_pemfile::certs(&mut reader) {
            let cert = cert.map_err(|e| Error::bad_parameter(format!("root host ca pem: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| Error::bad_parameter(format!("root host ca add: {e}")))?;
        }
    }
    if roots.is_empty() {
        return Err(Error::bad_parameter(
            "trusted cluster has no root host CA; cannot verify the root proxy",
        ));
    }

    let mut chain_reader = std::io::BufReader::new(leaf_cert_pem.as_bytes());
    let mut chain = Vec::new();
    for cert in rustls_pemfile::certs(&mut chain_reader) {
        chain.push(cert.map_err(|e| Error::bad_parameter(format!("leaf cert pem: {e}")))?);
    }
    let mut key_reader = std::io::BufReader::new(leaf_key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| Error::bad_parameter(format!("leaf key pem: {e}")))?
        .ok_or_else(|| Error::bad_parameter("leaf key pem: no private key"))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::internal(format!("tls versions: {e}")))?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .map_err(|e| Error::internal(format!("leaf client auth: {e}")))?;
    config.alpn_protocols = vec![pw_mux::ALPN_TUNNEL_TLS.to_vec()];
    Ok(config)
}

/// Split a `host:port` (or bare host) into its host and optional port.
fn split_host_port(addr: &str) -> (&str, Option<&str>) {
    match addr.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => (h, Some(p)),
        _ => (addr, None),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn split_host_port_parses() {
        assert_eq!(split_host_port("root.example.com:443"), ("root.example.com", Some("443")));
        assert_eq!(split_host_port("root.example.com"), ("root.example.com", None));
    }

    #[test]
    fn parse_role_map_handles_multiple_entries() {
        let rm = parse_role_map("admin=readonly,auditor;dev=viewer");
        assert_eq!(rm.0.len(), 2);
        assert_eq!(rm.0[0].remote, "admin");
        assert_eq!(rm.0[0].local, vec!["readonly".to_string(), "auditor".to_string()]);
        assert_eq!(rm.0[1].remote, "dev");
        assert_eq!(rm.0[1].local, vec!["viewer".to_string()]);
        // Empty input yields an empty map; malformed entries are skipped.
        assert!(parse_role_map("").0.is_empty());
        assert!(parse_role_map("noequals").0.is_empty());
    }

    #[test]
    fn build_client_config_requires_root_ca() {
        // No root host CA -> refuse (cannot verify the root proxy).
        let err = build_client_config(&[], "x", "y");
        assert!(matches!(err, Err(Error::BadParameter(_))));
    }
}
