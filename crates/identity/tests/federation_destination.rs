use pw_identity::{AuthContext, RouteToApp, TransportContext};
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct Authority {
    cert: rcgen::Certificate,
    issuer: rcgen::Issuer<'static, KeyPair>,
}

impl Authority {
    fn new() -> TestResult<Self> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "test-ca");
        let cert = params.self_signed(&key)?;
        let issuer = rcgen::Issuer::new(params, key);
        Ok(Self { cert, issuer })
    }

    fn sign(&self, params: CertificateParams) -> TestResult<(Vec<u8>, PrivateKeyDer<'static>)> {
        let key = KeyPair::generate()?;
        let der = params
            .signed_by(&key, &self.issuer)?
            .der()
            .to_vec();
        Ok((der, PrivatePkcs8KeyDer::from(key.serialize_der()).into()))
    }
}

#[derive(Clone)]
struct Credential {
    cluster: &'static str,
    username: &'static str,
    traits: BTreeMap<String, Vec<String>>,
    route: Option<RouteToApp>,
    extensions: Vec<(&'static str, Vec<u8>)>,
}

fn extension(oid: &str, value: Vec<u8>) -> TestResult<CustomExtension> {
    let components = oid
        .split('.')
        .map(str::parse)
        .collect::<Result<Vec<u64>, _>>()?;
    Ok(CustomExtension::from_oid_content(&components, value))
}

impl Credential {
    fn application() -> Self {
        Self {
            cluster: "leaf",
            username: "alice",
            traits: BTreeMap::from([("team".into(), vec!["payments".into()])]),
            route: Some(RouteToApp {
                name: "payments".into(),
                session_id: "session-1".into(),
                target_port: 443,
                cluster: "leaf".into(),
            }),
            extensions: Vec::new(),
        }
    }

    fn parameters(&self) -> TestResult<CertificateParams> {
        let mut params = CertificateParams::default();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params
            .distinguished_name
            .push(DnType::CommonName, self.username);
        params
            .distinguished_name
            .push(DnType::CustomDnType(vec![2, 5, 4, 9]), self.cluster);
        params.custom_extensions = vec![
            extension(pw_identity::OID_ROLES, serde_json::to_vec(&["mapped"])?)?,
            extension(pw_identity::OID_TRAITS, serde_json::to_vec(&self.traits)?)?,
            extension(
                pw_identity::OID_SUBJECT_AUTHORITY,
                serde_json::to_vec(&[pw_backend::Condition::Absent {
                    key: pw_locks::revocation::subject_key(self.username),
                }])?,
            )?,
        ];
        if let Some(route) = &self.route {
            params.custom_extensions.push(extension(
                pw_identity::OID_ROUTE_TO_APP,
                serde_json::to_vec(route)?,
            )?);
        }
        for (oid, value) in &self.extensions {
            params
                .custom_extensions
                .push(extension(oid, value.clone())?);
        }
        Ok(params)
    }
}

fn tls_source_context(authority: &Authority, credential: &Credential) -> TestResult<AuthContext> {
    let (source_der, source_key) = authority.sign(credential.parameters()?)?;
    let mut server_params = CertificateParams::new(vec!["localhost".into()])?;
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let (server_der, server_key) = authority.sign(server_params)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(authority.cert.der().clone())?;
    let roots = Arc::new(roots);
    let provider = pw_tls::crypto_provider();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        roots.clone(),
        provider.clone(),
    )
    .build()?;
    let server_config = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![CertificateDer::from(server_der)], server_key)?;
    let client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![CertificateDer::from(source_der)], source_key)?;
    let mut client =
        rustls::ClientConnection::new(Arc::new(client_config), ServerName::try_from("localhost")?)?;
    let mut server = rustls::ServerConnection::new(Arc::new(server_config))?;
    for _ in 0..8 {
        if !client.is_handshaking() && !server.is_handshaking() {
            return TransportContext::from_tls(&server, None)?
                .auth_context()
                .cloned()
                .ok_or_else(|| "completed mutual TLS produced no authenticated source".into());
        }
        let mut bytes = Vec::new();
        client.write_tls(&mut bytes)?;
        if !bytes.is_empty() {
            server.read_tls(&mut Cursor::new(bytes))?;
            server.process_new_packets()?;
        }
        let mut bytes = Vec::new();
        server.write_tls(&mut bytes)?;
        if !bytes.is_empty() {
            client.read_tls(&mut Cursor::new(bytes))?;
            client.process_new_packets()?;
        }
    }
    Err("mutual TLS handshake did not complete".into())
}

fn source(root: &Authority) -> TestResult<AuthContext> {
    let mut credential = Credential::application();
    credential.cluster = "root";
    credential
        .extensions
        .push((pw_identity::OID_ROUTE_TO_CLUSTER, b"leaf".to_vec()));
    tls_source_context(root, &credential)
}

#[test]
fn exact_destination_converts_without_creating_another_delegation_grant() -> TestResult {
    let root = Authority::new()?;
    let leaf = Authority::new()?;
    let source = source(&root)?;
    let (destination, _) = leaf.sign(Credential::application().parameters()?)?;
    let roots = [leaf.cert.pem()];
    let converted = source.for_destination_certificate(&destination, &roots)?;
    converted.verify_issuer(&roots)?;
    assert!(converted.verify_issuer(&[root.cert.pem()]).is_err());
    assert!(converted
        .for_destination_certificate(&destination, &roots)
        .is_err());
    Ok(())
}

#[test]
fn destination_conversion_rejects_independent_scope_and_authority_changes() -> TestResult {
    let root = Authority::new()?;
    let leaf = Authority::new()?;
    let source = source(&root)?;
    let baseline = Credential::application();
    let (valid, _) = leaf.sign(baseline.parameters()?)?;
    let roots = [leaf.cert.pem()];
    source
        .for_destination_certificate(&valid, &roots)?
        .verify_issuer(&roots)?;

    let mut variants = Vec::new();
    let mut changed = baseline.clone();
    changed.cluster = "other";
    variants.push(("destination cluster", changed));
    let mut changed = baseline.clone();
    changed.username = "mallory";
    variants.push(("subject", changed));
    let mut changed = baseline.clone();
    changed.traits.insert("team".into(), vec!["fraud".into()]);
    variants.push(("traits", changed));
    let mut changed = baseline.clone();
    changed.route.as_mut().ok_or("missing fixture route")?.name = "other".into();
    variants.push(("resource", changed));
    let mut changed = baseline.clone();
    changed
        .route
        .as_mut()
        .ok_or("missing fixture route")?
        .cluster = "root".into();
    variants.push(("resource cluster", changed));
    let mut changed = baseline.clone();
    changed.route = None;
    variants.push(("removed resource restriction", changed));
    for (name, oid, value) in [
        ("MFA escalation", pw_identity::OID_MFA_VERIFIED, vec![]),
        ("renewal", pw_identity::OID_RENEWABLE, vec![]),
        (
            "machine identity",
            pw_identity::OID_BOT_NAME,
            b"bot".to_vec(),
        ),
        ("IP pin", pw_identity::OID_PINNED_IP, b"127.0.0.1".to_vec()),
        (
            "further delegation",
            pw_identity::OID_ROUTE_TO_CLUSTER,
            b"third".to_vec(),
        ),
        (
            "database scope",
            pw_identity::OID_ROUTE_TO_DATABASE,
            serde_json::to_vec(&pw_identity::RouteToDatabase {
                resource: "payments".into(),
                protocol: "postgresql".into(),
                session_id: "db".into(),
            })?,
        ),
    ] {
        let mut changed = baseline.clone();
        changed.extensions.push((oid, value));
        variants.push((name, changed));
    }
    for (boundary, credential) in variants {
        let (der, _) = leaf.sign(credential.parameters()?)?;
        pw_identity::parse_cert_der(&der)?.account_authority()?;
        assert!(
            source.for_destination_certificate(&der, &roots).is_err(),
            "accepted {boundary}"
        );
    }
    Ok(())
}

#[test]
fn destination_conversion_rejects_untrusted_signer_and_exhausted_source_lifetime() -> TestResult {
    let root = Authority::new()?;
    let leaf = Authority::new()?;
    let source = source(&root)?;
    let (destination, _) = leaf.sign(Credential::application().parameters()?)?;
    assert!(source
        .for_destination_certificate(&destination, &[root.cert.pem()])
        .is_err());
    let roots = [leaf.cert.pem()];
    let shortened = source.shorten_deadline(SystemTime::now() + Duration::from_secs(1));
    assert!(shortened
        .for_destination_certificate(&destination, &roots)
        .is_err());
    let expired = source.shorten_deadline(SystemTime::now() - Duration::from_secs(1));
    assert!(expired
        .for_destination_certificate(&destination, &roots)
        .is_err());
    Ok(())
}

#[test]
fn source_route_must_name_a_different_matching_destination() -> TestResult {
    let root = Authority::new()?;
    let leaf = Authority::new()?;
    for destination in ["root", "leaf"] {
        let mut credential = Credential::application();
        credential.cluster = "root";
        credential
            .route
            .as_mut()
            .ok_or("missing fixture route")?
            .cluster = "root".into();
        credential.extensions.push((
            pw_identity::OID_ROUTE_TO_CLUSTER,
            destination.as_bytes().to_vec(),
        ));
        let source = tls_source_context(&root, &credential)?;
        credential.cluster = destination;
        credential.extensions.clear();
        let (der, _) = leaf.sign(credential.parameters()?)?;
        assert!(source
            .for_destination_certificate(&der, &[leaf.cert.pem()])
            .is_err());
    }
    Ok(())
}
