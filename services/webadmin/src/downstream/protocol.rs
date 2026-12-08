//! Strict, SP-scoped SAML Web Browser SSO protocol boundary.

use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime},
};

use opensaml::{
    AuthnRequest, BrowserInput, CertificatePem, Credentials, EntityId, Idp, IdpConfig,
    MetadataTrustPolicy, NameId, PrivateKeyPem, Received, ReplayPolicy, RespondSso, Saml,
    SamlValidationContext, SpDescriptor, SsoEndpoint, Subject,
};
use ring::hmac;

pub const MAX_REDIRECT_BYTES: usize = 32 * 1024;
pub const MAX_DEFLATED_BYTES: usize = 256 * 1024;
pub const MAX_RELAY_STATE_BYTES: usize = 80;
pub const MAX_ASSERTION_TTL: Duration = Duration::from_secs(60);
const MAX_ATTRIBUTES: usize = 128;
const MAX_ATTRIBUTE_VALUE: usize = 4096;

pub(super) struct Verified<'a> {
    pub id: String,
    received: Received<AuthnRequest>,
    issuer: &'a Protocol,
    relay_state: Option<String>,
    expires_at: SystemTime,
}

#[derive(Debug)]
pub(super) struct Post {
    pub destination: String,
    pub saml_response: String,
    pub relay_state: Option<String>,
}

pub(super) struct Protocol {
    pub(super) active_key: String,
    pub(super) overlap_key: Option<String>,
    trust_until: SystemTime,
    idp: Saml<Idp>,
    descriptor: SpDescriptor,
    metadata: String,
    pairwise_key: Vec<u8>,
    namespace: String,
    acs: String,
    idp_destination: String,
    allowed_traits: Vec<String>,
}

fn invalid(message: &'static str) -> pw_errs::Error {
    pw_errs::Error::bad_parameter(message)
}

fn signing_cert(pem: &str) -> pw_errs::Result<(String, SystemTime)> {
    let (_, p) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
        .map_err(|_| invalid("invalid downstream certificate PEM"))?;
    let c = p
        .parse_x509()
        .map_err(|_| invalid("invalid downstream X509 certificate"))?;
    if !c.validity().is_valid() {
        return Err(invalid(
            "downstream certificate is outside its validity interval",
        ));
    }
    match c.public_key().parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(key)) if key.key_size() >= 2048 => (),
        _ => return Err(invalid("downstream signer must use RSA-2048 or stronger")),
    }
    let expiry = u64::try_from(c.validity().not_after.timestamp())
        .map_err(|_| invalid("invalid certificate expiry"))?;
    Ok((
        super::digest(c.public_key().raw),
        std::time::UNIX_EPOCH + Duration::from_secs(expiry),
    ))
}

fn pairwise_subject(key: &[u8], namespace: &str, stable_subject: &str) -> pw_errs::Result<String> {
    if key.len() < 32
        || namespace.len() > u32::MAX as usize
        || stable_subject.len() > u32::MAX as usize
    {
        return Err(invalid("subject framing limit exceeded"));
    }
    let mut frame = Vec::with_capacity(8 + namespace.len() + stable_subject.len());
    for value in [namespace, stable_subject] {
        let bytes = value.as_bytes();
        frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        frame.extend_from_slice(bytes);
    }
    let digest = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), &frame);
    Ok(hex::encode(digest.as_ref()))
}
impl Protocol {
    pub(super) fn build(
        spec: &super::ServiceProvider,
        namespace: &str,
        signing_key: &str,
        pairwise_key: &[u8],
    ) -> pw_errs::Result<Self> {
        if namespace.is_empty() || pairwise_key.len() < 32 || signing_key.is_empty() {
            return Err(invalid("invalid SAML protocol key material"));
        }
        if spec.idp_entity_id.is_empty()
            || spec.idp_redirect_url.is_empty()
            || spec.metadata_xml.is_empty()
            || spec.outbound_certificate.is_empty()
        {
            return Err(invalid("incomplete SAML service-provider registration"));
        }
        if !spec.idp_redirect_url.starts_with("https://") {
            return Err(invalid("IdP endpoint must use HTTPS"));
        }
        let acs = spec.acs.clone();
        if !acs.starts_with("https://") {
            return Err(invalid("ACS endpoint must use HTTPS"));
        }
        let entity = EntityId::try_new(spec.idp_entity_id.clone())
            .map_err(|_| invalid("invalid IdP entity ID"))?;
        let mut credentials = Credentials {
            signing_key: Some(PrivateKeyPem::new(signing_key)),
            signing_certificate: Some(CertificatePem::new(spec.outbound_certificate.clone())),
            ..Default::default()
        };
        if let Some(cert) = &spec.overlap_certificate {
            credentials
                .additional_signing_certificates
                .push(CertificatePem::new(cert.clone()));
        }
        crate::sso::validate_saml_signing_identity(&spec.outbound_certificate, signing_key)?;
        let (active_key, mut trust_until) = signing_cert(&spec.outbound_certificate)?;
        let overlap_key = spec
            .overlap_certificate
            .as_deref()
            .map(signing_cert)
            .transpose()?
            .map(|(id, until)| {
                trust_until = trust_until.min(until);
                id
            });
        if overlap_key.as_ref() == Some(&active_key) {
            return Err(invalid("overlap signer must be independent"));
        }
        let config = IdpConfig::builder(entity)
            .sso_endpoint(
                SsoEndpoint::redirect(spec.idp_redirect_url.clone())
                    .map_err(|_| invalid("invalid IdP redirect endpoint"))?,
            )
            .credentials(credentials)
            .validation(opensaml::IdpValidationPolicy {
                authn_requests: opensaml::AuthnRequestValidationPolicy::RequireSigned,
                xml_signatures: opensaml::XmlSignatureProfile::StrictRsaSha2,
                ..opensaml::IdpValidationPolicy::recommended()
            })
            .xml(opensaml::XmlPolicy {
                redirect_inflate_max_bytes: MAX_DEFLATED_BYTES,
                ..Default::default()
            })
            .issuance_lifetime(MAX_ASSERTION_TTL)
            .build()
            .map_err(|_| invalid("invalid IdP configuration"))?;
        let idp = Saml::idp(config).map_err(|_| invalid("invalid IdP configuration"))?;
        let expected = EntityId::try_new(spec.entity_id.clone())
            .map_err(|_| invalid("invalid SP entity ID"))?;
        let pin = spec.metadata_pin.as_str();
        let descriptor = if pin.is_empty() {
            SpDescriptor::from_metadata_xml_for(
                expected,
                &spec.metadata_xml,
                MetadataTrustPolicy::UnsignedForCompatibility,
            )
        } else {
            let (_, until) = signing_cert(pin)?;
            trust_until = trust_until.min(until);
            let certs = [CertificatePem::new(pin.to_owned())];
            SpDescriptor::from_metadata_xml_for(
                expected,
                &spec.metadata_xml,
                MetadataTrustPolicy::RequireSignature {
                    trusted_certificates: &certs,
                },
            )
        }
        .map_err(|_| invalid("invalid or untrusted SP metadata"))?;
        if descriptor
            .metadata()
            .get_assertion_consumer_service(opensaml::constants::Binding::Post)
            .as_deref()
            != Some(acs.as_str())
            || !descriptor.metadata().is_want_assertions_signed()
        {
            return Err(invalid("SP metadata must require signed assertions"));
        }
        let peer_keys = descriptor
            .metadata()
            .x509_certificates(opensaml::constants::CertUse::Signing);
        if peer_keys.is_empty() {
            return Err(invalid("missing SP request signing certificate"));
        }
        for raw in peer_keys {
            let pem = format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
                raw.trim()
            );
            let (peer, until) = signing_cert(&pem)?;
            if peer == active_key || Some(&peer) == overlap_key.as_ref() {
                return Err(invalid(
                    "SP request and outbound assertion keys must differ",
                ));
            }
            trust_until = trust_until.min(until);
        }
        let metadata = idp.metadata_xml().to_owned();
        Ok(Self {
            active_key,
            overlap_key,
            trust_until,
            idp,
            descriptor,
            metadata,
            pairwise_key: pairwise_key.to_vec(),
            namespace: namespace.to_owned(),
            acs,
            idp_destination: spec.idp_redirect_url.clone(),
            allowed_traits: spec.allowed_traits.clone(),
        })
    }

    pub(super) fn metadata(&self) -> &str {
        &self.metadata
    }
    pub(super) fn live(&self, now: SystemTime) -> pw_errs::Result<()> {
        if now >= self.trust_until {
            Err(invalid("downstream certificate expired"))
        } else {
            Ok(())
        }
    }

    pub(super) fn verify(&self, query: &str, now: SystemTime) -> pw_errs::Result<Verified<'_>> {
        self.live(now)?;
        if query.len() > MAX_REDIRECT_BYTES || query.contains("SAMLResponse=") {
            return Err(invalid("bounded SAML Redirect request required"));
        }
        // Reject duplicate/unrecognized binding fields before parsing. Use
        // the decoded, signature-verified RelayState, not its URL encoding.
        let mut fields = std::collections::BTreeSet::new();
        for field in query.split('&') {
            let (key, _) = field
                .split_once('=')
                .ok_or_else(|| invalid("invalid SAML query"))?;
            if !matches!(key, "SAMLRequest" | "RelayState" | "SigAlg" | "Signature")
                || !fields.insert(key)
            {
                return Err(invalid("ambiguous SAML Redirect query"));
            }
        }
        if !["SAMLRequest", "SigAlg", "Signature"]
            .iter()
            .all(|k| fields.contains(k))
        {
            return Err(invalid("signed Redirect request required"));
        }
        let received = self
            .idp
            .receive_sso(
                &self.descriptor,
                BrowserInput::<AuthnRequest>::redirect(query),
                SamlValidationContext::new(now, ReplayPolicy::DisabledForCompatibility),
            )
            .map_err(|_| invalid("invalid SAML AuthnRequest"))?;
        let request = received.message();
        let instant = time::OffsetDateTime::parse(
            request.issue_instant().as_str(),
            &time::format_description::well_known::Rfc3339,
        )
        .map_err(|_| invalid("invalid AuthnRequest timestamp"))?;
        let age = time::OffsetDateTime::from(now) - instant;
        if age < time::Duration::seconds(-30) || age > time::Duration::minutes(5) {
            return Err(invalid("stale AuthnRequest"));
        }
        let relay_state = received.relay_state().as_deref().map(str::to_owned);
        if relay_state
            .as_ref()
            .is_some_and(|s| s.len() > MAX_RELAY_STATE_BYTES)
        {
            return Err(invalid("RelayState too long"));
        }
        if request.destination().map(|x| x.as_str()) != Some(self.idp_destination.as_str()) {
            return Err(invalid("SAML destination mismatch"));
        }
        if request.acs_url().map(|x| x.as_str()) != Some(self.acs.as_str()) {
            return Err(invalid("SAML ACS mismatch"));
        }
        if request.force_authn().is_some()
            || request.requested_authn_context().is_some()
            || request.requested_subject().is_some()
        {
            return Err(invalid("unsupported SAML authentication request policy"));
        }
        let expires_at = now
            .checked_add(MAX_ASSERTION_TTL)
            .ok_or_else(|| invalid("SAML request expiry overflow"))?;
        Ok(Verified {
            id: request.id().as_str().to_owned(),
            received,
            issuer: self,
            relay_state,
            expires_at,
        })
    }

    pub(super) fn issue(
        &self,
        verified: &Verified<'_>,
        stable_subject: &str,
        traits: &BTreeMap<String, Vec<String>>,
        authenticated_at: SystemTime,
        source_expiry: SystemTime,
    ) -> pw_errs::Result<Post> {
        let now = SystemTime::now();
        let until = now
            .checked_add(MAX_ASSERTION_TTL)
            .ok_or_else(|| invalid("invalid assertion deadline"))?;
        if !std::ptr::eq(self, verified.issuer)
            || stable_subject.is_empty()
            || authenticated_at > now
            || now > verified.expires_at
            || source_expiry < until
            || self.trust_until < until
        {
            return Err(invalid("expired or invalid SAML authentication"));
        }
        if traits.len() > MAX_ATTRIBUTES {
            return Err(invalid("too many SAML attributes"));
        }
        let pairwise = pairwise_subject(&self.pairwise_key, &self.namespace, stable_subject)?;
        let mut released = Vec::new();
        let mut released_bytes = 0usize;
        for (name, values) in traits {
            if !self.allowed_traits.iter().any(|allowed| allowed == name) {
                continue;
            }
            if values.len() > MAX_ATTRIBUTES
                || values.iter().any(|v| {
                    released_bytes = released_bytes.saturating_add(v.len());
                    v.len() > MAX_ATTRIBUTE_VALUE || released_bytes > 32768
                })
            {
                return Err(invalid("SAML attribute limit exceeded"));
            }
            released.push(opensaml::Attribute::new(
                name.clone(),
                None,
                values
                    .iter()
                    .cloned()
                    .map(opensaml::AttributeValue::new)
                    .collect(),
            ));
        }
        let response = self
            .idp
            .respond_sso(
                &self.descriptor,
                &verified.received,
                Subject::new(
                    NameId::persistent(pairwise)
                        .map_err(|_| invalid("invalid persistent subject"))?,
                    Vec::new(),
                ),
                RespondSso::post()
                    .sign_response()
                    .apply_web_browser_sso_generation_rules()
                    .authn_instant(authenticated_at)
                    .attributes(opensaml::Attributes::new(released)),
            )
            .map_err(|_| invalid("unable to issue signed SAML response"))?;
        let form = response
            .post_form()
            .map_err(|_| invalid("unable to encode SAML response"))?;
        let destination = form.action().as_str().to_owned();
        if destination != self.acs {
            return Err(invalid("SAML response destination mismatch"));
        }
        let saml_response = form
            .value("SAMLResponse")
            .ok_or_else(|| invalid("missing SAMLResponse"))?
            .to_owned();
        Ok(Post {
            destination,
            saml_response,
            relay_state: verified.relay_state.clone(),
        })
    }
}

#[cfg(test)]
mod tests;
