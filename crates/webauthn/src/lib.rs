//! WebAuthn assertion verification (design.md §3.9; Requirement 15).
//!
//! Assertion-only (credentials are admin-registered, not self-enrolled). [`verify_assertion`]
//! enforces every gate the spec requires and that pathward's design calls out:
//! - **rpIdHash**: the first 32 bytes of `authenticatorData` equal `SHA-256(rp_id)`, where `rp_id`
//!   is the bare cluster hostname (port stripped — [`compute_rp_id`]). A port in the RP ID is the
//!   classic cause of "rpIdHash mismatch".
//! - **origin**: `clientDataJSON.origin` equals `https://<hostname>`.
//! - **challenge**: `clientDataJSON.challenge` (base64url) equals the stored challenge.
//! - **type**: `clientDataJSON.type == "webauthn.get"`.
//! - **sign count**: strictly increasing (replay/clone defense), unless the authenticator does not
//!   support counters (both zero).
//! - **signature**: ECDSA P-256 over `authenticatorData || SHA-256(clientDataJSON)`.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod manager;

pub use manager::{BackendManager, Ceremony, CeremonyReceipt, CredId, Manager};

use base64::Engine;
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};

/// A registered WebAuthn credential.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Credential {
    pub id: String,
    pub public_key_cose: Vec<u8>,
    pub sign_count: u32,
    pub name: String,
}
/// User-presence is always required; UV is enforced according to this policy.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum UserVerification {
    #[default]
    Required,
    Preferred,
    Discouraged,
}

/// An assertion produced by `navigator.credentials.get()`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssertionResponse {
    /// Base64url credential ID (`rawId`) selecting which stored credential to verify against.
    pub credential_id: String,
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature: Vec<u8>,
}

/// A server-side WebAuthn challenge (2-minute TTL).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Challenge {
    pub id: String,
    pub challenge: Vec<u8>,
    pub username: String,
    pub expires_at: std::time::SystemTime,
    /// Policy captured when this ceremony was created.
    #[serde(default)]
    pub user_verification: UserVerification,
}

#[derive(Debug, Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    typ: String,
    challenge: String,
    origin: String,
}

/// Compute the WebAuthn RP ID from a public address by stripping any `:port`.
pub fn compute_rp_id(public_addr: &str) -> String {
    match public_addr.rsplit_once(':') {
        // Only strip when the suffix is a port number (avoids mangling IPv6, though we don't host on it).
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => {
            host.to_string()
        }
        _ => public_addr.to_string(),
    }
}

/// The expected browser origin for an RP ID.
pub fn expected_origin(rp_id: &str) -> String {
    format!("https://{rp_id}")
}

fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|e| Error::bad_parameter(format!("base64url: {e}")))
}

/// Extract the SEC1 uncompressed point (0x04 || x || y) from a COSE EC2 P-256 public key.
pub fn cose_to_sec1(cose: &[u8]) -> Result<Vec<u8>> {
    let value: ciborium::value::Value = ciborium::de::from_reader(cose)
        .map_err(|e| Error::bad_parameter(format!("cose decode: {e}")))?;
    let map = value
        .as_map()
        .ok_or_else(|| Error::bad_parameter("cose key is not a map"))?;
    let mut x = None;
    let mut y = None;
    for (k, v) in map {
        let Some(integer) = k.as_integer() else {
            continue;
        };
        let Ok(label) = i64::try_from(integer) else {
            continue;
        };
        // COSE EC2: -2 => x coordinate, -3 => y coordinate.
        if label == -2 {
            x = v.as_bytes().cloned();
        } else if label == -3 {
            y = v.as_bytes().cloned();
        }
    }
    let (x, y) = match (x, y) {
        (Some(x), Some(y)) if x.len() == 32 && y.len() == 32 => (x, y),
        _ => return Err(Error::bad_parameter("cose key missing P-256 coordinates")),
    };
    let mut point = Vec::with_capacity(65);
    point.push(0x04);
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    Ok(point)
}

/// Validate a sign-count transition: strictly increasing, unless counters are unsupported (both 0).
pub fn check_sign_count(new_count: u32, stored: u32) -> Result<()> {
    if new_count == 0 && stored == 0 {
        return Ok(());
    }
    if new_count > stored {
        Ok(())
    } else {
        Err(Error::access_denied("sign_count_not_increasing"))
    }
}

/// Verify an assertion against a stored credential. Returns the new sign count to persist.
pub fn verify_assertion(
    credential: &Credential,
    expected_challenge: &[u8],
    rp_id: &str,
    response: &AssertionResponse,
    user_verification: UserVerification,
) -> Result<u32> {
    // 1. Parse clientDataJSON and check type/origin/challenge.
    let client: ClientData = serde_json::from_slice(&response.client_data_json)
        .map_err(|e| Error::bad_parameter(format!("clientDataJSON: {e}")))?;
    if client.typ != "webauthn.get" {
        return Err(Error::access_denied("wrong clientData type"));
    }
    if client.origin != expected_origin(rp_id) {
        return Err(Error::access_denied("origin_mismatch"));
    }
    let got_challenge = b64url_decode(&client.challenge)?;
    if got_challenge != expected_challenge {
        return Err(Error::access_denied("challenge_mismatch"));
    }

    // 2. rpIdHash and authenticator flags.
    if response.authenticator_data.len() < 37 {
        return Err(Error::bad_parameter("authenticatorData too short"));
    }
    let rp_hash = ring::digest::digest(&ring::digest::SHA256, rp_id.as_bytes());
    if response.authenticator_data[..32] != rp_hash.as_ref()[..32] {
        return Err(Error::access_denied("rpIdHash_mismatch"));
    }
    let flags = response.authenticator_data[32];
    if flags & 0x01 == 0 {
        return Err(Error::access_denied("user_presence_required"));
    }
    if user_verification == UserVerification::Required && flags & 0x04 == 0 {
        return Err(Error::access_denied("user_verification_required"));
    }
    // 3. Sign count (bytes 33..37, big-endian).
    let new_count = u32::from_be_bytes([
        response.authenticator_data[33],
        response.authenticator_data[34],
        response.authenticator_data[35],
        response.authenticator_data[36],
    ]);
    check_sign_count(new_count, credential.sign_count)?;

    // 4. Signature over authenticatorData || SHA-256(clientDataJSON).
    let client_hash = ring::digest::digest(&ring::digest::SHA256, &response.client_data_json);
    let mut signed = Vec::with_capacity(response.authenticator_data.len() + 32);
    signed.extend_from_slice(&response.authenticator_data);
    signed.extend_from_slice(client_hash.as_ref());

    let sec1 = cose_to_sec1(&credential.public_key_cose)?;
    let public_key =
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, &sec1);
    public_key
        .verify(&signed, &response.signature)
        .map_err(|_| Error::access_denied("signature_invalid"))?;

    Ok(new_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    use std::io;

    fn cose_from_sec1(point: &[u8]) -> TestResult<Vec<u8>> {
        // Build a COSE_Key (EC2/P-256) from a SEC1 uncompressed point.
        let x = point[1..33].to_vec();
        let y = point[33..65].to_vec();
        let value = ciborium::value::Value::Map(vec![
            (
                ciborium::value::Value::Integer(1.into()),
                ciborium::value::Value::Integer(2.into()),
            ), // kty = EC2
            (
                ciborium::value::Value::Integer(3.into()),
                ciborium::value::Value::Integer((-7).into()),
            ), // alg = ES256
            (
                ciborium::value::Value::Integer((-1).into()),
                ciborium::value::Value::Integer(1.into()),
            ), // crv = P-256
            (
                ciborium::value::Value::Integer((-2).into()),
                ciborium::value::Value::Bytes(x),
            ),
            (
                ciborium::value::Value::Integer((-3).into()),
                ciborium::value::Value::Bytes(y),
            ),
        ]);
        let mut out = Vec::new();
        ciborium::ser::into_writer(&value, &mut out)?;
        Ok(out)
    }

    fn der_int(bytes: &[u8]) -> Vec<u8> {
        let mut b = bytes;
        while b.len() > 1 && b[0] == 0 {
            b = &b[1..];
        }
        let mut v = Vec::new();
        v.push(0x02);
        if b[0] & 0x80 != 0 {
            v.push((b.len() + 1) as u8);
            v.push(0x00);
        } else {
            v.push(b.len() as u8);
        }
        v.extend_from_slice(b);
        v
    }

    fn fixed_to_der(sig: &[u8]) -> Vec<u8> {
        let r = der_int(&sig[..32]);
        let s = der_int(&sig[32..]);
        let mut body = Vec::new();
        body.extend_from_slice(&r);
        body.extend_from_slice(&s);
        let mut out = vec![0x30, body.len() as u8];
        out.extend_from_slice(&body);
        out
    }

    fn auth_data_with_flags(rp_id: &str, sign_count: u32, flags: u8) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(ring::digest::digest(&ring::digest::SHA256, rp_id.as_bytes()).as_ref());
        d.push(flags);
        d.extend_from_slice(&sign_count.to_be_bytes());
        d
    }
    fn client_data(challenge: &[u8], origin: &str) -> Vec<u8> {
        let challenge_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge);
        format!(r#"{{"type":"webauthn.get","challenge":"{challenge_b64}","origin":"{origin}"}}"#)
            .into_bytes()
    }

    struct Signer {
        key: EcdsaKeyPair,
        rng: SystemRandom,
        public_sec1: Vec<u8>,
    }
    fn signer() -> TestResult<Signer> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| io::Error::other("failed to generate WebAuthn test key"))?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .map_err(|_| io::Error::other("failed to parse WebAuthn test key"))?;
        let public_sec1 = key.public_key().as_ref().to_vec();
        Ok(Signer {
            key,
            rng,
            public_sec1,
        })
    }

    fn make_assertion(
        s: &Signer,
        rp_id: &str,
        challenge: &[u8],
        origin: &str,
        count: u32,
    ) -> TestResult<AssertionResponse> {
        make_assertion_with_flags(s, rp_id, challenge, origin, count, 0x05)
    }

    fn make_assertion_with_flags(
        s: &Signer,
        rp_id: &str,
        challenge: &[u8],
        origin: &str,
        count: u32,
        flags: u8,
    ) -> TestResult<AssertionResponse> {
        let ad = auth_data_with_flags(rp_id, count, flags);
        let cd = client_data(challenge, origin);
        let client_hash = ring::digest::digest(&ring::digest::SHA256, &cd);
        let mut signed = ad.clone();
        signed.extend_from_slice(client_hash.as_ref());
        let sig = s
            .key
            .sign(&s.rng, &signed)
            .map_err(|_| io::Error::other("failed to sign WebAuthn test assertion"))?;
        Ok(AssertionResponse {
            credential_id: "cred1".into(),
            authenticator_data: ad,
            client_data_json: cd,
            signature: fixed_to_der(sig.as_ref()),
        })
    }

    fn cred(s: &Signer, sign_count: u32) -> TestResult<Credential> {
        Ok(Credential {
            id: "cred1".into(),
            public_key_cose: cose_from_sec1(&s.public_sec1)?,
            sign_count,
            name: "yubikey".into(),
        })
    }

    #[test]
    fn compute_rp_id_strips_port() {
        assert_eq!(
            compute_rp_id("cluster.example.com:443"),
            "cluster.example.com"
        );
        assert_eq!(compute_rp_id("cluster.example.com"), "cluster.example.com");
    }

    #[test]
    fn valid_assertion_verifies_and_returns_new_count() -> TestResult {
        let s = signer()?;
        let challenge = b"random-challenge-bytes";
        let rp = "cluster.example.com";
        let resp = make_assertion(&s, rp, challenge, &expected_origin(rp), 5)?;
        let credential = cred(&s, 4)?;
        let new_count = verify_assertion(
            &credential,
            challenge,
            rp,
            &resp,
            UserVerification::Preferred,
        )?;
        assert_eq!(new_count, 5);
        Ok(())
    }

    #[test]
    fn wrong_origin_is_rejected() -> TestResult {
        let s = signer()?;
        let challenge = b"c";
        let rp = "cluster.example.com";
        let resp = make_assertion(&s, rp, challenge, "https://evil.example.com", 5)?;
        let credential = cred(&s, 4)?;
        let result = verify_assertion(
            &credential,
            challenge,
            rp,
            &resp,
            UserVerification::Preferred,
        );
        assert!(matches!(&result, Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[test]
    fn wrong_challenge_is_rejected() -> TestResult {
        let s = signer()?;
        let rp = "cluster.example.com";
        let resp = make_assertion(&s, rp, b"challenge-A", &expected_origin(rp), 5)?;
        let credential = cred(&s, 4)?;
        let result = verify_assertion(
            &credential,
            b"challenge-B",
            rp,
            &resp,
            UserVerification::Preferred,
        );
        assert!(matches!(&result, Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[test]
    fn rp_id_hash_mismatch_is_rejected() -> TestResult {
        let s = signer()?;
        let challenge = b"c";
        // Assertion built for a different RP id than we verify against.
        let resp = make_assertion(
            &s,
            "other.example.com",
            challenge,
            &expected_origin("cluster.example.com"),
            5,
        )?;
        let credential = cred(&s, 4)?;
        let result = verify_assertion(
            &credential,
            challenge,
            "cluster.example.com",
            &resp,
            UserVerification::Preferred,
        );
        assert!(matches!(&result, Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[test]
    fn non_increasing_sign_count_is_rejected() -> TestResult {
        let s = signer()?;
        let challenge = b"c";
        let rp = "cluster.example.com";
        let resp = make_assertion(&s, rp, challenge, &expected_origin(rp), 5)?;
        // Stored count already 5 -> new 5 is not strictly greater.
        let credential = cred(&s, 5)?;
        let result = verify_assertion(
            &credential,
            challenge,
            rp,
            &resp,
            UserVerification::Preferred,
        );
        assert!(matches!(&result, Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[test]
    fn tampered_signature_is_rejected() -> TestResult {
        let s = signer()?;
        let challenge = b"c";
        let rp = "cluster.example.com";
        let mut resp = make_assertion(&s, rp, challenge, &expected_origin(rp), 5)?;
        // Flip a byte of the authenticator data so the signature no longer matches.
        resp.authenticator_data[34] ^= 0xff;
        // (rpIdHash still ok since byte 34 is in the counter region; signature must fail.)
        let credential = cred(&s, 0)?;
        let result = verify_assertion(
            &credential,
            challenge,
            rp,
            &resp,
            UserVerification::Preferred,
        );
        assert!(matches!(&result, Err(Error::AccessDenied(_))));
        Ok(())
    }

    #[test]
    fn sign_count_zero_both_allowed() {
        assert!(check_sign_count(0, 0).is_ok());
        assert!(check_sign_count(1, 0).is_ok());
        assert!(check_sign_count(0, 1).is_err());
    }

    #[test]
    fn user_presence_is_mandatory_and_uv_policy_is_enforced() -> TestResult {
        let s = signer()?;
        let challenge = b"flags";
        let rp = "cluster.example.com";
        let credential = cred(&s, 4)?;
        let no_presence =
            make_assertion_with_flags(&s, rp, challenge, &expected_origin(rp), 5, 0x04)?;
        assert!(matches!(
            verify_assertion(
                &credential,
                challenge,
                rp,
                &no_presence,
                UserVerification::Preferred
            ),
            Err(Error::AccessDenied(_))
        ));
        let no_uv = make_assertion_with_flags(&s, rp, challenge, &expected_origin(rp), 5, 0x01)?;
        assert!(matches!(
            verify_assertion(
                &credential,
                challenge,
                rp,
                &no_uv,
                UserVerification::Required
            ),
            Err(Error::AccessDenied(_))
        ));
        assert!(verify_assertion(
            &credential,
            challenge,
            rp,
            &no_uv,
            UserVerification::Discouraged
        )
        .is_ok());
        Ok(())
    }

    mod ceremonies;
}
