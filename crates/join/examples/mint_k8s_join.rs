//! Test-support tool: mint a self-consistent JWKS + signed ServiceAccount JWT(s) for exercising the
//! Kubernetes delegated-join method end-to-end (specs/kubernetes-serviceaccount-join). Because the
//! join method validates offline against a static JWKS, the e2e harness needs no real Kubernetes API
//! server — only a signing key, its published JWKS, and JWTs signed by it. This tool emits all three
//! from a single freshly-generated ES256 key so the JWKS and tokens always match.
//!
//! Usage:
//!   mint_k8s_join --out-dir DIR [--issuer ISS] [--audience AUD] LABEL=SUBJECT [LABEL=SUBJECT ...]
//!
//! Writes `DIR/jwks.json` and, for each `LABEL=SUBJECT`, `DIR/<LABEL>.jwt` (a token whose `sub` is
//! SUBJECT, e.g. `system:serviceaccount:pathwarden:e2e`).
//!
//! Not a production binary — it is only compiled as an example and run by `test/e2e.sh`. It is written
//! with `?`/`Box<dyn Error>` (no `unwrap`/`expect`) so it passes the workspace no-panic gate.

use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use std::error::Error;
use std::time::{SystemTime, UNIX_EPOCH};

const KID: &str = "e2e-k8s-key-1";

fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut out_dir: Option<String> = None;
    let mut issuer = "https://kubernetes.default.svc".to_string();
    let mut audience = "pathwarden".to_string();
    let mut subjects: Vec<(String, String)> = Vec::new();

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out-dir" => out_dir = args.next(),
            "--issuer" => {
                if let Some(v) = args.next() {
                    issuer = v;
                }
            }
            "--audience" => {
                if let Some(v) = args.next() {
                    audience = v;
                }
            }
            other => {
                let (label, subject) = other
                    .split_once('=')
                    .ok_or_else(|| format!("expected LABEL=SUBJECT, got {other:?}"))?;
                subjects.push((label.to_string(), subject.to_string()));
            }
        }
    }
    let out_dir = out_dir.ok_or("missing --out-dir")?;

    // Generate an ES256 key and publish its public half as a JWK.
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)?;
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)?;
    let sec1 = key.public_key().as_ref(); // 0x04 || x || y
    let jwk = serde_json::json!({
        "kty": "EC", "crv": "P-256",
        "x": b64url(&sec1[1..33]), "y": b64url(&sec1[33..65]),
        "use": "sig", "alg": "ES256", "kid": KID,
    });
    let jwks = serde_json::json!({ "keys": [jwk] });
    std::fs::write(
        format!("{out_dir}/jwks.json"),
        serde_json::to_vec_pretty(&jwks)?,
    )?;

    // The private key as PKCS#8 PEM, which jsonwebtoken's ES256 encoder accepts.
    let private_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref())
    );
    let enc = jsonwebtoken::EncodingKey::from_ec_pem(private_pem.as_bytes())?;
    let exp = (SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 3600) as i64;

    for (label, subject) in subjects {
        let claims = serde_json::json!({
            "iss": issuer, "aud": [audience], "exp": exp, "sub": subject,
        });
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some(KID.to_string());
        let jwt = jsonwebtoken::encode(&header, &claims, &enc)?;
        std::fs::write(format!("{out_dir}/{label}.jwt"), jwt)?;
    }
    Ok(())
}
