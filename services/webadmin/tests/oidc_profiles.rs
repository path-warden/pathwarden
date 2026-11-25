//! Real HTTP peer for discovery, by-value signed requests, redemption and UserInfo.
use axum::{
    extract::{Form, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use pw_sso::registry::{BeginLogin, CallbackInput, ProviderRegistry, SecretMapResolver};
use pw_test_support::TestResult;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

const KEY: &str = include_str!(
    "../../../vendor/saml-rs/tests/fixtures/key/idp/provider_matrix_privkey.pkcs8.pem"
);
const NEXT: &str = include_str!("../../../vendor/saml-rs/tests/fixtures/key/idp/privkey2.pem");
const N: &str = "4NmxaEJ77IbQ9qVA9NSgPvKSjkxNYwJHEnyFKbaTuYbcSD9ja_QQF0KZPDuIMJ69GpSZuYWersxE7JXh6uInOHQppsB1l_v-TqSiCGy3dlS1Y7DOyHLGQG1YPAaYGlAZMawrEnwzWOzdpKo1FcFPg4FYz3DYaW3X7y3LfRGFi_elIX78ccsfsBz68tIgCWiRoVbfhFZNwn_ysAO5FaVeKHgZ-ci7Rb-dybmdNJomJEC-vd0YNE7-SGJegl1ts6Pt0c9QvFUZsf0hs8rvpMLAtsXuKQgyw-i9VtOunIvq-xtVQp4SX_kYqmlPCn0MsA56hJikJiSQORgq71NFCMXTYw";
const NEXT_N: &str = "0BvmmwHnlo8LDmbeUpHDXMP10iXI0sicpBGxFNooLhK0bjiMgX4I9KdVFQb997i9ooHmCU9zkl5ko7zDvCr6rWDdrSQI6BY4IRq_DWyBGY2EuLpDGVG8MXdm0cnA_TjCPYOOAFAdbH0NFMhcMxDrHlt5XFtRZ4XIswPE4CNBjeDaXVa7jZaYKFnT98PksobatK1nm2PIPxxha7hCp_FcG1G5TmXT-4zVV7HdWlDEnKbjGtJIc81zwzfkNK8Je_XzuMnIUnigABEXT1wNVHw324fVu6XGAT9AAV3fdQX_WpKZZm21TiLDW7kSHFUu1ry8Aq-tdybifhLRg3FJK0qW7kbw1vOQ0ERwRrqCpXEhvoph0LR6kcDMDHPD-eISBAb2hVtEX8D383RTXvMAEbZryHl_OIsKuWHsteS8ta3aKYu7doO6shewvwfYGd7Sf4Dyqdja3QhhQXGoZfdy4-ellpiNIzR5-_u2N8eorCdyk0VyJYkqwMIiu_-1HszpVs7NZPJhkFmUw9wBhirtXAVcLgvq4eMJC7A3h388Wr218VRKJPaf9T9vDOBoh30tDzhNx5eEU90OgImFp5hWMmfrJmPe0oD8AeLUzWBYwuvvXfwZZTaEG_MLD46qemQ59TnmOuvIafmQHBNdwBXYkwTFa3HRBAgjy8YNZBZOcGXR6xs";
const SECONDARY: &str = "https://west.example/web/sso/generic/callback";
const RETURN: &str = "https://cli.example/done";
const VERIFIER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
type Fields = BTreeMap<String, String>;
#[derive(Clone)]
struct Peer {
    issuer: String,
    post: bool,
}
async fn discovery(State(p): State<Peer>) -> Json<Value> {
    let i = p.issuer;
    Json(
        json!({"issuer":i,"authorization_endpoint":format!("{i}/authorize"),"token_endpoint":format!("{i}/token"),"jwks_uri":format!("{i}/keys"),"userinfo_endpoint":format!("{i}/info"),"token_endpoint_auth_methods_supported":[if p.post {"client_secret_post"} else {"client_secret_basic"}]}),
    )
}
async fn authorize(State(p): State<Peer>, Query(q): Query<Fields>) -> Result<String, StatusCode> {
    let denied = StatusCode::FORBIDDEN;
    let request = q.get("request").ok_or(denied)?;
    let header = jsonwebtoken::decode_header(request).map_err(|_| denied)?;
    let modulus = match (p.post, header.kid.as_deref()) {
        (true, Some("next")) => NEXT_N,
        (false, Some("current")) => N,
        _ => return Err(denied),
    };
    let key = DecodingKey::from_rsa_components(modulus, "AQAB").map_err(|_| denied)?;
    let client = q.get("client_id").ok_or(denied)?;
    let mut v = Validation::new(Algorithm::RS256);
    v.set_issuer(&[client]);
    v.set_audience(&[p.issuer]);
    let c = jsonwebtoken::decode::<Value>(request, &key, &v)
        .map_err(|_| denied)?
        .claims;
    let mfa = client == "mfa";
    if c["redirect_uri"] != SECONDARY
        || c["response_type"] != "code"
        || c["nonce"] != "nonce"
        || c["state"] != "state"
        || c["code_challenge_method"] != "S256"
        || c["code_challenge"] != "ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNA"
        || c["prompt"] != (if mfa { "login" } else { "consent" })
        || c["max_age"] != (if mfa { 0 } else { 60 })
        || c["acr_values"] != (if mfa { "urn:mfa" } else { "urn:login" })
    {
        return Err(denied);
    }
    Ok(if mfa { "mfa" } else { "good" }.into())
}
async fn token(
    State(p): State<Peer>,
    h: HeaderMap,
    Form(f): Form<Fields>,
) -> Result<Json<Value>, StatusCode> {
    let denied = StatusCode::FORBIDDEN;
    let code = f.get("code").ok_or(denied)?;
    let (client, secret, acr) = if code == "mfa" {
        ("mfa", "factor-secret", "urn:mfa")
    } else {
        ("web-client", "login-secret", "urn:login")
    };
    let auth = h.get("authorization").and_then(|x| x.to_str().ok());
    let authenticated = if p.post {
        auth.is_none()
            && f.get("client_id").map(String::as_str) == Some(client)
            && f.get("client_secret").map(String::as_str) == Some(secret)
    } else {
        auth == Some("Basic d2ViLWNsaWVudDpsb2dpbi1zZWNyZXQ=")
            && !f.contains_key("client_secret")
            && !f.contains_key("client_id")
    };
    if !authenticated
        || f.get("code_verifier").map(String::as_str) != Some(VERIFIER)
        || f.get("redirect_uri").map(String::as_str) != Some(SECONDARY)
    {
        return Err(denied);
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| denied)?
        .as_secs();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("id".into());
    let claims = json!({"iss":p.issuer,"sub":"user","aud":client,"exp":now+300,"iat":now,"nonce":"nonce","acr":acr,"auth_time":if code=="stale" {now-120} else {now}});
    let key = EncodingKey::from_rsa_pem(KEY.as_bytes()).map_err(|_| denied)?;
    Ok(Json(
        json!({"id_token":jsonwebtoken::encode(&header,&claims,&key).map_err(|_|denied)?,"access_token":code}),
    ))
}
async fn info(h: HeaderMap) -> Result<Json<Value>, StatusCode> {
    let sub = match h.get("authorization").and_then(|v| v.to_str().ok()) {
        Some("Bearer wrong-sub") => "other",
        Some("Bearer good" | "Bearer mfa" | "Bearer stale") => "user",
        _ => return Err(StatusCode::FORBIDDEN),
    };
    Ok(Json(json!({"sub":sub,"entitlement":["operators"]})))
}
async fn replica(p: &Peer) -> TestResult<ProviderRegistry> {
    let mut r = json!({"schema_version":1,"name":"generic","revision":1,"kind":"oidc","test_mode":true,
        "issuer":p.issuer,"client_id":"web-client","client_secret":"env:LOGIN","redirect_uri":"https://east.example/web/sso/generic/callback",
        "callback_uris":[SECONDARY],"cli_return_uris":[RETURN],"prompt":"consent","max_age_secs":60,"required_acr":["urn:login"],
        "userinfo":{"endpoint":format!("{}/info",p.issuer),"mapped_claims":["entitlement"]},
        "mappings":[{"claim":"entitlement","value":"operators","roles":["viewer"]}],
        "request_object":{"key_id":"current","signing_secret":"env:JAR","next_key_id":"next","signing_secret_next":"env:NEXT","use_next":p.post,"algorithm":"RS256"}});
    if p.post {
        r["mfa"] = json!({"client_id":"mfa","client_secret":"env:FACTOR","client_authentication":"client_secret_post","required_acr":["urn:mfa"]});
    }
    let secrets = SecretMapResolver::new(
        [
            ("env:LOGIN", "login-secret"),
            ("env:FACTOR", "factor-secret"),
            ("env:JAR", KEY),
            ("env:NEXT", NEXT),
        ]
        .map(|(k, v)| (k.into(), v.into())),
    )?;
    let backend = pw_backend::memory::MemoryBackend::new();
    let registry = ProviderRegistry::new();
    registry
        .start_backend(
            backend.clone(),
            Arc::new(pw_audit::BackendLog::new(backend)),
            vec![serde_json::from_value(r)?],
            BTreeSet::from(["viewer".into()]),
            Arc::new(secrets),
            Arc::new(pw_webadmin::OidcProviderFactory),
        )
        .await?;
    Ok(registry)
}
#[tokio::test]
async fn registered_profiles_interoperate_without_downgrade() -> TestResult {
    for post_only in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let p = Peer {
            issuer: format!("http://{}", listener.local_addr()?),
            post: post_only,
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .route("/info", get(info))
            .route(
                "/keys",
                get(|| async {
                    Json(json!({"keys":[{"kty":"RSA","kid":"id","alg":"RS256","n":N,"e":"AQAB"}]}))
                }),
            )
            .with_state(p.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let a = replica(&p).await?;
        let b = replica(&p).await?;
        let start = a.provider_authority("generic", 1).await?.provider;
        let finish = b.provider_authority("generic", 1).await?.provider;
        let error = |e: pw_sso::registry::ProviderError| std::io::Error::other(e.message);
        assert!(start.select_callback_uri(Some(RETURN)).is_err());
        assert!(start.select_cli_return_uri(Some(SECONDARY)).is_err());
        assert_eq!(
            start
                .select_cli_return_uri(Some(RETURN))
                .map_err(error)?
                .as_deref(),
            Some(RETURN)
        );
        let input = BeginLogin {
            state: "state".into(),
            nonce: "nonce".into(),
            pkce_verifier: VERIFIER.into(),
            return_to: Some(SECONDARY.into()),
        };
        let callback = |code: &str| CallbackInput {
            state: "state".into(),
            code: Some(code.into()),
            error: None,
            expected_nonce: Some("nonce".into()),
            pkce_verifier: Some(VERIFIER.into()),
            redirect_uri: Some(SECONDARY.into()),
            saml_request: None,
        };
        let login = start.begin(input.clone()).await.map_err(error)?;
        let code = reqwest::get(login.redirect)
            .await?
            .error_for_status()?
            .text()
            .await?;
        assert_eq!(
            finish.complete(callback(&code)).await.map_err(error)?.roles,
            ["viewer"]
        );
        assert!(finish.complete(callback("wrong-sub")).await.is_err());
        assert!(finish.complete(callback("stale")).await.is_err());
        if post_only {
            let at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let login = start.begin_step_up(input).await.map_err(error)?;
            let code = reqwest::get(login.redirect)
                .await?
                .error_for_status()?
                .text()
                .await?;
            let fresh = finish
                .complete_step_up(callback(&code), at)
                .await
                .map_err(error)?;
            assert!(!fresh.subject_binding.is_empty());
        }
        server.abort();
    }
    Ok(())
}
