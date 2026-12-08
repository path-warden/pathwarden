use super::*;
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
    Router,
};
use serde_json::{json, Value};
use std::{collections::VecDeque, sync::Arc};
use tokio::sync::Mutex;
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

// Verify from the actual HTTP request, not from the client's in-memory input
// or signer. A token omitted from SignedHeaders, a mutated body, wrong action,
// scope, host or credential cannot pass this receiver.
pub(in crate::aws_assignment) fn authentic(h: &HeaderMap, body: &[u8], writer: bool) -> bool {
    fn verify(h: &HeaderMap, body: &[u8], writer: bool) -> Option<bool> {
        let get = |k: &str| h.get(k)?.to_str().ok();
        let auth = get("authorization")?.strip_prefix("AWS4-HMAC-SHA256 Credential=")?;
        let (cred, rest) = auth.split_once(", SignedHeaders=")?;
        let (signed, sig) = rest.split_once(", Signature=")?;
        let (id, scope) = cred.split_once('/')?;
        let date = get("x-amz-date")?;
        let who = if writer {
            "fixture-writer"
        } else {
            "fixture-reader"
        };
        if id != who
            || scope != format!("{}/us-east-1/sso/aws4_request", date.get(..8)?)
            || signed != "content-type;host;x-amz-date;x-amz-security-token;x-amz-target"
            || get("host")? != "sso.us-east-1.amazonaws.com"
            || get("x-amz-security-token")? != "fixture-session-token"
        {
            return Some(false);
        }
        let mut canonical = String::from("POST\n/\n\n");
        for name in signed.split(';') {
            canonical.push_str(name);
            canonical.push(':');
            canonical.push_str(get(name)?.trim());
            canonical.push('\n');
        }
        canonical.push_str(&format!(
            "\n{signed}\n{}",
            hex::encode(Sha256::digest(body))
        ));
        let text = format!(
            "AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical))
        );
        let mut key = format!("AWS4{who}-secret").into_bytes();
        for part in scope.split('/') {
            key = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &key), part.as_bytes())
                .as_ref()
                .to_vec();
        }
        Some(
            hmac::verify(
                &hmac::Key::new(hmac::HMAC_SHA256, &key),
                text.as_bytes(),
                &hex::decode(sig).ok()?,
            )
            .is_ok(),
        )
    }
    verify(h, body, writer) == Some(true)
}
#[tokio::test]
async fn positive_first_page_does_not_hide_a_later_denial_or_foreign_tuple() -> TestResult {
    type Pages = Arc<Mutex<VecDeque<(StatusCode, Value)>>>;
    async fn respond(
        State(pages): State<Pages>,
        h: HeaderMap,
        b: Bytes,
    ) -> (StatusCode, axum::Json<Value>) {
        if !authentic(&h, &b, false) {
            return (StatusCode::UNAUTHORIZED, axum::Json(Value::Null));
        }
        let (code, result) = pages
            .lock()
            .await
            .pop_front()
            .unwrap_or((StatusCode::BAD_REQUEST, Value::Null));
        (code, axum::Json(result))
    }
    let edge = super::super::tests::edge();
    let matched = json!({"AccountId":edge.account_id,"PermissionSetArn":edge.permission_set_arn,"PrincipalType":edge.principal_type,"PrincipalId":edge.principal_id});
    let pages = VecDeque::from([
        (
            StatusCode::OK,
            json!({"AccountAssignments":[matched],"NextToken":"next"}),
        ),
        (StatusCode::FORBIDDEN, json!({})),
        (StatusCode::OK, json!({"AccountAssignments":[matched]})),
    ]);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let c = Client::fixture(format!("http://{}/", l.local_addr()?));
    let router = Router::new()
        .route("/", post(respond))
        .with_state(Arc::new(Mutex::new(pages)));
    let task = tokio::spawn(async move { axum::serve(l, router).await });
    assert!(matches!(c.present(&edge).await, Err(ClientError::Provider)));
    assert!(c.present(&edge).await?);
    task.abort();
    Ok(())
}
