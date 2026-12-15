//! Disposable qualification helper: mint one scoped, one-use connector bot token.
use pw_audit::{AuditEvent, AuditIntent, BackendLog, Log};
use pw_backend::Backend;
use pw_backend_pg::PgBackend;
use pw_join::{NodeTokenRecord, NodeTokenStore, TokenKind};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    pw_tls::install_crypto_provider()?;
    let port: u16 = std::env::args()
        .nth(1)
        .ok_or("fixture port required")?
        .parse()?;
    let password = std::env::var("WI11_PG_PASSWORD")?;
    if password.len() != 64 || !password.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("invalid fixture password".into());
    }
    let url = format!("postgres://postgres:{password}@127.0.0.1:{port}/postgres");
    let bot = "tcp-bot";
    let role = "wp7-access";
    let token = uuid::Uuid::new_v4().simple().to_string();
    let backend: Arc<dyn Backend> = PgBackend::connect(&url).await?;
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let operation = format!("qualification-bot-{}", uuid::Uuid::new_v4());
    let record = NodeTokenRecord {
        roles: vec!["bot".into()],
        impersonate_roles: vec![role.into()],
        allowed_node_names: Vec::new(),
        allowed_bot_names: vec![bot.into()],
        kind: TokenKind::Node,
        expires_at_unix: Some(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 300),
        multi_use: false,
        audit_operation_id: None,
        audit_phase: None,
    };
    NodeTokenStore::new(backend)
        .mint_audited(
            &token,
            record,
            audit,
            AuditIntent::new(
                AuditEvent::new("qualification.bot_token")
                    .with("bot", bot)
                    .with("role", role)
                    .for_operation(operation, "commit"),
                Vec::new(),
                None,
            ),
            Vec::new(),
        )
        .await?;
    println!("{token}");
    Ok(())
}
