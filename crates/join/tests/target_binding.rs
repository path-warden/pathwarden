use pw_audit::{AuditEvent, AuditIntent, BackendLog, Log};
use pw_backend::MemoryBackend;
use pw_errs::{Error, Result};
use pw_join::{
    AllowedToken, JoinCtx, JoinMethod, JoinOperation, JoinOperationStore, JoinTarget,
    NodeTokenRecord, NodeTokenStore, TokenKind, TokenValidator, Validator,
};
use std::sync::Arc;
use std::time::Duration;

fn context(target: JoinTarget) -> JoinCtx {
    JoinCtx {
        token: "scoped-secret".into(),
        method: JoinMethod::Token,
        target,
    }
}

async fn consume(
    validator: &TokenValidator,
    store: &JoinOperationStore,
    id: &str,
    ctx: &JoinCtx,
) -> Result<JoinOperation> {
    let operation = store
        .begin(
            id,
            ctx,
            validator.prepare(ctx).await?,
            Duration::from_secs(60),
        )
        .await?;
    store.consume(&operation).await
}

#[tokio::test]
async fn static_kind_and_opposite_allowlist_cannot_be_bypassed() -> Result<()> {
    let cases = [
        (
            TokenKind::Node,
            vec!["worker".into()],
            vec![],
            JoinTarget::Bot("worker".into()),
            JoinTarget::Node("worker".into()),
        ),
        (
            TokenKind::Node,
            vec![],
            vec!["worker".into()],
            JoinTarget::Relay("worker".into()),
            JoinTarget::Bot("worker".into()),
        ),
        (
            TokenKind::TrustedCluster,
            vec![],
            vec![],
            JoinTarget::Node("worker".into()),
            JoinTarget::TrustedCluster("worker".into()),
        ),
        (
            TokenKind::Node,
            vec![],
            vec![],
            JoinTarget::TrustedCluster("worker".into()),
            JoinTarget::Relay("worker".into()),
        ),
    ];
    for (kind, nodes, bots, wrong, right) in cases {
        let backend = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let token = AllowedToken::from_plaintext("scoped-secret", vec!["node".into()], 4)?
            .single_use(true)
            .with_kind(kind)
            .allowed_node_names(nodes)
            .allowed_bot_names(bots)
            .authorize(
                backend.clone(),
                audit.clone(),
                "authorize-target",
                "fixture",
            )
            .await?;
        let validator = TokenValidator::new(vec![token], backend.clone());
        let store = JoinOperationStore::new(backend, audit)?;
        assert!(matches!(
            validator.prepare(&context(wrong)).await,
            Err(Error::AccessDenied(_))
        ));
        let ctx = context(right);
        let consumed = consume(&validator, &store, "valid-target", &ctx).await?;
        assert_eq!(consumed.granted().kind, kind);
        assert_eq!(consumed.instance_id().is_some(), kind == TokenKind::Node);
        assert!(consume(&validator, &store, "second-use", &ctx)
            .await
            .is_err());
    }
    Ok(())
}

#[tokio::test]
async fn dynamic_opposite_allowlist_cannot_consume_the_token() -> Result<()> {
    for (nodes, bots, wrong, right) in [
        (
            vec!["worker".into()],
            vec![],
            JoinTarget::Bot("worker".into()),
            JoinTarget::Relay("worker".into()),
        ),
        (
            vec![],
            vec!["worker".into()],
            JoinTarget::Node("worker".into()),
            JoinTarget::Bot("worker".into()),
        ),
    ] {
        let backend = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let tokens = NodeTokenStore::new(backend.clone());
        tokens
            .mint_audited(
                "scoped-secret",
                NodeTokenRecord {
                    roles: vec!["node".into()],
                    impersonate_roles: Vec::new(),
                    allowed_node_names: nodes,
                    allowed_bot_names: bots,
                    kind: TokenKind::Node,
                    expires_at_unix: None,
                    multi_use: false,
                    audit_operation_id: None,
                    audit_phase: None,
                },
                audit.clone(),
                AuditIntent::new(
                    AuditEvent::new("test.node_token").for_operation("mint-target", "commit"),
                    Vec::new(),
                    None,
                ),
                Vec::new(),
            )
            .await?;
        let validator = TokenValidator::new(Vec::new(), backend.clone()).with_dynamic(true);
        assert!(matches!(
            validator.prepare(&context(wrong)).await,
            Err(Error::AccessDenied(_))
        ));
        let operations = JoinOperationStore::new(backend, audit)?;
        let ctx = context(right);
        let consumed = consume(&validator, &operations, "valid-dynamic-target", &ctx).await?;
        assert_eq!(consumed.granted().roles, vec!["node"]);
        assert!(consume(&validator, &operations, "second-use", &ctx)
            .await
            .is_err());
    }
    Ok(())
}

#[tokio::test]
async fn recovery_cannot_change_kind_while_preserving_the_name() -> Result<()> {
    let backend = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let token = AllowedToken::from_plaintext("scoped-secret", vec!["node".into()], 4)?
        .single_use(true)
        .authorize(
            backend.clone(),
            audit.clone(),
            "authorize-recovery",
            "fixture",
        )
        .await?;
    let validator = TokenValidator::new(vec![token], backend.clone());
    let operations = JoinOperationStore::new(backend.clone(), audit.clone())?;
    let ctx = context(JoinTarget::Node("worker".into()));
    let original = consume(&validator, &operations, "recover", &ctx).await?;
    let restarted = JoinOperationStore::new(backend, audit)?;
    assert!(restarted
        .lookup("recover", &context(JoinTarget::Bot("worker".into())))
        .await
        .is_err());
    let recovered = restarted
        .lookup("recover", &ctx)
        .await?
        .ok_or_else(|| Error::internal("accepted operation missing"))?;
    validator.authorize_recovery(&ctx, &recovered).await?;
    assert_eq!(recovered.instance_id(), original.instance_id());
    assert_eq!(recovered.expires(), original.expires());
    Ok(())
}
