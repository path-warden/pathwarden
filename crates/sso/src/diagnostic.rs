use crate::registry::{BeginLogin, ProviderErrorCategory, SsoProvider};
use serde::Serialize;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticStatus {
    Passed,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiagnosticStage {
    pub stage: &'static str,
    pub status: DiagnosticStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<ProviderErrorCategory>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiagnosticReport {
    pub connector: String,
    pub stages: Vec<DiagnosticStage>,
}

/// Exercises every safe pre-callback stage without exchanging credentials or issuing a session.
pub async fn run(connector: &str, provider: Arc<dyn SsoProvider>) -> DiagnosticReport {
    let mut stages = vec![DiagnosticStage {
        stage: "configuration",
        status: DiagnosticStatus::Passed,
        category: None,
        message: "connector snapshot is active".into(),
    }];
    match provider
        .begin(BeginLogin {
            state: "diagnostic-state".into(),
            nonce: "diagnostic-nonce".into(),
            pkce_verifier: "diagnostic-pkce-verifier-without-secret-material".into(),
            return_to: None,
        })
        .await
    {
        Ok(_) => stages.push(DiagnosticStage {
            stage: "redirect_construction",
            status: DiagnosticStatus::Passed,
            category: None,
            message: "authorization redirect constructed".into(),
        }),
        Err(error) => stages.push(DiagnosticStage {
            stage: "redirect_construction",
            status: DiagnosticStatus::Failed,
            category: Some(error.category),
            message: error.message,
        }),
    }
    for stage in [
        "callback",
        "token_exchange",
        "token_validation",
        "username_extraction",
        "role_mapping",
    ] {
        stages.push(DiagnosticStage {
            stage,
            status: DiagnosticStatus::Skipped,
            category: None,
            message: "requires a real provider callback; no session was created".into(),
        });
    }
    DiagnosticReport {
        connector: connector.to_string(),
        stages,
    }
}
