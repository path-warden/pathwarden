use super::catalog::Kind;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Imported,
    Certified,
    Removed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Record {
    pub upstream_id: String,
    pub actor: String,
    pub requester: Option<String>,
    pub target: String,
    pub policy_version: u64,
    pub scope_version: u64,
    pub reason: String,
    pub expires_at: u64,
    pub certified_until: Option<u64>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub denial_generation: Option<u64>,
    pub version: u64,
    pub status: Status,
}

pub type Book = BTreeMap<String, Record>;

pub fn key(ctx: &super::Governance<'_>, kind: &Kind, id: &str) -> String {
    ctx.key(
        match kind {
            Kind::App => "app-memberships",
            Kind::Group => "group-memberships",
        },
        id,
    )
}
