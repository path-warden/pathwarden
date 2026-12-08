use serde::{Deserialize, Serialize};
use std::time::Duration;
/// Per-endpoint TTL caps (Requirement 6.3).
#[derive(Debug, Clone)]
pub struct TtlCaps {
    pub renewal: Duration,
    pub app_cert: Duration,
    pub app_jwt: Duration,
    pub ssh_host: Duration,
    pub ssh_user: Duration,
    pub impersonated: Duration,
    pub pathway: Duration,
}

impl Default for TtlCaps {
    fn default() -> Self {
        TtlCaps {
            renewal: Duration::from_secs(12 * 3600),
            app_cert: Duration::from_secs(3600),
            app_jwt: Duration::from_secs(3600),
            ssh_host: Duration::from_secs(24 * 3600),
            ssh_user: Duration::from_secs(12 * 3600),
            impersonated: Duration::from_secs(3600),
            pathway: Duration::from_secs(24 * 3600),
        }
    }
}
/// A persisted bot record: the server-side authority for permitted impersonation roles.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BotRecord {
    pub name: String,
    pub permitted_roles: Vec<String>,
    pub last_join_time: std::time::SystemTime,
}

/// A persisted bot-instance record: the monotonic generation counter a renewable bot cert is bound
/// to. Established at join and compare-and-swapped on every renewal, so a cloned credential renewed
/// from a stale generation is detected and the bot can be locked
/// (teleport-parity-hardening Requirement 1.2-1.5). `#[serde(default)]` on `created`/`last_renewal`
/// keeps older stored records readable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BotInstance {
    pub bot_name: String,
    pub instance_id: String,
    pub generation: u64,
    #[serde(default = "std::time::SystemTime::now")]
    pub created: std::time::SystemTime,
    #[serde(default = "std::time::SystemTime::now")]
    pub last_renewal: std::time::SystemTime,
    /// The accepted renewal that advanced this generation; replay must not look like theft.
    #[serde(default)]
    pub last_operation_id: Option<String>,
}
/// Backend key for a bot record.
pub fn bot_key(name: &str) -> String {
    format!("/bots/{name}")
}

/// Backend key for a bot-instance record (the generation counter, one per joined instance).
pub fn bot_instance_key(bot: &str, instance: &str) -> String {
    format!("/bot_instances/{bot}/{instance}")
}
