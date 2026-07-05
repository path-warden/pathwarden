//! Shared SQL-backend helpers (Requirement 11.5).
//!
//! The SQLite and Postgres adapters store TTL expiry as **unix milliseconds** (not seconds) so
//! sub-second TTLs keep their precision, matching the in-memory adapter's `SystemTime` semantics, and
//! both sweep expired rows on the same cadence. Those conversions and that cadence are defined here
//! once so the two adapters cannot drift.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::time::{Duration, SystemTime};

/// How often a SQL adapter sweeps expired rows.
pub const SWEEP_INTERVAL: Duration = Duration::from_millis(200);

/// Current unix time in milliseconds (0 before the epoch).
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Convert an optional expiry instant to unix milliseconds (0 before the epoch).
pub fn expiry_to_ms(e: Option<SystemTime>) -> Option<i64> {
    e.map(|t| {
        t.duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    })
}

/// Convert optional unix milliseconds back to an expiry instant (clamped at the epoch).
pub fn ms_to_expiry(ms: Option<i64>) -> Option<SystemTime> {
    ms.map(|s| SystemTime::UNIX_EPOCH + Duration::from_millis(s.max(0) as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ms_expiry_roundtrips_and_clamps() {
        // None passes through.
        assert_eq!(expiry_to_ms(None), None);
        assert_eq!(ms_to_expiry(None), None);
        // A concrete instant roundtrips at millisecond precision.
        let t = SystemTime::UNIX_EPOCH + Duration::from_millis(1_700_000_000_123);
        let ms = expiry_to_ms(Some(t));
        assert_eq!(ms, Some(1_700_000_000_123));
        assert_eq!(ms_to_expiry(ms), Some(t));
        // Negative millis clamp to the epoch (never before it).
        assert_eq!(ms_to_expiry(Some(-5)), Some(SystemTime::UNIX_EPOCH));
    }

    #[test]
    fn now_ms_is_positive_and_recent() {
        assert!(now_ms() > 1_700_000_000_000, "now is after 2023");
    }
}
