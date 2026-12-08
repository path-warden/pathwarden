//! Per-source-IP join rate limiter (design.md §3.5; Requirement 5.4).
//!
//! Keyed by source IP (never a client-supplied header). A window of failed attempts is allowed up
//! to `max`; exceeding it makes [`RateLimiter::check`] return `false` until the window rolls over.
//! `max == 0` disables limiting (dev/test). Success resets the counter.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::time::{Duration, Instant};

struct Entry {
    failures: u32,
    window_end: Instant,
}

/// A fixed-window failure counter per source IP.
pub struct RateLimiter {
    window: Duration,
    max: u32,
    entries: Mutex<HashMap<String, Entry>>,
}

impl RateLimiter {
    /// `max == 0` disables limiting. `window` is the fixed window length.
    pub fn new(max: u32, window: Duration) -> Self {
        RateLimiter {
            window,
            max,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Default: 10 attempts per 60s.
    pub fn default_limits() -> Self {
        Self::new(10, Duration::from_secs(60))
    }

    /// Returns `true` if another attempt from `ip` is permitted right now.
    pub fn check(&self, ip: &str) -> bool {
        if self.max == 0 {
            return true;
        }
        let now = Instant::now();
        let mut entries = self.entries.lock();
        match entries.get_mut(ip) {
            Some(e) if now >= e.window_end => {
                e.failures = 0;
                e.window_end = now + self.window;
                true
            }
            Some(e) => e.failures < self.max,
            None => true,
        }
    }

    /// Record a failed attempt from `ip`.
    pub fn record_failure(&self, ip: &str) {
        if self.max == 0 {
            return;
        }
        let now = Instant::now();
        let mut entries = self.entries.lock();
        let e = entries.entry(ip.to_string()).or_insert(Entry {
            failures: 0,
            window_end: now + self.window,
        });
        if now >= e.window_end {
            e.failures = 0;
            e.window_end = now + self.window;
        }
        e.failures += 1;
    }

    /// Record a successful attempt, resetting `ip`'s counter.
    pub fn record_success(&self, ip: &str) {
        if self.max == 0 {
            return;
        }
        self.entries.lock().remove(ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_up_to_max_failures() {
        let rl = RateLimiter::new(3, Duration::from_secs(60));
        let ip = "1.2.3.4";
        for _ in 0..3 {
            assert!(rl.check(ip), "within limit");
            rl.record_failure(ip);
        }
        assert!(!rl.check(ip), "fourth attempt blocked");
    }

    #[test]
    fn success_resets_counter() {
        let rl = RateLimiter::new(2, Duration::from_secs(60));
        let ip = "5.6.7.8";
        rl.record_failure(ip);
        rl.record_failure(ip);
        assert!(!rl.check(ip));
        rl.record_success(ip);
        assert!(rl.check(ip));
    }

    #[test]
    fn zero_max_disables_limiting() {
        let rl = RateLimiter::new(0, Duration::from_secs(60));
        let ip = "9.9.9.9";
        for _ in 0..1000 {
            rl.record_failure(ip);
        }
        assert!(rl.check(ip), "limiting disabled");
    }

    #[test]
    fn window_rollover_resets() {
        let rl = RateLimiter::new(1, Duration::from_millis(1));
        let ip = "2.2.2.2";
        rl.record_failure(ip);
        assert!(!rl.check(ip));
        std::thread::sleep(Duration::from_millis(5));
        assert!(rl.check(ip), "window elapsed, attempts allowed again");
    }
}
