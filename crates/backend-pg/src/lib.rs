//! PostgreSQL [`Backend`] adapter (design.md §3.2, §14; Requirement 18.3-4).
//!
//! Mirrors the SQLite adapter's semantics with the Postgres dialect (`$N` placeholders, `BYTEA`,
//! `BIGINT` millisecond expiry, `ON CONFLICT` upsert). Change notifications additionally fire
//! `pg_notify` so watchers can be made cross-instance; for now an in-process broadcast drives
//! [`Watcher`] (the production multi-instance path layers `LISTEN`/`NOTIFY` on top). The adapter
//! passes `pw_backend::backendtest::run_conformance` (gated behind a live database via `PG_TEST_URL`).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use parking_lot::Mutex;
use pw_backend::{Backend, Event, Item, Watcher};
use pw_errs::{Error, Result};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

const BROADCAST_CAPACITY: usize = 1024;
const SWEEP_INTERVAL: Duration = Duration::from_millis(200);
const NOTIFY_CHANNEL: &str = "pw_backend";

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
fn expiry_to_ms(e: Option<SystemTime>) -> Option<i64> {
    e.map(|t| {
        t.duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    })
}
fn ms_to_expiry(ms: Option<i64>) -> Option<SystemTime> {
    ms.map(|s| SystemTime::UNIX_EPOCH + Duration::from_millis(s.max(0) as u64))
}
fn map_db(e: sqlx::Error) -> Error {
    Error::unavailable(format!("postgres: {e}"))
}

/// PostgreSQL-backed key-value store.
pub struct PgBackend {
    pool: PgPool,
    tx: broadcast::Sender<Event>,
    rev: AtomicU64,
    sweep: Mutex<Option<JoinHandle<()>>>,
}

impl PgBackend {
    /// Connect and initialize the schema.
    pub async fn connect(url: &str) -> Result<Arc<Self>> {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(url)
            .await
            .map_err(map_db)?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS kv (\
                 key TEXT PRIMARY KEY, value BYTEA NOT NULL, revision TEXT NOT NULL, expires BIGINT)",
        )
        .execute(&pool)
        .await
        .map_err(map_db)?;

        let (tx, _rx) = broadcast::channel(BROADCAST_CAPACITY);
        let backend = Arc::new(PgBackend {
            pool: pool.clone(),
            tx: tx.clone(),
            rev: AtomicU64::new(1),
            sweep: Mutex::new(None),
        });
        let handle = tokio::spawn(sweep_loop(pool, tx));
        *backend.sweep.lock() = Some(handle);
        Ok(backend)
    }

    fn next_revision(&self) -> String {
        self.rev.fetch_add(1, Ordering::Relaxed).to_string()
    }

    async fn emit(&self, event: Event) {
        // Best-effort cross-instance notify; the local broadcast drives in-process watchers.
        let payload = match &event {
            Event::Put(i) => format!("put:{}", i.key),
            Event::Delete { key } => format!("del:{key}"),
        };
        let _ = sqlx::query("SELECT pg_notify($1, $2)")
            .bind(NOTIFY_CHANNEL)
            .bind(payload)
            .execute(&self.pool)
            .await;
        let _ = self.tx.send(event);
    }
}

async fn sweep_loop(pool: PgPool, tx: broadcast::Sender<Event>) {
    let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        ticker.tick().await;
        let now = now_ms();
        let rows = sqlx::query("SELECT key FROM kv WHERE expires IS NOT NULL AND expires <= $1")
            .bind(now)
            .fetch_all(&pool)
            .await;
        let Ok(rows) = rows else { continue };
        let keys: Vec<String> = rows
            .iter()
            .filter_map(|r| r.try_get::<String, _>("key").ok())
            .collect();
        if keys.is_empty() {
            continue;
        }
        let _ = sqlx::query("DELETE FROM kv WHERE expires IS NOT NULL AND expires <= $1")
            .bind(now)
            .execute(&pool)
            .await;
        for key in keys {
            let _ = tx.send(Event::Delete { key });
        }
    }
}

impl Drop for PgBackend {
    fn drop(&mut self) {
        if let Some(h) = self.sweep.lock().take() {
            h.abort();
        }
    }
}

#[async_trait]
impl Backend for PgBackend {
    async fn create(&self, mut item: Item) -> Result<Item> {
        let now = now_ms();
        sqlx::query("DELETE FROM kv WHERE key = $1 AND expires IS NOT NULL AND expires <= $2")
            .bind(&item.key)
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(map_db)?;
        item.revision = self.next_revision();
        let res = sqlx::query(
            "INSERT INTO kv (key, value, revision, expires) VALUES ($1,$2,$3,$4) \
             ON CONFLICT (key) DO NOTHING",
        )
        .bind(&item.key)
        .bind(&item.value)
        .bind(&item.revision)
        .bind(expiry_to_ms(item.expires))
        .execute(&self.pool)
        .await
        .map_err(map_db)?;
        if res.rows_affected() == 0 {
            return Err(Error::already_exists(format!("key exists: {}", item.key)));
        }
        self.emit(Event::Put(item.clone())).await;
        Ok(item)
    }

    async fn put(&self, mut item: Item) -> Result<Item> {
        item.revision = self.next_revision();
        sqlx::query(
            "INSERT INTO kv (key, value, revision, expires) VALUES ($1,$2,$3,$4) \
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, \
             revision = EXCLUDED.revision, expires = EXCLUDED.expires",
        )
        .bind(&item.key)
        .bind(&item.value)
        .bind(&item.revision)
        .bind(expiry_to_ms(item.expires))
        .execute(&self.pool)
        .await
        .map_err(map_db)?;
        self.emit(Event::Put(item.clone())).await;
        Ok(item)
    }

    async fn get(&self, key: &str) -> Result<Item> {
        let now = now_ms();
        let row = sqlx::query("SELECT value, revision, expires FROM kv WHERE key = $1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_db)?;
        match row {
            Some(row) => {
                let expires: Option<i64> = row.try_get("expires").map_err(map_db)?;
                if let Some(e) = expires {
                    if now >= e {
                        return Err(Error::not_found(format!("key not found: {key}")));
                    }
                }
                Ok(Item {
                    key: key.to_string(),
                    value: row.try_get("value").map_err(map_db)?,
                    revision: row.try_get("revision").map_err(map_db)?,
                    expires: ms_to_expiry(expires),
                })
            }
            None => Err(Error::not_found(format!("key not found: {key}"))),
        }
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let res = sqlx::query("DELETE FROM kv WHERE key = $1")
            .bind(key)
            .execute(&self.pool)
            .await
            .map_err(map_db)?;
        if res.rows_affected() == 0 {
            return Err(Error::not_found(format!("key not found: {key}")));
        }
        self.emit(Event::Delete {
            key: key.to_string(),
        })
        .await;
        Ok(())
    }

    async fn delete_range(&self, start: &str, end: &str) -> Result<()> {
        let rows = sqlx::query("SELECT key FROM kv WHERE key >= $1 AND key < $2")
            .bind(start)
            .bind(end)
            .fetch_all(&self.pool)
            .await
            .map_err(map_db)?;
        let keys: Vec<String> = rows
            .iter()
            .filter_map(|r| r.try_get::<String, _>("key").ok())
            .collect();
        sqlx::query("DELETE FROM kv WHERE key >= $1 AND key < $2")
            .bind(start)
            .bind(end)
            .execute(&self.pool)
            .await
            .map_err(map_db)?;
        for key in keys {
            self.emit(Event::Delete { key }).await;
        }
        Ok(())
    }

    async fn get_range(&self, start: &str, end: &str, limit: usize) -> Result<Vec<Item>> {
        let now = now_ms();
        let base = "SELECT key, value, revision, expires FROM kv \
             WHERE key >= $1 AND key < $2 AND (expires IS NULL OR expires > $3) ORDER BY key";
        let sql = if limit == 0 {
            base.to_string()
        } else {
            format!("{base} LIMIT {limit}")
        };
        let rows = sqlx::query(&sql)
            .bind(start)
            .bind(end)
            .bind(now)
            .fetch_all(&self.pool)
            .await
            .map_err(map_db)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(Item {
                key: row.try_get("key").map_err(map_db)?,
                value: row.try_get("value").map_err(map_db)?,
                revision: row.try_get("revision").map_err(map_db)?,
                expires: ms_to_expiry(row.try_get("expires").map_err(map_db)?),
            });
        }
        Ok(out)
    }

    async fn compare_and_swap(&self, expected: Item, mut replace: Item) -> Result<Item> {
        let now = now_ms();
        replace.key = expected.key.clone();
        replace.revision = self.next_revision();
        let res = sqlx::query(
            "UPDATE kv SET value = $1, revision = $2, expires = $3 \
             WHERE key = $4 AND revision = $5 AND (expires IS NULL OR expires > $6)",
        )
        .bind(&replace.value)
        .bind(&replace.revision)
        .bind(expiry_to_ms(replace.expires))
        .bind(&expected.key)
        .bind(&expected.revision)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(map_db)?;
        if res.rows_affected() == 0 {
            return Err(Error::already_exists(format!(
                "compare-and-swap revision mismatch: {}",
                expected.key
            )));
        }
        self.emit(Event::Put(replace.clone())).await;
        Ok(replace)
    }

    async fn watch(&self, prefix: &str) -> Result<Box<dyn Watcher>> {
        Ok(Box::new(PgWatcher {
            rx: self.tx.subscribe(),
            prefix: prefix.to_string(),
        }))
    }

    async fn close(&self) -> Result<()> {
        if let Some(h) = self.sweep.lock().take() {
            h.abort();
        }
        self.pool.close().await;
        Ok(())
    }
}

struct PgWatcher {
    rx: broadcast::Receiver<Event>,
    prefix: String,
}

#[async_trait]
impl Watcher for PgWatcher {
    async fn next(&mut self) -> Option<Event> {
        loop {
            match self.rx.recv().await {
                Ok(event) if event.key().starts_with(&self.prefix) => return Some(event),
                Ok(_) => continue,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    // Runs only when a live database is provided, e.g.
    //   PG_TEST_URL=postgres://localhost/pathwarden_test cargo test -p pw-backend-pg
    #[tokio::test]
    async fn pg_backend_passes_conformance_when_available() {
        let Ok(url) = std::env::var("PG_TEST_URL") else {
            eprintln!("PG_TEST_URL not set; skipping postgres conformance");
            return;
        };
        let backend = PgBackend::connect(&url).await.unwrap();
        // Start from a clean table.
        backend.delete_range("", "\u{10ffff}").await.unwrap();
        pw_backend::backendtest::run_conformance(backend.as_ref())
            .await
            .unwrap();
    }
}
