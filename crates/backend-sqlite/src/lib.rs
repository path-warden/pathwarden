//! SQLite [`Backend`] adapter (design.md §3.2, §14; Requirement 18.3).
//!
//! State lives in a single `kv` table. As SQLite is single-process, watch notifications use an
//! in-process `tokio::sync::broadcast` channel (the same model as the memory adapter) rather than a
//! database mechanism. TTL is enforced lazily on reads and by a periodic sweep that also emits
//! `Delete` events. The adapter passes `pw_backend::backendtest::run_conformance`.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use parking_lot::Mutex;
use pw_backend::{Backend, Event, Item, Watcher};
use pw_errs::{Error, Result};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

const BROADCAST_CAPACITY: usize = 1024;
// Expiry is stored in milliseconds (not seconds) so sub-second TTLs keep their precision, matching
// the in-memory adapter's `SystemTime` semantics. The conversions and sweep cadence are shared with
// the Postgres adapter so the two SQL backends cannot drift (Requirement 11.5); aliased to this
// adapter's local names to keep the call sites unchanged.
use pw_backend_sql::{
    expiry_to_ms as expiry_to_unix, ms_to_expiry as unix_to_expiry, now_ms as now_unix,
    SWEEP_INTERVAL,
};

fn map_db(e: sqlx::Error) -> Error {
    Error::unavailable(format!("sqlite: {e}"))
}

/// SQLite-backed key-value store.
pub struct SqliteBackend {
    pool: SqlitePool,
    tx: broadcast::Sender<Event>,
    rev: AtomicU64,
    sweep: Mutex<Option<JoinHandle<()>>>,
}

impl SqliteBackend {
    /// Open (creating if needed) a file-backed database.
    pub async fn open(path: &str) -> Result<Arc<Self>> {
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .connect_with(opts)
            .await
            .map_err(map_db)?;
        Self::from_pool(pool).await
    }

    /// Open a private in-memory database (single connection keeps it alive).
    pub async fn memory() -> Result<Arc<Self>> {
        let opts = SqliteConnectOptions::from_str("sqlite::memory:").map_err(map_db)?;
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .map_err(map_db)?;
        Self::from_pool(pool).await
    }

    async fn from_pool(pool: SqlitePool) -> Result<Arc<Self>> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS kv (\
                 key TEXT PRIMARY KEY, \
                 value BLOB NOT NULL, \
                 revision TEXT NOT NULL, \
                 expires INTEGER)",
        )
        .execute(&pool)
        .await
        .map_err(map_db)?;

        let (tx, _rx) = broadcast::channel(BROADCAST_CAPACITY);
        let backend = Arc::new(SqliteBackend {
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

    fn emit(&self, event: Event) {
        broadcast(&self.tx, event);
    }
}

fn broadcast(tx: &broadcast::Sender<Event>, event: Event) {
    // A mutation may legitimately have no active watchers.
    match tx.send(event) {
        Ok(_) | Err(broadcast::error::SendError(_)) => {}
    }
}

async fn sweep_loop(pool: SqlitePool, tx: broadcast::Sender<Event>) {
    let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
    'ticks: loop {
        ticker.tick().await;
        let now = now_unix();
        let rows =
            match sqlx::query("SELECT key FROM kv WHERE expires IS NOT NULL AND expires <= ?")
                .bind(now)
                .fetch_all(&pool)
                .await
            {
                Ok(rows) => rows,
                Err(error) => {
                    tracing::error!(%error, "sqlite TTL sweep query failed");
                    continue;
                }
            };
        let mut keys = Vec::with_capacity(rows.len());
        for row in rows {
            match row.try_get::<String, _>("key") {
                Ok(key) => keys.push(key),
                Err(error) => {
                    tracing::error!(%error, "sqlite TTL sweep row decode failed");
                    continue 'ticks;
                }
            }
        }
        if keys.is_empty() {
            continue;
        }
        if let Err(error) = sqlx::query("DELETE FROM kv WHERE expires IS NOT NULL AND expires <= ?")
            .bind(now)
            .execute(&pool)
            .await
        {
            tracing::error!(%error, "sqlite TTL sweep delete failed");
            continue;
        }
        for key in keys {
            broadcast(&tx, Event::Delete { key });
        }
    }
}

impl Drop for SqliteBackend {
    fn drop(&mut self) {
        if let Some(handle) = self.sweep.lock().take() {
            handle.abort();
        }
    }
}

#[async_trait]
impl Backend for SqliteBackend {
    async fn create(&self, mut item: Item) -> Result<Item> {
        let now = now_unix();
        // Clear an expired row so a fresh create can take the key.
        sqlx::query("DELETE FROM kv WHERE key = ? AND expires IS NOT NULL AND expires <= ?")
            .bind(&item.key)
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(map_db)?;

        item.revision = self.next_revision();
        let res = sqlx::query("INSERT INTO kv (key, value, revision, expires) VALUES (?, ?, ?, ?)")
            .bind(&item.key)
            .bind(&item.value)
            .bind(&item.revision)
            .bind(expiry_to_unix(item.expires))
            .execute(&self.pool)
            .await;
        match res {
            Ok(_) => {
                self.emit(Event::Put(item.clone()));
                Ok(item)
            }
            Err(e)
                if e.as_database_error()
                    .map(|d| d.is_unique_violation())
                    .unwrap_or(false) =>
            {
                Err(Error::already_exists(format!("key exists: {}", item.key)))
            }
            Err(e) => Err(map_db(e)),
        }
    }

    async fn put(&self, mut item: Item) -> Result<Item> {
        item.revision = self.next_revision();
        sqlx::query(
            "INSERT INTO kv (key, value, revision, expires) VALUES (?, ?, ?, ?) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, \
             revision = excluded.revision, expires = excluded.expires",
        )
        .bind(&item.key)
        .bind(&item.value)
        .bind(&item.revision)
        .bind(expiry_to_unix(item.expires))
        .execute(&self.pool)
        .await
        .map_err(map_db)?;
        self.emit(Event::Put(item.clone()));
        Ok(item)
    }

    async fn get(&self, key: &str) -> Result<Item> {
        let now = now_unix();
        let row = sqlx::query("SELECT value, revision, expires FROM kv WHERE key = ?")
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
                let value: Vec<u8> = row.try_get("value").map_err(map_db)?;
                let revision: String = row.try_get("revision").map_err(map_db)?;
                Ok(Item {
                    key: key.to_string(),
                    value,
                    revision,
                    expires: unix_to_expiry(expires),
                })
            }
            None => Err(Error::not_found(format!("key not found: {key}"))),
        }
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let res = sqlx::query("DELETE FROM kv WHERE key = ?")
            .bind(key)
            .execute(&self.pool)
            .await
            .map_err(map_db)?;
        if res.rows_affected() == 0 {
            return Err(Error::not_found(format!("key not found: {key}")));
        }
        self.emit(Event::Delete {
            key: key.to_string(),
        });
        Ok(())
    }

    async fn delete_range(&self, start: &str, end: &str) -> Result<()> {
        let rows = sqlx::query("SELECT key FROM kv WHERE key >= ? AND key < ?")
            .bind(start)
            .bind(end)
            .fetch_all(&self.pool)
            .await
            .map_err(map_db)?;
        let mut keys = Vec::with_capacity(rows.len());
        for row in rows {
            keys.push(row.try_get::<String, _>("key").map_err(map_db)?);
        }
        sqlx::query("DELETE FROM kv WHERE key >= ? AND key < ?")
            .bind(start)
            .bind(end)
            .execute(&self.pool)
            .await
            .map_err(map_db)?;
        for key in keys {
            self.emit(Event::Delete { key });
        }
        Ok(())
    }

    async fn get_range(&self, start: &str, end: &str, limit: usize) -> Result<Vec<Item>> {
        let now = now_unix();
        let sql = if limit == 0 {
            "SELECT key, value, revision, expires FROM kv \
             WHERE key >= ? AND key < ? AND (expires IS NULL OR expires > ?) ORDER BY key"
                .to_string()
        } else {
            format!(
                "SELECT key, value, revision, expires FROM kv \
                 WHERE key >= ? AND key < ? AND (expires IS NULL OR expires > ?) \
                 ORDER BY key LIMIT {limit}"
            )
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
            let key: String = row.try_get("key").map_err(map_db)?;
            let value: Vec<u8> = row.try_get("value").map_err(map_db)?;
            let revision: String = row.try_get("revision").map_err(map_db)?;
            let expires: Option<i64> = row.try_get("expires").map_err(map_db)?;
            out.push(Item {
                key,
                value,
                revision,
                expires: unix_to_expiry(expires),
            });
        }
        Ok(out)
    }

    async fn compare_and_swap(&self, expected: Item, mut replace: Item) -> Result<Item> {
        let now = now_unix();
        replace.key = expected.key.clone();
        replace.revision = self.next_revision();
        let res = sqlx::query(
            "UPDATE kv SET value = ?, revision = ?, expires = ? \
             WHERE key = ? AND revision = ? AND (expires IS NULL OR expires > ?)",
        )
        .bind(&replace.value)
        .bind(&replace.revision)
        .bind(expiry_to_unix(replace.expires))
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
        self.emit(Event::Put(replace.clone()));
        Ok(replace)
    }

    async fn watch(&self, prefix: &str) -> Result<Box<dyn Watcher>> {
        Ok(Box::new(SqliteWatcher {
            rx: self.tx.subscribe(),
            prefix: prefix.to_string(),
        }))
    }

    async fn close(&self) -> Result<()> {
        if let Some(handle) = self.sweep.lock().take() {
            handle.abort();
        }
        self.pool.close().await;
        Ok(())
    }
}

struct SqliteWatcher {
    rx: broadcast::Receiver<Event>,
    prefix: String,
}

#[async_trait]
impl Watcher for SqliteWatcher {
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
mod tests {
    use super::*;

    #[tokio::test]
    async fn sqlite_backend_passes_conformance() -> Result<()> {
        let backend = SqliteBackend::memory().await?;
        pw_backend::backendtest::run_conformance(backend.as_ref()).await?;
        Ok(())
    }
}
