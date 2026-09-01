//! PostgreSQL [`Backend`] adapter (design.md §3.2, §14; Requirement 18.3-4).
//!
//! Mirrors the SQLite adapter's semantics with the Postgres dialect (`$N` placeholders, `BYTEA`,
//! `BIGINT` millisecond expiry, `ON CONFLICT` upsert) and adds the cross-instance coordination that
//! single-node backends cannot provide (Requirement 7): revisions from a shared sequence
//! (`kv_rev_seq`) for globally-unique CAS, a `LISTEN`/`NOTIFY` consumer that fans watch events across
//! instances, and a leader-elected (advisory-lock) TTL sweep. The adapter passes
//! `pw_backend::backendtest::run_conformance` (gated behind a live database via
//! `PATHWARD_TEST_PG_URL`).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use parking_lot::Mutex;
use pw_backend::{Backend, Event, Item, Watcher};
use pw_errs::{Error, Result};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

const BROADCAST_CAPACITY: usize = 1024;
const NOTIFY_CHANNEL: &str = "pw_backend";

// The millisecond-expiry conversions and sweep cadence are shared with the SQLite adapter so the two
// SQL backends cannot drift (Requirement 11.5).
use pw_backend_sql::{expiry_to_ms, ms_to_expiry, now_ms, SWEEP_INTERVAL};

fn map_db(e: sqlx::Error) -> Error {
    Error::unavailable(format!("postgres: {e}"))
}

/// PostgreSQL-backed key-value store. Revisions come from a Postgres **sequence** (`kv_rev_seq`), so
/// they are globally unique and monotonic across every instance sharing the database — two instances
/// can never mint the same revision, which makes compare-and-swap safe cluster-wide (Requirement 7.3).
pub struct PgBackend {
    pool: PgPool,
    tx: broadcast::Sender<Event>,
    sweep: Mutex<Option<JoinHandle<()>>>,
    listen: Mutex<Option<JoinHandle<()>>>,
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
        // Globally-unique, monotonic revisions across instances (Requirement 7.3).
        sqlx::query("CREATE SEQUENCE IF NOT EXISTS kv_rev_seq")
            .execute(&pool)
            .await
            .map_err(map_db)?;

        let (tx, _rx) = broadcast::channel(BROADCAST_CAPACITY);
        let backend = Arc::new(PgBackend {
            pool: pool.clone(),
            tx: tx.clone(),
            sweep: Mutex::new(None),
            listen: Mutex::new(None),
        });
        // Cross-instance change fan-out: a dedicated LISTEN connection re-injects `NOTIFY` events from
        // *other* instances into this instance's local broadcast, so watchers see cluster-wide changes
        // (Requirement 7.1-7.2).
        let listen = tokio::spawn(listen_loop(url.to_string(), pool.clone(), tx.clone()));
        *backend.listen.lock() = Some(listen);
        let handle = tokio::spawn(sweep_loop(pool, tx));
        *backend.sweep.lock() = Some(handle);
        Ok(backend)
    }

    async fn emit(&self, event: Event) -> Result<()> {
        let payload = match &event {
            Event::Put(i) => format!("put:{}", i.key),
            Event::Delete { key } => format!("del:{key}"),
        };
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(NOTIFY_CHANNEL)
            .bind(payload)
            .execute(&self.pool)
            .await
            .map_err(map_db)?;
        broadcast_event(&self.tx, event);
        Ok(())
    }
}

fn broadcast_event(tx: &broadcast::Sender<Event>, event: Event) {
    match tx.send(event) {
        Ok(_) | Err(broadcast::error::SendError(_)) => {}
    }
}

/// Advisory-lock id electing the single TTL sweeper across instances (Requirement 7.4).
const SWEEP_LOCK_ID: i64 = 0x7077_7377_6565_7000;

/// TTL sweep, coordinated so exactly one instance deletes expired rows and emits their delete events
/// per tick (Requirement 7.4). Leadership is a Postgres **session advisory lock**: whichever instance
/// wins `pg_try_advisory_lock` that tick sweeps and then releases it; a non-leader skips. Lazy
/// expiry-on-read remains the correctness backstop, so a momentarily leaderless tick loses nothing.
async fn sweep_loop(pool: PgPool, tx: broadcast::Sender<Event>) {
    let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        ticker.tick().await;
        let mut conn = match pool.acquire().await {
            Ok(conn) => conn,
            Err(error) => {
                tracing::warn!(%error, "postgres TTL sweep could not acquire a connection");
                continue;
            }
        };
        let is_leader: bool = match sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(SWEEP_LOCK_ID)
            .fetch_one(&mut *conn)
            .await
        {
            Ok(is_leader) => is_leader,
            Err(error) => {
                tracing::warn!(%error, "postgres TTL sweep could not acquire the advisory lock");
                continue;
            }
        };
        if !is_leader {
            continue;
        }

        let sweep_result: Result<()> = async {
            let now = now_ms();
            let rows =
                sqlx::query("SELECT key FROM kv WHERE expires IS NOT NULL AND expires <= $1")
                    .bind(now)
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(map_db)?;
            let mut keys = Vec::with_capacity(rows.len());
            for row in rows {
                keys.push(row.try_get::<String, _>("key").map_err(map_db)?);
            }
            if !keys.is_empty() {
                sqlx::query("DELETE FROM kv WHERE expires IS NOT NULL AND expires <= $1")
                    .bind(now)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_db)?;
                for key in keys {
                    broadcast_event(&tx, Event::Delete { key });
                }
            }
            Ok(())
        }
        .await;
        if let Err(error) = sweep_result {
            tracing::warn!(%error, "postgres TTL sweep failed");
        }

        // Release leadership so it can rotate; the session lock also frees if this instance dies.
        if let Err(error) = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(SWEEP_LOCK_ID)
            .execute(&mut *conn)
            .await
        {
            tracing::warn!(%error, "postgres TTL sweep could not release the advisory lock");
        }
    }
}

/// Cross-instance change fan-out (Requirement 7.1-7.2): a dedicated `LISTEN` connection consumes the
/// `NOTIFY` payloads emitted by every instance's writes and re-injects them into this instance's local
/// broadcast, so its watchers observe cluster-wide changes. Reconnects with backoff if the connection
/// drops (Requirement 7.2). Note: this instance also receives `NOTIFY` for its **own** writes (already
/// delivered locally by `emit`); the duplicate is benign because watchers act idempotently on a
/// repeated Put/Delete.
async fn listen_loop(url: String, pool: PgPool, tx: broadcast::Sender<Event>) {
    loop {
        let mut listener = match sqlx::postgres::PgListener::connect(&url).await {
            Ok(l) => l,
            Err(error) => {
                tracing::warn!(%error, "postgres notification listener could not connect");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        if let Err(error) = listener.listen(NOTIFY_CHANNEL).await {
            tracing::warn!(%error, "postgres notification listener could not subscribe");
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }
        loop {
            let notification = match listener.recv().await {
                Ok(n) => n,
                Err(error) => {
                    tracing::warn!(%error, "postgres notification listener disconnected");
                    break;
                }
            };
            let payload = notification.payload();
            if let Some(key) = payload.strip_prefix("del:") {
                broadcast_event(
                    &tx,
                    Event::Delete {
                        key: key.to_string(),
                    },
                );
            } else if let Some(key) = payload.strip_prefix("put:") {
                // Reconstruct the Put from the current row; if the key is already gone, treat it as a
                // delete so watchers converge on the true state.
                match read_item(&pool, key).await {
                    Ok(Some(item)) => broadcast_event(&tx, Event::Put(item)),
                    Ok(None) => broadcast_event(
                        &tx,
                        Event::Delete {
                            key: key.to_string(),
                        },
                    ),
                    Err(error) => {
                        tracing::warn!(%error, %key, "postgres notification row could not be read");
                    }
                }
            }
        }
    }
}

/// Read the live (unexpired) item for `key`, or `None`.
async fn read_item(pool: &PgPool, key: &str) -> Result<Option<Item>> {
    let now = now_ms();
    let row = sqlx::query("SELECT value, revision, expires FROM kv WHERE key = $1")
        .bind(key)
        .fetch_optional(pool)
        .await
        .map_err(map_db)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let expires: Option<i64> = row.try_get("expires").map_err(map_db)?;
    if matches!(expires, Some(e) if now >= e) {
        return Ok(None);
    }
    Ok(Some(Item {
        key: key.to_string(),
        value: row.try_get("value").map_err(map_db)?,
        revision: row.try_get("revision").map_err(map_db)?,
        expires: ms_to_expiry(expires),
    }))
}

impl Drop for PgBackend {
    fn drop(&mut self) {
        if let Some(h) = self.sweep.lock().take() {
            h.abort();
        }
        if let Some(h) = self.listen.lock().take() {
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
        // The revision is assigned from the global sequence in-statement; a conflict returns no row.
        let row = sqlx::query(
            "INSERT INTO kv (key, value, revision, expires) \
             VALUES ($1,$2,nextval('kv_rev_seq')::text,$3) \
             ON CONFLICT (key) DO NOTHING RETURNING revision",
        )
        .bind(&item.key)
        .bind(&item.value)
        .bind(expiry_to_ms(item.expires))
        .fetch_optional(&self.pool)
        .await
        .map_err(map_db)?;
        let Some(row) = row else {
            return Err(Error::already_exists(format!("key exists: {}", item.key)));
        };
        item.revision = row.try_get("revision").map_err(map_db)?;
        self.emit(Event::Put(item.clone())).await?;
        Ok(item)
    }

    async fn put(&self, mut item: Item) -> Result<Item> {
        // `EXCLUDED.revision` is the sequence value computed for the attempted insert, so an update
        // reuses it (no double-nextval); `RETURNING` gives the final revision either way.
        let row = sqlx::query(
            "INSERT INTO kv (key, value, revision, expires) \
             VALUES ($1,$2,nextval('kv_rev_seq')::text,$3) \
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, \
             revision = EXCLUDED.revision, expires = EXCLUDED.expires RETURNING revision",
        )
        .bind(&item.key)
        .bind(&item.value)
        .bind(expiry_to_ms(item.expires))
        .fetch_one(&self.pool)
        .await
        .map_err(map_db)?;
        item.revision = row.try_get("revision").map_err(map_db)?;
        self.emit(Event::Put(item.clone())).await?;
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
        .await?;
        Ok(())
    }

    async fn delete_range(&self, start: &str, end: &str) -> Result<()> {
        let rows = sqlx::query("SELECT key FROM kv WHERE key >= $1 AND key < $2")
            .bind(start)
            .bind(end)
            .fetch_all(&self.pool)
            .await
            .map_err(map_db)?;
        let mut keys = Vec::with_capacity(rows.len());
        for row in rows {
            keys.push(row.try_get::<String, _>("key").map_err(map_db)?);
        }
        sqlx::query("DELETE FROM kv WHERE key >= $1 AND key < $2")
            .bind(start)
            .bind(end)
            .execute(&self.pool)
            .await
            .map_err(map_db)?;
        for key in keys {
            self.emit(Event::Delete { key }).await?;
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
        // The new revision is a fresh global sequence value assigned atomically with the guarded
        // update; no row returned means the expected revision did not match (someone else won).
        let row = sqlx::query(
            "UPDATE kv SET value = $1, revision = nextval('kv_rev_seq')::text, expires = $2 \
             WHERE key = $3 AND revision = $4 AND (expires IS NULL OR expires > $5) RETURNING revision",
        )
        .bind(&replace.value)
        .bind(expiry_to_ms(replace.expires))
        .bind(&expected.key)
        .bind(&expected.revision)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_db)?;
        let Some(row) = row else {
            return Err(Error::already_exists(format!(
                "compare-and-swap revision mismatch: {}",
                expected.key
            )));
        };
        replace.revision = row.try_get("revision").map_err(map_db)?;
        self.emit(Event::Put(replace.clone())).await?;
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
        if let Some(h) = self.listen.lock().take() {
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
mod tests {
    use super::*;
    use pw_test_support::{required, TestResult};

    // Owned by the PostgreSQL integration job, e.g.
    //   PATHWARD_TEST_PG_URL=postgres://localhost/pathwarden_test cargo test -p pw-backend-pg -- --ignored
    #[tokio::test]
    #[ignore = "requires PATHWARD_TEST_PG_URL and is owned by the PostgreSQL integration job"]
    async fn pg_backend_passes_conformance_when_available() -> TestResult {
        let url = std::env::var("PATHWARD_TEST_PG_URL")?;
        let backend = PgBackend::connect(&url).await?;
        // Start from a clean table.
        backend.delete_range("", "\u{10ffff}").await?;
        pw_backend::backendtest::run_conformance(backend.as_ref()).await?;
        Ok(())
    }

    /// Two backend handles against one database: revisions are shared and globally unique, so a
    /// concurrent compare-and-swap from different instances cannot both win (Requirement 7.3).
    #[tokio::test]
    #[ignore = "requires PATHWARD_TEST_PG_URL and is owned by the PostgreSQL integration job"]
    async fn two_handles_share_revisions_and_cas_is_exclusive() -> TestResult {
        let url = std::env::var("PATHWARD_TEST_PG_URL")?;
        let a = PgBackend::connect(&url).await?;
        let b = PgBackend::connect(&url).await?;
        a.delete_range("/twohandle/", "/twohandle0").await?;

        let item = a.create(Item::new("/twohandle/k", b"v0".to_vec())).await?;
        // Handle B reads the same revision handle A minted.
        assert_eq!(b.get("/twohandle/k").await?.revision, item.revision);

        // Concurrent CAS against the same expected revision from both handles: exactly one succeeds.
        let mut r1 = item.clone();
        r1.value = b"a".to_vec();
        let mut r2 = item.clone();
        r2.value = b"b".to_vec();
        let (res_a, res_b) = tokio::join!(
            a.compare_and_swap(item.clone(), r1),
            b.compare_and_swap(item.clone(), r2)
        );
        assert_ne!(res_a.is_ok(), res_b.is_ok(), "exactly one CAS must win");
        Ok(())
    }

    /// A watcher on one handle observes writes made through another handle, via the LISTEN/NOTIFY
    /// fan-out — the cross-instance watch guarantee (Requirement 7.1).
    #[tokio::test]
    #[ignore = "requires PATHWARD_TEST_PG_URL and is owned by the PostgreSQL integration job"]
    async fn cross_handle_watch_sees_other_instance_writes() -> TestResult {
        let url = std::env::var("PATHWARD_TEST_PG_URL")?;
        let a = PgBackend::connect(&url).await?;
        let b = PgBackend::connect(&url).await?;
        a.delete_range("/xwatch/", "/xwatch0").await?;

        let mut watcher = b.watch("/xwatch/").await?;
        // Let the LISTEN task establish its connection.
        tokio::time::sleep(Duration::from_millis(400)).await;
        a.put(Item::new("/xwatch/k", b"v".to_vec())).await?;

        let ev = tokio::time::timeout(Duration::from_secs(5), watcher.next())
            .await
            .map_err(|error| format!("cross-handle watch timed out: {error}"))?;
        let ev = required(ev, "cross-handle watcher closed before receiving an event")?;
        assert!(
            matches!(ev, Event::Put(_)),
            "watcher on handle B must see handle A's write"
        );
        Ok(())
    }
}
