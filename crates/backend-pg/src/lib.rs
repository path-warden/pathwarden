//! PostgreSQL [`Backend`] adapter (design.md §3.2, §14; Requirement 18.3-4).
//!
//! Mirrors the SQLite adapter's semantics with the Postgres dialect (`$N` placeholders, `BYTEA`,
//! `BIGINT` millisecond expiry, `ON CONFLICT` upsert) and adds the cross-instance coordination that
//! single-node backends cannot provide (Requirement 7): a transaction-held revision gate orders
//! shared-sequence revisions by commit, durable operation receipts recover retries, and committed
//! change rows back `LISTEN`/`NOTIFY` fan-out. TTL deletion takes the same writer gate. The adapter passes
//! `pw_backend::backendtest::run_conformance` (gated behind a live database via
//! `PATHWARD_TEST_PG_URL`).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use parking_lot::Mutex;
use pw_backend::{
    Backend, Batch, BatchReceipt, Change, ChangeCursor, Condition, ContinuityLoss, Event, Item,
    Mutation, MutationKind, MutationReceipt, PositionedWatch, Snapshot, WatchEvent, Watcher,
    DURABLE_LOG_MAX_AGE, DURABLE_LOG_MAX_BYTES, MAX_REPLAY_BYTES, MAX_REPLAY_EVENTS,
};
use pw_errs::{Error, Result};
use sqlx::postgres::{PgConnection, PgListener, PgPoolOptions};
use sqlx::{pool::PoolConnection, PgPool, Postgres, Row};
use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

const BROADCAST_CAPACITY: usize = 1024;
const NOTIFY_CHANNEL: &str = "pw_backend_";

// The millisecond-expiry conversions and sweep cadence are shared with the SQLite adapter so the two
// SQL backends cannot drift (Requirement 11.5).
use pw_backend_sql::{expiry_to_ms, ms_to_expiry, now_ms, SWEEP_INTERVAL};

fn map_db(e: sqlx::Error) -> Error {
    Error::unavailable(format!("postgres: {e}"))
}

/// Owns a PostgreSQL transaction without SQLx's cancellation window between sending BEGIN and
/// recording client-side transaction depth. The connection is marked for close if any transaction
/// operation is cancelled before its server response is received.
struct PgTransaction {
    connection: PoolConnection<Postgres>,
    armed: bool,
}

impl PgTransaction {
    async fn begin(pool: &PgPool) -> Result<Self> {
        let mut transaction = Self {
            connection: pool.acquire().await.map_err(map_db)?,
            armed: true,
        };
        sqlx::query("BEGIN")
            .execute(&mut *transaction.connection)
            .await
            .map_err(map_db)?;
        Ok(transaction)
    }

    async fn commit(mut self) -> Result<()> {
        sqlx::query("COMMIT")
            .execute(&mut *self.connection)
            .await
            .map_err(map_db)?;
        self.armed = false;
        Ok(())
    }

    async fn rollback(mut self) -> Result<()> {
        sqlx::query("ROLLBACK")
            .execute(&mut *self.connection)
            .await
            .map_err(map_db)?;
        self.armed = false;
        Ok(())
    }
}

impl std::ops::Deref for PgTransaction {
    type Target = PgConnection;

    fn deref(&self) -> &Self::Target {
        &self.connection
    }
}

impl std::ops::DerefMut for PgTransaction {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.connection
    }
}

impl Drop for PgTransaction {
    fn drop(&mut self) {
        if self.armed {
            self.connection.close_on_drop();
        }
    }
}

/// PostgreSQL-backed key-value store. Every mutation takes the singleton revision-row lock before
/// allocating from `kv_rev_seq`, so committed revisions are globally unique and monotonic across
/// instances. Sequence allocation alone would not establish commit order.
pub struct PgBackend {
    pool: PgPool,
    tx: broadcast::Sender<WatchSignal>,
    closed: Arc<AtomicBool>,
    listener_ready: Arc<AtomicBool>,
    sweep: Mutex<Option<JoinHandle<()>>>,
    listen: Mutex<Option<JoinHandle<()>>>,
}

impl PgBackend {
    /// Serialize CA initialization across Auth processes. A second initializer must not
    /// interpret the first one's in-flight genesis operation as an interrupted effect.
    pub async fn with_ca_bootstrap_lock<T>(
        &self,
        initialize: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let mut guard = PgTransaction::begin(&self.pool).await?;
        // Database-local key, distinct from the schema migration lock.
        sqlx::query("SELECT pg_advisory_xact_lock(810355262216)")
            .execute(&mut *guard)
            .await
            .map_err(map_db)?;
        let result = initialize.await;
        guard.commit().await?;
        result
    }

    /// Connect and initialize durable history before accepting subscribers.
    pub async fn connect(url: &str) -> Result<Arc<Self>> {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(url)
            .await
            .map_err(map_db)?;
        let mut schema = PgTransaction::begin(&pool).await?;
        sqlx::query("SELECT pg_advisory_xact_lock(810355262215)")
            .execute(&mut *schema)
            .await
            .map_err(map_db)?;
        for statement in [
            "CREATE TABLE IF NOT EXISTS backend_revision_gate (id BOOLEAN PRIMARY KEY CHECK (id), revision BIGINT NOT NULL DEFAULT 0)",
            // Take the DDL lock before the row gate: queued writers otherwise hold a
            // relation lock while waiting for our row, preventing the ALTER lock upgrade.
            "LOCK TABLE backend_revision_gate IN ACCESS EXCLUSIVE MODE",
            "INSERT INTO backend_revision_gate(id) VALUES(TRUE) ON CONFLICT DO NOTHING",
            "SELECT id FROM backend_revision_gate WHERE id=TRUE FOR UPDATE",
            "ALTER TABLE backend_revision_gate ADD COLUMN IF NOT EXISTS generation UUID NOT NULL DEFAULT gen_random_uuid()",
            "ALTER TABLE backend_revision_gate ADD COLUMN IF NOT EXISTS history_floor BIGINT NOT NULL DEFAULT 0",
            "ALTER TABLE backend_revision_gate ADD COLUMN IF NOT EXISTS log_bytes BIGINT NOT NULL DEFAULT 0",
            "CREATE TABLE IF NOT EXISTS kv (key TEXT COLLATE \"C\" PRIMARY KEY, value BYTEA NOT NULL, revision TEXT NOT NULL, expires BIGINT)",
            "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid='kv'::regclass AND attname='key' AND attcollation <> '\"C\"'::regcollation) THEN ALTER TABLE kv ALTER COLUMN key TYPE TEXT COLLATE \"C\"; END IF; END $$",
            "CREATE SEQUENCE IF NOT EXISTS kv_rev_seq",
            "CREATE TABLE IF NOT EXISTS backend_operations (operation_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, receipt JSONB NOT NULL)",
            "CREATE TABLE IF NOT EXISTS backend_changes (sequence BIGSERIAL PRIMARY KEY, operation_id TEXT NOT NULL, key TEXT NOT NULL, revision TEXT NOT NULL, deleted BOOLEAN NOT NULL, previous_revision TEXT, committed_at BIGINT NOT NULL, payload BYTEA, payload_bytes BIGINT NOT NULL DEFAULT 0)",
            "ALTER TABLE backend_changes ADD COLUMN IF NOT EXISTS previous_revision TEXT",
            "ALTER TABLE backend_changes ADD COLUMN IF NOT EXISTS committed_at BIGINT NOT NULL DEFAULT 0",
            "ALTER TABLE backend_changes ADD COLUMN IF NOT EXISTS payload BYTEA",
            "ALTER TABLE backend_changes ADD COLUMN IF NOT EXISTS payload_bytes BIGINT NOT NULL DEFAULT 0",
            "CREATE INDEX IF NOT EXISTS backend_changes_age ON backend_changes(committed_at,sequence)",
        ] {
            sqlx::query(statement).execute(&mut *schema).await.map_err(map_db)?;
        }
        // Older logs did not publish this cursor/payload contract. Reset explicitly instead of
        // inventing reconstructable history; receipts and live rows remain intact.
        let legacy: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM backend_changes WHERE payload IS NULL)",
        )
        .fetch_one(&mut *schema)
        .await
        .map_err(map_db)?;
        if legacy {
            sqlx::query("UPDATE backend_revision_gate SET generation=gen_random_uuid(), history_floor=GREATEST(history_floor,COALESCE((SELECT MAX(sequence) FROM backend_changes),0)), log_bytes=0 WHERE id=TRUE")
                .execute(&mut *schema).await.map_err(map_db)?;
            sqlx::query("DELETE FROM backend_changes")
                .execute(&mut *schema)
                .await
                .map_err(map_db)?;
        }
        sqlx::query("ALTER TABLE backend_changes DROP COLUMN IF EXISTS item")
            .execute(&mut *schema)
            .await
            .map_err(map_db)?;
        sqlx::query("ALTER TABLE backend_changes ALTER COLUMN payload SET NOT NULL")
            .execute(&mut *schema)
            .await
            .map_err(map_db)?;
        trim_changes(&mut schema, DURABLE_LOG_MAX_BYTES, oldest_history()).await?;
        schema.commit().await?;

        let mut listener = PgListener::connect(url).await.map_err(map_db)?;
        listener.eager_reconnect(false);
        let channel: String = sqlx::query_scalar("SELECT $1 || replace(generation::text,'-','') FROM backend_revision_gate WHERE id=TRUE")
            .bind(NOTIFY_CHANNEL).fetch_one(&pool).await.map_err(map_db)?;
        listener.listen(&channel).await.map_err(map_db)?;
        let (tx, _rx) = broadcast::channel(BROADCAST_CAPACITY);
        let backend = Arc::new(Self {
            pool: pool.clone(),
            tx: tx.clone(),
            closed: Arc::new(AtomicBool::new(false)),
            listener_ready: Arc::new(AtomicBool::new(true)),
            sweep: Mutex::new(None),
            listen: Mutex::new(None),
        });
        *backend.listen.lock() = Some(tokio::spawn(listen_loop(
            url.to_owned(),
            channel,
            listener,
            tx.clone(),
            backend.listener_ready.clone(),
        )));
        *backend.sweep.lock() = Some(tokio::spawn(sweep_loop(pool, tx)));
        Ok(backend)
    }
}

#[derive(Clone, Copy)]
enum WatchSignal {
    Changed,
    Lost(ContinuityLoss),
}

fn signal(tx: &broadcast::Sender<WatchSignal>, event: WatchSignal) {
    let _ = tx.send(event);
}

/// Every writer takes this gate before observing state or allocating a revision. A waiter whose
/// serializable snapshot predates the preceding commit must start a fresh transaction.
async fn begin_write(pool: &PgPool) -> Result<PgTransaction> {
    // Bound elapsed acquisition time, not the number of conflicts: a healthy competing writer
    // can commit many short transactions while this caller repeatedly refreshes its snapshot.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let mut transaction = PgTransaction::begin(pool).await?;
            sqlx::query("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
                .execute(&mut *transaction)
                .await
                .map_err(map_db)?;
            match sqlx::query("SELECT id FROM backend_revision_gate WHERE id=TRUE FOR UPDATE")
                .fetch_one(&mut *transaction)
                .await
            {
                Ok(_) => return Ok(transaction),
                Err(error)
                    if error
                        .as_database_error()
                        .and_then(|error| error.code())
                        .as_deref()
                        == Some("40001") =>
                {
                    transaction.rollback().await?;
                    tokio::task::yield_now().await;
                }
                Err(error) => return Err(map_db(error)),
            }
        }
    })
    .await
    .map_err(|_| Error::unavailable("postgres revision gate acquisition timed out"))?
}

async fn next_revision(transaction: &mut PgTransaction) -> Result<String> {
    sqlx::query_scalar("UPDATE backend_revision_gate SET revision=nextval('kv_rev_seq') WHERE id=TRUE RETURNING revision::text")
        .fetch_one(&mut **transaction).await.map_err(map_db)
}

async fn record_change(
    transaction: &mut PgTransaction,
    operation_id: &str,
    revision: &str,
    previous_revision: Option<&str>,
    event: &Event,
) -> Result<()> {
    let (generation, sequence): (String, i64) = sqlx::query_as(
        "SELECT generation::text,nextval(pg_get_serial_sequence('backend_changes','sequence')) FROM backend_revision_gate WHERE id=TRUE",
    ).fetch_one(&mut **transaction).await.map_err(map_db)?;
    let generation = uuid::Uuid::parse_str(&generation)
        .map_err(|error| Error::unavailable(format!("postgres history generation: {error}")))?;
    let sequence_u64 = u64::try_from(sequence)
        .map_err(|_| Error::unavailable("postgres history sequence exhausted"))?;
    let change = Change {
        cursor: ChangeCursor::from_backend_parts(generation, sequence_u64),
        operation_id: operation_id.to_owned(),
        commit_revision: revision.to_owned(),
        event: event.clone(),
        previous_revision: previous_revision.map(str::to_owned),
    };
    let bytes = change.encoded_len()?;
    let mut payload = Vec::with_capacity(bytes);
    serde_json::to_writer(&mut payload, &change)
        .map_err(|error| Error::internal(format!("postgres change encoding: {error}")))?;
    sqlx::query("INSERT INTO backend_changes(sequence,operation_id,key,revision,deleted,previous_revision,committed_at,payload,payload_bytes) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)")
        .bind(sequence).bind(operation_id).bind(event.key()).bind(revision)
        .bind(matches!(event, Event::Delete { .. })).bind(previous_revision).bind(now_ms())
        .bind(payload).bind(bytes as i64)
        .execute(&mut **transaction).await.map_err(map_db)?;
    sqlx::query("UPDATE backend_revision_gate SET log_bytes=log_bytes+$1 WHERE id=TRUE")
        .bind(bytes as i64)
        .execute(&mut **transaction)
        .await
        .map_err(map_db)?;
    Ok(())
}

struct LogState {
    generation: uuid::Uuid,
    revision: String,
    floor: i64,
    tail: i64,
}

impl LogState {
    fn cursor(&self) -> ChangeCursor {
        ChangeCursor::from_backend_parts(self.generation, self.tail as u64)
    }

    fn validate(&self, cursor: ChangeCursor) -> std::result::Result<i64, ContinuityLoss> {
        let (generation, sequence) = cursor.backend_parts();
        if generation != self.generation {
            return Err(ContinuityLoss::GenerationMismatch);
        }
        let sequence = i64::try_from(sequence).map_err(|_| ContinuityLoss::HistoryUnavailable)?;
        if sequence < self.floor || sequence > self.tail {
            return Err(ContinuityLoss::HistoryUnavailable);
        }
        Ok(sequence)
    }
}

async fn log_state(
    transaction: &mut PgTransaction,
    byte_limit: u64,
    oldest: i64,
) -> Result<LogState> {
    let row = sqlx::query("SELECT generation::text,revision::text,history_floor,log_bytes,COALESCE((SELECT MAX(sequence) FROM backend_changes),history_floor) AS tail FROM backend_revision_gate WHERE id=TRUE")
        .fetch_one(&mut **transaction).await.map_err(map_db)?;
    let generation: String = row.try_get("generation").map_err(map_db)?;
    let mut floor: i64 = row.try_get("history_floor").map_err(map_db)?;
    let expired: Option<i64> =
        // Keep the age range inside the subquery. Otherwise PostgreSQL's
        // generic MAX plan walks the sequence PK backwards through *all* live
        // history on every watch heartbeat when there is nothing to expire.
        sqlx::query_scalar("SELECT MAX(sequence) FROM (SELECT sequence FROM backend_changes WHERE committed_at<=$1 OFFSET 0) expired")
            .bind(oldest)
            .fetch_one(&mut **transaction)
            .await
            .map_err(map_db)?;
    if let Some(expired) = expired {
        floor = floor.max(expired);
    }
    let bytes: i64 = row.try_get("log_bytes").map_err(map_db)?;
    if bytes > byte_limit as i64 {
        let size_floor: Option<i64> = sqlx::query_scalar(
            "SELECT sequence FROM (SELECT sequence,SUM(payload_bytes) OVER (ORDER BY sequence) AS discarded FROM backend_changes) old WHERE discarded >= $1 ORDER BY sequence LIMIT 1",
        ).bind(bytes - byte_limit as i64).fetch_optional(&mut **transaction).await.map_err(map_db)?;
        let size_floor = size_floor.ok_or_else(|| {
            Error::unavailable("postgres history byte accounting is inconsistent")
        })?;
        floor = floor.max(size_floor);
    }
    Ok(LogState {
        generation: uuid::Uuid::parse_str(&generation)
            .map_err(|error| Error::unavailable(format!("postgres history generation: {error}")))?,
        revision: row.try_get("revision").map_err(map_db)?,
        floor,
        tail: row.try_get("tail").map_err(map_db)?,
    })
}

fn oldest_history() -> i64 {
    now_ms().saturating_sub(DURABLE_LOG_MAX_AGE.as_millis() as i64)
}

async fn trim_changes(
    transaction: &mut PgTransaction,
    byte_limit: u64,
    oldest: i64,
) -> Result<bool> {
    let state = log_state(transaction, byte_limit, oldest).await?;
    let removed: i64 = sqlx::query_scalar(
        "WITH removed AS (DELETE FROM backend_changes WHERE sequence<=$1 RETURNING payload_bytes), total AS (SELECT COALESCE(SUM(payload_bytes),0)::BIGINT AS bytes FROM removed) UPDATE backend_revision_gate SET history_floor=$1,log_bytes=log_bytes-total.bytes FROM total WHERE id=TRUE RETURNING total.bytes",
    ).bind(state.floor).fetch_one(&mut **transaction).await.map_err(map_db)?;
    Ok(removed != 0)
}

async fn commit_write(
    mut transaction: PgTransaction,
    tx: &broadcast::Sender<WatchSignal>,
    changed: bool,
) -> Result<()> {
    let trimmed = trim_changes(&mut transaction, DURABLE_LOG_MAX_BYTES, oldest_history()).await?;
    if changed || trimmed {
        // Payloads live only in the committed log. NOTIFY is a coalescible wakeup, not data.
        sqlx::query("SELECT pg_notify($1 || replace(generation::text,'-',''),'changed') FROM backend_revision_gate WHERE id=TRUE").bind(NOTIFY_CHANNEL)
            .execute(&mut *transaction).await.map_err(map_db)?;
    }
    transaction.commit().await?;
    if changed || trimmed {
        signal(tx, WatchSignal::Changed);
    }
    Ok(())
}

async fn sweep_once(pool: &PgPool, tx: &broadcast::Sender<WatchSignal>) -> Result<()> {
    let mut transaction = begin_write(pool).await?;
    // Hold one cutoff and one revision/operation for the entire drain. Selection and deletion are
    // one statement per bounded page under the writer gate, so a renewed row cannot be deleted or
    // produce a phantom Delete from an earlier expiry selection.
    let cutoff = now_ms();
    let mut operation_id = None;
    let mut revision = None;
    loop {
        let rows = sqlx::query(
            "WITH candidates AS MATERIALIZED (SELECT key,octet_length(key)+octet_length(revision) AS bytes FROM kv WHERE expires IS NOT NULL AND expires<=$1 ORDER BY key LIMIT $2), bounded AS (SELECT key,SUM(bytes) OVER (ORDER BY key) AS bytes FROM candidates), removed AS (DELETE FROM kv USING bounded WHERE kv.key=bounded.key AND bounded.bytes<=$3 RETURNING kv.key,kv.revision) SELECT key,revision FROM removed ORDER BY key",
        ).bind(cutoff).bind(MAX_REPLAY_EVENTS as i64).bind(MAX_REPLAY_BYTES as i64)
            .fetch_all(&mut *transaction).await.map_err(map_db)?;
        if rows.is_empty() {
            let remaining: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM kv WHERE expires IS NOT NULL AND expires<=$1)",
            )
            .bind(cutoff)
            .fetch_one(&mut *transaction)
            .await
            .map_err(map_db)?;
            if remaining {
                return Err(Error::bad_parameter(
                    "expired change exceeds replay byte limit",
                ));
            }
            break;
        }
        if operation_id.is_none() {
            operation_id = Some(uuid::Uuid::new_v4().to_string());
            revision = Some(next_revision(&mut transaction).await?);
        }
        let operation_id = operation_id
            .as_deref()
            .ok_or_else(|| Error::internal("missing sweep operation id"))?;
        let revision = revision
            .as_deref()
            .ok_or_else(|| Error::internal("missing sweep revision"))?;
        for row in rows {
            let previous_revision: String = row.try_get("revision").map_err(map_db)?;
            let event = Event::Delete {
                key: row.try_get("key").map_err(map_db)?,
            };
            record_change(
                &mut transaction,
                operation_id,
                revision,
                Some(&previous_revision),
                &event,
            )
            .await?;
        }
    }
    commit_write(transaction, tx, operation_id.is_some()).await?;
    Ok(())
}

async fn sweep_loop(pool: PgPool, tx: broadcast::Sender<WatchSignal>) {
    let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        ticker.tick().await;
        if let Err(error) = sweep_once(&pool, &tx).await {
            tracing::warn!(%error, "postgres TTL sweep failed");
            signal(&tx, WatchSignal::Lost(ContinuityLoss::OrderingUncertain));
        }
    }
}

/// `try_recv` exposes disconnects which `recv` would silently reconnect across.
async fn listen_loop(
    url: String,
    channel: String,
    mut listener: PgListener,
    tx: broadcast::Sender<WatchSignal>,
    ready: Arc<AtomicBool>,
) {
    loop {
        match listener.try_recv().await {
            Ok(Some(notification)) if notification.payload() == "changed" => {
                signal(&tx, WatchSignal::Changed);
                continue;
            }
            Ok(Some(_)) => {
                signal(
                    &tx,
                    WatchSignal::Lost(ContinuityLoss::MalformedNotification),
                );
                continue;
            }
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, "postgres notification listener disconnected"),
        }
        ready.store(false, Ordering::Release);
        signal(&tx, WatchSignal::Lost(ContinuityLoss::Disconnected));
        loop {
            match PgListener::connect(&url).await {
                Ok(mut replacement) => {
                    replacement.eager_reconnect(false);
                    match replacement.listen(&channel).await {
                        Ok(()) => {
                            listener = replacement;
                            ready.store(true, Ordering::Release);
                            break;
                        }
                        Err(error) => {
                            tracing::warn!(%error, "postgres listener resubscribe failed")
                        }
                    }
                }
                Err(error) => tracing::warn!(%error, "postgres listener reconnect failed"),
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

impl Drop for PgBackend {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        signal(&self.tx, WatchSignal::Lost(ContinuityLoss::BackendClosed));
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
        item.expires = ms_to_expiry(expiry_to_ms(item.expires));
        let receipt = self
            .conditional_batch(Batch {
                operation_id: uuid::Uuid::new_v4().to_string(),
                checks: vec![Condition::Absent {
                    key: item.key.clone(),
                }],
                writes: vec![Mutation::Put(item.clone())],
            })
            .await?;
        item.revision = receipt.commit_revision;
        Ok(item)
    }

    async fn put(&self, mut item: Item) -> Result<Item> {
        item.expires = ms_to_expiry(expiry_to_ms(item.expires));
        let receipt = self
            .conditional_batch(Batch {
                operation_id: uuid::Uuid::new_v4().to_string(),
                checks: Vec::new(),
                writes: vec![Mutation::Put(item.clone())],
            })
            .await?;
        item.revision = receipt.commit_revision;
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
        let mut transaction = begin_write(&self.pool).await?;
        let previous_revision: Option<String> =
            sqlx::query_scalar("DELETE FROM kv WHERE key=$1 RETURNING revision")
                .bind(key)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(map_db)?;
        let previous_revision =
            previous_revision.ok_or_else(|| Error::not_found(format!("key not found: {key}")))?;
        let revision = next_revision(&mut transaction).await?;
        let event = Event::Delete {
            key: key.to_string(),
        };
        record_change(
            &mut transaction,
            &uuid::Uuid::new_v4().to_string(),
            &revision,
            Some(&previous_revision),
            &event,
        )
        .await?;
        commit_write(transaction, &self.tx, true).await?;
        Ok(())
    }

    async fn delete_range(&self, start: &str, end: &str) -> Result<()> {
        let mut transaction = begin_write(&self.pool).await?;
        let operation_id = uuid::Uuid::new_v4().to_string();
        let mut revision = None;
        loop {
            // Metadata is byte-budgeted before materialization. All pages remain under this one
            // gate/transaction; no caller can observe a partially deleted logical range.
            let rows = sqlx::query(
                "WITH candidates AS MATERIALIZED (SELECT key,revision,octet_length(key)+octet_length(revision) AS bytes FROM kv WHERE key >= $1 AND key < $2 ORDER BY key LIMIT $3), bounded AS (SELECT key,revision,SUM(bytes) OVER (ORDER BY key) AS bytes FROM candidates) SELECT key,revision FROM bounded WHERE bytes <= $4 ORDER BY key",
            ).bind(start).bind(end).bind(MAX_REPLAY_EVENTS as i64).bind(MAX_REPLAY_BYTES as i64)
                .fetch_all(&mut *transaction).await.map_err(map_db)?;
            if rows.is_empty() {
                let remaining: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM kv WHERE key >= $1 AND key < $2)",
                )
                .bind(start)
                .bind(end)
                .fetch_one(&mut *transaction)
                .await
                .map_err(map_db)?;
                if remaining {
                    return Err(Error::bad_parameter(
                        "range change exceeds replay byte limit",
                    ));
                }
                break;
            }
            if revision.is_none() {
                revision = Some(next_revision(&mut transaction).await?);
            }
            let current = revision
                .as_deref()
                .ok_or_else(|| Error::internal("missing range revision"))?;
            for row in rows {
                let key: String = row.try_get("key").map_err(map_db)?;
                let previous_revision: String = row.try_get("revision").map_err(map_db)?;
                sqlx::query("DELETE FROM kv WHERE key=$1")
                    .bind(&key)
                    .execute(&mut *transaction)
                    .await
                    .map_err(map_db)?;
                record_change(
                    &mut transaction,
                    &operation_id,
                    current,
                    Some(&previous_revision),
                    &Event::Delete { key },
                )
                .await?;
            }
        }
        commit_write(transaction, &self.tx, revision.is_some()).await
    }

    async fn get_range(&self, start: &str, end: &str, limit: usize) -> Result<Vec<Item>> {
        let now = now_ms();
        // PostgreSQL treats LIMIT NULL as unbounded; zero is the backend's unbounded sentinel.
        let limit = if limit == 0 { None } else { Some(i64::try_from(limit).map_err(Error::bad_parameter)?) };
        let rows = sqlx::query(
            "SELECT key, value, revision, expires FROM kv \
             WHERE key >= $1 AND key < $2 AND (expires IS NULL OR expires > $3) ORDER BY key LIMIT $4",
        )
            .bind(start)
            .bind(end)
            .bind(now)
            .bind(limit)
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
        replace.expires = ms_to_expiry(expiry_to_ms(replace.expires));
        replace.key = expected.key.clone();
        let receipt = self
            .conditional_batch(Batch {
                operation_id: uuid::Uuid::new_v4().to_string(),
                checks: vec![Condition::Revision {
                    key: expected.key,
                    revision: expected.revision,
                }],
                writes: vec![Mutation::Put(replace.clone())],
            })
            .await?;
        replace.revision = receipt.commit_revision;
        Ok(replace)
    }

    async fn watermark(&self, checks: &[Condition]) -> Result<pw_backend::BackendWatermark> {
        let observed_at = tokio::time::Instant::now();
        if self.closed.load(Ordering::Acquire) || !self.listener_ready.load(Ordering::Acquire) {
            return Err(Error::unavailable("postgres watch authority is not ready"));
        }
        // Predicates and the committed cursor share one MVCC snapshot. Heartbeats do not
        // mutate authority and must not queue behind the exclusive mutation gate.
        let mut transaction = PgTransaction::begin(&self.pool).await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *transaction)
            .await
            .map_err(map_db)?;
        let now = now_ms();
        for check in checks {
            let key = match check {
                Condition::Absent { key }
                | Condition::Present { key }
                | Condition::Revision { key, .. } => key,
            };
            let row: Option<(String,)> = sqlx::query_as(
                "SELECT revision FROM kv WHERE key=$1 AND (expires IS NULL OR expires>$2)",
            )
            .bind(key)
            .bind(now)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(map_db)?;
            let valid = match check {
                Condition::Absent { .. } => row.is_none(),
                Condition::Present { .. } => row.is_some(),
                Condition::Revision { revision, .. } => {
                    row.as_ref().is_some_and(|(current,)| current == revision)
                }
            };
            if !valid {
                return Err(Error::already_exists(format!(
                    "conditional batch check failed: {key}"
                )));
            }
        }
        let state = log_state(&mut transaction, DURABLE_LOG_MAX_BYTES, oldest_history()).await?;
        transaction.commit().await?;
        Ok(pw_backend::BackendWatermark {
            cursor: state.cursor(),
            revision: state.revision,
            observed_at,
        })
    }
    async fn conditional_batch(&self, batch: Batch) -> Result<BatchReceipt> {
        let fingerprint = batch.fingerprint()?;
        let mut transaction = begin_write(&self.pool).await?;
        // Deduplication must follow gate acquisition: simultaneous retries see the first commit.
        if let Some(row) =
            sqlx::query("SELECT fingerprint,receipt FROM backend_operations WHERE operation_id=$1")
                .bind(&batch.operation_id)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(map_db)?
        {
            let old: String = row.try_get("fingerprint").map_err(map_db)?;
            if old != fingerprint {
                return Err(Error::already_exists(
                    "operation id reused with different request",
                ));
            }
            let receipt: sqlx::types::Json<BatchReceipt> =
                row.try_get("receipt").map_err(map_db)?;
            transaction.commit().await?;
            return Ok(receipt.0);
        }
        let now = now_ms();
        for check in &batch.checks {
            let key = match check {
                Condition::Absent { key }
                | Condition::Present { key }
                | Condition::Revision { key, .. } => key,
            };
            let row: Option<(String,)> = sqlx::query_as(
                "SELECT revision FROM kv WHERE key=$1 AND (expires IS NULL OR expires>$2)",
            )
            .bind(key)
            .bind(now)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(map_db)?;
            let matches = match check {
                Condition::Absent { .. } => row.is_none(),
                Condition::Present { .. } => row.is_some(),
                Condition::Revision { revision, .. } => {
                    row.as_ref().is_some_and(|(current,)| current == revision)
                }
            };
            if !matches {
                return Err(Error::already_exists(format!(
                    "conditional batch check failed: {key}"
                )));
            }
        }
        let mut prior = Vec::with_capacity(batch.writes.len());
        for mutation in &batch.writes {
            let key = match mutation {
                Mutation::Put(item) => &item.key,
                Mutation::Delete { key, .. } => key,
            };
            let state: Option<(String, Option<i64>)> =
                sqlx::query_as("SELECT revision,expires FROM kv WHERE key=$1")
                    .bind(key)
                    .fetch_optional(&mut *transaction)
                    .await
                    .map_err(map_db)?;
            if let Mutation::Delete {
                expected_revision: Some(expected),
                ..
            } = mutation
            {
                if state
                    .as_ref()
                    .is_none_or(|(revision, _)| revision != expected)
                {
                    return Err(Error::already_exists(format!(
                        "conditional delete revision mismatch: {key}"
                    )));
                }
            }
            prior.push(state);
        }
        let revision = next_revision(&mut transaction).await?;
        let mut receipts = Vec::with_capacity(batch.writes.len());
        for (mutation, state) in batch.writes.into_iter().zip(prior) {
            let previous_revision = state.as_ref().map(|(revision, _)| revision.as_str());
            let (event, kind) = match mutation {
                Mutation::Put(mut item) => {
                    let kind = if state
                        .as_ref()
                        .is_some_and(|(_, expires)| expires.is_none_or(|expiry| expiry > now))
                    {
                        MutationKind::Replaced
                    } else {
                        MutationKind::Created
                    };
                    item.revision = revision.clone();
                    item.expires = ms_to_expiry(expiry_to_ms(item.expires));
                    sqlx::query("INSERT INTO kv(key,value,revision,expires) VALUES($1,$2,$3,$4) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,revision=EXCLUDED.revision,expires=EXCLUDED.expires")
                        .bind(&item.key).bind(&item.value).bind(&revision).bind(expiry_to_ms(item.expires))
                        .execute(&mut *transaction).await.map_err(map_db)?;
                    (Event::Put(item), kind)
                }
                Mutation::Delete { key, .. } => {
                    if state.is_none() {
                        continue;
                    }
                    sqlx::query("DELETE FROM kv WHERE key=$1")
                        .bind(&key)
                        .execute(&mut *transaction)
                        .await
                        .map_err(map_db)?;
                    (Event::Delete { key }, MutationKind::Deleted)
                }
            };
            record_change(
                &mut transaction,
                &batch.operation_id,
                &revision,
                previous_revision,
                &event,
            )
            .await?;
            receipts.push(MutationReceipt {
                key: event.key().to_string(),
                revision: revision.clone(),
                kind,
            });
        }
        let receipt = BatchReceipt {
            operation_id: batch.operation_id,
            commit_revision: revision,
            mutations: receipts,
        };
        sqlx::query(
            "INSERT INTO backend_operations(operation_id,fingerprint,receipt) VALUES($1,$2,$3)",
        )
        .bind(&receipt.operation_id)
        .bind(fingerprint)
        .bind(sqlx::types::Json(&receipt))
        .execute(&mut *transaction)
        .await
        .map_err(map_db)?;
        commit_write(transaction, &self.tx, !receipt.mutations.is_empty()).await?;
        Ok(receipt)
    }

    async fn subscribe_after(
        &self,
        prefix: &str,
        cursor: Option<ChangeCursor>,
    ) -> Result<PositionedWatch> {
        let rx = self.tx.subscribe();
        if self.closed.load(Ordering::Acquire) || !self.listener_ready.load(Ordering::Acquire) {
            return Err(Error::unavailable("postgres watch authority is not ready"));
        }
        // The snapshot rows and replay cursor must agree, but neither mutates authority.
        // Use the same MVCC isolation as durable replay rather than blocking on writers.
        let mut transaction = PgTransaction::begin(&self.pool).await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *transaction)
            .await
            .map_err(map_db)?;
        let state = log_state(&mut transaction, DURABLE_LOG_MAX_BYTES, oldest_history()).await?;
        let snapshot = if let Some(cursor) = cursor {
            state.validate(cursor).map_err(|_| {
                Error::history_unavailable("postgres cursor is outside retained history")
            })?;
            None
        } else {
            let rows = sqlx::query("SELECT key,value,revision,expires FROM kv WHERE starts_with(key,$1) AND (expires IS NULL OR expires>$2) ORDER BY key")
                .bind(prefix).bind(now_ms()).fetch_all(&mut *transaction).await.map_err(map_db)?;
            let mut items = Vec::with_capacity(rows.len());
            for row in rows {
                items.push(Item {
                    key: row.try_get("key").map_err(map_db)?,
                    value: row.try_get("value").map_err(map_db)?,
                    revision: row.try_get("revision").map_err(map_db)?,
                    expires: ms_to_expiry(row.try_get("expires").map_err(map_db)?),
                });
            }
            Some(Snapshot {
                items,
                revision: state.revision.clone(),
                cursor: state.cursor(),
            })
        };
        transaction.commit().await?;
        Ok(PositionedWatch {
            snapshot,
            events: Box::new(PgWatcher {
                pool: self.pool.clone(),
                rx,
                prefix: prefix.to_owned(),
                cursor: cursor.unwrap_or_else(|| state.cursor()),
                pending: VecDeque::new(),
                closed: self.closed.clone(),
                ended: false,
            }),
        })
    }

    async fn close(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        signal(&self.tx, WatchSignal::Lost(ContinuityLoss::BackendClosed));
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
    pool: PgPool,
    rx: broadcast::Receiver<WatchSignal>,
    prefix: String,
    cursor: ChangeCursor,
    pending: VecDeque<WatchEvent>,
    closed: Arc<AtomicBool>,
    ended: bool,
}

impl PgWatcher {
    fn lose(&mut self, reason: ContinuityLoss) -> Option<WatchEvent> {
        self.ended = true;
        self.pending.clear();
        Some(WatchEvent::ContinuityLost {
            last_cursor: self.cursor,
            reason,
        })
    }
}

async fn read_replay(
    pool: &PgPool,
    prefix: &str,
    cursor: ChangeCursor,
) -> std::result::Result<VecDeque<WatchEvent>, ContinuityLoss> {
    let mut transaction = PgTransaction::begin(pool)
        .await
        .map_err(|_| ContinuityLoss::BackendUnavailable)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *transaction)
        .await
        .map_err(|_| ContinuityLoss::BackendUnavailable)?;
    let state = log_state(&mut transaction, DURABLE_LOG_MAX_BYTES, oldest_history())
        .await
        .map_err(|_| ContinuityLoss::BackendUnavailable)?;
    let sequence = state.validate(cursor)?;
    // Select sizes first. LIMIT alone would fetch as much as 1 GiB before a Rust byte check.
    let rows = sqlx::query(
        "WITH candidates AS MATERIALIZED (SELECT sequence,COALESCE(octet_length(payload)::BIGINT,$3::BIGINT+1) AS bytes FROM backend_changes WHERE sequence>$1 ORDER BY sequence LIMIT $2), bounded AS (SELECT sequence,SUM(bytes) OVER (ORDER BY sequence) AS bytes FROM candidates) SELECT c.sequence,c.payload,c.payload_bytes FROM backend_changes c JOIN bounded b USING(sequence) WHERE b.bytes<=$3 ORDER BY c.sequence",
    ).bind(sequence).bind(MAX_REPLAY_EVENTS as i64).bind(MAX_REPLAY_BYTES as i64)
        .fetch_all(&mut *transaction).await.map_err(|_| ContinuityLoss::BackendUnavailable)?;
    if rows.is_empty() && state.tail > sequence {
        return Err(ContinuityLoss::OrderingUncertain);
    }
    let mut events = VecDeque::with_capacity(rows.len());
    let mut examined = cursor;
    for row in rows {
        let sequence: i64 = row
            .try_get("sequence")
            .map_err(|_| ContinuityLoss::OrderingUncertain)?;
        let payload: Vec<u8> = row
            .try_get("payload")
            .map_err(|_| ContinuityLoss::OrderingUncertain)?;
        let bytes: i64 = row
            .try_get("payload_bytes")
            .map_err(|_| ContinuityLoss::OrderingUncertain)?;
        if bytes != payload.len() as i64 {
            return Err(ContinuityLoss::OrderingUncertain);
        }
        let change: Change =
            serde_json::from_slice(&payload).map_err(|_| ContinuityLoss::OrderingUncertain)?;
        examined = ChangeCursor::from_backend_parts(state.generation, sequence as u64);
        if change.cursor != examined {
            return Err(ContinuityLoss::OrderingUncertain);
        }
        if change.event.key().starts_with(prefix) {
            events.push_back(WatchEvent::Change(change));
        }
    }
    if examined != cursor
        && !matches!(events.back(), Some(WatchEvent::Change(change)) if change.cursor == examined)
    {
        events.push_back(WatchEvent::Watermark(examined));
    }
    transaction
        .commit()
        .await
        .map_err(|_| ContinuityLoss::BackendUnavailable)?;
    Ok(events)
}

#[async_trait]
impl Watcher for PgWatcher {
    async fn next(&mut self) -> Option<WatchEvent> {
        if self.ended {
            return None;
        }
        loop {
            if self.closed.load(Ordering::Acquire) {
                return self.lose(ContinuityLoss::BackendClosed);
            }
            loop {
                match self.rx.try_recv() {
                    Ok(WatchSignal::Changed) => {}
                    Ok(WatchSignal::Lost(reason)) => return self.lose(reason),
                    Err(broadcast::error::TryRecvError::Lagged(_)) => {
                        return self.lose(ContinuityLoss::Overflow)
                    }
                    Err(broadcast::error::TryRecvError::Closed) => {
                        return self.lose(ContinuityLoss::BackendClosed)
                    }
                    Err(broadcast::error::TryRecvError::Empty) => break,
                }
            }
            if let Some(event) = self.pending.pop_front() {
                match &event {
                    WatchEvent::Change(change) => self.cursor = change.cursor,
                    WatchEvent::Watermark(cursor) => self.cursor = *cursor,
                    WatchEvent::ContinuityLost { .. } => {}
                }
                return Some(event);
            }
            let replay = {
                let read = tokio::time::timeout(
                    Duration::from_secs(3),
                    read_replay(&self.pool, &self.prefix, self.cursor),
                );
                tokio::pin!(read);
                loop {
                    tokio::select! {
                        result = &mut read => break result.map_err(|_| ContinuityLoss::BackendUnavailable).and_then(|result| result),
                        wakeup = self.rx.recv() => match wakeup {
                            Ok(WatchSignal::Changed) => continue,
                            Ok(WatchSignal::Lost(reason)) => break Err(reason),
                            Err(broadcast::error::RecvError::Lagged(_)) => break Err(ContinuityLoss::Overflow),
                            Err(broadcast::error::RecvError::Closed) => break Err(ContinuityLoss::BackendClosed),
                        }
                    }
                }
            };
            match replay {
                Ok(events) if !events.is_empty() => {
                    self.pending = events;
                    continue;
                }
                Ok(_) => {}
                Err(reason) => return self.lose(reason),
            }
            // A lost wakeup never loses a committed transition: poll the durable log as well.
            tokio::select! {
                wakeup = self.rx.recv() => match wakeup {
                    Ok(WatchSignal::Changed) => {}
                    Ok(WatchSignal::Lost(reason)) => return self.lose(reason),
                    Err(broadcast::error::RecvError::Lagged(_)) => return self.lose(ContinuityLoss::Overflow),
                    Err(broadcast::error::RecvError::Closed) => return self.lose(ContinuityLoss::BackendClosed),
                },
                _ = tokio::time::sleep(Duration::from_millis(200)) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::AssertSqlSafe;
    use pw_test_support::{required, TestResult};

    // Owned by the PostgreSQL integration job, e.g.
    //   PATHWARD_TEST_PG_URL=postgres://localhost/pathwarden_test cargo test -p pw-backend-pg -- --ignored
    #[tokio::test]
    #[ignore = "requires PATHWARD_TEST_PG_URL and is owned by the PostgreSQL integration job"]
    async fn pg_backend_passes_conformance_when_available() -> TestResult {
        let url = std::env::var("PATHWARD_TEST_PG_URL")?;
        let backend = PgBackend::connect(&url).await?;
        // Never erase another concurrently running integration contract's keys.
        backend.delete_range("/conf/", "/conf0").await?;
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
        // A heartbeat observes a committed MVCC snapshot, not an in-flight writer's gate.
        // Holding that gate must not consume another replica's continuity deadline.
        let mut held = begin_write(&a.pool).await?;
        let unpublished = next_revision(&mut held).await?;
        sqlx::query("UPDATE kv SET revision=$1 WHERE key=$2")
            .bind(&unpublished)
            .bind(&item.key)
            .execute(&mut *held)
            .await?;
        let probe = tokio::time::timeout(
            Duration::from_secs(1),
            b.watermark(&[Condition::Revision {
                key: item.key.clone(),
                revision: item.revision.clone(),
            }]),
        ).await;
        let positioned = tokio::time::timeout(
            Duration::from_secs(1),
            b.subscribe_after("/twohandle/", None),
        ).await;
        held.rollback().await?;
        assert_ne!(probe??.revision, unpublished);
        let snapshot = required(positioned??.snapshot, "committed snapshot")?;
        assert_eq!(snapshot.items.len(), 1);
        assert_eq!(snapshot.items[0].revision, item.revision);
        assert_eq!(snapshot.items[0].value, b"v0");
        assert_ne!(snapshot.revision, unpublished);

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

    /// A positioned watcher on one handle observes durable writes made through another handle.
    #[tokio::test]
    #[ignore = "requires PATHWARD_TEST_PG_URL and is owned by the PostgreSQL integration job"]
    async fn cross_handle_watch_sees_other_instance_writes() -> TestResult {
        let url = std::env::var("PATHWARD_TEST_PG_URL")?;
        let a = PgBackend::connect(&url).await?;
        let b = PgBackend::connect(&url).await?;
        let prefix = format!("/xwatch/{}/", uuid::Uuid::new_v4());
        let positioned = b.subscribe_after(&prefix, None).await?;
        let mut watcher = positioned.events;
        let written = a
            .put(Item::new(format!("{prefix}k"), b"v".to_vec()))
            .await?;
        assert_eq!(
            next_test_change(watcher.as_mut()).await?.event,
            Event::Put(written)
        );
        Ok(())
    }

    async fn stop_test_sweeper(backend: &PgBackend) {
        let task = backend.sweep.lock().take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
    }

    async fn next_test_change(watcher: &mut dyn Watcher) -> TestResult<Change> {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match watcher.next().await {
                    Some(WatchEvent::Change(change)) => return Ok(change),
                    Some(WatchEvent::Watermark(_)) => {}
                    Some(WatchEvent::ContinuityLost { reason, .. }) => {
                        return Err(format!("unexpected continuity loss: {reason:?}").into());
                    }
                    None => return Err("watch closed before a committed change".into()),
                }
            }
        })
        .await?
    }

    async fn watch_test_scope() -> TestResult<(PgPool, String, String)> {
        let base = std::env::var("PATHWARD_TEST_PG_URL")?;
        let admin = PgPoolOptions::new()
            .max_connections(3)
            .connect(&base)
            .await?;
        let schema = format!("pw_t02_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await?;
        let separator = if base.contains('?') { '&' } else { '?' };
        let url = format!("{base}{separator}options=-c%20search_path%3D{schema}");
        Ok((admin, schema, url))
    }

    #[tokio::test]
    #[ignore = "requires PATHWARD_TEST_PG_URL; overlaps startup with live writers"]
    async fn reconnect_does_not_deadlock_queued_writers() -> TestResult {
        async fn wait_for_lock(pool: &PgPool, application: &str) -> TestResult {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let waiting: bool = sqlx::query_scalar(
                        "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=$1 AND wait_event_type='Lock')",
                    ).bind(application).fetch_one(pool).await?;
                    if waiting { return Ok(()); }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }).await?
        }

        let (admin, schema, url) = watch_test_scope().await?;
        let writer_name = format!("writer_{}", uuid::Uuid::new_v4().simple());
        let opener_name = format!("opener_{}", uuid::Uuid::new_v4().simple());
        let backend = PgBackend::connect(&format!("{url}&application_name={writer_name}")).await?;
        stop_test_sweeper(&backend).await;
        let held = begin_write(&backend.pool).await?;
        let reopen_url = format!("{url}&application_name={opener_name}");
        let reopening = tokio::spawn(async move { PgBackend::connect(&reopen_url).await });
        wait_for_lock(&admin, &opener_name).await?;
        let cancelled_backend = backend.clone();
        let cancelled = tokio::spawn(async move {
            cancelled_backend.put(Item::new("/reconnect/cancelled", b"must-not-commit".to_vec())).await
        });
        wait_for_lock(&admin, &writer_name).await?;
        cancelled.abort();
        assert!(cancelled.await.is_err_and(|error| error.is_cancelled()));
        let writer_backend = backend.clone();
        let writing = tokio::spawn(async move {
            writer_backend.put(Item::new("/reconnect/queued", b"committed".to_vec())).await
        });
        wait_for_lock(&admin, &writer_name).await?;
        held.rollback().await?;
        let reopened = tokio::time::timeout(Duration::from_secs(10), reopening).await???;
        let written = tokio::time::timeout(Duration::from_secs(10), writing).await???;
        assert_eq!(reopened.get(&written.key).await?, written);
        assert!(matches!(reopened.get("/reconnect/cancelled").await, Err(Error::NotFound(_))));
        reopened.close().await?;
        backend.close().await?;
        sqlx::query(AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE"))).execute(&admin).await?;
        admin.close().await;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires PATHWARD_TEST_PG_URL; terminates a real isolated LISTEN connection"]
    async fn listener_disconnect_replay_missing_wakeup_and_terminal_loss() -> TestResult {
        let (admin, schema, url) = watch_test_scope().await?;
        let a = PgBackend::connect(&url).await?;
        let application = format!("{schema}_reader");
        let b = PgBackend::connect(&format!("{url}&application_name={application}")).await?;
        stop_test_sweeper(&a).await;
        stop_test_sweeper(&b).await;
        let positioned = b.subscribe_after("/watch/", None).await?;
        let cursor = required(positioned.snapshot, "missing initial snapshot")?.cursor;
        let mut interrupted = positioned.events;
        let pid: i32 = sqlx::query_scalar(
            "SELECT pid FROM pg_stat_activity WHERE application_name=$1 AND query LIKE 'LISTEN %'",
        )
        .bind(&application)
        .fetch_one(&admin)
        .await?;
        let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .fetch_one(&admin)
            .await?;
        assert!(
            terminated,
            "the fault must interrupt the actual LISTEN connection"
        );
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(5), interrupted.next()).await?,
            Some(WatchEvent::ContinuityLost {
                reason: ContinuityLoss::Disconnected,
                ..
            })
        ));
        assert!(
            interrupted.next().await.is_none(),
            "loss is emitted exactly once"
        );
        let written = a
            .put(Item::new("/watch/reconnected", b"committed".to_vec()))
            .await?;
        tokio::time::timeout(Duration::from_secs(5), async {
            while !b.listener_ready.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        let mut replay = b.subscribe_after("/watch/", Some(cursor)).await?;
        assert!(replay.snapshot.is_none());
        assert_eq!(
            next_test_change(replay.events.as_mut()).await?.event,
            Event::Put(written)
        );

        let mut missed = b.subscribe_after("/watch/", None).await?;
        // Commit the real KV row and exact durable change, deliberately omitting both notification
        // paths. Recovery must use the log, never reconstruct the current row from a wakeup.
        let mut transaction = begin_write(&a.pool).await?;
        let revision = next_revision(&mut transaction).await?;
        let mut silent = Item::new("/watch/silent", b"original".to_vec());
        silent.revision = revision.clone();
        sqlx::query("INSERT INTO kv(key,value,revision) VALUES($1,$2,$3)")
            .bind(&silent.key)
            .bind(&silent.value)
            .bind(&revision)
            .execute(&mut *transaction)
            .await?;
        record_change(
            &mut transaction,
            "silent-commit",
            &revision,
            None,
            &Event::Put(silent.clone()),
        )
        .await?;
        transaction.commit().await?;
        let observed = next_test_change(missed.events.as_mut()).await?;
        assert_eq!(observed.event, Event::Put(silent));
        assert_eq!(observed.operation_id, "silent-commit");
        assert_eq!(observed.commit_revision, revision);

        let mut malformed = b.subscribe_after("/watch/", None).await?;
        let channel: String = sqlx::query_scalar("SELECT $1 || replace(generation::text,'-','') FROM backend_revision_gate WHERE id=TRUE")
            .bind(NOTIFY_CHANNEL).fetch_one(&a.pool).await?;
        sqlx::query("SELECT pg_notify($1,'invalid-notification')")
            .bind(channel)
            .execute(&a.pool)
            .await?;
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(5), malformed.events.next()).await?,
            Some(WatchEvent::ContinuityLost {
                reason: ContinuityLoss::MalformedNotification,
                ..
            })
        ));
        assert!(malformed.events.next().await.is_none());
        let mut closing = b.subscribe_after("/watch/", None).await?;
        b.close().await?;
        assert!(matches!(
            closing.events.next().await,
            Some(WatchEvent::ContinuityLost {
                reason: ContinuityLoss::BackendClosed,
                ..
            })
        ));
        assert!(closing.events.next().await.is_none());
        a.close().await?;
        sqlx::query(AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await?;
        admin.close().await;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires PATHWARD_TEST_PG_URL; tests durable byte/age retention and reopen"]
    async fn replay_bytes_retained_suffix_age_and_reopen() -> TestResult {
        let (admin, schema, url) = watch_test_scope().await?;
        let backend = PgBackend::connect(&url).await?;
        stop_test_sweeper(&backend).await;
        let start = required(
            backend.subscribe_after("/bytes/", None).await?.snapshot,
            "missing snapshot",
        )?
        .cursor;
        let mut expected = Vec::new();
        for index in 0..4 {
            expected.push(
                backend
                    .put(Item::new(format!("/bytes/{index}"), vec![1; 180_000]))
                    .await?,
            );
        }
        let first = read_replay(&backend.pool, "/bytes/", start)
            .await
            .map_err(|reason| format!("replay failed: {reason:?}"))?;
        let mut first_bytes = 0;
        let mut first_changes = Vec::new();
        for event in first {
            let WatchEvent::Change(change) = event else {
                return Err("unexpected first-page event".into());
            };
            first_bytes += change.encoded_len()?;
            first_changes.push(change);
        }
        assert_eq!(
            first_changes.len(),
            2,
            "page is byte-bounded, not merely row-bounded"
        );
        assert!(first_bytes <= MAX_REPLAY_BYTES);
        let middle = required(first_changes.last(), "missing first page")?.cursor;
        let second = read_replay(&backend.pool, "/bytes/", middle)
            .await
            .map_err(|reason| format!("replay failed: {reason:?}"))?;
        let mut suffix_bytes = 0;
        let mut suffix = Vec::new();
        for event in second {
            let WatchEvent::Change(change) = event else {
                return Err("unexpected suffix event".into());
            };
            suffix_bytes += change.encoded_len()?;
            suffix.push(change);
        }
        assert_eq!(suffix.len(), 2);
        assert!(suffix_bytes <= MAX_REPLAY_BYTES);
        for (change, expected) in first_changes.iter().chain(&suffix).zip(&expected) {
            assert_eq!(&change.event, &Event::Put(expected.clone()));
        }
        let mut transaction = begin_write(&backend.pool).await?;
        assert!(trim_changes(&mut transaction, suffix_bytes as u64, i64::MIN).await?);
        transaction.commit().await?;
        let (count, bytes): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*),COALESCE(SUM(payload_bytes),0)::BIGINT FROM backend_changes",
        )
        .fetch_one(&backend.pool)
        .await?;
        assert_eq!(count, 2, "retention preserves the maximal fitting suffix");
        assert_eq!(bytes, suffix_bytes as i64);
        assert!(matches!(
            backend.subscribe_after("/bytes/", Some(start)).await,
            Err(Error::HistoryUnavailable(_))
        ));
        assert!(
            backend
                .subscribe_after("/bytes/", Some(middle))
                .await?
                .snapshot
                .is_none(),
            "the cursor immediately preceding retained history is valid"
        );
        backend.close().await?;

        let reopened = PgBackend::connect(&url).await?;
        stop_test_sweeper(&reopened).await;
        let mut resumed = reopened.subscribe_after("/bytes/", Some(middle)).await?;
        assert_eq!(next_test_change(resumed.events.as_mut()).await?, suffix[0]);
        assert_eq!(next_test_change(resumed.events.as_mut()).await?, suffix[1]);
        let mut transaction = begin_write(&reopened.pool).await?;
        sqlx::query("UPDATE backend_changes SET committed_at=0")
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await?;
        assert!(
            matches!(
                reopened.subscribe_after("/bytes/", Some(middle)).await,
                Err(Error::HistoryUnavailable(_))
            ),
            "age is enforced even before maintenance deletes physical history"
        );
        let still_present: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM backend_changes")
            .fetch_one(&reopened.pool)
            .await?;
        assert_eq!(still_present, 2);
        sweep_once(&reopened.pool, &reopened.tx).await?;
        let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM backend_changes")
            .fetch_one(&reopened.pool)
            .await?;
        assert_eq!(
            remaining, 0,
            "idle retention must run without expired KV rows"
        );
        let reset = required(
            reopened.subscribe_after("/bytes/", None).await?.snapshot,
            "missing reset",
        )?;
        assert_eq!(reset.items, expected);
        let (generation, sequence) = reset.cursor.backend_parts();
        assert!(matches!(
            reopened
                .subscribe_after(
                    "/bytes/",
                    Some(ChangeCursor::from_backend_parts(generation, sequence + 1))
                )
                .await,
            Err(Error::HistoryUnavailable(_))
        ));
        reopened.close().await?;
        sqlx::query(AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await?;
        admin.close().await;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires PATHWARD_TEST_PG_URL; tests prefix paging and atomic large ranges"]
    async fn prefix_watermarks_do_not_skip_pages_and_large_ranges_share_commit() -> TestResult {
        let (admin, schema, url) = watch_test_scope().await?;
        let backend = PgBackend::connect(&url).await?;
        stop_test_sweeper(&backend).await;
        let mut positioned = backend.subscribe_after("/wanted/", None).await?;
        for start in [0, 512, 1024] {
            let end = (start + 512).min(1025);
            backend
                .conditional_batch(Batch {
                    operation_id: format!("seed-{start}"),
                    checks: Vec::new(),
                    writes: (start..end)
                        .map(|index| {
                            Mutation::Put(Item::new(format!("/excluded/{index:04}"), Vec::new()))
                        })
                        .collect(),
                })
                .await?;
        }
        let wanted = backend
            .put(Item::new("/wanted/last", b"last".to_vec()))
            .await?;
        let first = tokio::time::timeout(Duration::from_secs(5), positioned.events.next()).await?;
        let Some(WatchEvent::Watermark(page_cursor)) = first else {
            return Err("missing excluded-page watermark".into());
        };
        let change = next_test_change(positioned.events.as_mut()).await?;
        assert_eq!(change.event, Event::Put(wanted));
        assert!(
            page_cursor.backend_parts().1 < change.cursor.backend_parts().1,
            "a prefix watermark must not jump to the unexamined global tail"
        );

        let mut deletes = backend.subscribe_after("/excluded/", None).await?;
        assert_eq!(
            required(deletes.snapshot.take(), "missing range snapshot")?
                .items
                .len(),
            1025
        );
        backend.delete_range("/excluded/", "/excluded0").await?;
        let first = next_test_change(deletes.events.as_mut()).await?;
        let operation = first.operation_id.clone();
        let revision = first.commit_revision.clone();
        assert!(matches!(first.event, Event::Delete { .. }));
        for _ in 1..1025 {
            let change = next_test_change(deletes.events.as_mut()).await?;
            assert_eq!(change.operation_id, operation);
            assert_eq!(change.commit_revision, revision);
            assert!(change.previous_revision.is_some());
            assert!(matches!(change.event, Event::Delete { .. }));
        }
        assert!(backend
            .get_range("/excluded/", "/excluded0", 0)
            .await?
            .is_empty());
        backend.close().await?;
        sqlx::query(AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await?;
        admin.close().await;
        Ok(())
    }
    #[tokio::test]
    #[ignore = "requires PATHWARD_TEST_PG_URL; tests bounded multi-page TTL sweep atomicity"]
    async fn ttl_sweep_drains_pages_with_one_revision() -> TestResult {
        let (admin, schema, url) = watch_test_scope().await?;
        let backend = PgBackend::connect(&url).await?;
        stop_test_sweeper(&backend).await;
        let prefix = format!("/ttl/{}/", uuid::Uuid::new_v4());
        let mut prior = Vec::with_capacity(1025);
        for index in 0..1025 {
            prior.push(
                backend
                    .put(
                        Item::new(format!("{prefix}{index:04}"), vec![index as u8])
                            .with_expiry(std::time::SystemTime::UNIX_EPOCH),
                    )
                    .await?,
            );
        }
        sweep_once(&backend.pool, &backend.tx).await?;
        let rows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
            "SELECT key,operation_id,revision,previous_revision FROM backend_changes WHERE key LIKE $1 AND deleted ORDER BY key",
        ).bind(format!("{prefix}%")).fetch_all(&backend.pool).await?;
        assert_eq!(rows.len(), 1025);
        let operation = required(rows.first(), "missing sweep changes")?.1.clone();
        let revision = rows[0].2.clone();
        assert!(rows
            .iter()
            .all(|row| row.1 == operation && row.2 == revision));
        let expected: std::collections::HashMap<_, _> = prior
            .into_iter()
            .map(|item| (item.key, item.revision))
            .collect();
        for (key, _, _, previous) in rows {
            assert_eq!(previous.as_deref(), expected.get(&key).map(String::as_str));
        }
        assert_eq!(
            backend
                .get_range(&prefix, &format!("{prefix}0"), 0)
                .await?
                .len(),
            0
        );
        backend.close().await?;
        sqlx::query(AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await?;
        admin.close().await;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires PATHWARD_TEST_PG_URL; tests oversized physical TTL rows rollback"]
    async fn ttl_sweep_rejects_oversized_row_without_partial_commit() -> TestResult {
        let (admin, schema, url) = watch_test_scope().await?;
        let backend = PgBackend::connect(&url).await?;
        stop_test_sweeper(&backend).await;
        // Oversize a non-indexed revision: PostgreSQL rejects giant primary-key index entries
        // before the sweeper can see them. A preceding valid page must roll back too.
        let key = "/z-corrupt";
        sqlx::query(
            "INSERT INTO kv(key,value,revision,expires) VALUES('/a-valid-expired',$1,'prior',0)",
        )
        .bind(Vec::<u8>::new())
        .execute(&backend.pool)
        .await?;
        sqlx::query("INSERT INTO kv(key,value,revision,expires) VALUES($1,$2,$3,0)")
            .bind(key)
            .bind(Vec::<u8>::new())
            .bind("r".repeat(MAX_REPLAY_BYTES))
            .execute(&backend.pool)
            .await?;
        let before = backend
            .subscribe_after("/", None)
            .await?
            .snapshot
            .ok_or("missing initial snapshot")?;
        assert!(sweep_once(&backend.pool, &backend.tx).await.is_err());
        let present: i64 = sqlx::query_scalar("SELECT count(*) FROM kv")
            .fetch_one(&backend.pool)
            .await?;
        assert_eq!(present, 2, "every sweep page must roll back");
        let changes: i64 = sqlx::query_scalar("SELECT count(*) FROM backend_changes")
            .fetch_one(&backend.pool)
            .await?;
        assert_eq!(changes, 0);
        let after = backend
            .subscribe_after("/", None)
            .await?
            .snapshot
            .ok_or("missing final snapshot")?;
        assert_eq!(after.revision, before.revision);
        assert_eq!(after.cursor, before.cursor);
        backend.close().await?;
        sqlx::query(AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await?;
        admin.close().await;
        Ok(())
    }

    /// Invoked by the parent contract in independent OS processes, not an in-process race.
    #[tokio::test]
    #[ignore = "internal worker for two_process_atomic_commit_contract"]
    async fn pg_commit_worker() -> TestResult {
        let Ok(worker) = std::env::var("PW_BATCH_WORKER") else {
            return Ok(());
        };
        let backend = PgBackend::connect(&std::env::var("PATHWARD_TEST_PG_URL")?).await?;
        stop_test_sweeper(&backend).await;
        let barrier: i64 = std::env::var("PW_BATCH_BARRIER")?.parse()?;
        backend
            .put(Item::new(
                format!("/proof/ready/{worker}"),
                b"ready".to_vec(),
            ))
            .await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(barrier)
            .execute(&backend.pool)
            .await?;
        let shared = Batch {
            operation_id: "proof/shared".to_string(),
            checks: vec![Condition::Absent {
                key: "/proof/shared".to_string(),
            }],
            writes: vec![Mutation::Put(Item::new("/proof/shared", b"once".to_vec()))],
        };
        let receipt = backend.conditional_batch(shared).await?;
        backend
            .put(Item::new(
                format!("/proof/receipt/{worker}"),
                serde_json::to_vec(&receipt)?,
            ))
            .await?;
        let claim = backend
            .conditional_batch(Batch {
                operation_id: format!("proof/claim/{worker}"),
                checks: vec![Condition::Revision {
                    key: "/proof/claim".to_string(),
                    revision: std::env::var("PW_BATCH_EXPECTED")?,
                }],
                writes: vec![
                    Mutation::Put(Item::new("/proof/claim", worker.as_bytes().to_vec())),
                    Mutation::Put(Item::new(
                        format!("/proof/winner/{worker}"),
                        b"winner".to_vec(),
                    )),
                ],
            })
            .await;
        match claim {
            Ok(_) | Err(Error::AlreadyExists(_)) => {}
            Err(error) => return Err(error.into()),
        }
        for index in 0..16 {
            let key = format!("/proof/writes/{worker}/{index}");
            let item = backend.create(Item::new(&key, b"created".to_vec())).await?;
            let replacement = backend
                .compare_and_swap(item, Item::new(&key, b"replaced".to_vec()))
                .await?;
            assert_eq!(replacement.value, b"replaced");
            backend.put(Item::new(&key, b"put".to_vec())).await?;
            backend.delete(&key).await?;
        }
        backend.close().await?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires PATHWARD_TEST_PG_URL; launches two independent PostgreSQL clients"]
    async fn two_process_atomic_commit_contract() -> TestResult {
        let base_url = std::env::var("PATHWARD_TEST_PG_URL")?;
        let admin = PgPoolOptions::new()
            .max_connections(3)
            .connect(&base_url)
            .await?;
        let schema = format!("pw_t01_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await?;
        let separator = if base_url.contains('?') { '&' } else { '?' };
        let url = format!("{base_url}{separator}options=-c%20search_path%3D{schema}");
        let backend = PgBackend::connect(&url).await?;
        stop_test_sweeper(&backend).await;
        let claim = backend
            .create(Item::new("/proof/claim", b"unclaimed".to_vec()))
            .await?;
        let barrier_id = uuid::Uuid::new_v4().as_u128() as i64;
        let mut barrier = admin.acquire().await?;
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(barrier_id)
            .execute(&mut *barrier)
            .await?;
        let application = format!("worker_{schema}");
        let worker_url = format!("{url}&application_name={application}");
        let spawn = |worker: &str| -> std::io::Result<tokio::process::Child> {
            tokio::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "tests::pg_commit_worker",
                    "--ignored",
                    "--nocapture",
                ])
                .env("PATHWARD_TEST_PG_URL", &worker_url)
                .env("PW_BATCH_WORKER", worker)
                .env("PW_BATCH_BARRIER", barrier_id.to_string())
                .env("PW_BATCH_EXPECTED", &claim.revision)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()
        };
        let a = spawn("a")?;
        let b = spawn("b")?;
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let count: i64 =
                    sqlx::query_scalar("SELECT count(*) FROM kv WHERE key LIKE '/proof/ready/%'")
                        .fetch_one(&backend.pool)
                        .await?;
                if count == 2 {
                    break Ok::<(), sqlx::Error>(());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await??;

        // Reserve an earlier revision and force both independent writers to wait for its commit.
        let mut held = begin_write(&backend.pool).await?;
        let revision = next_revision(&mut held).await?;
        sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(barrier_id)
            .execute(&mut *barrier)
            .await?;
        drop(barrier);
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let waiting: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE application_name=$1 AND wait_event_type='Lock' AND query LIKE 'SELECT id FROM backend_revision_gate%'")
                    .bind(&application).fetch_one(&admin).await?;
                if waiting == 2 {
                    break Ok::<(), sqlx::Error>(());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await??;
        let visible: i64 =
            sqlx::query_scalar("SELECT count(*) FROM backend_changes WHERE revision=$1")
                .bind(&revision)
                .fetch_one(&backend.pool)
                .await?;
        assert_eq!(
            visible, 0,
            "an uncommitted revision must never appear in the durable log"
        );
        let mut first = Item::new("/proof/held", b"first".to_vec());
        first.revision = revision.clone();
        sqlx::query("INSERT INTO kv(key,value,revision) VALUES($1,$2,$3)")
            .bind(&first.key)
            .bind(&first.value)
            .bind(&revision)
            .execute(&mut *held)
            .await?;
        record_change(&mut held, "proof/held", &revision, None, &Event::Put(first)).await?;
        held.commit().await?;
        let (a, b) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(30), a.wait_with_output()),
            tokio::time::timeout(Duration::from_secs(30), b.wait_with_output()),
        );
        for output in [a??, b??] {
            assert!(
                output.status.success(),
                "worker failed:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        assert_eq!(
            backend.get("/proof/receipt/a").await?.value,
            backend.get("/proof/receipt/b").await?.value
        );
        assert_eq!(
            backend
                .get_range("/proof/winner/", "/proof/winner0", 0)
                .await?
                .len(),
            1
        );
        let rows: Vec<(String,)> =
            sqlx::query_as("SELECT revision FROM backend_changes ORDER BY sequence")
                .fetch_all(&backend.pool)
                .await?;
        let revisions: Vec<u64> = rows
            .into_iter()
            .map(|(revision,)| revision.parse())
            .collect::<std::result::Result<_, _>>()?;
        assert!(
            revisions.windows(2).all(|pair| pair[0] <= pair[1]),
            "commit log revisions must be monotonic across OS processes"
        );
        let duplicate_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM backend_changes WHERE operation_id='proof/shared'",
        )
        .fetch_one(&backend.pool)
        .await?;
        assert_eq!(
            duplicate_count, 1,
            "same-operation retry must not write or emit again"
        );

        // Reopen after the original process-facing handles have closed: receipts are durable.
        let saved: BatchReceipt =
            serde_json::from_slice(&backend.get("/proof/receipt/a").await?.value)?;
        backend.close().await?;
        let reopened = PgBackend::connect(&url).await?;
        stop_test_sweeper(&reopened).await;
        let replay = Batch {
            operation_id: "proof/shared".to_string(),
            checks: vec![Condition::Absent {
                key: "/proof/shared".to_string(),
            }],
            writes: vec![Mutation::Put(Item::new("/proof/shared", b"once".to_vec()))],
        };
        assert_eq!(reopened.conditional_batch(replay.clone()).await?, saved);
        let mut changed = replay;
        changed.writes = vec![Mutation::Put(Item::new(
            "/proof/shared",
            b"different".to_vec(),
        ))];
        assert!(matches!(
            reopened.conditional_batch(changed).await,
            Err(Error::AlreadyExists(_))
        ));
        let failed = Batch {
            operation_id: "proof/rollback".to_string(),
            checks: Vec::new(),
            writes: vec![
                Mutation::Put(Item::new("/proof/partial", b"forbidden".to_vec())),
                Mutation::Delete {
                    key: "/proof/shared".to_string(),
                    expected_revision: Some("stale".to_string()),
                },
            ],
        };
        assert!(matches!(
            reopened.conditional_batch(failed).await,
            Err(Error::AlreadyExists(_))
        ));
        assert!(matches!(
            reopened.get("/proof/partial").await,
            Err(Error::NotFound(_))
        ));
        let failed_changes: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM backend_changes WHERE operation_id='proof/rollback'",
        )
        .fetch_one(&reopened.pool)
        .await?;
        assert_eq!(failed_changes, 0);
        let expired = reopened
            .put(
                Item::new("/proof/expired", b"old".to_vec())
                    .with_expiry(std::time::SystemTime::UNIX_EPOCH),
            )
            .await?;
        let deleted = reopened
            .conditional_batch(Batch {
                operation_id: "proof/expired-delete".to_string(),
                checks: Vec::new(),
                writes: vec![Mutation::Delete {
                    key: expired.key,
                    expected_revision: Some(expired.revision),
                }],
            })
            .await?;
        assert_eq!(deleted.mutations[0].kind, MutationKind::Deleted);
        let stale = reopened
            .put(
                Item::new("/proof/renewed", b"expired".to_vec())
                    .with_expiry(std::time::SystemTime::UNIX_EPOCH),
            )
            .await?;
        let renewed = reopened
            .put(Item::new("/proof/renewed", b"renewed".to_vec()))
            .await?;
        assert!(matches!(
            reopened
                .conditional_batch(Batch {
                    operation_id: "proof/stale-expiry".to_string(),
                    checks: Vec::new(),
                    writes: vec![Mutation::Delete {
                        key: stale.key,
                        expected_revision: Some(stale.revision)
                    }],
                })
                .await,
            Err(Error::AlreadyExists(_))
        ));
        reopened
            .put(
                Item::new("/proof/sweep", b"expired".to_vec())
                    .with_expiry(std::time::SystemTime::UNIX_EPOCH),
            )
            .await?;
        sweep_once(&reopened.pool, &reopened.tx).await?;
        assert_eq!(reopened.get("/proof/renewed").await?, renewed);
        assert!(matches!(
            reopened.get("/proof/sweep").await,
            Err(Error::NotFound(_))
        ));
        let phantom_deletes: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM backend_changes WHERE key='/proof/renewed' AND deleted",
        )
        .fetch_one(&reopened.pool)
        .await?;
        assert_eq!(
            phantom_deletes, 0,
            "renewal must prevent both deletion and phantom change rows"
        );
        reopened.close().await?;
        sqlx::query(AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await?;
        admin.close().await;
        Ok(())
    }
}
