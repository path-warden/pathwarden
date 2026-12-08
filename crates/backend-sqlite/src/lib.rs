//! SQLite backend with atomic mutations and durable positioned snapshot-plus-tail subscriptions.
//! `BEGIN IMMEDIATE` serializes writers; read transactions bind snapshots to their durable cursor.
//! replay reads immutable committed records in a single read transaction and also polls the log.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use futures::TryStreamExt;
use parking_lot::Mutex;
use pw_backend::{
    Backend, Batch, BatchReceipt, Change, ChangeCursor, Condition, ContinuityLoss, Event, Item,
    Mutation, MutationKind, MutationReceipt, PositionedWatch, Snapshot, WatchEvent, Watcher,
    DURABLE_LOG_MAX_AGE, DURABLE_LOG_MAX_BYTES, MAX_REPLAY_BYTES, MAX_REPLAY_EVENTS,
};
use pw_backend_sql::{expiry_to_ms, ms_to_expiry, now_ms, SWEEP_INTERVAL};
use pw_errs::{Error, Result};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{query, AssertSqlSafe, Connection, Row, SqlitePool};
use sqlx_core::transaction::TransactionManager;
use std::collections::VecDeque;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use uuid::Uuid;

const BROADCAST_CAPACITY: usize = 1024;

fn map_db(error: sqlx::Error) -> Error {
    Error::unavailable(format!("sqlite: {error}"))
}

fn prefix_upper_bound(prefix: &str) -> Option<String> {
    let mut end = prefix.to_owned();
    while let Some(last) = end.pop() {
        let next = u32::from(last) + 1;
        let next = if next == 0xd800 { 0xe000 } else { next };
        if let Some(next) = char::from_u32(next) {
            end.push(next);
            return Some(end);
        }
    }
    None
}

#[derive(Clone, Copy)]
enum WatchSignal {
    Changed,
    Lost(ContinuityLoss),
}

fn signal(tx: &broadcast::Sender<WatchSignal>, value: WatchSignal) {
    let _ = tx.send(value);
}

pub struct SqliteBackend {
    pool: SqlitePool,
    // Queue SQLite's single writer before borrowing a connection; queued writes
    // must not consume the reader capacity needed for authority observations.
    writer: Arc<tokio::sync::Mutex<()>>,
    tx: broadcast::Sender<WatchSignal>,
    sweep: Mutex<Option<JoinHandle<()>>>,
    closed: Arc<AtomicBool>,
}

fn pool_options() -> SqlitePoolOptions {
    SqlitePoolOptions::new().after_release(|connection, _| {
        Box::pin(async move {
            // Custom BEGIN acknowledges the worker before awaiting lock_handle().
            // Cancellation there precedes SQLx's Transaction rollback guard. Repair
            // that unowned transaction before reuse, preserving in-memory databases
            // and avoiding detached tasks for every ordinary transaction.
            if connection.is_in_transaction() {
                <sqlx::Sqlite as sqlx::Database>::TransactionManager::rollback(connection).await?;
            }
            Ok(true)
        })
    })
}

impl SqliteBackend {
    pub async fn open(path: &str) -> Result<Arc<Self>> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .journal_mode(SqliteJournalMode::Wal)
            .create_if_missing(true);
        let pool = pool_options().connect_with(options).await.map_err(map_db)?;
        Self::from_pool(pool).await
    }

    pub async fn memory() -> Result<Arc<Self>> {
        let options = SqliteConnectOptions::from_str("sqlite::memory:").map_err(map_db)?;
        let pool = pool_options()
            .max_connections(1)
            .connect_with(options)
            .await
            .map_err(map_db)?;
        Self::from_pool(pool).await
    }

    async fn from_pool(pool: SqlitePool) -> Result<Arc<Self>> {
        let mut transaction = pool.begin_with("BEGIN IMMEDIATE").await.map_err(map_db)?;
        for statement in [
            "CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY,value BLOB NOT NULL,revision TEXT NOT NULL,expires INTEGER)",
            "CREATE INDEX IF NOT EXISTS kv_expiry ON kv(expires,key) WHERE expires IS NOT NULL",
            "CREATE TABLE IF NOT EXISTS backend_revision_gate (id INTEGER PRIMARY KEY CHECK(id=1),generation TEXT NOT NULL,revision INTEGER NOT NULL,floor INTEGER NOT NULL DEFAULT 0,sequence INTEGER NOT NULL DEFAULT 0,log_bytes INTEGER NOT NULL DEFAULT 0)",
            "CREATE TABLE IF NOT EXISTS backend_changes (sequence INTEGER PRIMARY KEY,generation TEXT NOT NULL,operation_id TEXT NOT NULL,commit_revision TEXT NOT NULL,event BLOB NOT NULL,previous_revision TEXT,created_ms INTEGER NOT NULL,payload_bytes INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS backend_operations (operation_id TEXT PRIMARY KEY,fingerprint TEXT NOT NULL,receipt BLOB NOT NULL)",
            "CREATE INDEX IF NOT EXISTS backend_changes_age ON backend_changes(created_ms,sequence)",
        ] {
            sqlx::query(statement).execute(&mut *transaction).await.map_err(map_db)?;
        }
        let columns = sqlx::query("PRAGMA table_info(backend_revision_gate)")
            .fetch_all(&mut *transaction)
            .await
            .map_err(map_db)?;
        let mut names = Vec::with_capacity(columns.len());
        for column in columns {
            names.push(column.try_get::<String, _>("name").map_err(map_db)?);
        }
        let old_history = names.iter().any(|name| name == "floor_ms")
            || !names.iter().any(|name| name == "sequence");
        for name in ["floor", "sequence", "log_bytes"] {
            if !names.iter().any(|existing| existing == name) {
                query(AssertSqlSafe(format!(
                    "ALTER TABLE backend_revision_gate ADD COLUMN {name} INTEGER NOT NULL DEFAULT 0"
                )))
                .execute(&mut *transaction)
                .await
                .map_err(map_db)?;
            }
        }
        if names.iter().any(|name| name == "floor_ms") {
            sqlx::query("ALTER TABLE backend_revision_gate DROP COLUMN floor_ms")
                .execute(&mut *transaction)
                .await
                .map_err(map_db)?;
        }
        sqlx::query(
            "INSERT OR IGNORE INTO backend_revision_gate(id,generation,revision) VALUES(1,?,0)",
        )
        .bind(Uuid::new_v4().to_string())
        .execute(&mut *transaction)
        .await
        .map_err(map_db)?;
        if old_history {
            // The old schema conflated revision and event position. Preserve live rows/receipts,
            // but explicitly invalidate those ambiguous cursors rather than manufacture history.
            sqlx::query("DELETE FROM backend_changes")
                .execute(&mut *transaction)
                .await
                .map_err(map_db)?;
            sqlx::query("UPDATE backend_revision_gate SET generation=?,floor=0,sequence=0,log_bytes=0 WHERE id=1")
                .bind(Uuid::new_v4().to_string()).execute(&mut *transaction).await.map_err(map_db)?;
        }
        trim_changes(&mut transaction, DURABLE_LOG_MAX_BYTES, oldest_history()).await?;
        transaction.commit().await.map_err(map_db)?;
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        let writer = Arc::new(tokio::sync::Mutex::new(()));
        let backend = Arc::new(Self {
            pool: pool.clone(),
            writer: writer.clone(),
            tx: tx.clone(),
            sweep: Mutex::new(None),
            closed: Arc::new(AtomicBool::new(false)),
        });
        *backend.sweep.lock() = Some(tokio::spawn(sweep_loop(pool, tx, writer)));
        Ok(backend)
    }

    async fn next_revision(
        transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    ) -> Result<String> {
        sqlx::query_scalar("UPDATE backend_revision_gate SET revision=revision+1 WHERE id=1 AND revision<9223372036854775807 RETURNING generation || ':' || revision")
            .fetch_one(&mut **transaction).await.map_err(map_db)
    }
}

struct LogState {
    generation: Uuid,
    revision: String,
    sequence: i64,
    floor: i64,
}

impl LogState {
    fn cursor(&self) -> ChangeCursor {
        ChangeCursor::from_backend_parts(self.generation, self.sequence as u64)
    }

    fn validate(&self, cursor: ChangeCursor) -> std::result::Result<i64, ContinuityLoss> {
        let (generation, sequence) = cursor.backend_parts();
        if generation != self.generation {
            return Err(ContinuityLoss::GenerationMismatch);
        }
        let sequence = i64::try_from(sequence).map_err(|_| ContinuityLoss::HistoryUnavailable)?;
        if sequence < self.floor || sequence > self.sequence {
            return Err(ContinuityLoss::HistoryUnavailable);
        }
        Ok(sequence)
    }
}

fn oldest_history() -> i64 {
    now_ms().saturating_sub(DURABLE_LOG_MAX_AGE.as_millis() as i64)
}

async fn log_state(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    byte_limit: u64,
    oldest: i64,
) -> Result<LogState> {
    let row = sqlx::query(
        "SELECT generation,revision,sequence,floor,log_bytes FROM backend_revision_gate WHERE id=1",
    )
    .fetch_one(&mut **transaction)
    .await
    .map_err(map_db)?;
    let generation: String = row.try_get("generation").map_err(map_db)?;
    let revision: i64 = row.try_get("revision").map_err(map_db)?;
    let mut floor: i64 = row.try_get("floor").map_err(map_db)?;
    // MAX(rowid) otherwise scans the entire live history backwards when nothing
    // has expired. Keep every watcher heartbeat on the covering age index.
    let expired: Option<i64> =
        sqlx::query_scalar("SELECT MAX(sequence) FROM backend_changes INDEXED BY backend_changes_age WHERE created_ms<=?")
            .bind(oldest)
            .fetch_one(&mut **transaction)
            .await
            .map_err(map_db)?;
    if let Some(expired) = expired {
        floor = floor.max(expired);
    }
    let bytes: i64 = row.try_get("log_bytes").map_err(map_db)?;
    if bytes > byte_limit as i64 {
        // Stop at the removal boundary. Sorting a cumulative-window result scans
        // all retained history even when only its oldest record exceeds the cap.
        let mut remaining = bytes - byte_limit as i64;
        let mut rows = sqlx::query_as::<_, (i64, i64)>(
            "SELECT sequence,payload_bytes FROM backend_changes ORDER BY sequence",
        )
        .fetch(&mut **transaction);
        while remaining > 0 {
            let (sequence, payload_bytes) = rows
                .try_next()
                .await
                .map_err(map_db)?
                .ok_or_else(|| Error::unavailable("history byte accounting exceeds retained records"))?;
            remaining -= payload_bytes;
            floor = floor.max(sequence);
        }
    }
    Ok(LogState {
        generation: Uuid::parse_str(&generation)
            .map_err(|error| Error::unavailable(format!("sqlite history generation: {error}")))?,
        revision: format!("{generation}:{revision}"),
        sequence: row.try_get("sequence").map_err(map_db)?,
        floor,
    })
}

async fn trim_changes(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    byte_limit: u64,
    oldest: i64,
) -> Result<bool> {
    let state = log_state(transaction, byte_limit, oldest).await?;
    let removed: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(payload_bytes),0) FROM backend_changes WHERE sequence<=?",
    )
    .bind(state.floor)
    .fetch_one(&mut **transaction)
    .await
    .map_err(map_db)?;
    sqlx::query("DELETE FROM backend_changes WHERE sequence<=?")
        .bind(state.floor)
        .execute(&mut **transaction)
        .await
        .map_err(map_db)?;
    sqlx::query("UPDATE backend_revision_gate SET floor=?,log_bytes=log_bytes-? WHERE id=1")
        .bind(state.floor)
        .bind(removed)
        .execute(&mut **transaction)
        .await
        .map_err(map_db)?;
    Ok(removed != 0)
}

async fn record_change(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    operation_id: &str,
    revision: &str,
    previous_revision: Option<&str>,
    event: &Event,
) -> Result<()> {
    let (generation, sequence): (String, i64) = sqlx::query_as("UPDATE backend_revision_gate SET sequence=sequence+1 WHERE id=1 AND sequence<9223372036854775807 RETURNING generation,sequence")
        .fetch_one(&mut **transaction).await.map_err(map_db)?;
    let generation_uuid = Uuid::parse_str(&generation)
        .map_err(|error| Error::unavailable(format!("sqlite history generation: {error}")))?;
    let change = Change {
        cursor: ChangeCursor::from_backend_parts(generation_uuid, sequence as u64),
        operation_id: operation_id.to_owned(),
        commit_revision: revision.to_owned(),
        event: event.clone(),
        previous_revision: previous_revision.map(str::to_owned),
    };
    let bytes = change.encoded_len()?;
    let mut payload = Vec::with_capacity(bytes);
    serde_json::to_writer(&mut payload, &change)
        .map_err(|error| Error::internal(format!("sqlite change encoding: {error}")))?;
    sqlx::query("INSERT INTO backend_changes(sequence,generation,operation_id,commit_revision,event,previous_revision,created_ms,payload_bytes) VALUES(?,?,?,?,?,?,?,?)")
        .bind(sequence).bind(generation).bind(operation_id).bind(revision).bind(payload)
        .bind(previous_revision).bind(now_ms()).bind(bytes as i64)
        .execute(&mut **transaction).await.map_err(map_db)?;
    sqlx::query("UPDATE backend_revision_gate SET log_bytes=log_bytes+? WHERE id=1")
        .bind(bytes as i64)
        .execute(&mut **transaction)
        .await
        .map_err(map_db)?;
    Ok(())
}

async fn commit_write(
    mut transaction: sqlx::Transaction<'_, sqlx::Sqlite>,
    tx: &broadcast::Sender<WatchSignal>,
    changed: bool,
) -> Result<()> {
    let trimmed = trim_changes(&mut transaction, DURABLE_LOG_MAX_BYTES, oldest_history()).await?;
    transaction.commit().await.map_err(map_db)?;
    if changed || trimmed {
        signal(tx, WatchSignal::Changed);
    }
    Ok(())
}

async fn sweep_once(
    pool: &SqlitePool,
    tx: &broadcast::Sender<WatchSignal>,
    writer: &tokio::sync::Mutex<()>,
) -> Result<()> {
    let _writer = writer.lock().await;
    let mut transaction = pool.begin_with("BEGIN IMMEDIATE").await.map_err(map_db)?;
    let cutoff = now_ms();
    let mut revision: Option<String> = None;
    let operation = Uuid::new_v4().to_string();
    loop {
        // Bound metadata in SQL before materializing rows. All pages remain in this
        // transaction; record_change separately enforces each encoded record's byte limit.
        let rows = sqlx::query(
            "WITH candidates AS MATERIALIZED (
                 SELECT key,revision,expires,length(CAST(key AS BLOB))+length(CAST(revision AS BLOB)) AS bytes
                 FROM kv WHERE expires IS NOT NULL AND expires<=?1 ORDER BY expires,key LIMIT ?2
             ), bounded AS (
                 SELECT key,revision,expires,SUM(bytes) OVER (ORDER BY expires,key) AS bytes FROM candidates
             ) SELECT key,revision FROM bounded WHERE bytes<=?3 ORDER BY expires,key",
        )
        .bind(cutoff).bind(MAX_REPLAY_EVENTS as i64).bind(MAX_REPLAY_BYTES as i64)
        .fetch_all(&mut *transaction).await.map_err(map_db)?;
        if rows.is_empty() {
            let remaining: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM kv WHERE expires IS NOT NULL AND expires<=?)",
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
        if revision.is_none() {
            revision = Some(SqliteBackend::next_revision(&mut transaction).await?);
        }
        let current = revision
            .as_deref()
            .ok_or_else(|| Error::internal("missing sweep revision"))?;
        for row in rows {
            let key: String = row.try_get("key").map_err(map_db)?;
            let previous: String = row.try_get("revision").map_err(map_db)?;
            sqlx::query("DELETE FROM kv WHERE key=?")
                .bind(&key)
                .execute(&mut *transaction)
                .await
                .map_err(map_db)?;
            record_change(
                &mut transaction,
                &operation,
                current,
                Some(&previous),
                &Event::Delete { key },
            )
            .await?;
        }
    }
    commit_write(transaction, tx, revision.is_some()).await
}

async fn sweep_loop(
    pool: SqlitePool,
    tx: broadcast::Sender<WatchSignal>,
    writer: Arc<tokio::sync::Mutex<()>>,
) {
    let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        ticker.tick().await;
        if let Err(error) = sweep_once(&pool, &tx, &writer).await {
            tracing::warn!(%error, "sqlite TTL/history maintenance failed");
            signal(&tx, WatchSignal::Lost(ContinuityLoss::OrderingUncertain));
        }
    }
}

impl Drop for SqliteBackend {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        signal(&self.tx, WatchSignal::Lost(ContinuityLoss::BackendClosed));
        if let Some(handle) = self.sweep.lock().take() {
            handle.abort();
        }
    }
}

#[async_trait]
impl Backend for SqliteBackend {
    async fn create(&self, mut item: Item) -> Result<Item> {
        item.expires = ms_to_expiry(expiry_to_ms(item.expires));
        let receipt = self
            .conditional_batch(Batch {
                operation_id: Uuid::new_v4().to_string(),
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
                operation_id: Uuid::new_v4().to_string(),
                checks: Vec::new(),
                writes: vec![Mutation::Put(item.clone())],
            })
            .await?;
        item.revision = receipt.commit_revision;
        Ok(item)
    }

    async fn get(&self, key: &str) -> Result<Item> {
        let row = sqlx::query("SELECT key,value,revision,expires FROM kv WHERE key=? AND (expires IS NULL OR expires>?)")
            .bind(key).bind(now_ms()).fetch_optional(&self.pool).await.map_err(map_db)?;
        let row = row.ok_or_else(|| Error::not_found(format!("key not found: {key}")))?;
        decode_item(row)
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let _writer = self.writer.lock().await;
        let mut transaction = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_db)?;
        let previous: Option<String> =
            sqlx::query_scalar("DELETE FROM kv WHERE key=? RETURNING revision")
                .bind(key)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(map_db)?;
        let previous = previous.ok_or_else(|| Error::not_found(format!("key not found: {key}")))?;
        let revision = Self::next_revision(&mut transaction).await?;
        record_change(
            &mut transaction,
            &Uuid::new_v4().to_string(),
            &revision,
            Some(&previous),
            &Event::Delete {
                key: key.to_owned(),
            },
        )
        .await?;
        commit_write(transaction, &self.tx, true).await
    }

    async fn delete_range(&self, start: &str, end: &str) -> Result<()> {
        let _writer = self.writer.lock().await;
        let mut transaction = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_db)?;
        let operation = Uuid::new_v4().to_string();
        let mut revision = None;
        loop {
            let rows = sqlx::query("WITH candidates AS MATERIALIZED (SELECT key,revision,length(CAST(key AS BLOB))+length(CAST(revision AS BLOB)) AS bytes FROM kv WHERE key>=?1 AND key<?2 ORDER BY key LIMIT ?3), bounded AS (SELECT key,revision,SUM(bytes) OVER (ORDER BY key) AS bytes FROM candidates) SELECT key,revision FROM bounded WHERE bytes<=?4 ORDER BY key")
                .bind(start).bind(end).bind(MAX_REPLAY_EVENTS as i64).bind(MAX_REPLAY_BYTES as i64)
                .fetch_all(&mut *transaction).await.map_err(map_db)?;
            if rows.is_empty() {
                let remaining: bool =
                    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM kv WHERE key>=? AND key<?)")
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
                revision = Some(Self::next_revision(&mut transaction).await?);
            }
            let current = revision
                .as_deref()
                .ok_or_else(|| Error::internal("missing range revision"))?;
            for row in rows {
                let key: String = row.try_get("key").map_err(map_db)?;
                let previous: String = row.try_get("revision").map_err(map_db)?;
                sqlx::query("DELETE FROM kv WHERE key=?")
                    .bind(&key)
                    .execute(&mut *transaction)
                    .await
                    .map_err(map_db)?;
                record_change(
                    &mut transaction,
                    &operation,
                    current,
                    Some(&previous),
                    &Event::Delete { key },
                )
                .await?;
            }
        }
        commit_write(transaction, &self.tx, revision.is_some()).await
    }

    async fn get_range(&self, start: &str, end: &str, limit: usize) -> Result<Vec<Item>> {
        let limit = if limit == 0 {
            -1
        } else {
            i64::try_from(limit).unwrap_or(i64::MAX)
        };
        let rows = sqlx::query("SELECT key,value,revision,expires FROM kv WHERE key>=? AND key<? AND (expires IS NULL OR expires>?) ORDER BY key LIMIT ?")
            .bind(start).bind(end).bind(now_ms()).bind(limit).fetch_all(&self.pool).await.map_err(map_db)?;
        rows.into_iter().map(decode_item).collect()
    }

    async fn compare_and_swap(&self, expected: Item, mut replace: Item) -> Result<Item> {
        replace.key = expected.key.clone();
        replace.expires = ms_to_expiry(expiry_to_ms(replace.expires));
        let receipt = self
            .conditional_batch(Batch {
                operation_id: Uuid::new_v4().to_string(),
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
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::unavailable("sqlite backend closed"));
        }
        let mut transaction = self
            .pool
            .begin()
            .await
            .map_err(map_db)?;
        // The snapshot is established by the first read. Timestamping before it is conservative:
        // acquisition/query latency cannot extend the authority freshness window.
        let observed_at = tokio::time::Instant::now();
        let now = now_ms();
        for check in checks {
            let key = match check {
                Condition::Absent { key }
                | Condition::Present { key }
                | Condition::Revision { key, .. } => key,
            };
            let live: Option<String> = sqlx::query_scalar(
                "SELECT revision FROM kv WHERE key=? AND (expires IS NULL OR expires>?)",
            )
            .bind(key)
            .bind(now)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(map_db)?;
            let valid = match check {
                Condition::Absent { .. } => live.is_none(),
                Condition::Present { .. } => live.is_some(),
                Condition::Revision { revision, .. } => {
                    live.as_ref().is_some_and(|current| current == revision)
                }
            };
            if !valid {
                return Err(Error::already_exists("conditional batch check failed"));
            }
        }
        let state = log_state(&mut transaction, DURABLE_LOG_MAX_BYTES, oldest_history()).await?;
        transaction.commit().await.map_err(map_db)?;
        Ok(pw_backend::BackendWatermark {
            cursor: state.cursor(),
            revision: state.revision,
            observed_at,
        })
    }
    async fn conditional_batch(&self, batch: Batch) -> Result<BatchReceipt> {
        let fingerprint = batch.fingerprint()?;
        let _writer = self.writer.lock().await;
        let mut transaction = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_db)?;
        if let Some(row) =
            sqlx::query("SELECT fingerprint,receipt FROM backend_operations WHERE operation_id=?")
                .bind(&batch.operation_id)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(map_db)?
        {
            let previous: String = row.try_get("fingerprint").map_err(map_db)?;
            if previous != fingerprint {
                return Err(Error::already_exists(
                    "operation id reused with different request",
                ));
            }
            let receipt =
                serde_json::from_slice(&row.try_get::<Vec<u8>, _>("receipt").map_err(map_db)?)
                    .map_err(|error| {
                        Error::internal(format!("sqlite receipt decoding: {error}"))
                    })?;
            transaction.commit().await.map_err(map_db)?;
            return Ok(receipt);
        }
        let now = now_ms();
        for check in &batch.checks {
            let key = match check {
                Condition::Absent { key }
                | Condition::Present { key }
                | Condition::Revision { key, .. } => key,
            };
            let live: Option<String> = sqlx::query_scalar(
                "SELECT revision FROM kv WHERE key=? AND (expires IS NULL OR expires>?)",
            )
            .bind(key)
            .bind(now)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(map_db)?;
            let valid = match check {
                Condition::Absent { .. } => live.is_none(),
                Condition::Present { .. } => live.is_some(),
                Condition::Revision { revision, .. } => {
                    live.as_ref().is_some_and(|current| current == revision)
                }
            };
            if !valid {
                return Err(Error::already_exists("conditional batch check failed"));
            }
        }
        let mut prior = Vec::with_capacity(batch.writes.len());
        for write in &batch.writes {
            let key = match write {
                Mutation::Put(item) => &item.key,
                Mutation::Delete { key, .. } => key,
            };
            let state: Option<(String, Option<i64>)> =
                sqlx::query_as("SELECT revision,expires FROM kv WHERE key=?")
                    .bind(key)
                    .fetch_optional(&mut *transaction)
                    .await
                    .map_err(map_db)?;
            if let Mutation::Delete {
                expected_revision: Some(expected),
                ..
            } = write
            {
                if !state
                    .as_ref()
                    .is_some_and(|(revision, _)| revision == expected)
                {
                    return Err(Error::already_exists(
                        "conditional delete revision mismatch",
                    ));
                }
            }
            prior.push(state);
        }
        let revision = Self::next_revision(&mut transaction).await?;
        let mut receipts = Vec::with_capacity(batch.writes.len());
        for (write, state) in batch.writes.into_iter().zip(prior) {
            let previous = state.as_ref().map(|(revision, _)| revision.as_str());
            let (event, kind) = match write {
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
                    sqlx::query("INSERT INTO kv(key,value,revision,expires) VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,revision=excluded.revision,expires=excluded.expires")
                        .bind(&item.key).bind(&item.value).bind(&revision).bind(expiry_to_ms(item.expires))
                        .execute(&mut *transaction).await.map_err(map_db)?;
                    (Event::Put(item), kind)
                }
                Mutation::Delete { key, .. } => {
                    if state.is_none() {
                        continue;
                    }
                    sqlx::query("DELETE FROM kv WHERE key=?")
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
                previous,
                &event,
            )
            .await?;
            receipts.push(MutationReceipt {
                key: event.key().to_owned(),
                revision: revision.clone(),
                kind,
            });
        }
        let receipt = BatchReceipt {
            operation_id: batch.operation_id,
            commit_revision: revision,
            mutations: receipts,
        };
        let encoded = serde_json::to_vec(&receipt)
            .map_err(|error| Error::internal(format!("sqlite receipt encoding: {error}")))?;
        sqlx::query(
            "INSERT INTO backend_operations(operation_id,fingerprint,receipt) VALUES(?,?,?)",
        )
        .bind(&receipt.operation_id)
        .bind(fingerprint)
        .bind(encoded)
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
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::unavailable("sqlite backend closed"));
        }
        let mut transaction = self
            .pool
            .begin()
            .await
            .map_err(map_db)?;
        let state = log_state(&mut transaction, DURABLE_LOG_MAX_BYTES, oldest_history()).await?;
        let snapshot = if let Some(cursor) = cursor {
            state.validate(cursor).map_err(|_| {
                Error::history_unavailable("sqlite cursor is outside retained history")
            })?;
            None
        } else {
            let query = match prefix_upper_bound(prefix) {
                Some(end) => sqlx::query("SELECT key,value,revision,expires FROM kv WHERE key>=?1 AND key<?2 AND (expires IS NULL OR expires>?3) ORDER BY key")
                    .bind(prefix).bind(end).bind(now_ms()),
                None => sqlx::query("SELECT key,value,revision,expires FROM kv WHERE key>=?1 AND (expires IS NULL OR expires>?2) ORDER BY key")
                    .bind(prefix).bind(now_ms()),
            };
            let rows = query.fetch_all(&mut *transaction).await.map_err(map_db)?;
            let items = rows
                .into_iter()
                .map(decode_item)
                .collect::<Result<Vec<_>>>()?;
            Some(Snapshot {
                items,
                revision: state.revision.clone(),
                cursor: state.cursor(),
            })
        };
        transaction.commit().await.map_err(map_db)?;
        Ok(PositionedWatch {
            snapshot,
            events: Box::new(SqliteWatcher {
                pool: self.pool.clone(),
                rx,
                prefix: prefix.to_owned(),
                cursor: cursor.unwrap_or_else(|| state.cursor()),
                pending: VecDeque::new(),
                terminal: false,
                closed: self.closed.clone(),
            }),
        })
    }

    async fn close(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        signal(&self.tx, WatchSignal::Lost(ContinuityLoss::BackendClosed));
        let task = self.sweep.lock().take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
        self.pool.close().await;
        Ok(())
    }
}

fn decode_item(row: sqlx::sqlite::SqliteRow) -> Result<Item> {
    Ok(Item {
        key: row.try_get("key").map_err(map_db)?,
        value: row.try_get("value").map_err(map_db)?,
        revision: row.try_get("revision").map_err(map_db)?,
        expires: ms_to_expiry(row.try_get("expires").map_err(map_db)?),
    })
}

async fn read_replay(
    pool: &SqlitePool,
    prefix: &str,
    cursor: ChangeCursor,
) -> std::result::Result<VecDeque<WatchEvent>, ContinuityLoss> {
    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| ContinuityLoss::BackendUnavailable)?;
    let state = log_state(&mut transaction, DURABLE_LOG_MAX_BYTES, oldest_history())
        .await
        .map_err(|_| ContinuityLoss::BackendUnavailable)?;
    let sequence = state.validate(cursor)?;
    let rows = sqlx::query("WITH candidates AS MATERIALIZED (SELECT sequence,COALESCE(length(event),?3+1) AS bytes FROM backend_changes WHERE sequence>?1 ORDER BY sequence LIMIT ?2), bounded AS (SELECT sequence,SUM(bytes) OVER (ORDER BY sequence) AS bytes FROM candidates) SELECT c.sequence,c.event,c.payload_bytes FROM backend_changes c JOIN bounded b USING(sequence) WHERE b.bytes<=?3 ORDER BY c.sequence")
        .bind(sequence).bind(MAX_REPLAY_EVENTS as i64).bind(MAX_REPLAY_BYTES as i64)
        .fetch_all(&mut *transaction).await.map_err(|_| ContinuityLoss::BackendUnavailable)?;
    if rows.is_empty() && sequence < state.sequence {
        return Err(ContinuityLoss::OrderingUncertain);
    }
    let mut events = VecDeque::with_capacity(rows.len());
    let mut examined = cursor;
    for row in rows {
        let sequence: i64 = row
            .try_get("sequence")
            .map_err(|_| ContinuityLoss::OrderingUncertain)?;
        let payload: Vec<u8> = row
            .try_get("event")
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

struct SqliteWatcher {
    pool: SqlitePool,
    rx: broadcast::Receiver<WatchSignal>,
    prefix: String,
    cursor: ChangeCursor,
    pending: VecDeque<WatchEvent>,
    terminal: bool,
    closed: Arc<AtomicBool>,
}

impl SqliteWatcher {
    fn lose(&mut self, reason: ContinuityLoss) -> Option<WatchEvent> {
        self.terminal = true;
        self.pending.clear();
        let reason = if self.closed.load(Ordering::Acquire) {
            ContinuityLoss::BackendClosed
        } else {
            reason
        };
        Some(WatchEvent::ContinuityLost {
            last_cursor: self.cursor,
            reason,
        })
    }
}

#[async_trait]
impl Watcher for SqliteWatcher {
    async fn next(&mut self) -> Option<WatchEvent> {
        if self.terminal {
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
            tokio::select! {
                wakeup = self.rx.recv() => match wakeup {
                    Ok(WatchSignal::Changed) => {}
                    Ok(WatchSignal::Lost(reason)) => return self.lose(reason),
                    Err(broadcast::error::RecvError::Lagged(_)) => return self.lose(ContinuityLoss::Overflow),
                    Err(broadcast::error::RecvError::Closed) => return self.lose(ContinuityLoss::BackendClosed),
                },
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn snapshot_prefix_handles_unicode_boundaries() -> Result<()> {
        let backend = SqliteBackend::memory().await?;
        let keys = ["", "/a", "/a/child", "/b", "/\u{d7ff}", "/\u{d7ff}child",
            "/\u{e000}", "/\u{10ffff}", "/\u{10ffff}child",
            "\u{10ffff}", "\u{10ffff}\u{10ffff}", "\u{10ffff}\u{10ffff}child"];
        for key in keys {
            backend.put(Item::new(key, b"value".to_vec())).await?;
        }
        for prefix in ["", "/a", "/\u{d7ff}", "/\u{10ffff}", "\u{10ffff}\u{10ffff}"] {
            let watch = backend.subscribe_after(prefix, None).await?;
            let snapshot = watch.snapshot.ok_or_else(|| Error::internal("missing snapshot"))?;
            let actual: Vec<_> = snapshot.items.iter().map(|item| item.key.as_str()).collect();
            let expected: Vec<_> = keys.iter().copied().filter(|key| key.starts_with(prefix)).collect();
            assert_eq!(actual, expected, "prefix {prefix:?}");
        }
        backend.close().await
    }
    #[tokio::test]
    async fn sqlite_backend_passes_conformance() -> Result<()> {
        let backend = SqliteBackend::memory().await?;
        pw_backend::backendtest::run_conformance(backend.as_ref()).await?;
        Ok(())
    }
    #[tokio::test]
    async fn unguarded_begin_is_rolled_back_before_pool_reuse() -> Result<()> {
        let backend = SqliteBackend::memory().await?;
        backend
            .put(Item::new("/committed", b"kept".to_vec()))
            .await?;
        let mut connection = backend.pool.acquire().await.map_err(map_db)?;
        let mut transaction = connection
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_db)?;
        sqlx::query("INSERT INTO kv (key,value,revision) VALUES ('/uncommitted',X'01','test')")
            .execute(&mut *transaction)
            .await
            .map_err(map_db)?;
        // Reproduce the connection state left when a custom BEGIN is acknowledged
        // but cancellation happens before SQLx constructs its Transaction guard.
        std::mem::forget(transaction);
        drop(connection);
        tokio::time::timeout(
            Duration::from_secs(5),
            backend.put(Item::new("/after", b"usable".to_vec())),
        )
        .await
        .map_err(|_| Error::internal("pool did not recover its sole connection"))??;
        assert_eq!(backend.get("/committed").await?.value, b"kept");
        assert_eq!(backend.get("/after").await?.value, b"usable");
        assert!(matches!(
            backend.get("/uncommitted").await,
            Err(Error::NotFound(_))
        ));
        backend.close().await
    }

    #[tokio::test]
    async fn retained_read_snapshot_does_not_block_authority_writes() -> Result<()> {
        let path = format!("/tmp/pathwarden-reader-{}.sqlite", Uuid::new_v4());
        let backend = SqliteBackend::open(&path).await?;
        backend.put(Item::new("/authority", b"old".to_vec())).await?;
        let mut reader = backend.pool.begin().await.map_err(map_db)?;
        let before: Vec<u8> = sqlx::query_scalar("SELECT value FROM kv WHERE key='/authority'")
            .fetch_one(&mut *reader).await.map_err(map_db)?;
        assert_eq!(before, b"old");
        tokio::time::timeout(Duration::from_secs(2),
            backend.put(Item::new("/authority", b"new".to_vec())))
            .await.map_err(|_| Error::internal("read snapshot blocked authority write"))??;
        let retained: Vec<u8> = sqlx::query_scalar("SELECT value FROM kv WHERE key='/authority'")
            .fetch_one(&mut *reader).await.map_err(map_db)?;
        assert_eq!(retained, b"old");
        reader.commit().await.map_err(map_db)?;
        assert_eq!(backend.get("/authority").await?.value, b"new");
        backend.close().await?;
        std::fs::remove_file(path).map_err(Error::unavailable)?;
        Ok(())
    }

    #[tokio::test]
    async fn authority_observations_do_not_wait_for_uncommitted_writer() -> Result<()> {
        let path = format!("/tmp/pathwarden-watermark-{}.sqlite", Uuid::new_v4());
        let backend = SqliteBackend::open(&path).await?;
        let original = backend.put(Item::new("/authority", b"committed".to_vec())).await?;
        let mut writer = backend.pool.begin_with("BEGIN IMMEDIATE").await.map_err(map_db)?;
        sqlx::query("UPDATE kv SET value=? WHERE key='/authority'")
            .bind(b"uncommitted".as_slice()).execute(&mut *writer).await.map_err(map_db)?;
        let (watermark, watch) = tokio::time::timeout(Duration::from_secs(2), async {
            let watermark = backend.watermark(&[Condition::Revision {
                key: original.key.clone(), revision: original.revision.clone(),
            }]).await?;
            let watch = backend.subscribe_after("/authority", None).await?;
            Ok::<_, Error>((watermark, watch))
        }).await.map_err(|_| Error::internal("writer blocked authority observation"))??;
        let snapshot = watch.snapshot.ok_or_else(|| Error::internal("missing snapshot"))?;
        assert_eq!(snapshot.items, vec![original.clone()]);
        assert_eq!(snapshot.cursor, watermark.cursor);
        writer.rollback().await.map_err(map_db)?;
        assert_eq!(backend.get("/authority").await?, original);
        backend.close().await?;
        std::fs::remove_file(path).map_err(Error::unavailable)?;
        Ok(())
    }

    #[tokio::test]
    async fn queued_writers_do_not_starve_committed_authority_reads() -> Result<()> {
        use futures::StreamExt;
        use std::task::Poll;
        let path = format!("/tmp/pathwarden-writer-queue-{}.sqlite", Uuid::new_v4());
        let pool = pool_options().max_connections(4).connect_with(
            SqliteConnectOptions::new().filename(&path)
                .journal_mode(SqliteJournalMode::Wal).create_if_missing(true),
        ).await.map_err(map_db)?;
        let backend = SqliteBackend::from_pool(pool).await?;
        let original = backend.put(Item::new("/authority", b"committed".to_vec())).await?;
        let mut writer = backend.pool.begin_with("BEGIN IMMEDIATE").await.map_err(map_db)?;
        sqlx::query("UPDATE kv SET value=? WHERE key='/authority'")
            .bind(b"uncommitted".as_slice()).execute(&mut *writer).await.map_err(map_db)?;
        let started = std::cell::Cell::new(0);
        let mut queued = futures::stream::FuturesUnordered::new();
        for index in 0..16 {
            let backend = &backend;
            let started = &started;
            queued.push(async move {
                started.set(started.get() + 1);
                backend.put(Item::new(format!("/queued/{index}"), vec![1])).await
            });
        }
        let observation = tokio::time::timeout(Duration::from_secs(2), async {
            // Poll every mutation into its wait, without sleeps or assumptions about
            // how many pool connections the implementation lets writers occupy.
            futures::future::poll_fn(|context| {
                if queued.poll_next_unpin(context).is_ready() {
                    return Poll::Ready(Err(Error::internal("queued writer finished before rollback")));
                }
                if started.get() == 16 {
                    Poll::Ready(Ok(()))
                } else {
                    context.waker().wake_by_ref();
                    Poll::Pending
                }
            }).await?;
            tokio::select! {
                result = async {
                    let watermark = backend.watermark(&[Condition::Revision {
                        key: original.key.clone(), revision: original.revision.clone(),
                    }]).await?;
                    let watch = backend.subscribe_after("/authority", None).await?;
                    Ok::<_, Error>((watermark, watch))
                } => result,
                _ = queued.next() => Err(Error::internal("queued writer finished before observation")),
            }
        }).await;
        drop(queued);
        writer.rollback().await.map_err(map_db)?;
        backend.close().await?;
        std::fs::remove_file(path).map_err(Error::unavailable)?;
        let (watermark, watch) = observation
            .map_err(|_| Error::internal("queued writers blocked committed authority reads"))??;
        let snapshot = watch.snapshot.ok_or_else(|| Error::internal("missing snapshot"))?;
        assert_eq!(snapshot.items, vec![original]);
        assert_eq!(snapshot.cursor, watermark.cursor);
        Ok(())
    }

    #[tokio::test]
    async fn close_wakes_positioned_watcher() -> Result<()> {
        let backend = SqliteBackend::memory().await?;
        let positioned = backend.subscribe_after("/", None).await?;
        let mut watcher = positioned.events;
        let task = tokio::spawn(async move {
            let first = watcher.next().await;
            let second = watcher.next().await;
            (first, second)
        });
        tokio::task::yield_now().await;
        backend.close().await?;
        let (event, terminal) = tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .map_err(|_| Error::internal("watcher did not wake"))?
            .map_err(|e| Error::internal(format!("watcher task: {e}")))?;
        assert!(matches!(
            event,
            Some(WatchEvent::ContinuityLost {
                reason: ContinuityLoss::BackendClosed,
                ..
            })
        ));
        assert!(terminal.is_none());
        Ok(())
    }
    #[tokio::test]
    async fn operation_receipt_survives_reopen() -> Result<()> {
        let path = format!("/tmp/pathwarden-batch-{}.sqlite", uuid::Uuid::new_v4());
        let first = SqliteBackend::open(&path).await?;
        let batch = Batch {
            operation_id: "reopen-operation".into(),
            checks: vec![],
            writes: vec![Mutation::Put(Item::new("/reopen/key", b"v".to_vec()))],
        };
        let receipt = first.conditional_batch(batch.clone()).await?;
        let original = first.get("/reopen/key").await?;
        first.close().await?;
        let second = SqliteBackend::open(&path).await?;
        assert_eq!(second.conditional_batch(batch.clone()).await?, receipt);
        let newer = second
            .put(Item::new("/reopen/key", b"newer".to_vec()))
            .await?;
        assert_ne!(
            newer.revision, original.revision,
            "restart must never reuse a CAS revision"
        );
        assert!(matches!(
            second
                .compare_and_swap(original, Item::new("/reopen/key", b"stale".to_vec()))
                .await,
            Err(Error::AlreadyExists(_))
        ));
        let (left, right) = tokio::join!(
            second.conditional_batch(batch.clone()),
            second.conditional_batch(batch)
        );
        assert_eq!(left?, receipt);
        assert_eq!(right?, receipt);
        assert_eq!(
            second.get("/reopen/key").await?,
            newer,
            "replay cannot restore an obsolete value"
        );
        let sweeper = second.sweep.lock().take();
        if let Some(sweeper) = sweeper {
            sweeper.abort();
            let _ = sweeper.await;
        }
        let expired = second
            .put(
                Item::new("/reopen/expired", b"old".to_vec())
                    .with_expiry(std::time::SystemTime::UNIX_EPOCH),
            )
            .await?;
        let deletion = second
            .conditional_batch(Batch {
                operation_id: "expired-physical-delete".to_string(),
                checks: Vec::new(),

                writes: vec![Mutation::Delete {
                    key: expired.key,
                    expected_revision: Some(expired.revision),
                }],
            })
            .await?;
        assert_eq!(deletion.mutations[0].kind, MutationKind::Deleted);
        second.close().await?;
        std::fs::remove_file(path)
            .map_err(|error| Error::internal(format!("test database cleanup: {error}")))?;
        Ok(())
    }
    #[tokio::test]
    async fn ttl_sweep_batches_one_revision() -> Result<()> {
        let backend = SqliteBackend::memory().await?;
        let sweeper = backend.sweep.lock().take();
        if let Some(sweeper) = sweeper {
            sweeper.abort();
            let _ = sweeper.await;
        }
        for index in 0..1025 {
            let key = format!("/expired/{index:04}");
            backend.put(Item::new(key.as_str(), vec![1])).await?;
            sqlx::query("UPDATE kv SET expires=0 WHERE key=?")
                .bind(key)
                .execute(&backend.pool)
                .await
                .map_err(map_db)?;
        }
        sweep_once(&backend.pool, &backend.tx, &backend.writer).await?;
        let revisions: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT commit_revision FROM backend_changes
             WHERE operation_id = (SELECT operation_id FROM backend_changes
             WHERE CAST(event AS TEXT) LIKE '%Delete%expired/0000%' LIMIT 1)",
        )
        .fetch_all(&backend.pool)
        .await
        .map_err(map_db)?;
        assert_eq!(revisions.len(), 1);
        assert!(backend.get("/expired/0000").await.is_err());
        backend.close().await
    }

    #[tokio::test]
    async fn ttl_sweep_oversize_is_atomic() -> Result<()> {
        let backend = SqliteBackend::memory().await?;
        let sweeper = backend.sweep.lock().take();
        if let Some(sweeper) = sweeper {
            sweeper.abort();
            let _ = sweeper.await;
        }
        let key = format!("/oversize/{}", "x".repeat(MAX_REPLAY_BYTES));
        sqlx::query("INSERT INTO kv(key,value,revision,expires) VALUES(?,?,?,0)")
            .bind(&key)
            .bind(Vec::<u8>::new())
            .bind("old-revision")
            .execute(&backend.pool)
            .await
            .map_err(map_db)?;
        let before: (i64, i64, i64) = sqlx::query_as(
            "SELECT revision,sequence,log_bytes FROM backend_revision_gate WHERE id=1",
        )
        .fetch_one(&backend.pool)
        .await
        .map_err(map_db)?;
        assert!(sweep_once(&backend.pool, &backend.tx, &backend.writer).await.is_err());
        let after: (i64, i64, i64) = sqlx::query_as(
            "SELECT revision,sequence,log_bytes FROM backend_revision_gate WHERE id=1",
        )
        .fetch_one(&backend.pool)
        .await
        .map_err(map_db)?;
        assert_eq!(before, after);
        let present: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM kv WHERE key=?)")
            .bind(&key)
            .fetch_one(&backend.pool)
            .await
            .map_err(map_db)?;
        assert!(
            present,
            "failed sweep must preserve the expired physical row"
        );
        assert!(matches!(backend.get(&key).await, Err(Error::NotFound(_))));
        backend.close().await
    }

    #[tokio::test]
    async fn durable_polling_and_overflow_are_explicit() -> Result<()> {
        let path = format!("/tmp/pathwarden-watch-{}.sqlite", Uuid::new_v4());
        let first = SqliteBackend::open(&path).await?;
        let second = SqliteBackend::open(&path).await?;
        for backend in [&first, &second] {
            let sweeper = backend.sweep.lock().take();
            if let Some(sweeper) = sweeper {
                sweeper.abort();
                let _ = sweeper.await;
            }
        }
        let positioned = first.subscribe_after("/wanted/", None).await?;
        let mut watcher = positioned.events;
        second
            .put(Item::new("/wanted/polled", b"value".to_vec()))
            .await?;
        let event = tokio::time::timeout(Duration::from_secs(1), watcher.next())
            .await
            .map_err(|_| Error::internal("durable poll timed out"))?
            .ok_or_else(|| Error::internal("durable poll ended"))?;
        assert!(
            matches!(event, WatchEvent::Change(change) if change.event.key() == "/wanted/polled")
        );
        for index in 0..(BROADCAST_CAPACITY + 1) {
            first
                .put(Item::new(format!("/noise/{index}"), vec![1]))
                .await?;
        }
        let lost = watcher
            .next()
            .await
            .ok_or_else(|| Error::internal("overflow watcher ended"))?;
        assert!(matches!(
            lost,
            WatchEvent::ContinuityLost {
                reason: ContinuityLoss::Overflow,
                ..
            }
        ));
        assert!(watcher.next().await.is_none());
        let reset = first.subscribe_after("/wanted/", None).await?;
        assert!(reset.snapshot.is_some());
        first.close().await?;
        second.close().await?;
        std::fs::remove_file(path)
            .map_err(|error| Error::internal(format!("test database cleanup: {error}")))?;
        Ok(())
    }
    #[tokio::test]
    async fn reset_snapshot_is_prefix_scoped() -> Result<()> {
        let backend = SqliteBackend::memory().await?;
        backend.put(Item::new("/wanted/a", b"a".to_vec())).await?;
        backend.put(Item::new("/other/b", b"b".to_vec())).await?;
        let positioned = backend.subscribe_after("/wanted/", None).await?;
        let snapshot = positioned
            .snapshot
            .ok_or_else(|| Error::internal("missing snapshot"))?;
        assert_eq!(snapshot.items.len(), 1);
        assert_eq!(snapshot.items[0].key, "/wanted/a");
        backend.close().await
    }

    #[tokio::test]
    async fn replay_bytes_retained_suffix_age_and_reopen() -> Result<()> {
        let path = format!("/tmp/pathwarden-retention-{}.sqlite", Uuid::new_v4());
        let backend = SqliteBackend::open(&path).await?;
        let sweeper = backend.sweep.lock().take();
        if let Some(sweeper) = sweeper {
            sweeper.abort();
            let _ = sweeper.await;
        }
        let start = backend
            .subscribe_after("/bytes/", None)
            .await?
            .snapshot
            .ok_or_else(|| Error::internal("missing snapshot"))?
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
            .map_err(|reason| Error::internal(format!("replay failed: {reason:?}")))?;
        let mut first_changes = Vec::new();
        let mut first_bytes = 0usize;
        for event in first {
            let WatchEvent::Change(change) = event else {
                return Err(Error::internal("unexpected watermark in first page"));
            };
            first_bytes += change.encoded_len()?;
            first_changes.push(change);
        }
        assert_eq!(first_changes.len(), 2);
        assert!(first_bytes <= MAX_REPLAY_BYTES);
        let middle = first_changes
            .last()
            .ok_or_else(|| Error::internal("missing first page"))?
            .cursor;
        let suffix = read_replay(&backend.pool, "/bytes/", middle)
            .await
            .map_err(|reason| Error::internal(format!("suffix replay failed: {reason:?}")))?;
        let suffix_changes: Vec<_> = suffix
            .into_iter()
            .map(|event| match event {
                WatchEvent::Change(change) => Ok(change),
                WatchEvent::Watermark(_) => Err(Error::internal("unexpected watermark in suffix")),
                WatchEvent::ContinuityLost { .. } => {
                    Err(Error::internal("unexpected continuity loss"))
                }
            })
            .collect::<Result<Vec<_>>>()?;
        let suffix_bytes: usize = suffix_changes
            .iter()
            .map(Change::encoded_len)
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .sum();
        assert_eq!(suffix_changes.len(), 2);
        assert!(suffix_bytes <= MAX_REPLAY_BYTES);
        for (change, item) in first_changes.iter().chain(&suffix_changes).zip(&expected) {
            assert_eq!(change.event, Event::Put(item.clone()));
        }
        let mut transaction = backend.pool.begin().await.map_err(map_db)?;
        assert!(trim_changes(&mut transaction, suffix_bytes as u64, i64::MIN).await?);
        transaction.commit().await.map_err(map_db)?;
        assert!(matches!(
            backend.subscribe_after("/bytes/", Some(start)).await,
            Err(Error::HistoryUnavailable(_))
        ));
        assert!(backend
            .subscribe_after("/bytes/", Some(middle))
            .await?
            .snapshot
            .is_none());
        backend.close().await?;

        let reopened = SqliteBackend::open(&path).await?;
        let sweeper = reopened.sweep.lock().take();
        if let Some(sweeper) = sweeper {
            sweeper.abort();
            let _ = sweeper.await;
        }
        let mut transaction = reopened.pool.begin().await.map_err(map_db)?;
        sqlx::query("UPDATE backend_changes SET created_ms=0")
            .execute(&mut *transaction)
            .await
            .map_err(map_db)?;
        transaction.commit().await.map_err(map_db)?;
        assert!(matches!(
            reopened.subscribe_after("/bytes/", Some(middle)).await,
            Err(Error::HistoryUnavailable(_))
        ));
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM backend_changes")
                .fetch_one(&reopened.pool)
                .await
                .map_err(map_db)?,
            2
        );
        sweep_once(&reopened.pool, &reopened.tx, &reopened.writer).await?;
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM backend_changes")
                .fetch_one(&reopened.pool)
                .await
                .map_err(map_db)?,
            0
        );
        assert_eq!(
            reopened
                .subscribe_after("/bytes/", None)
                .await?
                .snapshot
                .ok_or_else(|| Error::internal("missing reset"))?
                .items,
            expected
        );
        reopened.close().await?;
        std::fs::remove_file(path)
            .map_err(|error| Error::internal(format!("test database cleanup: {error}")))?;
        Ok(())
    }

    #[tokio::test]
    async fn prefix_watermarks_do_not_skip_bounded_pages() -> Result<()> {
        let backend = SqliteBackend::memory().await?;
        let sweeper = backend.sweep.lock().take();
        if let Some(sweeper) = sweeper {
            sweeper.abort();
            let _ = sweeper.await;
        }
        let positioned = backend.subscribe_after("/wanted/", None).await?;
        let mut watcher = positioned.events;
        for start in [0, 512, 1024] {
            let end = (start + 512).min(1025);
            backend
                .conditional_batch(Batch {
                    operation_id: format!("excluded-{start}"),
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
        let mut watermarks = Vec::new();
        loop {
            let event = tokio::time::timeout(Duration::from_secs(2), watcher.next())
                .await
                .map_err(|_| Error::internal("bounded replay timed out"))?
                .ok_or_else(|| Error::internal("bounded replay ended"))?;
            match event {
                WatchEvent::Watermark(cursor) => watermarks.push(cursor),
                WatchEvent::Change(change) if change.event == Event::Put(wanted.clone()) => {
                    assert!(watermarks
                        .iter()
                        .all(|cursor| cursor.backend_parts().1 < change.cursor.backend_parts().1));
                    break;
                }
                WatchEvent::Change(_) => {
                    return Err(Error::internal("excluded event escaped prefix"))
                }
                WatchEvent::ContinuityLost { reason, .. } => {
                    return Err(Error::internal(format!(
                        "replay lost continuity: {reason:?}"
                    )))
                }
            }
        }
        assert!(!watermarks.is_empty());
        backend.close().await
    }

    #[tokio::test]
    async fn delete_range_pages_share_revision_and_preserve_previous_revisions() -> Result<()> {
        let backend = SqliteBackend::memory().await?;
        let sweeper = backend.sweep.lock().take();
        if let Some(sweeper) = sweeper {
            sweeper.abort();
            let _ = sweeper.await;
        }
        let mut prior = Vec::new();
        for start in [0, 512, 1024] {
            let end = (start + 512).min(1025);
            let batch = Batch {
                operation_id: format!("range-seed-{start}"),
                checks: Vec::new(),
                writes: (start..end)
                    .map(|index| {
                        Mutation::Put(Item::new(format!("/range/{index:04}"), vec![index as u8]))
                    })
                    .collect(),
            };
            let receipt = backend.conditional_batch(batch).await?;
            prior.extend(
                receipt
                    .mutations
                    .into_iter()
                    .map(|mutation| (mutation.key, mutation.revision)),
            );
        }
        let positioned = backend.subscribe_after("/range/", None).await?;
        let mut watcher = positioned.events;
        backend.delete_range("/range/", "/range0").await?;
        let mut changes = Vec::new();
        while changes.len() < 1025 {
            let event = watcher
                .next()
                .await
                .ok_or_else(|| Error::internal("range replay ended"))?;
            match event {
                WatchEvent::Change(change) => changes.push(change),
                WatchEvent::Watermark(_) => {}
                WatchEvent::ContinuityLost { .. } => {
                    return Err(Error::internal("range replay lost continuity"))
                }
            }
        }
        let operation = changes
            .first()
            .ok_or_else(|| Error::internal("missing range changes"))?
            .operation_id
            .clone();
        let revision = changes[0].commit_revision.clone();
        let expected: std::collections::HashMap<_, _> = prior.into_iter().collect();
        assert!(changes
            .iter()
            .all(|change| change.operation_id == operation && change.commit_revision == revision));
        for change in changes {
            assert_eq!(
                change.previous_revision.as_deref(),
                expected.get(change.event.key()).map(String::as_str)
            );
            assert!(matches!(change.event, Event::Delete { .. }));
        }
        assert!(backend.get_range("/range/", "/range0", 0).await?.is_empty());
        backend.close().await
    }

    #[tokio::test]
    async fn aggregate_replay_respects_one_megabyte_limit() -> Result<()> {
        let backend = SqliteBackend::memory().await?;
        let sweeper = backend.sweep.lock().take();
        if let Some(sweeper) = sweeper {
            sweeper.abort();
            let _ = sweeper.await;
        }
        let cursor = backend
            .subscribe_after("/aggregate/", None)
            .await?
            .snapshot
            .ok_or_else(|| Error::internal("missing snapshot"))?
            .cursor;
        backend
            .put(Item::new("/aggregate/first", vec![1; 350_000]))
            .await?;
        backend
            .put(Item::new("/aggregate/second", vec![1; 350_000]))
            .await?;
        let first_page = read_replay(&backend.pool, "/aggregate/", cursor)
            .await
            .map_err(|reason| Error::internal(format!("aggregate replay failed: {reason:?}")))?;
        assert_eq!(first_page.len(), 1);
        let first_change = match &first_page[0] {
            WatchEvent::Change(change) => change,
            _ => return Err(Error::internal("missing first change")),
        };
        let first_bytes = first_change.encoded_len()?;
        assert!(first_bytes <= MAX_REPLAY_BYTES);
        let second_page = read_replay(&backend.pool, "/aggregate/", first_change.cursor)
            .await
            .map_err(|reason| Error::internal(format!("aggregate suffix failed: {reason:?}")))?;
        assert_eq!(second_page.len(), 1);
        let second_change = match &second_page[0] {
            WatchEvent::Change(change) => change,
            _ => return Err(Error::internal("missing second change")),
        };
        let second_bytes = second_change.encoded_len()?;
        assert!(second_bytes <= MAX_REPLAY_BYTES);
        assert!(first_bytes + second_bytes > MAX_REPLAY_BYTES);
        backend.close().await
    }

    #[tokio::test]
    async fn oversized_put_and_batch_rejection_are_atomic() -> Result<()> {
        let backend = SqliteBackend::memory().await?;
        let sweeper = backend.sweep.lock().take();
        if let Some(sweeper) = sweeper {
            sweeper.abort();
            let _ = sweeper.await;
        }
        let before: (i64, i64, i64) = sqlx::query_as(
            "SELECT revision,sequence,log_bytes FROM backend_revision_gate WHERE id=1",
        )
        .fetch_one(&backend.pool)
        .await
        .map_err(map_db)?;
        assert!(backend
            .put(Item::new("/oversized/single", vec![1; MAX_REPLAY_BYTES]))
            .await
            .is_err());
        let after_single: (i64, i64, i64) = sqlx::query_as(
            "SELECT revision,sequence,log_bytes FROM backend_revision_gate WHERE id=1",
        )
        .fetch_one(&backend.pool)
        .await
        .map_err(map_db)?;
        assert_eq!(before, after_single);
        assert!(backend
            .conditional_batch(Batch {
                operation_id: "oversized-batch".into(),
                checks: Vec::new(),
                writes: vec![
                    Mutation::Put(Item::new("/oversized/valid", b"valid".to_vec())),
                    Mutation::Put(Item::new("/oversized/batch", vec![1; MAX_REPLAY_BYTES])),
                ],
            })
            .await
            .is_err());
        let after_batch: (i64, i64, i64) = sqlx::query_as(
            "SELECT revision,sequence,log_bytes FROM backend_revision_gate WHERE id=1",
        )
        .fetch_one(&backend.pool)
        .await
        .map_err(map_db)?;
        assert_eq!(before, after_batch);
        assert!(backend.get("/oversized/single").await.is_err());
        assert!(backend.get("/oversized/valid").await.is_err());
        assert!(backend.get("/oversized/batch").await.is_err());
        backend.close().await
    }
}
