//! DynamoDB [`Backend`] adapter. Watch subscriptions are a deliberately governed, single-process
//! fallback: they provide same-handle freshness only and are not cross-instance/HA evidence.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use aws_sdk_dynamodb::types::{AttributeValue, ReturnValue};
use aws_sdk_dynamodb::Client;
use aws_smithy_types::Blob;
use parking_lot::Mutex;
use pw_backend::memory::LocalChangeLog;
use pw_backend::{
    Backend, Batch, BatchReceipt, ChangeCursor, Event, Item, PositionedWatch, WatchEvent, Watcher,
};
use pw_errs::{Error, Result};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::{broadcast, Mutex as AsyncMutex};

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
fn dberr<E: std::fmt::Display>(e: E) -> Error {
    Error::unavailable(format!("dynamodb: {e}"))
}

pub struct DynamoBackend {
    client: Client,
    table: String,
    log: Mutex<LocalChangeLog>,
    tx: broadcast::Sender<WatchEvent>,
    gate: AsyncMutex<()>,
    closed: AtomicBool,
}

impl DynamoBackend {
    pub fn new(client: Client, table: impl Into<String>) -> Arc<Self> {
        let (tx, _) = broadcast::channel(1024);
        Arc::new(Self {
            client,
            table: table.into(),
            log: Mutex::new(LocalChangeLog::new(uuid::Uuid::new_v4())),
            tx,
            gate: AsyncMutex::new(()),
            closed: AtomicBool::new(false),
        })
    }
    fn item_attrs(&self, item: &Item) -> HashMap<String, AttributeValue> {
        let mut m = HashMap::new();
        m.insert("pk".into(), AttributeValue::S(item.key.clone()));
        m.insert(
            "value".into(),
            AttributeValue::B(Blob::new(item.value.clone())),
        );
        m.insert("revision".into(), AttributeValue::S(item.revision.clone()));
        if let Some(ms) = expiry_to_ms(item.expires) {
            m.insert("expires".into(), AttributeValue::N(ms.to_string()));
        }
        m
    }
    fn parse_item(&self, key: &str, attrs: &HashMap<String, AttributeValue>) -> Result<Item> {
        let value = match attrs.get("value") {
            Some(AttributeValue::B(b)) => b.as_ref().to_vec(),
            _ => return Err(Error::internal("dynamo item missing value")),
        };
        let revision = match attrs.get("revision") {
            Some(AttributeValue::S(s)) => s.clone(),
            _ => return Err(Error::internal("dynamo item missing revision")),
        };
        let expires = match attrs.get("expires") {
            Some(AttributeValue::N(n)) => Some(
                n.parse::<i64>()
                    .map_err(|e| Error::internal(format!("invalid dynamo expiry: {e}")))?,
            ),
            Some(_) => return Err(Error::internal("dynamo item expiry has the wrong type")),
            None => None,
        };
        Ok(Item {
            key: key.to_string(),
            value,
            revision,
            expires: ms_to_expiry(expires),
        })
    }
    fn invalidate(&self, reason: pw_backend::ContinuityLoss) {
        let cursor = self.log.lock().cursor();
        let _ = self.tx.send(WatchEvent::ContinuityLost {
            last_cursor: cursor,
            reason,
        });
        *self.log.lock() = LocalChangeLog::new(uuid::Uuid::new_v4());
    }
    fn publish(
        &self,
        operation_id: &str,
        revision: &str,
        event: Event,
        previous: Option<String>,
    ) -> Result<()> {
        let mut log = self.log.lock();
        let before = log.cursor();
        if let Err(error) = log.append_batch(operation_id, revision, vec![(event, previous)]) {
            drop(log);
            self.invalidate(pw_backend::ContinuityLoss::OrderingUncertain);
            return Err(error);
        }
        let generated = match log.read_after("", before) {
            Ok(events) => events,
            Err(error) => {
                drop(log);
                self.invalidate(pw_backend::ContinuityLoss::OrderingUncertain);
                return Err(error);
            }
        };
        if let Some(event) = generated
            .into_iter()
            .find(|event| matches!(event, WatchEvent::Change(_)))
        {
            let _ = self.tx.send(event);
        }
        Ok(())
    }
}

#[async_trait]
impl Backend for DynamoBackend {
    async fn create(&self, mut item: Item) -> Result<Item> {
        let _guard = self.gate.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::unavailable("dynamo backend is closed"));
        }
        item.revision = format!("{}:{}", uuid::Uuid::new_v4(), now_ms());
        let res = self
            .client
            .put_item()
            .table_name(&self.table)
            .set_item(Some(self.item_attrs(&item)))
            .return_values(ReturnValue::AllOld)
            .condition_expression("attribute_not_exists(pk) OR expires <= :now")
            .expression_attribute_values(":now", AttributeValue::N(now_ms().to_string()))
            .send()
            .await;
        match res {
            Ok(out) => {
                let previous = match out.attributes {
                    Some(attrs) => match self.parse_item(&item.key, &attrs) {
                        Ok(old) => Some(old.revision),
                        Err(error) => {
                            self.invalidate(pw_backend::ContinuityLoss::MalformedNotification);
                            return Err(error);
                        }
                    },
                    None => None,
                };
                self.publish(
                    &item.revision,
                    &item.revision,
                    Event::Put(item.clone()),
                    previous,
                )?;
                Ok(item)
            }
            Err(e) => {
                let svc = e.into_service_error();
                if svc.is_conditional_check_failed_exception() {
                    Err(Error::already_exists(format!("key exists: {}", item.key)))
                } else {
                    self.invalidate(pw_backend::ContinuityLoss::BackendUnavailable);
                    Err(dberr(svc))
                }
            }
        }
    }
    async fn put(&self, mut item: Item) -> Result<Item> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::unavailable("dynamo backend is closed"));
        }
        let _guard = self.gate.lock().await;
        item.revision = format!("{}:{}", uuid::Uuid::new_v4(), now_ms());
        let res = self
            .client
            .put_item()
            .table_name(&self.table)
            .set_item(Some(self.item_attrs(&item)))
            .return_values(ReturnValue::AllOld)
            .send()
            .await;
        match res {
            Ok(out) => {
                let previous = match out.attributes {
                    Some(attrs) => match self.parse_item(&item.key, &attrs) {
                        Ok(old) => Some(old.revision),
                        Err(error) => {
                            self.invalidate(pw_backend::ContinuityLoss::MalformedNotification);
                            return Err(error);
                        }
                    },
                    None => None,
                };
                self.publish(
                    &item.revision,
                    &item.revision,
                    Event::Put(item.clone()),
                    previous,
                )?;
                Ok(item)
            }
            Err(e) => {
                self.invalidate(pw_backend::ContinuityLoss::BackendUnavailable);
                Err(dberr(e))
            }
        }
    }
    async fn get(&self, key: &str) -> Result<Item> {
        let out = self
            .client
            .get_item()
            .table_name(&self.table)
            .key("pk", AttributeValue::S(key.to_string()))
            .send()
            .await
            .map_err(dberr)?;
        match out.item {
            Some(attrs) => {
                let item = self.parse_item(key, &attrs)?;
                if item.is_expired(SystemTime::now()) {
                    Err(Error::not_found(format!("key not found: {key}")))
                } else {
                    Ok(item)
                }
            }
            None => Err(Error::not_found(format!("key not found: {key}"))),
        }
    }
    async fn delete(&self, key: &str) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::unavailable("dynamo backend is closed"));
        }
        let _guard = self.gate.lock().await;
        let out = self
            .client
            .delete_item()
            .table_name(&self.table)
            .key("pk", AttributeValue::S(key.to_string()))
            .return_values(ReturnValue::AllOld)
            .send()
            .await
            .map_err(|e| {
                self.invalidate(pw_backend::ContinuityLoss::BackendUnavailable);
                dberr(e)
            })?;
        let attrs = out
            .attributes
            .ok_or_else(|| Error::not_found(format!("key not found: {key}")))?;
        let previous = match self.parse_item(key, &attrs) {
            Ok(item) => item.revision,
            Err(error) => {
                self.invalidate(pw_backend::ContinuityLoss::MalformedNotification);
                return Err(error);
            }
        };
        let commit_revision = format!("{}:{}", uuid::Uuid::new_v4(), now_ms());
        self.publish(
            &commit_revision,
            &commit_revision,
            Event::Delete {
                key: key.to_string(),
            },
            Some(previous),
        )
    }
    async fn delete_range(&self, start: &str, end: &str) -> Result<()> {
        let items = self.get_range(start, end, 0).await?;
        for item in items {
            self.delete(&item.key).await?;
        }
        Ok(())
    }
    async fn get_range(&self, start: &str, end: &str, limit: usize) -> Result<Vec<Item>> {
        let mut items = Vec::new();
        let mut cursor = None;
        loop {
            let out = self.client.scan().table_name(&self.table).filter_expression("pk >= :start AND pk < :end AND (attribute_not_exists(expires) OR expires > :now)").expression_attribute_values(":start", AttributeValue::S(start.to_string())).expression_attribute_values(":end", AttributeValue::S(end.to_string())).expression_attribute_values(":now", AttributeValue::N(now_ms().to_string())).set_exclusive_start_key(cursor).send().await.map_err(dberr)?;
            for attrs in out.items.unwrap_or_default() {
                let key = match attrs.get("pk") {
                    Some(AttributeValue::S(k)) => k.clone(),
                    Some(_) => return Err(Error::internal("dynamo item pk has the wrong type")),
                    None => return Err(Error::internal("dynamo item missing pk")),
                };
                items.push(self.parse_item(&key, &attrs)?);
            }
            cursor = out.last_evaluated_key;
            if cursor.as_ref().is_none_or(HashMap::is_empty) {
                break;
            }
        }
        items.sort_by(|a, b| a.key.cmp(&b.key));
        if limit != 0 {
            items.truncate(limit);
        }
        Ok(items)
    }
    async fn compare_and_swap(&self, expected: Item, mut replace: Item) -> Result<Item> {
        let _guard = self.gate.lock().await;
        replace.key = expected.key.clone();
        replace.revision = format!("{}:{}", uuid::Uuid::new_v4(), now_ms());
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::unavailable("dynamo backend is closed"));
        }
        let res = self
            .client
            .put_item()
            .table_name(&self.table)
            .set_item(Some(self.item_attrs(&replace)))
            .condition_expression(
                "revision = :expected AND (attribute_not_exists(expires) OR expires > :now)",
            )
            .expression_attribute_values(":expected", AttributeValue::S(expected.revision.clone()))
            .expression_attribute_values(":now", AttributeValue::N(now_ms().to_string()))
            .send()
            .await;
        match res {
            Ok(_) => {
                self.publish(
                    &replace.revision,
                    &replace.revision,
                    Event::Put(replace.clone()),
                    Some(expected.revision),
                )?;
                Ok(replace)
            }
            Err(e) => {
                let svc = e.into_service_error();
                if svc.is_conditional_check_failed_exception() {
                    Err(Error::already_exists(format!(
                        "compare-and-swap revision mismatch: {}",
                        expected.key
                    )))
                } else {
                    self.invalidate(pw_backend::ContinuityLoss::BackendUnavailable);
                    Err(dberr(svc))
                }
            }
        }
    }
    async fn subscribe_after(
        &self,
        prefix: &str,
        cursor: Option<ChangeCursor>,
    ) -> Result<PositionedWatch> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::unavailable("dynamo backend is closed"));
        }
        let _guard = self.gate.lock().await;
        if let Some(cursor) = cursor {
            let events = self.log.lock().read_after(prefix, cursor)?;
            Ok(PositionedWatch {
                snapshot: None,
                events: Box::new(DynamoWatcher {
                    rx: self.tx.subscribe(),
                    prefix: prefix.to_string(),
                    last_cursor: cursor,
                    terminal: false,
                    replay: events.into_iter(),
                }),
            })
        } else {
            let items = self
                .get_range(prefix, &format!("{prefix}\u{10ffff}"), 0)
                .await?;
            let cursor = self.log.lock().cursor();
            let snapshot = pw_backend::Snapshot {
                items,
                revision: cursor.backend_parts().1.to_string(),
                cursor,
            };
            Ok(PositionedWatch {
                snapshot: Some(snapshot),
                events: Box::new(DynamoWatcher {
                    rx: self.tx.subscribe(),
                    prefix: prefix.to_string(),
                    last_cursor: cursor,
                    terminal: false,
                    replay: Vec::new().into_iter(),
                }),
            })
        }
    }
    async fn watermark(&self, _checks: &[pw_backend::Condition]) -> Result<pw_backend::BackendWatermark> {
        Err(Error::unavailable(
            "DynamoDB freshness authority is not supported",
        ))
    }
    async fn conditional_batch(&self, _batch: Batch) -> Result<BatchReceipt> {
        Err(Error::unavailable(
            "DynamoDB conditional batch adapter is not enabled",
        ))
    }
    async fn close(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        self.invalidate(pw_backend::ContinuityLoss::BackendClosed);
        Ok(())
    }
}

struct DynamoWatcher {
    rx: broadcast::Receiver<WatchEvent>,
    prefix: String,
    last_cursor: ChangeCursor,
    terminal: bool,
    replay: std::vec::IntoIter<WatchEvent>,
}
#[async_trait]
impl Watcher for DynamoWatcher {
    async fn next(&mut self) -> Option<WatchEvent> {
        if self.terminal {
            return None;
        }
        if let Some(event) = self.replay.next() {
            match &event {
                WatchEvent::Change(change) => self.last_cursor = change.cursor,
                WatchEvent::Watermark(cursor) => self.last_cursor = *cursor,
                WatchEvent::ContinuityLost { .. } => self.terminal = true,
            }
            return Some(event);
        }
        match self.rx.recv().await {
            Ok(WatchEvent::Change(change)) => {
                self.last_cursor = change.cursor;
                Some(if change.event.key().starts_with(&self.prefix) {
                    WatchEvent::Change(change)
                } else {
                    WatchEvent::Watermark(change.cursor)
                })
            }
            Ok(WatchEvent::Watermark(cursor)) => {
                self.last_cursor = cursor;
                Some(WatchEvent::Watermark(cursor))
            }
            Ok(WatchEvent::ContinuityLost { reason, .. }) => {
                self.terminal = true;
                Some(WatchEvent::ContinuityLost {
                    last_cursor: self.last_cursor,
                    reason,
                })
            }
            Err(error) => {
                self.terminal = true;
                let reason = match error {
                    broadcast::error::RecvError::Lagged(_) => pw_backend::ContinuityLoss::Overflow,
                    broadcast::error::RecvError::Closed => {
                        pw_backend::ContinuityLoss::BackendClosed
                    }
                };
                Some(WatchEvent::ContinuityLost {
                    last_cursor: self.last_cursor,
                    reason,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_log_preserves_exact_change_payload_and_cursor() -> Result<()> {
        let generation = uuid::Uuid::new_v4();
        let mut log = LocalChangeLog::new(generation);
        let item = Item::new("/wanted/a", b"value".to_vec());
        log.append_batch("op-1", "rev-1", vec![(Event::Put(item.clone()), None)])?;
        let start = ChangeCursor::from_backend_parts(generation, 0);
        let events = log.read_after("/wanted/", start)?;
        assert!(matches!(&events[0], WatchEvent::Change(change)
            if change.operation_id == "op-1"
                && change.commit_revision == "rev-1"
                && change.event == Event::Put(item)
                && change.previous_revision.is_none()));
        Ok(())
    }

    #[test]
    fn local_log_watcher_reports_excluded_prefix_as_watermark() -> Result<()> {
        let generation = uuid::Uuid::new_v4();
        let mut log = LocalChangeLog::new(generation);
        log.append_batch(
            "op-1",
            "rev-1",
            vec![(Event::Put(Item::new("/other/a", b"x".to_vec())), None)],
        )?;
        let events = log.read_after("/wanted/", ChangeCursor::from_backend_parts(generation, 0))?;
        assert!(matches!(events.as_slice(), [WatchEvent::Watermark(_)]));
        Ok(())
    }

    #[tokio::test]
    async fn terminal_loss_preserves_last_delivered_cursor() -> Result<()> {
        let generation = uuid::Uuid::new_v4();
        let initial = ChangeCursor::from_backend_parts(generation, 0);
        let (tx, rx) = broadcast::channel(2);
        let mut watcher = DynamoWatcher {
            rx,
            prefix: "/".to_owned(),
            last_cursor: initial,
            terminal: false,
            replay: Vec::new().into_iter(),
        };
        tx.send(WatchEvent::ContinuityLost {
            last_cursor: ChangeCursor::from_backend_parts(generation, 99),
            reason: pw_backend::ContinuityLoss::OrderingUncertain,
        })
        .map_err(|error| Error::internal(format!("test notification: {error}")))?;
        assert!(matches!(watcher.next().await,
            Some(WatchEvent::ContinuityLost { last_cursor, .. }) if last_cursor == initial));
        assert!(watcher.next().await.is_none());
        Ok(())
    }
}
