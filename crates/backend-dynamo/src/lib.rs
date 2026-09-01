//! DynamoDB [`Backend`] adapter (design.md §3.2, §14; Requirement 18.3-4).
//!
//! State lives in one table keyed by `pk` (the slash-separated key), with `value` (Binary),
//! `revision` (String), and an optional `expires` (Number, unix millis). Conditional writes provide
//! the atomic `create` and `compare_and_swap` semantics; `get_range`/`delete_range` use `Scan` with
//! a key-range filter. Change notifications use an in-process broadcast; a production multi-instance
//! deployment layers DynamoDB Streams on top. Excluded from the workspace build (heavy AWS SDK);
//! conformance runs against a live DynamoDB via `DYNAMO_TEST_*` env (DynamoDB-Local or AWS).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use aws_sdk_dynamodb::types::{AttributeValue, ReturnValue};
use aws_sdk_dynamodb::Client;
use aws_smithy_types::Blob;
use parking_lot::Mutex;
use pw_backend::{Backend, Event, Item, Watcher};
use pw_errs::{Error, Result};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::broadcast;

const BROADCAST_CAPACITY: usize = 1024;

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

/// DynamoDB-backed key-value store.
pub struct DynamoBackend {
    client: Client,
    table: String,
    tx: broadcast::Sender<Event>,
    rev: AtomicU64,
    _sweep: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl DynamoBackend {
    /// Build from an existing client and table name (table must exist with `pk` partition key).
    pub fn new(client: Client, table: impl Into<String>) -> Arc<Self> {
        let (tx, _rx) = broadcast::channel(BROADCAST_CAPACITY);
        Arc::new(DynamoBackend {
            client,
            table: table.into(),
            tx,
            rev: AtomicU64::new(1),
            _sweep: Mutex::new(None),
        })
    }

    fn next_revision(&self) -> String {
        self.rev.fetch_add(1, Ordering::Relaxed).to_string()
    }

    fn emit(&self, event: Event) {
        match self.tx.send(event) {
            Ok(_) | Err(broadcast::error::SendError(_)) => {}
        }
    }

    fn item_attrs(&self, item: &Item) -> HashMap<String, AttributeValue> {
        let mut m = HashMap::new();
        m.insert("pk".to_string(), AttributeValue::S(item.key.clone()));
        m.insert(
            "value".to_string(),
            AttributeValue::B(Blob::new(item.value.clone())),
        );
        m.insert(
            "revision".to_string(),
            AttributeValue::S(item.revision.clone()),
        );
        if let Some(ms) = expiry_to_ms(item.expires) {
            m.insert("expires".to_string(), AttributeValue::N(ms.to_string()));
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
                    .map_err(|error| Error::internal(format!("invalid dynamo expiry: {error}")))?,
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
}

#[async_trait]
impl Backend for DynamoBackend {
    async fn create(&self, mut item: Item) -> Result<Item> {
        item.revision = self.next_revision();
        let res = self
            .client
            .put_item()
            .table_name(&self.table)
            .set_item(Some(self.item_attrs(&item)))
            // Insert only if absent or the existing row has already expired.
            .condition_expression("attribute_not_exists(pk) OR expires <= :now")
            .expression_attribute_values(":now", AttributeValue::N(now_ms().to_string()))
            .send()
            .await;
        match res {
            Ok(_) => {
                self.emit(Event::Put(item.clone()));
                Ok(item)
            }
            Err(e) => {
                let svc = e.into_service_error();
                if svc.is_conditional_check_failed_exception() {
                    Err(Error::already_exists(format!("key exists: {}", item.key)))
                } else {
                    Err(dberr(svc))
                }
            }
        }
    }

    async fn put(&self, mut item: Item) -> Result<Item> {
        item.revision = self.next_revision();
        self.client
            .put_item()
            .table_name(&self.table)
            .set_item(Some(self.item_attrs(&item)))
            .send()
            .await
            .map_err(dberr)?;
        self.emit(Event::Put(item.clone()));
        Ok(item)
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
        let out = self
            .client
            .delete_item()
            .table_name(&self.table)
            .key("pk", AttributeValue::S(key.to_string()))
            .return_values(ReturnValue::AllOld)
            .send()
            .await
            .map_err(dberr)?;
        if out.attributes.is_none() {
            return Err(Error::not_found(format!("key not found: {key}")));
        }
        self.emit(Event::Delete {
            key: key.to_string(),
        });
        Ok(())
    }

    async fn delete_range(&self, start: &str, end: &str) -> Result<()> {
        for item in self.get_range(start, end, 0).await? {
            self.client
                .delete_item()
                .table_name(&self.table)
                .key("pk", AttributeValue::S(item.key.clone()))
                .send()
                .await
                .map_err(dberr)?;
            self.emit(Event::Delete { key: item.key });
        }
        Ok(())
    }

    async fn get_range(&self, start: &str, end: &str, limit: usize) -> Result<Vec<Item>> {
        let mut items = Vec::new();
        let mut exclusive_start_key = None;
        loop {
            let out = self
                .client
                .scan()
                .table_name(&self.table)
                .filter_expression(
                    "pk >= :start AND pk < :end AND (attribute_not_exists(expires) OR expires > :now)",
                )
                .expression_attribute_values(":start", AttributeValue::S(start.to_string()))
                .expression_attribute_values(":end", AttributeValue::S(end.to_string()))
                .expression_attribute_values(":now", AttributeValue::N(now_ms().to_string()))
                .set_exclusive_start_key(exclusive_start_key)
                .send()
                .await
                .map_err(dberr)?;
            for attrs in out.items.unwrap_or_default() {
                let pk = match attrs.get("pk") {
                    Some(AttributeValue::S(pk)) => pk.clone(),
                    Some(_) => return Err(Error::internal("dynamo item pk has the wrong type")),
                    None => return Err(Error::internal("dynamo item missing pk")),
                };
                items.push(self.parse_item(&pk, &attrs)?);
            }
            exclusive_start_key = out.last_evaluated_key;
            if exclusive_start_key.as_ref().is_none_or(HashMap::is_empty) {
                break;
            }
        }
        items.sort_by(|a, b| a.key.cmp(&b.key));
        if limit != 0 && items.len() > limit {
            items.truncate(limit);
        }
        Ok(items)
    }

    async fn compare_and_swap(&self, expected: Item, mut replace: Item) -> Result<Item> {
        replace.key = expected.key.clone();
        replace.revision = self.next_revision();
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
                self.emit(Event::Put(replace.clone()));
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
                    Err(dberr(svc))
                }
            }
        }
    }

    async fn watch(&self, prefix: &str) -> Result<Box<dyn Watcher>> {
        Ok(Box::new(DynamoWatcher {
            rx: self.tx.subscribe(),
            prefix: prefix.to_string(),
        }))
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }
}

struct DynamoWatcher {
    rx: broadcast::Receiver<Event>,
    prefix: String,
}

#[async_trait]
impl Watcher for DynamoWatcher {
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

    #[tokio::test]
    async fn watcher_filters_prefix_and_preserves_delivery_order() -> TestResult {
        let (tx, rx) = broadcast::channel(8);
        let mut watcher = DynamoWatcher {
            rx,
            prefix: "/wanted/".to_string(),
        };
        tx.send(Event::Put(Item::new("/other/a", b"x".to_vec())))?;
        tx.send(Event::Put(Item::new("/wanted/a", b"1".to_vec())))?;
        tx.send(Event::Delete {
            key: "/wanted/a".to_string(),
        })?;

        let first = required(watcher.next().await, "first watcher event")?;
        let second = required(watcher.next().await, "second watcher event")?;
        assert!(matches!(first, Event::Put(item) if item.key == "/wanted/a"));
        assert!(matches!(second, Event::Delete { key } if key == "/wanted/a"));
        Ok(())
    }

    #[tokio::test]
    async fn watcher_recovers_after_lag_and_observes_latest_event() -> TestResult {
        let (tx, rx) = broadcast::channel(2);
        let mut watcher = DynamoWatcher {
            rx,
            prefix: "/wanted/".to_string(),
        };
        for index in 0..4 {
            tx.send(Event::Put(Item::new(
                format!("/wanted/{index}"),
                vec![index],
            )))?;
        }

        let event = required(watcher.next().await, "event after watcher lag")?;
        assert!(matches!(event, Event::Put(item) if item.key == "/wanted/2"));
        Ok(())
    }

    #[tokio::test]
    async fn watcher_closes_when_all_senders_are_dropped() -> TestResult {
        let (tx, rx) = broadcast::channel(2);
        let mut watcher = DynamoWatcher {
            rx,
            prefix: "/wanted/".to_string(),
        };
        drop(tx);
        assert!(watcher.next().await.is_none());
        Ok(())
    }
}
