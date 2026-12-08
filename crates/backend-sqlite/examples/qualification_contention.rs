//! Disposable smoke runner. Run only against a private copy of qualification state.
use pw_backend::{Backend, Condition, Item};
use std::{sync::{Arc, atomic::{AtomicU64, Ordering}}, time::{Duration, Instant}};
type Result<T, E = Box<dyn std::error::Error + Send + Sync>> = std::result::Result<T, E>;
#[tokio::main]
async fn main() -> Result<()> {
    let database = std::env::args().nth(1).ok_or("private database copy required")?;
    let backend = pw_backend_sqlite::SqliteBackend::open(&database).await?;
    let completed = Arc::new(AtomicU64::new(0));
    let timed_out = Arc::new(AtomicU64::new(0));
    let rejected = Arc::new(AtomicU64::new(0));
    let stop = Instant::now() + Duration::from_secs(10);
    let prefix = format!("/qualification-contention/{}/", uuid::Uuid::new_v4());
    let mut tasks = tokio::task::JoinSet::new();
    for worker in 0..16 {
        let backend = backend.clone();
        let completed = completed.clone();
        let timed_out = timed_out.clone();
        let rejected = rejected.clone();
        let key = format!("{prefix}{worker}");
        tasks.spawn(async move {
            let condition = [Condition::Absent { key: format!("{key}/absent") }];
            while Instant::now() < stop {
                let operation = async {
                    if worker < 8 { backend.put(Item::new(key.clone(), vec![1; 4096])).await.map(|_| ()) }
                    else { backend.watermark(&condition).await.map(|_| ()) }
                };
                match tokio::time::timeout(Duration::from_millis(25), operation).await {
                    Ok(Ok(())) => { completed.fetch_add(1, Ordering::Relaxed); }
                    Ok(Err(_)) => { rejected.fetch_add(1, Ordering::Relaxed); }
                    Err(_) => { timed_out.fetch_add(1, Ordering::Relaxed); }
                }
            }
        });
    }
    while let Some(result) = tasks.join_next().await { result?; }
    println!("completed={} canceled={} rejected={}", completed.load(Ordering::Relaxed), timed_out.load(Ordering::Relaxed), rejected.load(Ordering::Relaxed));
    let before = Instant::now();
    tokio::time::timeout(Duration::from_secs(3), backend.put(Item::new(format!("{prefix}after"), b"committed".to_vec()))).await.map_err(|_| "writer remains blocked after all callers stopped")??;
    let observed = backend.get(&format!("{prefix}after")).await?;
    if observed.value != b"committed" { return Err("committed post-cancellation value differs".into()); }
    println!("Post-cancellation write and read completed in {:?}", before.elapsed());
    tokio::time::timeout(Duration::from_secs(5), backend.close()).await.map_err(|_| "backend close stalled")??;
    Ok(())
}
