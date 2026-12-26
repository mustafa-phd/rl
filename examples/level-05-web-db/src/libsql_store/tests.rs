use super::*;
use std::sync::Arc;
use tokio::sync::Barrier;

async fn open_temp_file_store(
    file_name: &str,
) -> (tempfile::TempDir, std::path::PathBuf, LibsqlStore) {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join(file_name);
    let store = LibsqlStore::open_file(&db_path).await.unwrap();
    (dir, db_path, store)
}

async fn assert_wal_pragmas(store: &LibsqlStore) {
    assert_eq!(store.journal_mode().await.unwrap().to_lowercase(), "wal");
    assert_eq!(store.busy_timeout_ms().await.unwrap(), 5000);
}

fn file_pool(store: &LibsqlStore) -> &FilePool {
    match &store.backend {
        StoreBackend::File(pool) => pool,
        StoreBackend::InMemory(_) => unreachable!(),
    }
}

async fn run_failing_anchor_batches(
    store: &LibsqlStore,
    worker: usize,
    rounds: usize,
    batch_len: usize,
    prefix: &str,
    role: &str,
    anchor: &str,
) {
    for round in 0..rounds {
        let mut owned: Vec<(String, String)> = (0..batch_len)
            .map(|i| {
                (
                    format!("{prefix}_w{worker}_r{round}_i{i}"),
                    role.to_string(),
                )
            })
            .collect();
        owned.push((anchor.to_string(), "duplicate".to_string()));
        let refs: Vec<(&str, &str)> = owned
            .iter()
            .map(|(n, r)| (n.as_str(), r.as_str()))
            .collect();
        let res = if (worker + round).is_multiple_of(2) {
            store.insert_batch_immediate(&refs).await
        } else {
            store.insert_batch_atomic(&refs).await
        };
        assert!(res.is_err(), "failing batch must roll back on UNIQUE clash");
    }
}

mod tests_concurrency;
mod tests_crud;
