use std::collections::HashMap;

use level_05_web_db::graphql_guard::{BatchLoaderError, DataLoader, HashMapCache};
use rl_alloc_counter::{AllocDelta, assert_exact_allocs, assert_max_allocs, assert_zero_allocs};

use super::ALLOC;

#[derive(Debug, PartialEq, Eq)]
struct NonCloneProfile {
    id: u64,
    handle: String,
}

pub(crate) fn assert_dataloader_borrowed_views_zero_allocs() {
    let mut loader = DataLoader::with_cache(
        |ids: &[String]| {
            ids.iter()
                .filter_map(|id| {
                    let (num, handle) = match id.as_str() {
                        "user-1" => (1, "alice"),
                        "user-2" => (2, "bob"),
                        "user-3" => (3, "carol"),
                        _ => return None,
                    };
                    Some((
                        id.clone(),
                        NonCloneProfile {
                            id: num,
                            handle: handle.to_string(),
                        },
                    ))
                })
                .collect()
        },
        HashMapCache::default(),
    );

    let k1 = String::from("user-1");
    let k2 = String::from("user-2");
    let k3 = String::from("user-3");
    let k_absent = String::from("user-99");

    // Warm up cache with present and negative-cached heap-allocated String keys.
    let warmup_keys = [k1.clone(), k2.clone(), k3.clone(), k_absent.clone()];
    let mut ref_buf: Vec<Option<&NonCloneProfile>> = Vec::with_capacity(8);
    loader
        .load_many_refs_into(&warmup_keys, &mut ref_buf)
        .unwrap();
    assert_eq!(ref_buf.len(), 4);
    assert_eq!(ref_buf[0].map(|p| p.handle.as_str()), Some("alice"));
    assert_eq!(ref_buf[3], None);
    drop(ref_buf);
    assert_eq!(loader.batch_calls(), 1);
    assert_eq!(loader.cached_len(), 4);

    // 0 heap allocations on DataLoader::load_one_ref cache hit (present key, heap String key, non-Clone value).
    let hit_one = assert_zero_allocs(
        &ALLOC,
        "DataLoader(HashMapCache)::load_one_ref (present hit)",
        || loader.load_one_ref(&k2).unwrap(),
    );
    assert_eq!(hit_one.map(|p| p.handle.as_str()), Some("bob"));

    // 0 heap allocations on DataLoader::load_one_ref negative cache hit.
    let hit_absent = assert_zero_allocs(
        &ALLOC,
        "DataLoader(HashMapCache)::load_one_ref (negative hit)",
        || loader.load_one_ref(&k_absent).unwrap(),
    );
    assert_eq!(hit_absent, None);

    // 0 heap allocations on DataLoader::load_many_refs_into with pre-allocated output Vec.
    let hit_batch = [
        k3.clone(),
        k1.clone(),
        k_absent.clone(),
        k2.clone(),
        k1.clone(),
        k3.clone(),
    ];
    let mut prealloc_buf: Vec<Option<&NonCloneProfile>> = Vec::with_capacity(hit_batch.len());
    assert_zero_allocs(
        &ALLOC,
        "DataLoader(HashMapCache)::load_many_refs_into (100% hit, pre-allocated Vec)",
        || {
            loader
                .load_many_refs_into(&hit_batch, &mut prealloc_buf)
                .unwrap()
        },
    );
    assert_eq!(prealloc_buf.len(), 6);
    assert_eq!(prealloc_buf[0].map(|p| p.id), Some(3));
    assert_eq!(prealloc_buf[1].map(|p| p.id), Some(1));
    assert_eq!(prealloc_buf[2], None);
    assert_eq!(prealloc_buf[3].map(|p| p.id), Some(2));
    assert!(std::ptr::eq(
        prealloc_buf[1].unwrap(),
        prealloc_buf[4].unwrap()
    ));
    drop(prealloc_buf);

    // 0 heap allocations on empty slice load_many_refs_into.
    let mut empty_buf: Vec<Option<&NonCloneProfile>> = Vec::with_capacity(2);
    assert_zero_allocs(
        &ALLOC,
        "DataLoader(HashMapCache)::load_many_refs_into (empty)",
        || loader.load_many_refs_into(&[], &mut empty_buf).unwrap(),
    );
    assert!(empty_buf.is_empty());
    drop(empty_buf);

    // load_many_refs on 100% hit allocates only the single returned Vec<Option<&V>>.
    let hit_vec = assert_exact_allocs(
        &ALLOC,
        "DataLoader(HashMapCache)::load_many_refs (100% hit)",
        AllocDelta {
            allocs: 1,
            reallocs: 0,
        },
        || loader.load_many_refs(&hit_batch).unwrap(),
    );
    assert_eq!(hit_vec.len(), 6);
    assert_eq!(hit_vec[0].map(|p| p.handle.as_str()), Some("carol"));
    drop(hit_vec);
    assert_eq!(loader.batch_calls(), 1);

    assert_dataloader_nocache_and_miss_ref_budgets();
}

fn assert_dataloader_nocache_and_miss_ref_budgets() {
    // NoCache rejects borrowed-view methods with zero heap allocations.
    let mut nocache = DataLoader::new(|_ids: &[u64]| HashMap::<u64, u64>::new());
    let nc_one = assert_zero_allocs(&ALLOC, "DataLoader(NoCache)::load_one_ref", || {
        nocache.load_one_ref(&1)
    });
    assert_eq!(nc_one, Err(BatchLoaderError::CacheDisabled));
    let mut nc_buf: Vec<Option<&u64>> = Vec::with_capacity(4);
    let nc_many = assert_zero_allocs(&ALLOC, "DataLoader(NoCache)::load_many_refs_into", || {
        nocache.load_many_refs_into(&[1, 2], &mut nc_buf)
    });
    assert_eq!(nc_many, Err(BatchLoaderError::CacheDisabled));
    drop(nc_buf);

    // Small uncached miss batch with duplicates uses stack-backed borrowed dedup (<= 2 allocs:
    // missing Vec<K> + HashMapCache table growth, 0 reallocs).
    let mut fresh = DataLoader::with_cache(
        |_ids: &[u64]| HashMap::<u64, u64>::new(),
        HashMapCache::default(),
    );
    let mut fresh_buf: Vec<Option<&u64>> = Vec::with_capacity(6);
    assert_max_allocs(
        &ALLOC,
        "DataLoader(HashMapCache)::load_many_refs_into (small miss batch)",
        AllocDelta {
            allocs: 2,
            reallocs: 0,
        },
        || {
            fresh
                .load_many_refs_into(&[10, 20, 10, 30, 20, 40], &mut fresh_buf)
                .unwrap()
        },
    );
    assert_eq!(fresh_buf, vec![None; 6]);
    drop(fresh_buf);
    assert_eq!((fresh.batch_calls(), fresh.cached_len()), (1, 4));

    // Full HashMapCache: load_one_ref on an uncached heap String key fails closed with
    // CacheCapacityExceeded and zero heap allocations (no key.clone() before capacity check).
    let mut full = DataLoader::with_cache(
        |_ids: &[String]| HashMap::<String, NonCloneProfile>::new(),
        HashMapCache::with_max_entries(1),
    );
    let k_ok = String::from("user-ok");
    let k_over = String::from("user-overflow");
    assert_eq!(full.load_one_ref(&k_ok), Ok(None));
    let full_err = assert_zero_allocs(
        &ALLOC,
        "DataLoader(HashMapCache)::load_one_ref (full cache rejection)",
        || full.load_one_ref(&k_over),
    );
    assert_eq!(full_err, Err(BatchLoaderError::CacheCapacityExceeded));
    assert_eq!(full.batch_calls(), 1);
}
