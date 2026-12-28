use std::hash::Hash;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use super::{BatchLoaderError, DataLoader, HashMapCache};

#[derive(Debug)]
struct CountedKey {
    id: u64,
    clones: Arc<AtomicUsize>,
}

impl PartialEq for CountedKey {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for CountedKey {}

impl Hash for CountedKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}

impl Clone for CountedKey {
    fn clone(&self) -> Self {
        self.clones.fetch_add(1, Ordering::Relaxed);
        Self {
            id: self.id,
            clones: Arc::clone(&self.clones),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct NonCloneRecord {
    id: u64,
    label: String,
}

#[test]
fn dataloader_borrowed_views_support_non_clone_values_and_negative_caching() {
    let mut loader = DataLoader::with_cache(
        |ids: &[String]| {
            ids.iter()
                .filter_map(|id| match id.as_str() {
                    "u1" => Some((
                        id.clone(),
                        NonCloneRecord {
                            id: 1,
                            label: "Alice".into(),
                        },
                    )),
                    "u2" => Some((
                        id.clone(),
                        NonCloneRecord {
                            id: 2,
                            label: "Bob".into(),
                        },
                    )),
                    _ => None,
                })
                .collect()
        },
        HashMapCache::default(),
    );

    let k1 = String::from("u1");
    let k2 = String::from("u2");
    let k_missing = String::from("u99");

    // Miss populates cache and returns borrowed reference without V: Clone.
    let first = loader.load_one_ref(&k1).unwrap().unwrap();
    assert_eq!(first.label, "Alice");
    assert_eq!(loader.batch_calls(), 1);

    // Hit returns borrowed reference without calling batch_fn again.
    let hit = loader.load_one_ref(&k1).unwrap().unwrap();
    assert_eq!(hit.id, 1);
    assert_eq!(loader.batch_calls(), 1);

    // Negative cache hit on absent key avoids a second batch call.
    assert!(loader.load_one_ref(&k_missing).unwrap().is_none());
    assert_eq!(loader.batch_calls(), 2);
    assert!(loader.load_one_ref(&k_missing).unwrap().is_none());
    assert_eq!(loader.batch_calls(), 2);

    // load_many_refs_into fills caller buffer with borrowed views for hits, misses, and negative hits.
    let batch = [k1.clone(), k2.clone(), k_missing.clone(), k2.clone()];
    let mut out = Vec::with_capacity(batch.len());
    loader.load_many_refs_into(&batch, &mut out).unwrap();
    assert_eq!(out.len(), 4);
    assert_eq!(out[0].map(|r| r.label.as_str()), Some("Alice"));
    assert_eq!(out[1].map(|r| r.label.as_str()), Some("Bob"));
    assert_eq!(out[2], None);
    assert!(std::ptr::eq(out[1].unwrap(), out[3].unwrap()));
    drop(out);
    assert_eq!(loader.batch_calls(), 3);
    assert_eq!(loader.cached_len(), 3);

    // Convenience load_many_refs also works on 100% cache hits without V: Clone.
    let refs = loader.load_many_refs(&[k2, k1, k_missing]).unwrap();
    assert_eq!(refs[0].map(|r| r.id), Some(2));
    assert_eq!(refs[1].map(|r| r.id), Some(1));
    assert_eq!(refs[2], None);
    assert_eq!(loader.batch_calls(), 3);
}

#[test]
fn dataloader_borrowed_key_dedup_avoids_redundant_clones_in_small_and_large_batches() {
    let key_clones = Arc::new(AtomicUsize::new(0));
    let mk_key = |id| CountedKey {
        id,
        clones: Arc::clone(&key_clones),
    };

    let mut loader = DataLoader::with_cache(
        |missing: &[CountedKey]| {
            missing
                .iter()
                .map(|k| {
                    (
                        CountedKey {
                            id: k.id,
                            clones: Arc::clone(&k.clones),
                        },
                        NonCloneRecord {
                            id: k.id,
                            label: format!("rec-{}", k.id),
                        },
                    )
                })
                .collect()
        },
        HashMapCache::default(),
    );

    // Small batch (<= LINEAR_MISSING_DEDUP_LIMIT) with heavy duplication: 3 unique keys -> 3 clones.
    let small = [
        mk_key(1),
        mk_key(2),
        mk_key(1),
        mk_key(3),
        mk_key(2),
        mk_key(1),
    ];
    let mut out = Vec::with_capacity(small.len());
    loader.load_many_refs_into(&small, &mut out).unwrap();
    assert_eq!(out.len(), 6);
    assert_eq!(out[0].unwrap().id, 1);
    assert_eq!(out[3].unwrap().id, 3);
    drop(out);
    assert_eq!(loader.batch_calls(), 1);
    assert_eq!(key_clones.load(Ordering::Relaxed), 3);

    // Cache hit via load_one_ref and load_many_refs_into performs 0 additional key clones.
    assert_eq!(loader.load_one_ref(&mk_key(2)).unwrap().unwrap().id, 2);
    let mut hit_out = Vec::with_capacity(2);
    loader
        .load_many_refs_into(&[mk_key(3), mk_key(1)], &mut hit_out)
        .unwrap();
    assert_eq!(hit_out[0].unwrap().id, 3);
    assert_eq!(hit_out[1].unwrap().id, 1);
    drop(hit_out);
    assert_eq!(key_clones.load(Ordering::Relaxed), 3);

    // Large batch (> LINEAR_MISSING_DEDUP_LIMIT) with 20 new unique keys + duplicates + already cached keys.
    let mut large: Vec<CountedKey> = (10..30).map(&mk_key).collect();
    large.extend((10..20).map(&mk_key));
    large.push(mk_key(1));
    large.push(mk_key(2));
    let mut large_out = Vec::with_capacity(large.len());
    loader.load_many_refs_into(&large, &mut large_out).unwrap();
    assert_eq!(large_out.len(), 32);
    assert_eq!(large_out[0].unwrap().id, 10);
    assert_eq!(large_out[20].unwrap().id, 10);
    assert_eq!(large_out[30].unwrap().id, 1);
    drop(large_out);
    assert_eq!(loader.batch_calls(), 2);
    assert_eq!(key_clones.load(Ordering::Relaxed), 23);
}

#[test]
fn dataloader_borrowed_views_reject_nocache_and_respect_capacity() {
    let mut nocache = DataLoader::new(|ids: &[u64]| ids.iter().map(|&i| (i, i * 10)).collect());
    assert_eq!(
        nocache.load_one_ref(&7),
        Err(BatchLoaderError::CacheDisabled)
    );
    let mut out = vec![None];
    assert_eq!(
        nocache.load_many_refs_into(&[7, 8], &mut out),
        Err(BatchLoaderError::CacheDisabled)
    );
    assert!(out.is_empty());
    assert_eq!(
        nocache.load_many_refs(&[7]),
        Err(BatchLoaderError::CacheDisabled)
    );
    assert_eq!(nocache.batch_calls(), 0);

    let mut capped = DataLoader::with_cache(
        |ids: &[u64]| ids.iter().map(|&i| (i, i * 10)).collect(),
        HashMapCache::with_max_entries(2),
    );
    let mut cap_out = vec![None];
    assert_eq!(
        capped.load_many_refs_into(&[1, 2, 3], &mut cap_out),
        Err(BatchLoaderError::CacheCapacityExceeded)
    );
    assert!(cap_out.is_empty());
}
