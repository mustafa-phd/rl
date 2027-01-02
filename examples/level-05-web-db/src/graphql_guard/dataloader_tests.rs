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
        |ids: &[&'static str]| {
            ids.iter()
                .filter_map(|&id| match id {
                    "u1" => Some((
                        id,
                        NonCloneRecord {
                            id: 1,
                            label: "Alice".into(),
                        },
                    )),
                    "u2" => Some((
                        id,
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

    let k1 = "u1";
    let k2 = "u2";
    let k_missing = "u99";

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
    let batch = [k1, k2, k_missing, k2];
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

    // Duplicate-heavy batch whose length exceeds max_entries still succeeds when unique keys fit.
    let mut dup_out = Vec::new();
    capped
        .load_many_refs_into(&[1, 2, 1, 2, 1], &mut dup_out)
        .unwrap();
    assert_eq!(
        dup_out,
        vec![Some(&10), Some(&20), Some(&10), Some(&20), Some(&10)]
    );
    drop(dup_out);
    assert_eq!(capped.batch_calls(), 1);
}

#[derive(Debug)]
pub(super) struct HashCloneKey {
    pub(super) id: u64,
    pub(super) hashes: Arc<AtomicUsize>,
    pub(super) clones: Arc<AtomicUsize>,
}

impl PartialEq for HashCloneKey {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for HashCloneKey {}

impl Hash for HashCloneKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.hashes.fetch_add(1, Ordering::Relaxed);
        self.id.hash(state);
    }
}

impl Clone for HashCloneKey {
    fn clone(&self) -> Self {
        self.clones.fetch_add(1, Ordering::Relaxed);
        Self {
            id: self.id,
            hashes: Arc::clone(&self.hashes),
            clones: Arc::clone(&self.clones),
        }
    }
}

#[derive(Debug)]
struct CountedVal {
    id: u64,
    clones: Arc<AtomicUsize>,
}

impl PartialEq for CountedVal {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for CountedVal {}

impl Clone for CountedVal {
    fn clone(&self) -> Self {
        self.clones.fetch_add(1, Ordering::Relaxed);
        Self {
            id: self.id,
            clones: Arc::clone(&self.clones),
        }
    }
}

#[test]
fn hashmap_cache_insert_and_get_ref_uses_single_hash_probe() {
    use super::DataLoaderCache;

    let hashes = Arc::new(AtomicUsize::new(0));
    let clones = Arc::new(AtomicUsize::new(0));
    let mk = |id| HashCloneKey {
        id,
        hashes: Arc::clone(&hashes),
        clones: Arc::clone(&clones),
    };

    let mut cache = HashMapCache::with_max_entries(2);
    cache.reserve(2);
    hashes.store(0, Ordering::Relaxed);

    let inserted = cache.insert_and_get_ref(mk(1), Some("alice")).unwrap();
    assert_eq!(inserted, Some(&"alice"));
    assert_eq!(
        hashes.load(Ordering::Relaxed),
        1,
        "vacant insert_and_get_ref must hash key once"
    );

    hashes.store(0, Ordering::Relaxed);
    let updated = cache.insert_and_get_ref(mk(1), Some("alice-v2")).unwrap();
    assert_eq!(updated, Some(&"alice-v2"));
    assert_eq!(
        hashes.load(Ordering::Relaxed),
        1,
        "occupied overwrite insert_and_get_ref must hash key once"
    );

    hashes.store(0, Ordering::Relaxed);
    let neg = cache.insert_and_get_ref(mk(2), None).unwrap();
    assert_eq!(neg, None);
    assert_eq!(hashes.load(Ordering::Relaxed), 1);

    let full = cache.insert_and_get_ref(mk(3), Some("overflow"));
    assert_eq!(full, Err(BatchLoaderError::CacheCapacityExceeded));
    assert_eq!(clones.load(Ordering::Relaxed), 0);
}

#[test]
fn load_one_ref_and_load_one_avoid_duplicate_cache_probes_and_pre_clones() {
    let key_hashes = Arc::new(AtomicUsize::new(0));
    let key_clones = Arc::new(AtomicUsize::new(0));
    let val_clones = Arc::new(AtomicUsize::new(0));

    let mk_key = |id| HashCloneKey {
        id,
        hashes: Arc::clone(&key_hashes),
        clones: Arc::clone(&key_clones),
    };

    // 1) load_one_ref: zero key clones when capacity is full; 1 key clone & single cache insert
    //    probe on miss (no trailing cache.get_ref).
    let mut ref_loader = DataLoader::with_cache(
        |_ids: &[HashCloneKey]| std::collections::HashMap::<HashCloneKey, NonCloneRecord>::new(),
        HashMapCache::with_max_entries(1),
    );
    let k1 = mk_key(1);
    key_hashes.store(0, Ordering::Relaxed);
    key_clones.store(0, Ordering::Relaxed);
    assert!(ref_loader.load_one_ref(&k1).unwrap().is_none());
    assert_eq!(
        key_clones.load(Ordering::Relaxed),
        1,
        "load_one_ref must clone key only once at cache insertion"
    );
    // Cold 0-capacity miss: 1 (entry_ref lookup) + 1 (initial bucket-table allocation in insert) = 2.
    assert_eq!(
        key_hashes.load(Ordering::Relaxed),
        2,
        "load_one_ref must not perform a trailing cache.get_ref hash"
    );

    // Warm cache hit via load_one_ref: single hash probe and zero key clones.
    key_hashes.store(0, Ordering::Relaxed);
    key_clones.store(0, Ordering::Relaxed);
    assert!(ref_loader.load_one_ref(&k1).unwrap().is_none());
    assert_eq!(
        key_hashes.load(Ordering::Relaxed),
        1,
        "load_one_ref must resolve warm cache hit in a single hash probe"
    );
    assert_eq!(
        key_clones.load(Ordering::Relaxed),
        0,
        "load_one_ref must not clone key on warm cache hit"
    );

    let k2 = mk_key(2);
    key_clones.store(0, Ordering::Relaxed);
    assert_eq!(
        ref_loader.load_one_ref(&k2),
        Err(BatchLoaderError::CacheCapacityExceeded)
    );
    assert_eq!(
        key_clones.load(Ordering::Relaxed),
        0,
        "full cache must reject before cloning key"
    );

    // 2) load_one: 0 value clones on negative cache miss, 1 value clone on present cache miss,
    //    and 0 value clones on NoCache.
    let vc = Arc::clone(&val_clones);
    let mut owned_loader = DataLoader::with_cache(
        move |ids: &[HashCloneKey]| {
            ids.iter()
                .filter(|k| k.id != 99)
                .map(|k| {
                    (
                        HashCloneKey {
                            id: k.id,
                            hashes: Arc::clone(&k.hashes),
                            clones: Arc::clone(&k.clones),
                        },
                        CountedVal {
                            id: k.id,
                            clones: Arc::clone(&vc),
                        },
                    )
                })
                .collect()
        },
        HashMapCache::with_max_entries(4),
    );
    val_clones.store(0, Ordering::Relaxed);
    assert_eq!(owned_loader.load_one(mk_key(99)), Ok(None));
    assert_eq!(val_clones.load(Ordering::Relaxed), 0);

    let present = owned_loader.load_one(mk_key(7)).unwrap().unwrap();
    assert_eq!(present.id, 7);
    assert_eq!(val_clones.load(Ordering::Relaxed), 1);
}

#[test]
fn load_many_into_populates_unique_and_duplicate_misses_without_trailing_cache_get_ref() {
    let key_hashes = Arc::new(AtomicUsize::new(0));
    let key_clones = Arc::new(AtomicUsize::new(0));
    let val_clones = Arc::new(AtomicUsize::new(0));

    let mk_key = |id| HashCloneKey {
        id,
        hashes: Arc::clone(&key_hashes),
        clones: Arc::clone(&key_clones),
    };

    // Empty batch_fn isolates cache hashes (no hashes inside `loaded` HashMap).
    let mut empty_loader = DataLoader::with_cache(
        |_ids: &[HashCloneKey]| std::collections::HashMap::<HashCloneKey, u64>::new(),
        HashMapCache::with_max_entries(64),
    );
    let unique_small = [mk_key(1), mk_key(2), mk_key(3), mk_key(4)];
    let mut out = Vec::with_capacity(4);
    key_hashes.store(0, Ordering::Relaxed);
    key_clones.store(0, Ordering::Relaxed);
    empty_loader
        .load_many_into(&unique_small, &mut out)
        .unwrap();
    assert_eq!(out, vec![None; 4]);
    assert_eq!(key_clones.load(Ordering::Relaxed), 4);
    // For 4 unique keys with pre-reserved cache: 4 initial get_ref + 4 insert_and_get_ref = 8
    // (old code had 4 more trailing get_ref hashes = 12).
    assert_eq!(
        key_hashes.load(Ordering::Relaxed),
        8,
        "load_many_into must not run a trailing cache.get_ref pass"
    );

    // Verify duplicate missing keys in both small (<=16) and large (>16) batches populate every slot.
    let vc = Arc::clone(&val_clones);
    let mut dup_loader = DataLoader::with_cache(
        move |ids: &[u64]| {
            ids.iter()
                .filter(|&&id| id != 999)
                .map(|&id| {
                    (
                        id,
                        CountedVal {
                            id,
                            clones: Arc::clone(&vc),
                        },
                    )
                })
                .collect()
        },
        HashMapCache::with_max_entries(64),
    );
    let mut dup_out = Vec::new();
    dup_loader
        .load_many_into(&[10, 20, 10, 999, 20, 30], &mut dup_out)
        .unwrap();
    let ids: Vec<Option<u64>> = dup_out.iter().map(|v| v.as_ref().map(|x| x.id)).collect();
    assert_eq!(
        ids,
        vec![Some(10), Some(20), Some(10), None, Some(20), Some(30)]
    );

    // Large batch (> 16) with duplicates + hits + negative cache.
    let mut large_keys: Vec<u64> = (100..120).collect();
    large_keys.extend([100, 105, 10, 999, 119]);
    dup_loader
        .load_many_into(&large_keys, &mut dup_out)
        .unwrap();
    assert_eq!(dup_out.len(), 25);
    assert_eq!(dup_out[0].as_ref().map(|v| v.id), Some(100));
    assert_eq!(dup_out[20].as_ref().map(|v| v.id), Some(100));
    assert_eq!(dup_out[21].as_ref().map(|v| v.id), Some(105));
    assert_eq!(dup_out[22].as_ref().map(|v| v.id), Some(10));
    assert_eq!(dup_out[23], None);
    assert_eq!(dup_out[24].as_ref().map(|v| v.id), Some(119));
}
