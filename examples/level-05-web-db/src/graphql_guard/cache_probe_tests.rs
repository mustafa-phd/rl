use std::hash::Hash;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use super::dataloader_tests::HashCloneKey;
use super::{BatchLoaderError, DataLoader, DataLoaderCache, HashMapCache, NoCache};

struct ProbeCountingCache<C> {
    inner: C,
    probes: Arc<AtomicUsize>,
}

impl<K: Eq + Hash, V, C: DataLoaderCache<K, V>> DataLoaderCache<K, V> for ProbeCountingCache<C> {
    fn get_ref(&self, key: &K) -> Option<Option<&V>> {
        self.probes.fetch_add(1, Ordering::Relaxed);
        self.inner.get_ref(key)
    }

    fn contains_key(&self, key: &K) -> bool {
        self.probes.fetch_add(1, Ordering::Relaxed);
        self.inner.contains_key(key)
    }

    fn is_enabled(&self) -> bool {
        self.inner.is_enabled()
    }

    fn insert_and_get_ref(&mut self, k: K, v: Option<V>) -> Result<Option<&V>, BatchLoaderError> {
        self.probes.fetch_add(1, Ordering::Relaxed);
        self.inner.insert_and_get_ref(k, v)
    }

    fn get_or_insert_ref_with<F: FnOnce() -> Option<V>>(
        &mut self,
        key: &K,
        load: F,
    ) -> Result<Option<&V>, BatchLoaderError>
    where
        K: Clone,
    {
        self.probes.fetch_add(1, Ordering::Relaxed);
        self.inner.get_or_insert_ref_with(key, load)
    }

    fn load_many_refs_with<'a, F>(
        &'a mut self,
        keys: &[K],
        out: &mut Vec<Option<&'a V>>,
        load_missing: F,
    ) -> Result<(), BatchLoaderError>
    where
        K: Eq + Hash + Clone,
        F: FnOnce(&[K]) -> std::collections::HashMap<K, V>,
    {
        self.probes.fetch_add(keys.len(), Ordering::Relaxed);
        self.inner.load_many_refs_with(keys, out, load_missing)
    }

    fn reserve(&mut self, additional: usize) {
        self.inner.reserve(additional);
    }

    fn remaining_capacity(&self) -> usize {
        self.inner.remaining_capacity()
    }

    fn len(&self) -> usize {
        self.inner.len()
    }
}

#[test]
fn probe_counting_cache_proves_single_lookup_per_hit_and_nocache_rejection() {
    let mut nocache = NoCache;
    assert_eq!(
        <NoCache as DataLoaderCache<u64, u64>>::get_or_insert_ref_with(&mut nocache, &1, || Some(
            10
        )),
        Err(BatchLoaderError::CacheDisabled)
    );

    let (key_hashes, key_clones, probes) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
    );
    let mk_key = |id| HashCloneKey {
        id,
        hashes: Arc::clone(&key_hashes),
        clones: Arc::clone(&key_clones),
    };
    let reset = || {
        key_hashes.store(0, Ordering::Relaxed);
        probes.store(0, Ordering::Relaxed);
    };
    let counts = || {
        (
            probes.load(Ordering::Relaxed),
            key_hashes.load(Ordering::Relaxed),
        )
    };

    let mut inner = HashMapCache::with_max_entries(64);
    inner.reserve(64);
    let mut direct = ProbeCountingCache {
        inner,
        probes: Arc::clone(&probes),
    };

    // 1) get_or_insert_ref_with: 1 probe & 1 hash on pre-reserved miss and hit.
    let k1 = mk_key(1);
    reset();
    assert_eq!(
        direct.get_or_insert_ref_with(&k1, || Some(100u64)),
        Ok(Some(&100u64))
    );
    assert_eq!(counts(), (1, 1));
    reset();
    assert_eq!(
        direct.get_or_insert_ref_with(&k1, || unreachable!("hit")),
        Ok(Some(&100u64))
    );
    assert_eq!(counts(), (1, 1));

    // 2) DataLoader::load_one: 1 cache probe on miss (1 entry_ref + 1 loaded.remove hash) and (1, 1) on hit.
    let mut loader = DataLoader::with_cache(
        |_: &[HashCloneKey]| std::collections::HashMap::<HashCloneKey, u64>::new(),
        direct,
    );
    reset();
    assert_eq!(loader.load_one(mk_key(2)), Ok(None));
    assert_eq!(counts(), (1, 2));
    reset();
    assert_eq!(loader.load_one(mk_key(1)), Ok(Some(100u64)));
    assert_eq!(counts(), (1, 1));

    // 3) DataLoader::load_many_refs_into: 1 probe & 1 hash per key on full cache hits (small and large).
    let mut out = Vec::with_capacity(24);
    let small_hits = [mk_key(1), mk_key(2), mk_key(1)];
    reset();
    loader.load_many_refs_into(&small_hits, &mut out).unwrap();
    assert_eq!(out, vec![Some(&100u64), None, Some(&100u64)]);
    drop(out);
    assert_eq!(counts(), (3, 3));

    let large_keys: Vec<HashCloneKey> = (10..30).map(&mk_key).collect();
    let mut large_out = Vec::with_capacity(20);
    loader
        .load_many_refs_into(&large_keys, &mut large_out)
        .unwrap();
    drop(large_out);
    reset();
    let mut large_hit_out = Vec::with_capacity(20);
    loader
        .load_many_refs_into(&large_keys, &mut large_hit_out)
        .unwrap();
    assert_eq!(large_hit_out.len(), 20);
    drop(large_hit_out);
    assert_eq!(counts(), (20, 20));
}
