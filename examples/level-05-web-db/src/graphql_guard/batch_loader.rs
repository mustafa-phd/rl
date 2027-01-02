use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use super::{
    BatchLoaderError, DEFAULT_MAX_CACHE_ENTRIES, DataLoader, DataLoaderCache, HashMapCache,
    LINEAR_MISSING_DEDUP_LIMIT,
};

/// محمّل مجمَّع على نطاق الطلب الواحد بنمط `DataLoader` (تجميع الدفعات + ذاكرة تخزين مؤقت مقيَّد داخل الطلب لمنع N+1 وOOM).
pub struct RequestBatchLoader<K, V, F> {
    inner: DataLoader<F, HashMapCache<K, V>>,
}

impl<K: Eq + Hash + Clone, V, F: FnMut(&[K]) -> HashMap<K, V>> RequestBatchLoader<K, V, F> {
    /// ينشئ `DataLoader` جديدًا معزولًا لطلب HTTP/GraphQL واحد بالسقف الافتراضي [`DEFAULT_MAX_CACHE_ENTRIES`].
    pub fn new(batch_fn: F) -> Self {
        Self::with_max_cache_entries(batch_fn, DEFAULT_MAX_CACHE_ENTRIES)
    }

    /// ينشئ `DataLoader` معزولًا بسقف مخصّص لعدد المفاتيح الفريدة المخزَّنة في ذاكرة التخزين المؤقت.
    pub fn with_max_cache_entries(batch_fn: F, max_cache_entries: usize) -> Self {
        Self {
            inner: DataLoader::with_cache(
                batch_fn,
                HashMapCache::with_max_entries(max_cache_entries),
            ),
        }
    }

    /// السقف الأقصى لعدد المفاتيح الفريدة المسموح بتخزينها في ذاكرة تخزين مؤقت الطلب.
    pub fn max_cache_entries(&self) -> usize {
        self.inner.cache.max_entries
    }

    /// عدد المفاتيح الفريدة المخزّنة حاليًا في ذاكرة التخزين المؤقت (بما فيها نتائج التخزين السلبي `None`).
    pub fn cached_len(&self) -> usize {
        self.inner.cached_len()
    }

    /// يجلب مجموعة مفاتيح ويملأ مخزن المستدعي `out` بمراجع مستعارة (`Option<&V>`)
    /// بصفر تخصيص عند الإصابة الكاملة وإعادة استخدام `out` ودون اشتراط `V: Clone`.
    pub fn load_many_refs_into<'a>(
        &'a mut self,
        keys: &[K],
        out: &mut Vec<Option<&'a V>>,
    ) -> Result<(), BatchLoaderError> {
        self.inner.load_many_refs_into(keys, out)
    }

    /// يجلب مجموعة مفاتيح ويعيد مراجع مستعارة (`Option<&V>`) بصفر استنساخ للقيم ودون اشتراط `V: Clone`.
    pub fn load_many_refs(&mut self, keys: &[K]) -> Result<Vec<Option<&V>>, BatchLoaderError> {
        self.inner.load_many_refs(keys)
    }

    /// عدد الاستدعاءات الفعلية لقاعدة البيانات (يثبت القضاء على N+1).
    pub fn batch_calls(&self) -> usize {
        self.inner.batch_calls()
    }
}

impl<K: Eq + Hash + Clone, V: Clone, F: FnMut(&[K]) -> HashMap<K, V>> RequestBatchLoader<K, V, F> {
    /// يجلب مجموعة مفاتيح في تمريرة واحدة (`single-pass`) داخل مخزن المستدعي `out`،
    /// مع تفادي إعادة التجزئة عند الإصابة الكاملة أو للمفاتيح المصابة قبل أول فقدان.
    pub fn load_many_into(
        &mut self,
        keys: &[K],
        out: &mut Vec<Option<V>>,
    ) -> Result<(), BatchLoaderError> {
        self.inner.load_many_into(keys, out)
    }

    /// يجلب مجموعة مفاتيح مع إزالة التكرار والتخزين المؤقت المقيَّد الداخلي، ويستدعي قاعدة البيانات مرة واحدة فقط للمفاتيح المفقودة.
    pub fn load_many(&mut self, keys: &[K]) -> Result<Vec<Option<V>>, BatchLoaderError> {
        self.inner.load_many(keys)
    }
}

/// ينفّذ `load` ثم `consume` على شريحة مفاتيح مملوكة دون تخصيص على الكومة للدفعات الصغيرة (`<= 4`).
pub(super) fn run_with_cloned_refs<K: Clone, V>(
    refs: &[&K],
    load: impl FnOnce(&[K]) -> HashMap<K, V>,
    consume: &mut impl FnMut(HashMap<K, V>, &mut dyn Iterator<Item = K>),
) {
    match refs {
        [] => consume(load(&[]), &mut std::iter::empty()),
        [a] => {
            let arr = [(*a).clone()];
            consume(load(&arr), &mut arr.into_iter());
        }
        [a, b] => {
            let arr = [(*a).clone(), (*b).clone()];
            consume(load(&arr), &mut arr.into_iter());
        }
        [a, b, c] => {
            let arr = [(*a).clone(), (*b).clone(), (*c).clone()];
            consume(load(&arr), &mut arr.into_iter());
        }
        [a, b, c, d] => {
            let arr = [(*a).clone(), (*b).clone(), (*c).clone(), (*d).clone()];
            consume(load(&arr), &mut arr.into_iter());
        }
        _ => {
            let owned: Vec<K> = refs.iter().copied().cloned().collect();
            consume(load(&owned), &mut owned.into_iter());
        }
    }
}

fn insert_loaded_entries<K: Eq + Hash, V, C: DataLoaderCache<K, V> + ?Sized>(
    cache: &mut C,
    mut loaded: HashMap<K, V>,
    count: usize,
    owned: &mut dyn Iterator<Item = K>,
) -> Result<(), BatchLoaderError> {
    cache.reserve(count);
    for key in owned {
        let value = loaded.remove(&key);
        cache.insert(key, value)?;
    }
    Ok(())
}

/// يجمع المفاتيح المفقودة بدءًا من `tail[0]` ويحمّلها ويدرجها في `cache` بمسار مكدّس للدفعات الصغيرة.
pub(super) fn load_and_insert_missing<
    K: Eq + Hash + Clone,
    V,
    C: DataLoaderCache<K, V> + ?Sized,
>(
    cache: &mut C,
    tail: &[K],
    load_missing: impl FnOnce(&[K]) -> HashMap<K, V>,
) -> Result<(), BatchLoaderError> {
    let rem = cache.remaining_capacity();
    if rem == 0 {
        return Err(BatchLoaderError::CacheCapacityExceeded);
    }
    let Some((first_miss, rest)) = tail.split_first() else {
        return Ok(());
    };
    if tail.len().min(rem) <= LINEAR_MISSING_DEDUP_LIMIT {
        let mut stack_refs = [first_miss; LINEAR_MISSING_DEDUP_LIMIT];
        let mut stack_len = 1usize;
        for key in rest {
            if cache.contains_key(key)
                || stack_refs
                    .get(..stack_len)
                    .unwrap_or_default()
                    .contains(&key)
            {
                continue;
            }
            if stack_len >= rem {
                return Err(BatchLoaderError::CacheCapacityExceeded);
            }
            if let Some(dst) = stack_refs.get_mut(stack_len) {
                *dst = key;
                stack_len += 1;
            }
        }
        let mut res = Ok(());
        run_with_cloned_refs(
            stack_refs.get(..stack_len).unwrap_or_default(),
            load_missing,
            &mut |l, o| {
                res = insert_loaded_entries(cache, l, stack_len, o);
            },
        );
        return res;
    }
    let missing = collect_missing_keys_bounded(tail, rem, |k| cache.contains_key(k))?;
    let count = missing.len();
    insert_loaded_entries(
        cache,
        load_missing(&missing),
        count,
        &mut missing.into_iter(),
    )
}

/// يجمع المفاتيح المفقودة الفريدة بدءًا من أول مفتاح مفقود معروف (`tail[0]`) عبر مراجع مستعارة (`&K`).
fn collect_missing_keys_bounded<K: Eq + Hash + Clone>(
    tail: &[K],
    remaining_capacity: usize,
    mut is_cached: impl FnMut(&K) -> bool,
) -> Result<Vec<K>, BatchLoaderError> {
    if remaining_capacity == 0 {
        return Err(BatchLoaderError::CacheCapacityExceeded);
    }
    let Some((first_miss, rest)) = tail.split_first() else {
        return Ok(Vec::new());
    };
    let cap = tail.len().min(remaining_capacity);
    if cap <= LINEAR_MISSING_DEDUP_LIMIT {
        let mut stack_refs = [first_miss; LINEAR_MISSING_DEDUP_LIMIT];
        let mut stack_len = 1usize;
        for key in rest {
            if is_cached(key)
                || stack_refs
                    .get(..stack_len)
                    .unwrap_or_default()
                    .contains(&key)
            {
                continue;
            }
            if stack_len >= remaining_capacity {
                return Err(BatchLoaderError::CacheCapacityExceeded);
            }
            if let Some(dst) = stack_refs.get_mut(stack_len) {
                *dst = key;
                stack_len += 1;
            }
        }
        return Ok(stack_refs
            .get(..stack_len)
            .unwrap_or_default()
            .iter()
            .copied()
            .cloned()
            .collect());
    }
    let mut seen = HashSet::with_capacity(cap);
    let mut refs = Vec::with_capacity(cap);
    seen.insert(first_miss);
    refs.push(first_miss);
    for key in rest {
        if is_cached(key) || !seen.insert(key) {
            continue;
        }
        if refs.len() >= remaining_capacity {
            return Err(BatchLoaderError::CacheCapacityExceeded);
        }
        refs.push(key);
    }
    Ok(refs.into_iter().cloned().collect())
}

/// يزيل تكرار المفاتيح مع الحفاظ على ترتيب الظهور الأول.
pub(super) fn dedup_keys<K: Eq + Hash + Clone>(keys: &[K]) -> Vec<K> {
    if keys.is_empty() {
        return Vec::new();
    }
    collect_missing_keys_bounded(keys, usize::MAX, |_| false).unwrap_or_default()
}
