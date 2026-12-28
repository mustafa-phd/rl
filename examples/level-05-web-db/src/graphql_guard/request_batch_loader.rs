use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use super::{BatchLoaderError, DEFAULT_MAX_CACHE_ENTRIES, LINEAR_MISSING_DEDUP_LIMIT};

/// محمّل مجمَّع على نطاق الطلب الواحد بنمط `DataLoader` (تجميع الدفعات + ذاكرة تخزين مؤقت مقيَّد داخل الطلب لمنع N+1 وOOM).
pub struct RequestBatchLoader<K, V, F> {
    cache: HashMap<K, Option<V>>,
    batch_fn: F,
    batch_calls: usize,
    max_cache_entries: usize,
}

impl<K, V, F> RequestBatchLoader<K, V, F>
where
    K: Eq + Hash + Clone,
    F: FnMut(&[K]) -> HashMap<K, V>,
{
    /// ينشئ `DataLoader` جديدًا معزولًا لطلب HTTP/GraphQL واحد بالسقف الافتراضي [`DEFAULT_MAX_CACHE_ENTRIES`].
    pub fn new(batch_fn: F) -> Self {
        Self::with_max_cache_entries(batch_fn, DEFAULT_MAX_CACHE_ENTRIES)
    }

    /// ينشئ `DataLoader` معزولًا بسقف مخصّص لعدد المفاتيح الفريدة المخزَّنة في ذاكرة التخزين المؤقت.
    pub fn with_max_cache_entries(batch_fn: F, max_cache_entries: usize) -> Self {
        Self {
            cache: HashMap::new(),
            batch_fn,
            batch_calls: 0,
            max_cache_entries,
        }
    }

    /// السقف الأقصى لعدد المفاتيح الفريدة المسموح بتخزينها في ذاكرة تخزين مؤقت الطلب.
    pub fn max_cache_entries(&self) -> usize {
        self.max_cache_entries
    }

    /// عدد المفاتيح الفريدة المخزّنة حاليًا في ذاكرة التخزين المؤقت (بما فيها نتائج التخزين السلبي `None`).
    pub fn cached_len(&self) -> usize {
        self.cache.len()
    }

    /// يجمع المفاتيح المفقودة الفريدة بدءًا من أول مفتاح مفقود معروف (`tail[0]`) دون إعادة فحصه،
    /// مع مخزن مكدس صفري التخصيص للدفعات الصغيرة (`<= LINEAR_MISSING_DEDUP_LIMIT`)
    /// ومجموعة `HashSet` ذات كلفة O(1) للدفعات الأكبر ودون استنساخ أي مفتاح عند تجاوز السعة.
    fn collect_missing_keys(
        &self,
        tail: &[K],
        remaining_capacity: usize,
    ) -> Result<Vec<K>, BatchLoaderError> {
        if remaining_capacity == 0 {
            return Err(BatchLoaderError::CacheCapacityExceeded);
        }

        let first_miss = &tail[0];
        let cap = tail.len().min(remaining_capacity);
        let mut stack_refs = [first_miss; LINEAR_MISSING_DEDUP_LIMIT];
        let mut stack_len = 1usize;
        let mut heap_refs = (cap > LINEAR_MISSING_DEDUP_LIMIT).then(|| {
            let mut v = Vec::with_capacity(cap);
            v.push(first_miss);
            v
        });
        let mut seen = (cap > LINEAR_MISSING_DEDUP_LIMIT).then(|| {
            let mut set = HashSet::with_capacity(cap);
            set.insert(first_miss);
            set
        });

        for key in &tail[1..] {
            if self.cache.contains_key(key) {
                continue;
            }
            if let (Some(refs), Some(set)) = (heap_refs.as_mut(), seen.as_mut()) {
                if !set.insert(key) {
                    continue;
                }
                if refs.len() >= remaining_capacity {
                    return Err(BatchLoaderError::CacheCapacityExceeded);
                }
                refs.push(key);
            } else {
                if stack_refs[..stack_len].contains(&key) {
                    continue;
                }
                if stack_len >= remaining_capacity {
                    return Err(BatchLoaderError::CacheCapacityExceeded);
                }
                stack_refs[stack_len] = key;
                stack_len += 1;
            }
        }

        let refs: &[&K] = heap_refs.as_deref().unwrap_or(&stack_refs[..stack_len]);
        Ok(refs.iter().copied().cloned().collect())
    }

    /// يضمن تخزين المفاتيح المفقودة بدءًا من أول فهرس مفقود معروف (`first_miss_idx`)
    /// دون إعادة فحص المفاتيح السابقة أو إعادة فحص `keys[first_miss_idx]`.
    fn ensure_cached_from(
        &mut self,
        keys: &[K],
        first_miss_idx: usize,
    ) -> Result<(), BatchLoaderError> {
        let remaining_capacity = self.max_cache_entries.saturating_sub(self.cache.len());
        let missing = self.collect_missing_keys(&keys[first_miss_idx..], remaining_capacity)?;
        if !missing.is_empty() {
            self.batch_calls += 1;
            let mut loaded = (self.batch_fn)(&missing);
            self.cache.reserve(missing.len());
            for key in missing {
                let val = loaded.remove(&key);
                self.cache.insert(key, val);
            }
        }
        Ok(())
    }

    /// يضمن تخزين جميع المفاتيح المطلوبة في ذاكرة التخزين المؤقت بمسار سريع صفري التخصيص عند الإصابة الكاملة (100% cache hit).
    fn ensure_cached(&mut self, keys: &[K]) -> Result<(), BatchLoaderError> {
        let Some(first_miss_idx) = keys.iter().position(|k| !self.cache.contains_key(k)) else {
            return Ok(());
        };
        self.ensure_cached_from(keys, first_miss_idx)
    }

    /// يجلب مجموعة مفاتيح ويملأ مخزن المستدعي `out` بمراجع مستعارة (`Option<&V>`)
    /// بصفر تخصيص عند الإصابة الكاملة وإعادة استخدام `out` ودون اشتراط `V: Clone`.
    pub fn load_many_refs_into<'a>(
        &'a mut self,
        keys: &[K],
        out: &mut Vec<Option<&'a V>>,
    ) -> Result<(), BatchLoaderError> {
        out.clear();
        self.ensure_cached(keys)?;
        out.reserve(keys.len());
        for k in keys {
            out.push(self.cache.get(k).and_then(Option::as_ref));
        }
        Ok(())
    }

    /// يجلب مجموعة مفاتيح ويعيد مراجع مستعارة (`Option<&V>`) بصفر استنساخ للقيم ودون اشتراط `V: Clone`.
    pub fn load_many_refs(&mut self, keys: &[K]) -> Result<Vec<Option<&V>>, BatchLoaderError> {
        let mut out = Vec::new();
        self.load_many_refs_into(keys, &mut out)?;
        Ok(out)
    }

    /// عدد الاستدعاءات الفعلية لقاعدة البيانات (يثبت القضاء على N+1).
    pub fn batch_calls(&self) -> usize {
        self.batch_calls
    }
}

impl<K, V, F> RequestBatchLoader<K, V, F>
where
    K: Eq + Hash + Clone,
    V: Clone,
    F: FnMut(&[K]) -> HashMap<K, V>,
{
    /// يجلب مجموعة مفاتيح في تمريرة واحدة (`single-pass`) داخل مخزن المستدعي `out`،
    /// مع تفادي إعادة التجزئة عند الإصابة الكاملة أو للمفاتيح المصابة قبل أول فقدان.
    pub fn load_many_into(
        &mut self,
        keys: &[K],
        out: &mut Vec<Option<V>>,
    ) -> Result<(), BatchLoaderError> {
        out.clear();
        out.reserve(keys.len());
        for (idx, k) in keys.iter().enumerate() {
            match self.cache.get(k) {
                Some(val) => out.push(val.clone()),
                None => {
                    if let Err(err) = self.ensure_cached_from(keys, idx) {
                        out.clear();
                        return Err(err);
                    }
                    for tail_k in &keys[idx..] {
                        out.push(self.cache.get(tail_k).and_then(Option::as_ref).cloned());
                    }
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// يجلب مجموعة مفاتيح مع إزالة التكرار والتخزين المؤقت المقيَّد الداخلي، ويستدعي قاعدة البيانات مرة واحدة فقط للمفاتيح المفقودة.
    pub fn load_many(&mut self, keys: &[K]) -> Result<Vec<Option<V>>, BatchLoaderError> {
        let mut out = Vec::new();
        self.load_many_into(keys, &mut out)?;
        Ok(out)
    }
}
