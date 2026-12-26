//! الدرس 5.1ج: تحصين `GraphQL` (سقف العمق، سقف الأسماء المستعارة، ميزانية التعقيد،
//! كشف المقاطع الدائرية، تعطيل الاستكشاف `Introspection` في الإنتاج، وتفويض الحقول)
//! مُفوَّضًا إلى حزمة مساحة العمل المشتركة [`graphql_guard_primitives`]، بالإضافة إلى
//! مساعد تجميع وتخزين مؤقت بنمط **`DataLoader`** المحلي للمستوى 5 لحل مشكلة `N+1`.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;

pub use graphql_guard_primitives::{
    ActorContext, ActorRole, AuthIssuer, FieldAuthzPolicy, FieldAuthzRule, FieldSuggestionPolicy,
    GraphQlDocReport, GraphQlGuardError, GraphQlGuardPolicy, GraphQlStats, IntrospectionPolicy,
    SelectionNode, SessionVerifier, check_graphql_budget, detect_cyclic_fragments,
    is_blocked_introspection_field, require_field_scope, sanitize_graphql_error,
    validate_fragment_graph, validate_graphql_batch, validate_graphql_document,
    validate_graphql_document_with_variables, validate_selection_tree,
};

const LINEAR_MISSING_DEDUP_LIMIT: usize = 16;

/// السقف الافتراضي لعدد المفاتيح الفريدة المخزّنة في كاش الطلب الواحد لمنع استنزاف الذاكرة (`OOM`).
pub const DEFAULT_MAX_CACHE_ENTRIES: usize = 4_096;

/// أخطاء محمّل الدفعات المقيَّد على نطاق الطلب الواحد ([`RequestBatchLoader`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BatchLoaderError {
    #[error("request batch loader cache capacity exceeded")]
    CacheCapacityExceeded,
}

/// محمّل مجمَّع على نطاق الطلب الواحد بنمط `DataLoader` (تجميع الدفعات + كاش مقيَّد داخل الطلب لمنع N+1 وOOM).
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

    /// ينشئ `DataLoader` معزولًا بسقف مخصّص لعدد المفاتيح الفريدة المخزَّنة في الكاش.
    pub fn with_max_cache_entries(batch_fn: F, max_cache_entries: usize) -> Self {
        Self {
            cache: HashMap::new(),
            batch_fn,
            batch_calls: 0,
            max_cache_entries,
        }
    }

    /// السقف الأقصى لعدد المفاتيح الفريدة المسموح بتخزينها في كاش الطلب.
    pub fn max_cache_entries(&self) -> usize {
        self.max_cache_entries
    }

    /// عدد المفاتيح الفريدة المخزّنة حاليًا في الكاش (بما فيها نتائج التخزين السلبي `None`).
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

    /// يضمن تخزين جميع المفاتيح المطلوبة في الكاش بمسار سريع صفري التخصيص عند الإصابة الكاملة (100% cache hit).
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

    /// يجلب مجموعة مفاتيح مع إزالة التكرار والكاش المقيَّد الداخلي، ويستدعي قاعدة البيانات مرة واحدة فقط للمفاتيح المفقودة.
    pub fn load_many(&mut self, keys: &[K]) -> Result<Vec<Option<V>>, BatchLoaderError> {
        let mut out = Vec::new();
        self.load_many_into(keys, &mut out)?;
        Ok(out)
    }
}

/// سياسة تخزين مؤقت قابلة للتبديل لـ [`DataLoader`] على غرار `async_graphql::dataloader::CacheFactory`.
pub trait DataLoaderCache<K, V> {
    /// يسترجع قيمة مخزّنة مسبقًا (بما في ذلك التخزين السلبي `Some(None)`).
    fn get(&self, key: &K) -> Option<Option<V>>;

    /// يخزّن نتيجة مفتاح في الكاش مع احترام سقف السعة إن وُجد.
    fn insert(&mut self, key: K, value: Option<V>) -> Result<(), BatchLoaderError>;

    /// يعيد عدد المفاتيح المخزّنة حاليًا في الكاش.
    fn len(&self) -> usize;

    /// يعيد `true` إذا كان الكاش فارغًا.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// سياسة بلا تخزين مؤقت (الافتراضي في `DataLoader::new`) لتوضيح سبب الحاجة إلى [`DataLoader::with_cache`].
#[derive(Debug, Default, Clone, Copy)]
pub struct NoCache;

impl<K, V> DataLoaderCache<K, V> for NoCache {
    fn get(&self, _key: &K) -> Option<Option<V>> {
        None
    }

    fn insert(&mut self, _key: K, _value: Option<V>) -> Result<(), BatchLoaderError> {
        Ok(())
    }

    fn len(&self) -> usize {
        0
    }
}

/// كاش `HashMap` مقيّد السعة على نطاق الطلب الواحد للاستخدام مع [`DataLoader::with_cache`].
#[derive(Debug, Clone)]
pub struct HashMapCache<K, V> {
    entries: HashMap<K, Option<V>>,
    max_entries: usize,
}

impl<K, V> Default for HashMapCache<K, V> {
    fn default() -> Self {
        Self::with_max_entries(DEFAULT_MAX_CACHE_ENTRIES)
    }
}

impl<K, V> HashMapCache<K, V> {
    /// ينشئ كاش `HashMap` بسقف سعة صريح لمنع استنزاف الذاكرة.
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries,
        }
    }
}

impl<K, V> DataLoaderCache<K, V> for HashMapCache<K, V>
where
    K: Eq + Hash,
    V: Clone,
{
    fn get(&self, key: &K) -> Option<Option<V>> {
        self.entries.get(key).cloned()
    }

    fn insert(&mut self, key: K, value: Option<V>) -> Result<(), BatchLoaderError> {
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries {
            return Err(BatchLoaderError::CacheCapacityExceeded);
        }
        self.entries.insert(key, value);
        Ok(())
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// محمّل دفعات `DataLoader` يفصل بين وضع [`NoCache`] الافتراضي ووضع [`DataLoader::with_cache`]
/// (مع [`HashMapCache`]) تمامًا كما في `async_graphql::dataloader::DataLoader::with_cache`.
pub struct DataLoader<F, C = NoCache> {
    batch_fn: F,
    cache: C,
    batch_calls: usize,
}

impl<F> DataLoader<F, NoCache> {
    /// ينشئ `DataLoader` دون كاش (`NoCache`) — لتفعيل الكاش داخل الطلب استخدم [`DataLoader::with_cache`].
    pub fn new(batch_fn: F) -> Self {
        Self::with_cache(batch_fn, NoCache)
    }
}

impl<F, C> DataLoader<F, C> {
    /// ينشئ `DataLoader` بكاش صريح مثل [`HashMapCache::default()`] لمنع تكرار الاستعلام لنفس المفتاح.
    pub fn with_cache(batch_fn: F, cache: C) -> Self {
        Self {
            batch_fn,
            cache,
            batch_calls: 0,
        }
    }

    /// يحمّل مفتاحًا واحدًا؛ يعيده من الكاش إن وُجد، وإلا ينفّذ استعلام دفعة واحدًا ويخزّن النتيجة.
    pub fn load_one<K, V>(&mut self, key: K) -> Result<Option<V>, BatchLoaderError>
    where
        K: Eq + Hash + Clone,
        V: Clone,
        F: FnMut(&[K]) -> HashMap<K, V>,
        C: DataLoaderCache<K, V>,
    {
        if let Some(hit) = self.cache.get(&key) {
            return Ok(hit);
        }
        self.batch_calls += 1;
        let mut loaded = (self.batch_fn)(std::slice::from_ref(&key));
        let value = loaded.remove(&key);
        self.cache.insert(key, value.clone())?;
        Ok(value)
    }

    /// يحمّل مجموعة مفاتيح مع تجميع المفقودة وإزالة التكرار وتحديث الكاش.
    pub fn load_many<K, V>(&mut self, keys: &[K]) -> Result<Vec<Option<V>>, BatchLoaderError>
    where
        K: Eq + Hash + Clone,
        V: Clone,
        F: FnMut(&[K]) -> HashMap<K, V>,
        C: DataLoaderCache<K, V>,
    {
        let mut missing = Vec::new();
        let mut seen = HashSet::new();
        for key in keys {
            if self.cache.get(key).is_none() && seen.insert(key) {
                missing.push(key.clone());
            }
        }
        if !missing.is_empty() {
            self.batch_calls += 1;
            let mut loaded = (self.batch_fn)(&missing);
            for key in missing {
                let value = loaded.remove(&key);
                self.cache.insert(key, value)?;
            }
        }
        Ok(keys.iter().map(|k| self.cache.get(k).flatten()).collect())
    }

    /// عدد استدعاءات الدفعات الفعلية المنفَّذة ضد مصدر البيانات.
    pub fn batch_calls(&self) -> usize {
        self.batch_calls
    }

    /// عدد المفاتيح المخزَّنة حاليًا في الكاش.
    pub fn cached_len<K, V>(&self) -> usize
    where
        C: DataLoaderCache<K, V>,
    {
        self.cache.len()
    }
}

#[cfg(test)]
#[path = "graphql_guard_tests.rs"]
mod tests;
