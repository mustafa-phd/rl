//! الدرس 5.1ج: تحصين `GraphQL` (سقف العمق، سقف الأسماء المستعارة، ميزانية التعقيد،
//! كشف المقاطع الدائرية، تعطيل الاستكشاف `Introspection` في الإنتاج، وتفويض الحقول)
//! مُفوَّضًا إلى حزمة مساحة العمل المشتركة [`graphql_guard_primitives`]، بالإضافة إلى
//! مساعد تجميع وتخزين مؤقت بنمط **`DataLoader`** المحلي للمستوى 5 لحل مشكلة `N+1`.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, RandomState};

use hashbrown::hash_map::{Entry as HbEntry, EntryRef as HbEntryRef, HashMap as HbHashMap};

pub use graphql_guard_primitives::{
    ActorContext, ActorRole, AuthIssuer, FieldAuthzPolicy, FieldAuthzRule, FieldSuggestionPolicy,
    GraphQlDocReport, GraphQlGuardError, GraphQlGuardPolicy, GraphQlStats, IntrospectionPolicy,
    SelectionNode, SessionVerifier, check_graphql_budget, detect_cyclic_fragments,
    is_blocked_introspection_field, require_field_scope, sanitize_graphql_error,
    validate_fragment_graph, validate_graphql_batch, validate_graphql_document,
    validate_graphql_document_with_variables, validate_selection_tree,
};

/// السقف الافتراضي لعدد المفاتيح الفريدة المخزّنة في ذاكرة تخزين مؤقت الطلب الواحد لمنع استنزاف الذاكرة (`OOM`).
pub const DEFAULT_MAX_CACHE_ENTRIES: usize = 4_096;
const LINEAR_MISSING_DEDUP_LIMIT: usize = 16;

/// أخطاء محمّل الدفعات المقيَّد على نطاق الطلب الواحد ([`RequestBatchLoader`] و[`DataLoader`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BatchLoaderError {
    #[error("request batch loader cache capacity exceeded")]
    CacheCapacityExceeded,
    #[error("borrowed DataLoader view requires an enabled cache")]
    CacheDisabled,
}

/// سياسة تخزين مؤقت قابلة للتبديل لـ [`DataLoader`] على غرار `async_graphql::dataloader::CacheFactory`.
pub trait DataLoaderCache<K, V> {
    /// يسترجع مرجعًا مستعارًا إلى قيمة مخزّنة مسبقًا دون استنساخ (بما في ذلك التخزين السلبي `Some(None)`).
    fn get_ref(&self, key: &K) -> Option<Option<&V>>;
    /// يفحص وجود المفتاح في ذاكرة التخزين المؤقت دون استنساخ القيمة.
    fn contains_key(&self, key: &K) -> bool {
        self.get_ref(key).is_some()
    }
    /// يعيد `true` إذا كان التخزين المؤقت مفعّلًا؛ وتُعيد [`NoCache`] القيمة `false` لتفادي الاستنساخ غير المجدي.
    fn is_enabled(&self) -> bool {
        true
    }
    /// يسترجع نسخة مملوكة من قيمة مخزّنة مسبقًا (بما في ذلك التخزين السلبي `Some(None)`).
    fn get(&self, key: &K) -> Option<Option<V>>
    where
        V: Clone,
    {
        self.get_ref(key).map(|entry| entry.cloned())
    }
    /// يخزّن نتيجة مفتاح في ذاكرة التخزين المؤقت مع احترام سقف السعة إن وُجد.
    fn insert(&mut self, key: K, value: Option<V>) -> Result<(), BatchLoaderError> {
        self.insert_and_get_ref(key, value).map(|_| ())
    }
    /// يخزّن نتيجة مفتاح ويعيد مرجعًا مستعارًا للقيمة المخزّنة في فحص واحد دون إعادة تجزئة.
    fn insert_and_get_ref(&mut self, k: K, v: Option<V>) -> Result<Option<&V>, BatchLoaderError>;
    /// يسترجع قيمة مخزّنة مسبقًا أو يحمّلها ويدرجها بفحص واحد دون `contains_key` قبل `get_ref`.
    fn get_or_insert_ref_with<F: FnOnce() -> Option<V>>(&mut self, key: &K, load: F) -> Result<Option<&V>, BatchLoaderError>
    where
        K: Clone;
    /// يسترجع مجموعة مفاتيح كمراجع مستعارة في فحص واحد عند الإصابة الكاملة، ويحمّل المفقود بدفعة واحدة.
    fn load_many_refs_with<'a, F>(&'a mut self, keys: &[K], out: &mut Vec<Option<&'a V>>, load_missing: F) -> Result<(), BatchLoaderError>
    where
        K: Eq + Hash + Clone,
        F: FnOnce(&[K]) -> HashMap<K, V>;
    /// يحجز سعة مسبقة اختياريًا لتقليل إعادة التخصيص عند إدراج دفعة مفاتيح.
    fn reserve(&mut self, _additional: usize) {}
    /// يعيد السعة المتبقية للمفاتيح الجديدة إن كان التخزين المؤقت مقيّدًا (`usize::MAX` إن كان غير مقيّد).
    fn remaining_capacity(&self) -> usize { usize::MAX }
    /// يعيد عدد المفاتيح المخزّنة حاليًا في ذاكرة التخزين المؤقت.
    fn len(&self) -> usize;
    /// يعيد `true` إذا كان ذاكرة التخزين المؤقت فارغًا.
    fn is_empty(&self) -> bool { self.len() == 0 }
}

/// سياسة بلا تخزين مؤقت (الافتراضي في [`DataLoader::new`]): تزيل التكرار داخل الدفعة الواحدة
/// دون تخزين عبر النداءات ودون استنساخ غير ضروري للقيم، وتوضّح سبب الحاجة إلى [`DataLoader::with_cache`].
#[derive(Debug, Default, Clone, Copy)]
pub struct NoCache;

impl<K, V> DataLoaderCache<K, V> for NoCache {
    fn get_ref(&self, _key: &K) -> Option<Option<&V>> { None }
    fn contains_key(&self, _key: &K) -> bool { false }
    fn is_enabled(&self) -> bool { false }
    fn insert_and_get_ref(&mut self, _k: K, _v: Option<V>) -> Result<Option<&V>, BatchLoaderError> { Ok(None) }
    fn get_or_insert_ref_with<F: FnOnce() -> Option<V>>(&mut self, _key: &K, _load: F) -> Result<Option<&V>, BatchLoaderError>
    where K: Clone { Err(BatchLoaderError::CacheDisabled) }
    fn load_many_refs_with<'a, F>(&'a mut self, _keys: &[K], out: &mut Vec<Option<&'a V>>, _load: F) -> Result<(), BatchLoaderError>
    where K: Eq + Hash + Clone, F: FnOnce(&[K]) -> HashMap<K, V> {
        out.clear();
        Err(BatchLoaderError::CacheDisabled)
    }
    fn len(&self) -> usize { 0 }
}

/// ذاكرة تخزين مؤقت `HashMap` مقيّد السعة على نطاق الطلب الواحد للاستخدام مع [`DataLoader::with_cache`].
#[derive(Debug, Clone)]
pub struct HashMapCache<K, V> {
    index: HbHashMap<K, usize, RandomState>,
    values: Vec<Option<V>>,
    max_entries: usize,
}

impl<K, V> Default for HashMapCache<K, V> {
    fn default() -> Self { Self::with_max_entries(DEFAULT_MAX_CACHE_ENTRIES) }
}

impl<K, V> HashMapCache<K, V> {
    /// ينشئ ذاكرة تخزين مؤقت `HashMap` بسقف سعة صريح لمنع استنزاف الذاكرة.
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self { index: HbHashMap::with_hasher(RandomState::new()), values: Vec::new(), max_entries }
    }
}

impl<K: Eq + Hash, V> DataLoaderCache<K, V> for HashMapCache<K, V> {
    fn get_ref(&self, key: &K) -> Option<Option<&V>> { self.index.get(key).map(|&s| self.values[s].as_ref()) }
    fn contains_key(&self, key: &K) -> bool { self.index.contains_key(key) }
    fn insert_and_get_ref(&mut self, k: K, v: Option<V>) -> Result<Option<&V>, BatchLoaderError> {
        let len = self.index.len();
        let slot = match self.index.entry(k) {
            HbEntry::Occupied(occ) => { let i = *occ.get(); self.values[i] = v; i }
            HbEntry::Vacant(vac) if len < self.max_entries => { let i = self.values.len(); self.values.push(v); vac.insert(i); i }
            HbEntry::Vacant(_) => return Err(BatchLoaderError::CacheCapacityExceeded),
        };
        Ok(self.values[slot].as_ref())
    }
    fn get_or_insert_ref_with<F: FnOnce() -> Option<V>>(&mut self, key: &K, load: F) -> Result<Option<&V>, BatchLoaderError>
    where K: Clone {
        let len = self.index.len();
        let slot = match self.index.entry_ref(key) {
            HbEntryRef::Occupied(occ) => *occ.get(),
            HbEntryRef::Vacant(vac) if len < self.max_entries => { let i = self.values.len(); self.values.push(load()); vac.insert(i); i }
            HbEntryRef::Vacant(_) => return Err(BatchLoaderError::CacheCapacityExceeded),
        };
        Ok(self.values[slot].as_ref())
    }
    fn load_many_refs_with<'a, F>(&'a mut self, keys: &[K], out: &mut Vec<Option<&'a V>>, load_missing: F) -> Result<(), BatchLoaderError>
    where K: Eq + Hash + Clone, F: FnOnce(&[K]) -> HashMap<K, V> {
        out.clear();
        if keys.is_empty() { return Ok(()); }
        let use_stack = keys.len() <= LINEAR_MISSING_DEDUP_LIMIT;
        let mut stack_slots = [0usize; LINEAR_MISSING_DEDUP_LIMIT];
        let mut heap_slots = if use_stack { Vec::new() } else { Vec::with_capacity(keys.len().min(self.max_entries)) };
        let mut first_miss = None;
        for (idx, key) in keys.iter().enumerate() {
            match self.index.get(key) {
                Some(&slot) if use_stack => stack_slots[idx] = slot,
                Some(&slot) => heap_slots.push(slot),
                None => { first_miss = Some(idx); break; }
            }
        }
        let hit_len = first_miss.unwrap_or(keys.len());
        if let Some(miss_idx) = first_miss {
            load_and_insert_missing(self, &keys[miss_idx..], load_missing)?;
        }
        out.reserve(keys.len().min(self.max_entries));
        let hit_slots = if use_stack { &stack_slots[..hit_len] } else { &heap_slots[..] };
        out.extend(hit_slots.iter().map(|&slot| self.values[slot].as_ref()));
        if let Some(miss_idx) = first_miss {
            out.extend(keys[miss_idx..].iter().map(|k| self.get_ref(k).flatten()));
        }
        Ok(())
    }
    fn reserve(&mut self, additional: usize) {
        let cap = additional.min(self.remaining_capacity());
        self.index.reserve(cap);
        self.values.reserve(cap);
    }
    fn remaining_capacity(&self) -> usize { self.max_entries.saturating_sub(self.index.len()) }
    fn len(&self) -> usize { self.index.len() }
}

/// محمّل دفعات `DataLoader` يفصل بين وضع [`NoCache`] الافتراضي (تجميع دفعة واحدة بلا ذاكرة تخزين مؤقت عبر النداءات)
/// ووضع [`DataLoader::with_cache`] (مع [`HashMapCache`] للتخزين المؤقت مقيّد على نطاق الطلب بقراءات مستعارة في تمريرة واحدة)
/// تمامًا كما في `async_graphql::dataloader::DataLoader::with_cache`.
pub struct DataLoader<F, C = NoCache> {
    batch_fn: F,
    cache: C,
    batch_calls: usize,
}

impl<F> DataLoader<F, NoCache> {
    /// ينشئ `DataLoader` دون ذاكرة تخزين مؤقت عبر النداءات ([`NoCache`]): يزيل تكرار المفاتيح داخل الدفعة الواحدة
    /// دون استنساخ مهدر، ولتفعيل ذاكرة التخزين المؤقت عبر نداءات الطلب نفسه استخدم [`DataLoader::with_cache`].
    pub fn new(batch_fn: F) -> Self {
        Self::with_cache(batch_fn, NoCache)
    }
}

impl<F, C> DataLoader<F, C> {
    /// ينشئ `DataLoader` بذاكرة تخزين مؤقت صريح مثل [`HashMapCache::default()`] لمنع تكرار الاستعلام لنفس المفتاح داخل الطلب.
    pub fn with_cache(batch_fn: F, cache: C) -> Self {
        Self {
            batch_fn,
            cache,
            batch_calls: 0,
        }
    }

    /// يحمّل مفتاحًا واحدًا ويعيد مرجعًا مستعارًا (`Option<&V>`) من ذاكرة التخزين المؤقت دون استنساخ المفتاح أو القيمة
    /// ودون اشتراط `V: Clone`؛ يفشل بـ [`BatchLoaderError::CacheDisabled`] عند تعطيل ذاكرة التخزين المؤقت ([`NoCache`]).
    pub fn load_one_ref<'a, K, V>(&'a mut self, key: &K) -> Result<Option<&'a V>, BatchLoaderError>
    where
        K: Eq + Hash + Clone,
        F: FnMut(&[K]) -> HashMap<K, V>,
        C: DataLoaderCache<K, V>,
    {
        if !self.cache.is_enabled() {
            return Err(BatchLoaderError::CacheDisabled);
        }
        let (batch_fn, batch_calls) = (&mut self.batch_fn, &mut self.batch_calls);
        self.cache.get_or_insert_ref_with(key, || {
            *batch_calls += 1;
            (batch_fn)(std::slice::from_ref(key)).remove(key)
        })
    }

    /// يحمّل مجموعة مفاتيح ويملأ مخزن المستدعي `out` بمراجع مستعارة (`Option<&V>`) من ذاكرة التخزين المؤقت
    /// بصفر تخصيص وفحص واحد لكل مفتاح عند الإصابة الكاملة وإعادة استخدام `out` ودون اشتراط `V: Clone`؛
    /// يفشل بـ [`BatchLoaderError::CacheDisabled`] عند تعطيل ذاكرة التخزين المؤقت ([`NoCache`]).
    pub fn load_many_refs_into<'a, K, V>(
        &'a mut self,
        keys: &[K],
        out: &mut Vec<Option<&'a V>>,
    ) -> Result<(), BatchLoaderError>
    where
        K: Eq + Hash + Clone,
        F: FnMut(&[K]) -> HashMap<K, V>,
        C: DataLoaderCache<K, V>,
    {
        let batch_fn = &mut self.batch_fn;
        let batch_calls = &mut self.batch_calls;
        self.cache.load_many_refs_with(keys, out, |missing| {
            *batch_calls += 1;
            (batch_fn)(missing)
        })
    }

    /// يحمّل مجموعة مفاتيح ويعيد مراجع مستعارة (`Option<&V>`) من ذاكرة التخزين المؤقت بصفر استنساخ للقيم ودون اشتراط `V: Clone`.
    pub fn load_many_refs<K, V>(&mut self, keys: &[K]) -> Result<Vec<Option<&V>>, BatchLoaderError>
    where
        K: Eq + Hash + Clone,
        F: FnMut(&[K]) -> HashMap<K, V>,
        C: DataLoaderCache<K, V>,
    {
        let mut out = Vec::new();
        self.load_many_refs_into(keys, &mut out)?;
        Ok(out)
    }

    /// يحمّل مفتاحًا واحدًا؛ في وضع ذاكرة التخزين المؤقت المفعّل يفوّض إلى `get_or_insert_ref_with` لفحص واحد،
    /// بينما في وضع [`NoCache`] يتخطى ذاكرة التخزين المؤقت والاستنساخ بالكامل ويعيد القيمة مباشرةً من استدعاء دفعة واحد.
    pub fn load_one<K, V>(&mut self, key: K) -> Result<Option<V>, BatchLoaderError>
    where
        K: Eq + Hash + Clone,
        V: Clone,
        F: FnMut(&[K]) -> HashMap<K, V>,
        C: DataLoaderCache<K, V>,
    {
        if self.cache.is_enabled() {
            return Ok(self.load_one_ref(&key)?.cloned());
        }
        self.batch_calls += 1;
        let mut loaded = (self.batch_fn)(std::slice::from_ref(&key));
        Ok(loaded.remove(&key))
    }

    /// يحمّل مجموعة مفاتيح داخل مخزن المستدعي `out`:
    /// - في وضع [`NoCache`]: يزيل تكرار المفاتيح وينفّذ `batch_fn` مرة واحدة ويعيد النتائج بترتيب الإدخال مباشرةً.
    /// - في وضع ذاكرة التخزين المؤقت المفعّل (مثل [`HashMapCache`]): يحل الإصابات في تمريرة واحدة عبر `get_ref` دون إعادة تجزئة
    ///   أو استنساخ مزدوج، ثم يجلب المفاتيح المفقودة الفريدة في دفعة واحدة ويملأ الخانات المفقودة فقط.
    pub fn load_many_into<K, V>(
        &mut self,
        keys: &[K],
        out: &mut Vec<Option<V>>,
    ) -> Result<(), BatchLoaderError>
    where
        K: Eq + Hash + Clone,
        V: Clone,
        F: FnMut(&[K]) -> HashMap<K, V>,
        C: DataLoaderCache<K, V>,
    {
        out.clear();
        if keys.is_empty() {
            return Ok(());
        }

        if !self.cache.is_enabled() {
            let unique = dedup_keys(keys);
            self.batch_calls += 1;
            let mut loaded = (self.batch_fn)(&unique);
            out.reserve(keys.len());
            if unique.len() == keys.len() {
                out.extend(keys.iter().map(|k| loaded.remove(k)));
            } else {
                out.extend(keys.iter().map(|k| loaded.get(k).cloned()));
            }
            return Ok(());
        }

        out.reserve(keys.len());
        let use_stack = keys.len() <= LINEAR_MISSING_DEDUP_LIMIT;
        let (mut stack_first, mut stack_first_len) = ([0usize; LINEAR_MISSING_DEDUP_LIMIT], 0usize);
        let (mut stack_dup, mut stack_dup_len) = ([(0usize, 0usize); LINEAR_MISSING_DEDUP_LIMIT], 0usize);
        let mut heap_first: Option<Vec<usize>> = None;
        let mut heap_dup: Option<Vec<(usize, usize)>> = None;
        let mut seen: Option<HashMap<&K, usize>> = None;

        for (idx, key) in keys.iter().enumerate() {
            if let Some(hit) = self.cache.get_ref(key) {
                out.push(hit.cloned());
                continue;
            }
            out.push(None);
            if use_stack {
                if let Some(&first) = stack_first[..stack_first_len].iter().find(|&&s| &keys[s] == key) {
                    stack_dup[stack_dup_len] = (idx, first);
                    stack_dup_len += 1;
                } else {
                    stack_first[stack_first_len] = idx;
                    stack_first_len += 1;
                }
            } else {
                let rem = keys.len() - idx;
                match seen.get_or_insert_with(|| HashMap::with_capacity(rem)).entry(key) {
                    Entry::Occupied(occ) => heap_dup.get_or_insert_with(Vec::new).push((idx, *occ.get())),
                    Entry::Vacant(vac) => {
                        vac.insert(idx);
                        heap_first.get_or_insert_with(|| Vec::with_capacity(rem)).push(idx);
                    }
                }
            }
        }

        let (first_slots, dup_slots): (&[usize], &[(usize, usize)]) = if use_stack {
            (&stack_first[..stack_first_len], &stack_dup[..stack_dup_len])
        } else {
            (heap_first.as_deref().unwrap_or(&[]), heap_dup.as_deref().unwrap_or(&[]))
        };
        if first_slots.is_empty() {
            return Ok(());
        }
        if first_slots.len() > self.cache.remaining_capacity() {
            out.clear();
            return Err(BatchLoaderError::CacheCapacityExceeded);
        }

        let mut batch_res = Ok(());
        let (batch_fn, batch_calls, cache) = (&mut self.batch_fn, &mut self.batch_calls, &mut self.cache);
        let mut insert_loaded = |mut loaded: HashMap<K, V>, owned: &mut dyn Iterator<Item = K>| {
            cache.reserve(first_slots.len());
            for (key, &first_slot) in owned.zip(first_slots) {
                let value = loaded.remove(&key);
                match cache.insert_and_get_ref(key, value) {
                    Ok(cached_ref) => out[first_slot] = cached_ref.cloned(),
                    Err(err) => {
                        out.clear();
                        batch_res = Err(err);
                        return;
                    }
                }
            }
        };
        if first_slots.len() <= LINEAR_MISSING_DEDUP_LIMIT {
            let mut miss_refs = [&keys[first_slots[0]]; LINEAR_MISSING_DEDUP_LIMIT];
            for (dst, &s) in miss_refs.iter_mut().zip(first_slots) {
                *dst = &keys[s];
            }
            run_with_cloned_refs(&miss_refs[..first_slots.len()], |slice| {
                *batch_calls += 1;
                (batch_fn)(slice)
            }, &mut insert_loaded);
        } else {
            let missing: Vec<K> = first_slots.iter().map(|&s| keys[s].clone()).collect();
            *batch_calls += 1;
            insert_loaded((batch_fn)(&missing), &mut missing.into_iter());
        }
        batch_res?;
        for &(slot_idx, first_slot) in dup_slots {
            out[slot_idx] = out[first_slot].as_ref().cloned();
        }
        Ok(())
    }

    /// يحمّل مجموعة مفاتيح بترتيب الإدخال مع إزالة التكرار؛ في وضع [`NoCache`] ينفّذ دفعة واحدة
    /// دون ذاكرة تخزين مؤقت عبر النداءات، وفي وضع [`HashMapCache`] يقرأ الإصابات بتمريرة واحدة عبر `get_ref`.
    pub fn load_many<K, V>(&mut self, keys: &[K]) -> Result<Vec<Option<V>>, BatchLoaderError>
    where
        K: Eq + Hash + Clone,
        V: Clone,
        F: FnMut(&[K]) -> HashMap<K, V>,
        C: DataLoaderCache<K, V>,
    {
        let mut out = Vec::new();
        self.load_many_into(keys, &mut out)?;
        Ok(out)
    }

    /// عدد استدعاءات الدفعات الفعلية المنفَّذة ضد مصدر البيانات.
    pub fn batch_calls(&self) -> usize {
        self.batch_calls
    }
    /// عدد المفاتيح المخزَّنة حاليًا في ذاكرة التخزين المؤقت.
    pub fn cached_len<K, V>(&self) -> usize
    where
        C: DataLoaderCache<K, V>,
    {
        self.cache.len()
    }
}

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
            inner: DataLoader::with_cache(batch_fn, HashMapCache::with_max_entries(max_cache_entries)),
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
    pub fn load_many_refs_into<'a>(&'a mut self, keys: &[K], out: &mut Vec<Option<&'a V>>) -> Result<(), BatchLoaderError> {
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
    pub fn load_many_into(&mut self, keys: &[K], out: &mut Vec<Option<V>>) -> Result<(), BatchLoaderError> {
        self.inner.load_many_into(keys, out)
    }
    /// يجلب مجموعة مفاتيح مع إزالة التكرار والتخزين المؤقت المقيَّد الداخلي، ويستدعي قاعدة البيانات مرة واحدة فقط للمفاتيح المفقودة.
    pub fn load_many(&mut self, keys: &[K]) -> Result<Vec<Option<V>>, BatchLoaderError> {
        self.inner.load_many(keys)
    }
}

/// ينفّذ `load` ثم `consume` على شريحة مفاتيح مملوكة دون تخصيص على الكومة للدفعات الصغيرة (`<= 4`).
fn run_with_cloned_refs<K: Clone, V>(
    refs: &[&K],
    load: impl FnOnce(&[K]) -> HashMap<K, V>,
    consume: &mut impl FnMut(HashMap<K, V>, &mut dyn Iterator<Item = K>),
) {
    macro_rules! stack_batch {
        ($($i:literal),+) => {{ let arr = [$(refs[$i].clone()),+]; consume(load(&arr), &mut arr.into_iter()); }};
    }
    match refs.len() {
        0 => consume(load(&[]), &mut std::iter::empty()),
        1 => stack_batch!(0),
        2 => stack_batch!(0, 1),
        3 => stack_batch!(0, 1, 2),
        4 => stack_batch!(0, 1, 2, 3),
        _ => { let owned: Vec<K> = refs.iter().copied().cloned().collect(); consume(load(&owned), &mut owned.into_iter()); }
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
fn load_and_insert_missing<K: Eq + Hash + Clone, V, C: DataLoaderCache<K, V> + ?Sized>(
    cache: &mut C,
    tail: &[K],
    load_missing: impl FnOnce(&[K]) -> HashMap<K, V>,
) -> Result<(), BatchLoaderError> {
    let rem = cache.remaining_capacity();
    if rem == 0 { return Err(BatchLoaderError::CacheCapacityExceeded); }
    if tail.len().min(rem) <= LINEAR_MISSING_DEDUP_LIMIT {
        let mut stack_refs = [&tail[0]; LINEAR_MISSING_DEDUP_LIMIT];
        let mut stack_len = 1usize;
        for key in &tail[1..] {
            if cache.contains_key(key) || stack_refs[..stack_len].contains(&key) { continue; }
            if stack_len >= rem { return Err(BatchLoaderError::CacheCapacityExceeded); }
            stack_refs[stack_len] = key;
            stack_len += 1;
        }
        let mut res = Ok(());
        run_with_cloned_refs(&stack_refs[..stack_len], load_missing, &mut |l, o| {
            res = insert_loaded_entries(cache, l, stack_len, o);
        });
        return res;
    }
    let missing = collect_missing_keys_bounded(tail, rem, |k| cache.contains_key(k))?;
    let count = missing.len();
    insert_loaded_entries(cache, load_missing(&missing), count, &mut missing.into_iter())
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
    let first_miss = &tail[0];
    let cap = tail.len().min(remaining_capacity);
    if cap <= LINEAR_MISSING_DEDUP_LIMIT {
        let mut stack_refs = [first_miss; LINEAR_MISSING_DEDUP_LIMIT];
        let mut stack_len = 1usize;
        for key in &tail[1..] {
            if is_cached(key) || stack_refs[..stack_len].contains(&key) {
                continue;
            }
            if stack_len >= remaining_capacity {
                return Err(BatchLoaderError::CacheCapacityExceeded);
            }
            stack_refs[stack_len] = key;
            stack_len += 1;
        }
        return Ok(stack_refs[..stack_len].iter().copied().cloned().collect());
    }
    let mut seen = HashSet::with_capacity(cap);
    let mut refs = Vec::with_capacity(cap);
    seen.insert(first_miss);
    refs.push(first_miss);
    for key in &tail[1..] {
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
fn dedup_keys<K: Eq + Hash + Clone>(keys: &[K]) -> Vec<K> {
    if keys.is_empty() {
        return Vec::new();
    }
    collect_missing_keys_bounded(keys, usize::MAX, |_| false).unwrap_or_default()
}

#[cfg(test)]
#[path = "graphql_guard_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "graphql_guard/dataloader_tests.rs"]
mod dataloader_tests;
