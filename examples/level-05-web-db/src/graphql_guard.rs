//! الدرس 5.1ج: تحصين `GraphQL` (سقف العمق، سقف الأسماء المستعارة، ميزانية التعقيد،
//! كشف المقاطع الدائرية، تعطيل الاستكشاف `Introspection` في الإنتاج، وتفويض الحقول)
//! مُفوَّضًا إلى حزمة مساحة العمل المشتركة [`graphql_guard_primitives`]، بالإضافة إلى
//! مساعد تجميع وتخزين مؤقت بنمط **`DataLoader`** المحلي للمستوى 5 لحل مشكلة `N+1`.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::hash::{Hash, RandomState};

use hashbrown::hash_map::{Entry as HbEntry, EntryRef as HbEntryRef, HashMap as HbHashMap};

mod batch_loader;

pub use self::batch_loader::RequestBatchLoader;
use self::batch_loader::{dedup_keys, load_and_insert_missing, run_with_cloned_refs};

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
    fn get_or_insert_ref_with<F: FnOnce() -> Option<V>>(
        &mut self,
        key: &K,
        load: F,
    ) -> Result<Option<&V>, BatchLoaderError>
    where
        K: Clone;
    /// يسترجع مجموعة مفاتيح كمراجع مستعارة في فحص واحد عند الإصابة الكاملة، ويحمّل المفقود بدفعة واحدة.
    fn load_many_refs_with<'a, F>(
        &'a mut self,
        keys: &[K],
        out: &mut Vec<Option<&'a V>>,
        load_missing: F,
    ) -> Result<(), BatchLoaderError>
    where
        K: Eq + Hash + Clone,
        F: FnOnce(&[K]) -> HashMap<K, V>;
    /// يحجز سعة مسبقة اختياريًا لتقليل إعادة التخصيص عند إدراج دفعة مفاتيح.
    fn reserve(&mut self, _additional: usize) {}
    /// يعيد السعة المتبقية للمفاتيح الجديدة إن كان التخزين المؤقت مقيّدًا (`usize::MAX` إن كان غير مقيّد).
    fn remaining_capacity(&self) -> usize {
        usize::MAX
    }
    /// يعيد عدد المفاتيح المخزّنة حاليًا في ذاكرة التخزين المؤقت.
    fn len(&self) -> usize;
    /// يعيد `true` إذا كان ذاكرة التخزين المؤقت فارغًا.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// سياسة بلا تخزين مؤقت (الافتراضي في [`DataLoader::new`]): تزيل التكرار داخل الدفعة الواحدة
/// دون تخزين عبر النداءات ودون استنساخ غير ضروري للقيم، وتوضّح سبب الحاجة إلى [`DataLoader::with_cache`].
#[derive(Debug, Default, Clone, Copy)]
pub struct NoCache;

impl<K, V> DataLoaderCache<K, V> for NoCache {
    fn get_ref(&self, _key: &K) -> Option<Option<&V>> {
        None
    }
    fn contains_key(&self, _key: &K) -> bool {
        false
    }
    fn is_enabled(&self) -> bool {
        false
    }
    fn insert_and_get_ref(&mut self, _k: K, _v: Option<V>) -> Result<Option<&V>, BatchLoaderError> {
        Ok(None)
    }
    fn get_or_insert_ref_with<F: FnOnce() -> Option<V>>(
        &mut self,
        _key: &K,
        _load: F,
    ) -> Result<Option<&V>, BatchLoaderError>
    where
        K: Clone,
    {
        Err(BatchLoaderError::CacheDisabled)
    }
    fn load_many_refs_with<'a, F>(
        &'a mut self,
        _keys: &[K],
        out: &mut Vec<Option<&'a V>>,
        _load: F,
    ) -> Result<(), BatchLoaderError>
    where
        K: Eq + Hash + Clone,
        F: FnOnce(&[K]) -> HashMap<K, V>,
    {
        out.clear();
        Err(BatchLoaderError::CacheDisabled)
    }
    fn len(&self) -> usize {
        0
    }
}

/// ذاكرة تخزين مؤقت `HashMap` مقيّد السعة على نطاق الطلب الواحد للاستخدام مع [`DataLoader::with_cache`].
#[derive(Debug, Clone)]
pub struct HashMapCache<K, V> {
    index: HbHashMap<K, usize, RandomState>,
    values: Vec<Option<V>>,
    max_entries: usize,
}

impl<K, V> Default for HashMapCache<K, V> {
    fn default() -> Self {
        Self::with_max_entries(DEFAULT_MAX_CACHE_ENTRIES)
    }
}

impl<K, V> HashMapCache<K, V> {
    /// ينشئ ذاكرة تخزين مؤقت `HashMap` بسقف سعة صريح لمنع استنزاف الذاكرة.
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            index: HbHashMap::with_hasher(RandomState::new()),
            values: Vec::new(),
            max_entries,
        }
    }
}

impl<K: Eq + Hash, V> DataLoaderCache<K, V> for HashMapCache<K, V> {
    fn get_ref(&self, key: &K) -> Option<Option<&V>> {
        self.index
            .get(key)
            .and_then(|&s| self.values.get(s).map(Option::as_ref))
    }
    fn contains_key(&self, key: &K) -> bool {
        self.index.contains_key(key)
    }
    fn insert_and_get_ref(&mut self, k: K, v: Option<V>) -> Result<Option<&V>, BatchLoaderError> {
        let len = self.index.len();
        let slot = match self.index.entry(k) {
            HbEntry::Occupied(occ) => {
                let i = *occ.get();
                if let Some(slot_val) = self.values.get_mut(i) {
                    *slot_val = v;
                }
                i
            }
            HbEntry::Vacant(vac) if len < self.max_entries => {
                let i = self.values.len();
                self.values.push(v);
                vac.insert(i);
                i
            }
            HbEntry::Vacant(_) => return Err(BatchLoaderError::CacheCapacityExceeded),
        };
        Ok(self.values.get(slot).and_then(Option::as_ref))
    }
    fn get_or_insert_ref_with<F: FnOnce() -> Option<V>>(
        &mut self,
        key: &K,
        load: F,
    ) -> Result<Option<&V>, BatchLoaderError>
    where
        K: Clone,
    {
        let len = self.index.len();
        let slot = match self.index.entry_ref(key) {
            HbEntryRef::Occupied(occ) => *occ.get(),
            HbEntryRef::Vacant(vac) if len < self.max_entries => {
                let i = self.values.len();
                self.values.push(load());
                vac.insert(i);
                i
            }
            HbEntryRef::Vacant(_) => return Err(BatchLoaderError::CacheCapacityExceeded),
        };
        Ok(self.values.get(slot).and_then(Option::as_ref))
    }
    fn load_many_refs_with<'a, F>(
        &'a mut self,
        keys: &[K],
        out: &mut Vec<Option<&'a V>>,
        load_missing: F,
    ) -> Result<(), BatchLoaderError>
    where
        K: Eq + Hash + Clone,
        F: FnOnce(&[K]) -> HashMap<K, V>,
    {
        out.clear();
        if keys.is_empty() {
            return Ok(());
        }
        let use_stack = keys.len() <= LINEAR_MISSING_DEDUP_LIMIT;
        let mut stack_slots = [0usize; LINEAR_MISSING_DEDUP_LIMIT];
        let mut heap_slots = if use_stack {
            Vec::new()
        } else {
            Vec::with_capacity(keys.len().min(self.max_entries))
        };
        let mut first_miss = None;
        for (idx, key) in keys.iter().enumerate() {
            match self.index.get(key) {
                Some(&slot) if use_stack => {
                    if let Some(dst) = stack_slots.get_mut(idx) {
                        *dst = slot;
                    }
                }
                Some(&slot) => heap_slots.push(slot),
                None => {
                    first_miss = Some(idx);
                    break;
                }
            }
        }
        let hit_len = first_miss.unwrap_or(keys.len());
        if let Some(miss_tail) = first_miss.and_then(|miss_idx| keys.get(miss_idx..)) {
            load_and_insert_missing(self, miss_tail, load_missing)?;
        }
        out.reserve(keys.len().min(self.max_entries));
        let hit_slots = if use_stack {
            stack_slots.get(..hit_len).unwrap_or_default()
        } else {
            heap_slots.as_slice()
        };
        out.extend(
            hit_slots
                .iter()
                .map(|&slot| self.values.get(slot).and_then(Option::as_ref)),
        );
        if let Some(miss_tail) = first_miss.and_then(|miss_idx| keys.get(miss_idx..)) {
            out.extend(miss_tail.iter().map(|k| self.get_ref(k).flatten()));
        }
        Ok(())
    }
    fn reserve(&mut self, additional: usize) {
        let cap = additional.min(self.remaining_capacity());
        self.index.reserve(cap);
        self.values.reserve(cap);
    }
    fn remaining_capacity(&self) -> usize {
        self.max_entries.saturating_sub(self.index.len())
    }
    fn len(&self) -> usize {
        self.index.len()
    }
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
        let (mut stack_dup, mut stack_dup_len) =
            ([(0usize, 0usize); LINEAR_MISSING_DEDUP_LIMIT], 0usize);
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
                if let Some(&first) = stack_first
                    .get(..stack_first_len)
                    .unwrap_or_default()
                    .iter()
                    .find(|&&s| keys.get(s) == Some(key))
                {
                    if let Some(dst) = stack_dup.get_mut(stack_dup_len) {
                        *dst = (idx, first);
                        stack_dup_len += 1;
                    }
                } else if let Some(dst) = stack_first.get_mut(stack_first_len) {
                    *dst = idx;
                    stack_first_len += 1;
                }
            } else {
                let rem = keys.len() - idx;
                match seen
                    .get_or_insert_with(|| HashMap::with_capacity(rem))
                    .entry(key)
                {
                    Entry::Occupied(occ) => heap_dup
                        .get_or_insert_with(Vec::new)
                        .push((idx, *occ.get())),
                    Entry::Vacant(vac) => {
                        vac.insert(idx);
                        heap_first
                            .get_or_insert_with(|| Vec::with_capacity(rem))
                            .push(idx);
                    }
                }
            }
        }

        let (first_slots, dup_slots): (&[usize], &[(usize, usize)]) = if use_stack {
            (
                stack_first.get(..stack_first_len).unwrap_or_default(),
                stack_dup.get(..stack_dup_len).unwrap_or_default(),
            )
        } else {
            (
                heap_first.as_deref().unwrap_or(&[]),
                heap_dup.as_deref().unwrap_or(&[]),
            )
        };
        if first_slots.is_empty() {
            return Ok(());
        }

        self.load_missing_slots(keys, first_slots, dup_slots, out)
    }

    fn load_missing_slots<K, V>(
        &mut self,
        keys: &[K],
        first_slots: &[usize],
        dup_slots: &[(usize, usize)],
        out: &mut Vec<Option<V>>,
    ) -> Result<(), BatchLoaderError>
    where
        K: Eq + Hash + Clone,
        V: Clone,
        F: FnMut(&[K]) -> HashMap<K, V>,
        C: DataLoaderCache<K, V>,
    {
        if first_slots.len() > self.cache.remaining_capacity() {
            out.clear();
            return Err(BatchLoaderError::CacheCapacityExceeded);
        }
        let mut batch_res = Ok(());
        let (batch_fn, batch_calls, cache) =
            (&mut self.batch_fn, &mut self.batch_calls, &mut self.cache);
        let mut insert_loaded = |mut loaded: HashMap<K, V>, owned: &mut dyn Iterator<Item = K>| {
            cache.reserve(first_slots.len());
            for (key, &first_slot) in owned.zip(first_slots) {
                let value = loaded.remove(&key);
                match cache.insert_and_get_ref(key, value) {
                    Ok(cached_ref) => {
                        if let Some(slot) = out.get_mut(first_slot) {
                            *slot = cached_ref.cloned();
                        }
                    }
                    Err(err) => {
                        out.clear();
                        batch_res = Err(err);
                        return;
                    }
                }
            }
        };
        if first_slots.len() <= LINEAR_MISSING_DEDUP_LIMIT {
            if let Some(first_key) = first_slots.first().and_then(|&s| keys.get(s)) {
                let mut miss_refs = [first_key; LINEAR_MISSING_DEDUP_LIMIT];
                let mut miss_len = 0usize;
                for &s in first_slots {
                    if let (Some(dst), Some(k)) = (miss_refs.get_mut(miss_len), keys.get(s)) {
                        *dst = k;
                        miss_len += 1;
                    }
                }
                run_with_cloned_refs(
                    miss_refs.get(..miss_len).unwrap_or_default(),
                    |slice| {
                        *batch_calls += 1;
                        (batch_fn)(slice)
                    },
                    &mut insert_loaded,
                );
            }
        } else {
            let missing: Vec<K> = first_slots
                .iter()
                .filter_map(|&s| keys.get(s).cloned())
                .collect();
            *batch_calls += 1;
            insert_loaded((batch_fn)(&missing), &mut missing.into_iter());
        }
        batch_res?;
        for &(slot_idx, first_slot) in dup_slots {
            let cloned = out.get(first_slot).and_then(Option::as_ref).cloned();
            if let Some(dst) = out.get_mut(slot_idx) {
                *dst = cloned;
            }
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

#[cfg(test)]
#[path = "graphql_guard_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "graphql_guard/dataloader_tests.rs"]
mod dataloader_tests;

#[cfg(test)]
#[path = "graphql_guard/cache_probe_tests.rs"]
mod cache_probe_tests;
