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
    /// ويتجنّب التخصيص الوسيط `Vec<&K>` عندما تكون السعة المتبقية كافية لكل `tail`.
    fn collect_missing_keys(
        &self,
        tail: &[K],
        remaining_capacity: usize,
    ) -> Result<Vec<K>, BatchLoaderError> {
        if remaining_capacity == 0 {
            return Err(BatchLoaderError::CacheCapacityExceeded);
        }

        let first_miss = &tail[0];
        let rest = &tail[1..];

        if tail.len() <= remaining_capacity {
            let mut missing = Vec::with_capacity(tail.len());
            missing.push(first_miss.clone());
            let mut seen_missing = (tail.len() > LINEAR_MISSING_DEDUP_LIMIT).then(|| {
                let mut set = HashSet::with_capacity(tail.len());
                set.insert(first_miss);
                set
            });

            for key in rest {
                if self.cache.contains_key(key) {
                    continue;
                }
                let is_new = match seen_missing.as_mut() {
                    Some(seen) => seen.insert(key),
                    None => !missing.contains(key),
                };
                if is_new {
                    missing.push(key.clone());
                }
            }
            return Ok(missing);
        }

        let mut missing_refs: Vec<&K> = Vec::with_capacity(remaining_capacity.min(tail.len()));
        missing_refs.push(first_miss);
        let mut seen_missing = (remaining_capacity >= LINEAR_MISSING_DEDUP_LIMIT).then(|| {
            let mut set = HashSet::with_capacity(remaining_capacity.min(tail.len()));
            set.insert(first_miss);
            set
        });

        for key in rest {
            if self.cache.contains_key(key) {
                continue;
            }
            let is_new = match seen_missing.as_mut() {
                Some(seen) => seen.insert(key),
                None => !missing_refs.contains(&key),
            };
            if is_new {
                if missing_refs.len() >= remaining_capacity {
                    return Err(BatchLoaderError::CacheCapacityExceeded);
                }
                missing_refs.push(key);
            }
        }

        Ok(missing_refs.into_iter().cloned().collect())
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

#[cfg(test)]
#[path = "graphql_guard_tests.rs"]
mod tests;
