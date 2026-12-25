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

    /// يضمن تخزين جميع المفاتيح المطلوبة في الكاش بمسار سريع صفري التخصيص عند الإصابة الكاملة (100% cache hit)،
    /// ويزيل تكرار المفاتيح المفقودة باستخدام مراجع مستعارة (`&K`) ويتحقّق من سقف السعة قبل أي استنساخ أو استعلام.
    fn ensure_cached(&mut self, keys: &[K]) -> Result<(), BatchLoaderError> {
        let Some(first_miss_idx) = keys.iter().position(|k| !self.cache.contains_key(k)) else {
            return Ok(());
        };

        let remaining_capacity = self.max_cache_entries.saturating_sub(self.cache.len());
        let tail = &keys[first_miss_idx..];
        let mut missing_refs: Vec<&K> = Vec::new();
        let mut seen_missing: Option<HashSet<&K>> = None;

        for key in tail {
            if self.cache.contains_key(key) {
                continue;
            }
            let is_new_unique = if let Some(seen) = seen_missing.as_mut() {
                seen.insert(key)
            } else {
                !missing_refs.contains(&key)
            };
            if is_new_unique {
                if missing_refs.len() >= remaining_capacity {
                    return Err(BatchLoaderError::CacheCapacityExceeded);
                }
                missing_refs.push(key);
                if seen_missing.is_none() && missing_refs.len() >= LINEAR_MISSING_DEDUP_LIMIT {
                    let mut set = HashSet::with_capacity(missing_refs.len() * 2);
                    for &prev in &missing_refs {
                        set.insert(prev);
                    }
                    seen_missing = Some(set);
                }
            }
        }

        if !missing_refs.is_empty() {
            let missing: Vec<K> = missing_refs.into_iter().cloned().collect();
            self.batch_calls += 1;
            let mut loaded = (self.batch_fn)(&missing);
            for key in missing {
                let val = loaded.remove(&key);
                self.cache.insert(key, val);
            }
        }
        Ok(())
    }

    /// يجلب مجموعة مفاتيح ويعيد مراجع مستعارة (`Option<&V>`) بصفر استنساخ للقيم ودون اشتراط `V: Clone`.
    pub fn load_many_refs(&mut self, keys: &[K]) -> Result<Vec<Option<&V>>, BatchLoaderError> {
        self.ensure_cached(keys)?;
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            out.push(self.cache.get(k).and_then(Option::as_ref));
        }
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
    /// يجلب مجموعة مفاتيح مع إزالة التكرار والكاش المقيَّد الداخلي، ويستدعي قاعدة البيانات مرة واحدة فقط للمفاتيح المفقودة.
    pub fn load_many(&mut self, keys: &[K]) -> Result<Vec<Option<V>>, BatchLoaderError> {
        self.ensure_cached(keys)?;
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            out.push(self.cache.get(k).and_then(Option::as_ref).cloned());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delegated_selection_tree_and_fragment_guards_enforce_limits() {
        let policy = GraphQlGuardPolicy {
            max_depth: 3,
            max_aliases: 2,
            max_cost: 50,
            introspection: IntrospectionPolicy::Disabled,
            ..GraphQlGuardPolicy::default()
        };

        assert_eq!(
            validate_selection_tree(&[SelectionNode::field("__schema", 1)], &policy),
            Err(GraphQlGuardError::IntrospectionDisabled)
        );
        assert_eq!(
            validate_selection_tree(&[SelectionNode::field("__typename", 1)], &policy),
            Ok(1)
        );

        let ok_query = [SelectionNode::field("orders", 1)
            .with_list_multiplier(5)
            .with_children(vec![SelectionNode::field("total", 2)])];
        assert_eq!(validate_selection_tree(&ok_query, &policy), Ok(11));

        let cyclic: HashMap<&str, &[&str]> =
            HashMap::from([("FragA", &["FragB"][..]), ("FragB", &["FragA"][..])]);
        assert!(matches!(
            detect_cyclic_fragments(&cyclic),
            Err(GraphQlGuardError::CyclicFragment(_))
        ));

        let mut issuer = AuthIssuer::try_new().unwrap();
        issuer
            .register_session_with_scopes(
                "tok-profile-only",
                "user-alice",
                ActorRole::Member,
                ["profile:read"],
            )
            .unwrap();
        issuer
            .register_session_with_scopes(
                "tok-pii-reader",
                "user-bob",
                ActorRole::Member,
                ["profile:read", "pii:read"],
            )
            .unwrap();
        let anon = ActorContext::anonymous();
        let alice = ActorContext::authenticate("tok-profile-only", &issuer).unwrap();
        let bob = ActorContext::authenticate("tok-pii-reader", &issuer).unwrap();

        let mut authz = FieldAuthzPolicy::new();
        authz.register("User", "ssn", FieldAuthzRule::RequiredScope("pii:read"));

        assert_eq!(
            authz.authorize_field("User", "ssn", &alice, Some("user-alice")),
            Err(GraphQlGuardError::FieldScopeUnauthorized {
                field: "User.ssn".into(),
                required_scope: "pii:read".into(),
            })
        );
        assert_eq!(
            authz.authorize_field("User", "ssn", &bob, Some("user-bob")),
            Ok(())
        );
        assert_eq!(
            authz.authorize_field("User", "ssn", &anon, None),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
        assert_eq!(
            require_field_scope("User.ssn", "pii:read", &alice),
            Err(GraphQlGuardError::FieldScopeUnauthorized {
                field: "User.ssn".into(),
                required_scope: "pii:read".into(),
            })
        );
        assert_eq!(require_field_scope("User.ssn", "pii:read", &bob), Ok(()));
        assert_eq!(
            require_field_scope("User.ssn", "pii:read", &anon),
            Err(GraphQlGuardError::FieldUnauthorized)
        );
        assert_eq!(
            require_field_scope("User.ssn", "   ", &bob),
            Err(GraphQlGuardError::FieldScopeUnauthorized {
                field: "User.ssn".into(),
                required_scope: "   ".into(),
            })
        );
    }

    #[test]
    fn request_batch_loader_eliminates_n_plus_one_queries() {
        let db: HashMap<u64, String> = HashMap::from([
            (1, "Alice".to_string()),
            (2, "Bob".to_string()),
            (3, "Carol".to_string()),
        ]);

        let mut loader = RequestBatchLoader::new(|ids: &[u64]| {
            ids.iter()
                .filter_map(|id| db.get(id).map(|name| (*id, name.clone())))
                .collect()
        });
        assert_eq!(loader.max_cache_entries(), DEFAULT_MAX_CACHE_ENTRIES);

        // 5 منشورات تشير إلى مؤلفين مكررين (1, 2, 1, 3, 2) -> استعلام دفعي واحد فقط بصفر استنساخ للقيم!
        let authors = loader.load_many_refs(&[1, 2, 1, 3, 2]).unwrap();
        assert_eq!(
            authors
                .iter()
                .map(|v| v.map(String::as_str))
                .collect::<Vec<_>>(),
            vec![
                Some("Alice"),
                Some("Bob"),
                Some("Alice"),
                Some("Carol"),
                Some("Bob"),
            ]
        );
        assert_eq!(loader.batch_calls(), 1);
        assert_eq!(loader.cached_len(), 3);

        // استدعاء لاحق داخل نفس الطلب للمفاتيح نفسها -> 0 استعلامات إضافية (من الكاش)
        let cached = loader.load_many_refs(&[1, 3]).unwrap();
        assert_eq!(
            cached
                .iter()
                .map(|v| v.map(String::as_str))
                .collect::<Vec<_>>(),
            vec![Some("Alice"), Some("Carol")]
        );
        assert_eq!(loader.batch_calls(), 1);
    }

    #[test]
    fn request_batch_loader_minimizes_key_and_value_clones() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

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

        #[derive(Debug)]
        struct CountedValue {
            label: &'static str,
            clones: Arc<AtomicUsize>,
        }

        impl Clone for CountedValue {
            fn clone(&self) -> Self {
                self.clones.fetch_add(1, Ordering::Relaxed);
                Self {
                    label: self.label,
                    clones: Arc::clone(&self.clones),
                }
            }
        }

        let key_clones = Arc::new(AtomicUsize::new(0));
        let val_clones = Arc::new(AtomicUsize::new(0));
        let mk_key = |id| CountedKey {
            id,
            clones: Arc::clone(&key_clones),
        };
        let batch_val_clones = Arc::clone(&val_clones);

        let mut loader = RequestBatchLoader::new(move |missing: &[CountedKey]| {
            missing
                .iter()
                .filter_map(|k| {
                    let label = match k.id {
                        1 => "Alice",
                        2 => "Bob",
                        3 => "Carol",
                        _ => return None,
                    };
                    Some((
                        CountedKey {
                            id: k.id,
                            clones: Arc::clone(&k.clones),
                        },
                        CountedValue {
                            label,
                            clones: Arc::clone(&batch_val_clones),
                        },
                    ))
                })
                .collect()
        });

        let batch = [mk_key(1), mk_key(2), mk_key(1), mk_key(3), mk_key(2)];
        let results = loader.load_many_refs(&batch).unwrap();
        assert_eq!(results.len(), 5);
        assert_eq!(results[0].unwrap().label, "Alice");
        assert_eq!(results[1].unwrap().label, "Bob");
        assert_eq!(results[3].unwrap().label, "Carol");
        assert_eq!(loader.batch_calls(), 1);
        assert_eq!(key_clones.load(Ordering::Relaxed), 3);
        assert_eq!(val_clones.load(Ordering::Relaxed), 0);

        let cached_refs = loader.load_many_refs(&[mk_key(1), mk_key(3)]).unwrap();
        assert_eq!(cached_refs.len(), 2);
        assert_eq!(loader.batch_calls(), 1);
        assert_eq!(key_clones.load(Ordering::Relaxed), 3);
        assert_eq!(val_clones.load(Ordering::Relaxed), 0);

        // load_many يستنسخ القيم المطلوبة فقط عند الحاجة الصريحة لملكية V
        let owned = loader.load_many(&[mk_key(1), mk_key(3)]).unwrap();
        assert_eq!(owned.len(), 2);
        assert_eq!(val_clones.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn request_batch_loader_enforces_max_cache_entries_without_cloning_or_loading() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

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

        let key_clones = Arc::new(AtomicUsize::new(0));
        let mk_key = |id| CountedKey {
            id,
            clones: Arc::clone(&key_clones),
        };

        let mut loader = RequestBatchLoader::with_max_cache_entries(
            |missing: &[CountedKey]| {
                missing
                    .iter()
                    .map(|k| {
                        (
                            CountedKey {
                                id: k.id,
                                clones: Arc::clone(&k.clones),
                            },
                            k.id * 10,
                        )
                    })
                    .collect()
            },
            2,
        );
        assert_eq!(loader.max_cache_entries(), 2);

        // دفعة تتجاوز السقف (3 مفاتيح فريدة > 2) تُرفض قبل أي استنساخ للمفاتيح أو استدعاء للدفعة
        let err = loader.load_many_refs(&[mk_key(1), mk_key(2), mk_key(1), mk_key(3)]);
        assert_eq!(err, Err(BatchLoaderError::CacheCapacityExceeded));
        assert_eq!(loader.batch_calls(), 0);
        assert_eq!(loader.cached_len(), 0);
        assert_eq!(key_clones.load(Ordering::Relaxed), 0);

        // دفعة ضمن السقف تمامًا (مفتاحان فريدان مع تكرار) تنجح وتستدعي الدفعة مرة واحدة
        let ok = loader
            .load_many_refs(&[mk_key(1), mk_key(2), mk_key(1), mk_key(2)])
            .unwrap();
        assert_eq!(ok, vec![Some(&10), Some(&20), Some(&10), Some(&20)]);
        assert_eq!(loader.batch_calls(), 1);
        assert_eq!(loader.cached_len(), 2);
        assert_eq!(key_clones.load(Ordering::Relaxed), 2);

        // الإصابة الكاملة عند الامتلاء تنجح بلا أخطاء، بينما أي مفتاح جديد يُرفض بـ CacheCapacityExceeded
        assert_eq!(
            loader.load_many_refs(&[mk_key(2), mk_key(1)]).unwrap(),
            vec![Some(&20), Some(&10)]
        );
        assert_eq!(
            loader.load_many_refs(&[mk_key(1), mk_key(99)]),
            Err(BatchLoaderError::CacheCapacityExceeded)
        );
        assert_eq!(loader.batch_calls(), 1);
        assert_eq!(loader.cached_len(), 2);
        assert_eq!(key_clones.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn request_batch_loader_supports_non_clone_values_and_large_miss_spill() {
        #[derive(Debug, PartialEq, Eq)]
        struct NonCloneRecord {
            id: u64,
            payload: String,
        }

        let mut loader = RequestBatchLoader::new(|ids: &[u64]| {
            ids.iter()
                .filter(|&&id| id % 2 == 0)
                .map(|&id| {
                    (
                        id,
                        NonCloneRecord {
                            id,
                            payload: format!("rec-{id}"),
                        },
                    )
                })
                .collect()
        });

        // More than LINEAR_MISSING_DEDUP_LIMIT unique misses with duplicates to exercise HashSet spill.
        let mut batch: Vec<u64> = (0..24).collect();
        batch.extend(0..12);
        let refs = loader.load_many_refs(&batch).unwrap();
        assert_eq!(refs.len(), 36);
        assert_eq!(
            refs[0],
            Some(&NonCloneRecord {
                id: 0,
                payload: "rec-0".into()
            })
        );
        assert_eq!(refs[1], None);
        assert_eq!(refs[24], refs[0]);
        assert_eq!(loader.batch_calls(), 1);

        // Second lookup is 100% cache hit (including negative-cached odd keys).
        let hit_refs = loader.load_many_refs(&[0, 1, 2, 23]).unwrap();
        assert_eq!(hit_refs[0].map(|r| r.id), Some(0));
        assert_eq!(hit_refs[1], None);
        assert_eq!(hit_refs[2].map(|r| r.id), Some(2));
        assert_eq!(hit_refs[3], None);
        assert_eq!(loader.batch_calls(), 1);
    }
}
