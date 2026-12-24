//! الدرس 5.1ج: تحصين `GraphQL` (سقف العمق، سقف الأسماء المستعارة، ميزانية التعقيد،
//! كشف المقاطع الدائرية، تعطيل الاستكشاف `Introspection` في الإنتاج، وتفويض الحقول)
//! مُفوَّضًا إلى حزمة مساحة العمل المشتركة [`graphql_guard_primitives`]، بالإضافة إلى
//! مساعد تجميع وتخزين مؤقت بنمط **`DataLoader`** المحلي للمستوى 5 لحل مشكلة `N+1`.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;

pub use graphql_guard_primitives::{
    ActorContext, ActorRole, FieldAuthzPolicy, FieldAuthzRule, GraphQlDocReport, GraphQlGuardError,
    GraphQlGuardPolicy, GraphQlStats, SelectionNode, check_graphql_budget, detect_cyclic_fragments,
    is_blocked_introspection_field, require_field_scope, sanitize_graphql_error,
    validate_fragment_graph, validate_graphql_batch, validate_graphql_document,
    validate_graphql_document_with_variables, validate_selection_tree,
};

/// محمّل مجمَّع على نطاق الطلب الواحد بنمط `DataLoader` (تجميع الدفعات + كاش داخل الطلب لمنع N+1).
pub struct RequestBatchLoader<K, V, F> {
    cache: HashMap<K, Option<V>>,
    batch_fn: F,
    batch_calls: usize,
}

impl<K, V, F> RequestBatchLoader<K, V, F>
where
    K: Eq + Hash + Clone,
    V: Clone,
    F: FnMut(&[K]) -> HashMap<K, V>,
{
    /// ينشئ `DataLoader` جديدًا معزولًا لطلب HTTP/GraphQL واحد (لا يُشارَك بين المستخدمين!).
    pub fn new(batch_fn: F) -> Self {
        Self {
            cache: HashMap::new(),
            batch_fn,
            batch_calls: 0,
        }
    }

    /// يجلب مجموعة مفاتيح مع إزالة التكرار والكاش الداخلي، ويستدعي قاعدة البيانات مرة واحدة فقط للمفاتيح المفقودة.
    pub fn load_many(&mut self, keys: &[K]) -> Vec<Option<V>> {
        let mut missing = Vec::new();
        let mut seen_missing: HashSet<&K> = HashSet::new();
        for key in keys {
            if !self.cache.contains_key(key) && seen_missing.insert(key) {
                missing.push(key.clone());
            }
        }

        if !missing.is_empty() {
            self.batch_calls += 1;
            let mut loaded = (self.batch_fn)(&missing);
            for key in missing {
                let val = loaded.remove(&key);
                self.cache.insert(key, val);
            }
        }

        keys.iter()
            .map(|k| self.cache.get(k).cloned().flatten())
            .collect()
    }

    /// عدد الاستدعاءات الفعلية لقاعدة البيانات (يثبت القضاء على N+1).
    pub fn batch_calls(&self) -> usize {
        self.batch_calls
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
            allow_introspection: false,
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

        assert_eq!(
            require_field_scope("User.ssn", "pii:read", &["profile:read"]),
            Err(GraphQlGuardError::FieldScopeUnauthorized {
                field: "User.ssn".into(),
                required_scope: "pii:read".into(),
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

        // 5 منشورات تشير إلى مؤلفين مكررين (1, 2, 1, 3, 2) -> استعلام دفعي واحد فقط!
        let authors = loader.load_many(&[1, 2, 1, 3, 2]);
        assert_eq!(
            authors,
            vec![
                Some("Alice".into()),
                Some("Bob".into()),
                Some("Alice".into()),
                Some("Carol".into()),
                Some("Bob".into()),
            ]
        );
        assert_eq!(loader.batch_calls(), 1);

        // استدعاء لاحق داخل نفس الطلب للمفاتيح نفسها -> 0 استعلامات إضافية (من الكاش)
        let cached = loader.load_many(&[1, 3]);
        assert_eq!(cached, vec![Some("Alice".into()), Some("Carol".into())]);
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
        let results = loader.load_many(&batch);
        assert_eq!(results.len(), 5);
        assert_eq!(results[0].as_ref().unwrap().label, "Alice");
        assert_eq!(results[1].as_ref().unwrap().label, "Bob");
        assert_eq!(results[3].as_ref().unwrap().label, "Carol");
        assert_eq!(loader.batch_calls(), 1);
        assert_eq!(key_clones.load(Ordering::Relaxed), 3);
        assert_eq!(val_clones.load(Ordering::Relaxed), 5);

        let cached = loader.load_many(&[mk_key(1), mk_key(3)]);
        assert_eq!(cached.len(), 2);
        assert_eq!(loader.batch_calls(), 1);
        assert_eq!(key_clones.load(Ordering::Relaxed), 3);
        assert_eq!(val_clones.load(Ordering::Relaxed), 7);
    }
}
