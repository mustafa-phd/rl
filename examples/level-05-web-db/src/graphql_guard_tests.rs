use super::*;

#[test]
fn delegated_selection_tree_and_fragment_guards_enforce_limits() {
    let policy = GraphQlGuardPolicy::production()
        .try_with_max_depth(3)
        .unwrap()
        .try_with_max_aliases(2)
        .unwrap()
        .try_with_max_cost(50)
        .unwrap();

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

#[derive(Debug)]
struct CountedKey {
    id: u64,
    clones: std::sync::Arc<std::sync::atomic::AtomicUsize>,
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
        self.clones
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self {
            id: self.id,
            clones: std::sync::Arc::clone(&self.clones),
        }
    }
}

#[test]
fn request_batch_loader_eliminates_n_plus_one_queries() {
    let db: HashMap<u64, &'static str> = HashMap::from([(1, "Alice"), (2, "Bob"), (3, "Carol")]);

    let mut loader = RequestBatchLoader::new(|ids: &[u64]| {
        ids.iter()
            .filter_map(|id| db.get(id).map(|&name| (*id, name)))
            .collect()
    });
    assert_eq!(loader.max_cache_entries(), DEFAULT_MAX_CACHE_ENTRIES);

    // 5 منشورات تشير إلى مؤلفين مكررين (1, 2, 1, 3, 2) -> استعلام دفعي واحد فقط بصفر استنساخ للقيم!
    let authors = loader.load_many_refs(&[1, 2, 1, 3, 2]).unwrap();
    assert_eq!(
        authors.into_iter().map(|v| v.copied()).collect::<Vec<_>>(),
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
        cached.into_iter().map(|v| v.copied()).collect::<Vec<_>>(),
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

#[test]
fn request_batch_loader_single_pass_load_many_into_avoids_repeated_hashing() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[derive(Debug)]
    struct HashCountedKey {
        id: u64,
        hashes: Arc<AtomicUsize>,
    }

    impl PartialEq for HashCountedKey {
        fn eq(&self, other: &Self) -> bool {
            self.id == other.id
        }
    }
    impl Eq for HashCountedKey {}
    impl Clone for HashCountedKey {
        fn clone(&self) -> Self {
            Self {
                id: self.id,
                hashes: Arc::clone(&self.hashes),
            }
        }
    }
    impl Hash for HashCountedKey {
        fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
            self.hashes.fetch_add(1, Ordering::Relaxed);
            self.id.hash(state);
        }
    }

    let hashes = Arc::new(AtomicUsize::new(0));
    let mk = |id| HashCountedKey {
        id,
        hashes: Arc::clone(&hashes),
    };

    let mut loader = RequestBatchLoader::new(|missing: &[HashCountedKey]| {
        missing
            .iter()
            .map(|k| (k.clone(), k.id * 100))
            .collect::<HashMap<_, _>>()
    });
    let mut out = Vec::new();
    loader
        .load_many_into(&[mk(1), mk(2), mk(3)], &mut out)
        .unwrap();
    assert_eq!(out, vec![Some(100), Some(200), Some(300)]);

    // On 100%-hit `load_many_into`, each of the 4 keys is hashed exactly once (single pass).
    hashes.store(0, Ordering::Relaxed);
    loader
        .load_many_into(&[mk(3), mk(1), mk(2), mk(1)], &mut out)
        .unwrap();
    assert_eq!(out, vec![Some(300), Some(100), Some(200), Some(100)]);
    assert_eq!(hashes.load(Ordering::Relaxed), 4);
}

#[test]
fn dataloader_with_cache_executes_only_one_batch_load_for_duplicate_key() {
    let db: HashMap<u64, &'static str> = HashMap::from([(7, "Alice"), (8, "Bob")]);

    // DataLoader::with_cache + HashMapCache caches across repeated loads of the same key
    let mut cached_loader = DataLoader::with_cache(
        |ids: &[u64]| {
            ids.iter()
                .filter_map(|id| db.get(id).map(|&name| (*id, name)))
                .collect()
        },
        HashMapCache::default(),
    );

    assert_eq!(cached_loader.load_one(7).unwrap(), Some("Alice"));
    assert_eq!(cached_loader.load_one(7).unwrap(), Some("Alice"));
    assert_eq!(cached_loader.batch_calls(), 1);
    assert_eq!(cached_loader.cached_len(), 1);

    // Requesting a mix of cached (7) and uncached (8) keys only queries the uncached key
    let batch = cached_loader.load_many(&[7, 8, 7]).unwrap();
    assert_eq!(batch, vec![Some("Alice"), Some("Bob"), Some("Alice")]);
    assert_eq!(cached_loader.batch_calls(), 2);

    // By contrast, DataLoader::new (NoCache) does not cache across calls
    let mut uncached_loader = DataLoader::new(|ids: &[u64]| {
        ids.iter()
            .filter_map(|id| db.get(id).map(|&name| (*id, name)))
            .collect()
    });
    assert_eq!(uncached_loader.load_one(7).unwrap(), Some("Alice"));
    assert_eq!(uncached_loader.load_one(7).unwrap(), Some("Alice"));
    assert_eq!(uncached_loader.batch_calls(), 2);
}
