//! الدرس 5.1ج: تحصين `GraphQL` (سقف العمق، سقف الأسماء المستعارة، ميزانية التعقيد،
//! كشف المقاطع الدائرية، تعطيل الاستكشاف `Introspection` في الإنتاج، وتفويض الحقول)
//! بالإضافة إلى مساعد تجميع وتخزين مؤقت بنمط **`DataLoader`** لحل مشكلة `N+1`.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use thiserror::Error;

/// أخطاء التحقق الأمني من استعلام `GraphQL` قبل التنفيذ.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum GraphqlGuardError {
    #[error("introspection queries (__schema/__type) are disabled in production")]
    IntrospectionDisabled,
    #[error("query depth {depth} exceeds maximum allowed {max}")]
    DepthExceeded { depth: usize, max: usize },
    #[error("query alias count {aliases} exceeds maximum allowed {max}")]
    AliasLimitExceeded { aliases: usize, max: usize },
    #[error("query complexity {cost} exceeds maximum allowed {max}")]
    ComplexityExceeded { cost: usize, max: usize },
    #[error("cyclic fragment spread detected involving '{0}'")]
    CyclicFragment(String),
    #[error("fragment expansion count {expanded} exceeds maximum allowed {max}")]
    FragmentExpansionExceeded { expanded: usize, max: usize },
    #[error("field '{field}' requires scope '{required_scope}'")]
    FieldUnauthorized {
        field: String,
        required_scope: String,
    },
}

/// إعدادات حارس `GraphQL` الإنتاجية.
#[derive(Debug, Clone, Copy)]
pub struct QueryGuardConfig {
    pub max_depth: usize,
    pub max_aliases: usize,
    pub max_complexity: usize,
    pub allow_introspection: bool,
}

impl Default for QueryGuardConfig {
    fn default() -> Self {
        Self {
            max_depth: 6,
            max_aliases: 10,
            max_complexity: 250,
            allow_introspection: false,
        }
    }
}

/// عقدة حقل في شجرة اختيار `GraphQL` مبسّطة للتحليل الساكن قبل التنفيذ.
#[derive(Debug, Clone)]
pub struct SelectionNode {
    pub field: String,
    pub alias: Option<String>,
    pub cost: usize,
    pub list_multiplier: usize,
    pub children: Vec<SelectionNode>,
}

impl SelectionNode {
    /// ينشئ عقدة حقل قياسية بتكلفة ومضاعف قائمة محدّدين.
    pub fn field(name: impl Into<String>, cost: usize) -> Self {
        Self {
            field: name.into(),
            alias: None,
            cost,
            list_multiplier: 1,
            children: Vec::new(),
        }
    }

    /// يضيف اسمًا مستعارًا (`alias: field`) إلى العقدة.
    pub fn with_alias(mut self, alias: impl Into<String>) -> Self {
        self.alias = Some(alias.into());
        self
    }

    /// يضبط مضاعف القائمة (مثل `first: 50`) لاحتساب التكلفة المتداخلة بدقة.
    pub fn with_list_multiplier(mut self, mult: usize) -> Self {
        self.list_multiplier = mult.max(1);
        self
    }

    /// يضيف حقولًا فرعية متداخلة.
    pub fn with_children(mut self, children: Vec<SelectionNode>) -> Self {
        self.children = children;
        self
    }
}

/// يفحص شجرة استعلام `GraphQL` ضد هجمات العمق والأسماء المستعارة والتعقيد والاستكشاف.
pub fn validate_selection_tree(
    roots: &[SelectionNode],
    cfg: &QueryGuardConfig,
) -> Result<usize, GraphqlGuardError> {
    let mut total_aliases = 0usize;
    let mut total_cost = 0usize;

    fn walk(
        node: &SelectionNode,
        depth: usize,
        cfg: &QueryGuardConfig,
        aliases: &mut usize,
    ) -> Result<usize, GraphqlGuardError> {
        if !cfg.allow_introspection && node.field.starts_with("__") && node.field != "__typename" {
            return Err(GraphqlGuardError::IntrospectionDisabled);
        }
        if depth > cfg.max_depth {
            return Err(GraphqlGuardError::DepthExceeded {
                depth,
                max: cfg.max_depth,
            });
        }
        if node.alias.is_some() {
            *aliases = aliases.saturating_add(1);
            if *aliases > cfg.max_aliases {
                return Err(GraphqlGuardError::AliasLimitExceeded {
                    aliases: *aliases,
                    max: cfg.max_aliases,
                });
            }
        }

        let multiplier = node.list_multiplier.max(1);
        let subtree_cost = if node.children.is_empty() {
            node.cost.saturating_mul(multiplier)
        } else {
            let mut children_cost = 0usize;
            for child in &node.children {
                children_cost = children_cost.saturating_add(walk(child, depth + 1, cfg, aliases)?);
            }
            node.cost
                .saturating_add(children_cost.saturating_mul(multiplier))
        };
        if subtree_cost > cfg.max_complexity {
            return Err(GraphqlGuardError::ComplexityExceeded {
                cost: subtree_cost,
                max: cfg.max_complexity,
            });
        }
        Ok(subtree_cost)
    }

    for root in roots {
        total_cost = total_cost.saturating_add(walk(root, 1, cfg, &mut total_aliases)?);
        if total_cost > cfg.max_complexity {
            return Err(GraphqlGuardError::ComplexityExceeded {
                cost: total_cost,
                max: cfg.max_complexity,
            });
        }
    }
    Ok(total_cost)
}

/// يفحص مخطط انتشار المقاطع (`Fragment Spreads`) ضد الدورات (`CyclicFragment`)
/// وضد قنابل المقاطع الماسية اللا دائرية (`FragmentExpansionExceeded`) بزمن خطي `O(V + E)`
/// عبر مكدس عمل صريح على الكومة (`Vec`) مع التخزين المؤقت (`memoization`) والجمع المُشبَع
/// (`saturating_add`)، دون أي استدعاء عودي يهدّد بتجاوز مكدس الخيط (`Stack Overflow`).
pub fn validate_fragment_graph(
    graph: &HashMap<String, Vec<String>>,
    max_expanded_nodes: usize,
) -> Result<usize, GraphqlGuardError> {
    enum Frame<'a> {
        Enter(&'a str),
        Exit(&'a str),
    }

    let mut visiting: HashSet<&str> = HashSet::new();
    let mut memo: HashMap<&str, usize> = HashMap::new();
    let mut stack: Vec<Frame<'_>> = Vec::new();
    let mut max_seen = 0usize;

    for name in graph.keys() {
        let root = name.as_str();
        if let Some(&cached) = memo.get(root) {
            max_seen = max_seen.max(cached);
            continue;
        }

        stack.push(Frame::Enter(root));
        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Enter(node) => {
                    if memo.contains_key(node) {
                        continue;
                    }
                    if !visiting.insert(node) {
                        return Err(GraphqlGuardError::CyclicFragment(node.to_string()));
                    }
                    stack.push(Frame::Exit(node));
                    if let Some(targets) = graph.get(node) {
                        for next in targets.iter().rev() {
                            let next_str = next.as_str();
                            if !memo.contains_key(next_str) {
                                stack.push(Frame::Enter(next_str));
                            }
                        }
                    }
                }
                Frame::Exit(node) => {
                    visiting.remove(node);
                    let mut expanded = 1usize;
                    if let Some(targets) = graph.get(node) {
                        for next in targets {
                            if let Some(&child_expanded) = memo.get(next.as_str()) {
                                expanded = expanded.saturating_add(child_expanded);
                                if expanded > max_expanded_nodes {
                                    return Err(GraphqlGuardError::FragmentExpansionExceeded {
                                        expanded,
                                        max: max_expanded_nodes,
                                    });
                                }
                            }
                        }
                    }
                    if expanded > max_expanded_nodes {
                        return Err(GraphqlGuardError::FragmentExpansionExceeded {
                            expanded,
                            max: max_expanded_nodes,
                        });
                    }
                    memo.insert(node, expanded);
                }
            }
        }

        if let Some(&count) = memo.get(root) {
            max_seen = max_seen.max(count);
        }
    }
    Ok(max_seen)
}

/// يكشف الدورات في مخطط انتشار المقاطع (`Fragment Spreads`) عبر DFS تكراري بثلاث حالات
/// على مكدس عمل صريح في الكومة (آمن ضد تجاوز المكدس حتى مع سلاسل خطية عميقة).
pub fn detect_cyclic_fragments(
    graph: &HashMap<String, Vec<String>>,
) -> Result<(), GraphqlGuardError> {
    validate_fragment_graph(graph, usize::MAX).map(|_| ())
}

/// حارس تفويض على مستوى الحقل داخل الـ Resolver (لا يكتفي بالتفويض عند بوابة HTTP).
pub fn require_field_scope(
    field: &str,
    required_scope: &str,
    caller_scopes: &[&str],
) -> Result<(), GraphqlGuardError> {
    if caller_scopes.contains(&required_scope) {
        Ok(())
    } else {
        Err(GraphqlGuardError::FieldUnauthorized {
            field: field.to_string(),
            required_scope: required_scope.to_string(),
        })
    }
}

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
    fn guard_rejects_introspection_depth_aliases_and_high_complexity() {
        let cfg = QueryGuardConfig {
            max_depth: 3,
            max_aliases: 2,
            max_complexity: 50,
            allow_introspection: false,
        };

        // 1) رفض Introspection في الإنتاج
        let intro = vec![SelectionNode::field("__schema", 1)];
        assert_eq!(
            validate_selection_tree(&intro, &cfg),
            Err(GraphqlGuardError::IntrospectionDisabled)
        );

        // 2) رفض تجاوز العمق (عمق 4 > 3)
        let deep =
            vec![SelectionNode::field("org", 1).with_children(
                vec![SelectionNode::field("team", 1)
                .with_children(vec![SelectionNode::field("member", 1)
                    .with_children(vec![SelectionNode::field("email", 1)])])],
            )];
        assert_eq!(
            validate_selection_tree(&deep, &cfg),
            Err(GraphqlGuardError::DepthExceeded { depth: 4, max: 3 })
        );

        // 3) رفض هجوم الأسماء المستعارة (Alias Batching DoS)
        let aliased = vec![
            SelectionNode::field("login", 5).with_alias("a1"),
            SelectionNode::field("login", 5).with_alias("a2"),
            SelectionNode::field("login", 5).with_alias("a3"),
        ];
        assert_eq!(
            validate_selection_tree(&aliased, &cfg),
            Err(GraphqlGuardError::AliasLimitExceeded { aliases: 3, max: 2 })
        );

        // 4) رفض تضخم التعقيد مع مضاعف القائمة (1 + 20 * 3 = 61 > 50)
        let costly = vec![
            SelectionNode::field("orders", 1)
                .with_list_multiplier(20)
                .with_children(vec![SelectionNode::field("items", 3)]),
        ];
        assert_eq!(
            validate_selection_tree(&costly, &cfg),
            Err(GraphqlGuardError::ComplexityExceeded { cost: 61, max: 50 })
        );

        // 5) استعلام سليم ضمن الميزانية
        let ok_query = vec![
            SelectionNode::field("orders", 1)
                .with_list_multiplier(5)
                .with_children(vec![SelectionNode::field("total", 2)]),
        ];
        assert_eq!(validate_selection_tree(&ok_query, &cfg), Ok(11));
    }

    #[test]
    fn cyclic_fragments_and_field_level_auth_are_enforced() {
        let mut cyclic = HashMap::new();
        cyclic.insert("FragA".into(), vec!["FragB".into()]);
        cyclic.insert("FragB".into(), vec!["FragA".into()]);
        assert!(matches!(
            detect_cyclic_fragments(&cyclic),
            Err(GraphqlGuardError::CyclicFragment(_))
        ));

        let mut acyclic = HashMap::new();
        acyclic.insert("UserFields".into(), vec!["AuditFields".into()]);
        acyclic.insert("AuditFields".into(), vec![]);
        assert_eq!(detect_cyclic_fragments(&acyclic), Ok(()));

        assert_eq!(
            require_field_scope("User.ssn", "pii:read", &["profile:read"]),
            Err(GraphqlGuardError::FieldUnauthorized {
                field: "User.ssn".into(),
                required_scope: "pii:read".into(),
            })
        );
        assert_eq!(
            require_field_scope("User.ssn", "pii:read", &["profile:read", "pii:read"]),
            Ok(())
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
    fn typename_is_allowed_while_introspection_meta_fields_are_blocked() {
        let cfg = QueryGuardConfig {
            max_depth: 4,
            max_aliases: 5,
            max_complexity: 50,
            allow_introspection: false,
        };

        // السماح بـ __typename وفق GraphQL Spec §4.1 (في الجذر وداخل الاختيارات المتداخلة)
        let typename_query = vec![
            SelectionNode::field("__typename", 1),
            SelectionNode::field("node", 1).with_children(vec![
                SelectionNode::field("__typename", 1),
                SelectionNode::field("id", 1),
            ]),
        ];
        assert_eq!(validate_selection_tree(&typename_query, &cfg), Ok(4));

        // رفض __schema و __type وأي حقل محجوز آخر يبدأ بـ __
        for blocked in ["__schema", "__type", "__reservedMeta"] {
            let query = vec![SelectionNode::field(blocked, 1)];
            assert_eq!(
                validate_selection_tree(&query, &cfg),
                Err(GraphqlGuardError::IntrospectionDisabled),
                "expected {blocked} to be rejected when introspection is disabled"
            );
        }
    }

    #[test]
    fn leaf_scalar_list_multiplier_is_charged_and_can_reject() {
        let cfg = QueryGuardConfig {
            max_depth: 4,
            max_aliases: 5,
            max_complexity: 50,
            allow_introspection: false,
        };

        // قائمة قيم بدائية (Leaf Scalar List) ضمن الميزانية: 2 * 10 = 20
        let ok_scalar_list = vec![SelectionNode::field("tags", 2).with_list_multiplier(10)];
        assert_eq!(validate_selection_tree(&ok_scalar_list, &cfg), Ok(20));

        // قائمة قيم بدائية تتجاوز الميزانية: 2 * 30 = 60 > 50
        let oversized_scalar_list = vec![SelectionNode::field("tags", 2).with_list_multiplier(30)];
        assert_eq!(
            validate_selection_tree(&oversized_scalar_list, &cfg),
            Err(GraphqlGuardError::ComplexityExceeded { cost: 60, max: 50 })
        );

        // قائمة كائنات متداخلة تحتوي قائمة قيم بدائية: 1 + 5 * (1 * 4) = 21
        let nested_with_scalar_list = vec![
            SelectionNode::field("posts", 1)
                .with_list_multiplier(5)
                .with_children(vec![
                    SelectionNode::field("tags", 1).with_list_multiplier(4),
                ]),
        ];
        assert_eq!(
            validate_selection_tree(&nested_with_scalar_list, &cfg),
            Ok(21)
        );
    }

    #[test]
    fn acyclic_diamond_fragment_bomb_is_rejected_in_linear_time() {
        // قنبلة مقاطع ماسية من 20 مستوى (F1 -> [F2, F2] ... F20 -> [F21, F21]):
        // لا توجد أي دورة، لكن التوسع يبلغ 2^21 - 1 = 2,097,151 عقدة!
        let mut diamond_20 = HashMap::new();
        for level in 1..=20 {
            let next = format!("F{}", level + 1);
            diamond_20.insert(format!("F{level}"), vec![next.clone(), next]);
        }
        diamond_20.insert("F21".into(), vec![]);

        let err = validate_fragment_graph(&diamond_20, 1_000).unwrap_err();
        assert!(
            matches!(
                err,
                GraphqlGuardError::FragmentExpansionExceeded {
                    expanded,
                    max: 1_000
                } if expanded > 1_000
            ),
            "expected FragmentExpansionExceeded, got {err:?}"
        );

        // قنبلة ماسية من 64 مستوى لا تسبّب تجاوز عدد صحيح ولا وقتًا أسيًا بفضل memoization + saturating_add
        let mut diamond_64 = HashMap::new();
        for level in 1..=64 {
            let next = format!("D{}", level + 1);
            diamond_64.insert(format!("D{level}"), vec![next.clone(), next]);
        }
        diamond_64.insert("D65".into(), vec![]);
        assert!(matches!(
            validate_fragment_graph(&diamond_64, 10_000),
            Err(GraphqlGuardError::FragmentExpansionExceeded { max: 10_000, .. })
        ));

        // استمرار كشف الدورات بخطأ مستقل CyclicFragment
        let mut cyclic = HashMap::new();
        cyclic.insert("A".into(), vec!["B".into()]);
        cyclic.insert("B".into(), vec!["A".into()]);
        assert!(matches!(
            validate_fragment_graph(&cyclic, 1_000),
            Err(GraphqlGuardError::CyclicFragment(_))
        ));

        // مخطط لا دائري صغير ضمن الميزانية (1 + 2 * 1 = 3 عقد)
        let mut small_dag = HashMap::new();
        small_dag.insert("Root".into(), vec!["Leaf".into(), "Leaf".into()]);
        small_dag.insert("Leaf".into(), vec![]);
        assert_eq!(validate_fragment_graph(&small_dag, 10), Ok(3));
    }

    #[test]
    fn alias_limit_allows_queries_within_budget_and_rejects_nested_excess() {
        let cfg = QueryGuardConfig {
            max_depth: 5,
            max_aliases: 3,
            max_complexity: 100,
            allow_introspection: false,
        };

        // استعلام ضمن الحد بالضبط (3 أسماء مستعارة موزعة على مستويين) -> يمر بنجاح
        let within_limit = vec![
            SelectionNode::field("order", 2)
                .with_alias("o1")
                .with_children(vec![
                    SelectionNode::field("total", 1).with_alias("t1"),
                    SelectionNode::field("currency", 1),
                ]),
            SelectionNode::field("order", 2).with_alias("o2"),
        ];
        assert_eq!(validate_selection_tree(&within_limit, &cfg), Ok(6));

        // استعلام يتجاوز الحد عبر أسماء مستعارة متداخلة (4 > 3) -> يُرفض بـ AliasLimitExceeded
        let over_limit_nested = vec![
            SelectionNode::field("order", 2)
                .with_alias("o1")
                .with_children(vec![
                    SelectionNode::field("total", 1).with_alias("t1"),
                    SelectionNode::field("status", 1).with_alias("s1"),
                ]),
            SelectionNode::field("order", 2).with_alias("o2"),
        ];
        assert_eq!(
            validate_selection_tree(&over_limit_nested, &cfg),
            Err(GraphqlGuardError::AliasLimitExceeded { aliases: 4, max: 3 })
        );
    }

    #[test]
    fn deep_linear_fragment_chain_is_stack_safe_on_small_thread_stack() {
        // تشغيل الاختبار داخل خيط بمكدس مضغوط (512 KiB) لإثبات انعدام الاستدعاء العودي
        // مع سلسلة خطية من 20,000 مقطع (تُسبّب Stack Overflow فوريًا في DFS العودي).
        let handle = std::thread::Builder::new()
            .name("graphql-deep-chain-stack-test".into())
            .stack_size(512 * 1024)
            .spawn(|| {
                const CHAIN_LEN: usize = 20_000;
                let mut chain = HashMap::with_capacity(CHAIN_LEN);
                for i in 0..CHAIN_LEN {
                    let next = if i + 1 < CHAIN_LEN {
                        vec![format!("F{}", i + 1)]
                    } else {
                        vec![]
                    };
                    chain.insert(format!("F{i}"), next);
                }

                // 1) detect_cyclic_fragments (مع max_expanded_nodes == usize::MAX) يمر بلا تجاوز مكدس
                assert_eq!(detect_cyclic_fragments(&chain), Ok(()));

                // 2) validate_fragment_graph مع ميزانية محدودة يرفض السلسلة بخطأ منظم
                assert_eq!(
                    validate_fragment_graph(&chain, 1_000),
                    Err(GraphqlGuardError::FragmentExpansionExceeded {
                        expanded: 1_001,
                        max: 1_000,
                    })
                );

                // 3) إغلاق السلسلة بدورة في نهايتها يُكتَشف بـ CyclicFragment بلا تجاوز مكدس
                chain.insert(format!("F{}", CHAIN_LEN - 1), vec!["F0".to_string()]);
                assert!(matches!(
                    detect_cyclic_fragments(&chain),
                    Err(GraphqlGuardError::CyclicFragment(_))
                ));
            })
            .expect("failed to spawn constrained-stack test thread");

        handle
            .join()
            .expect("deep linear fragment chain overflowed or panicked on 512 KiB stack");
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

        // 5 مفاتيح فيها 3 مفاتيح فريدة مفقودة: 3 نسخ مفاتيح فقط (مرة لكل مفتاح فريد)
        // و0 نسخ قيم عند الإدراج في الكاش (5 نسخ فقط لمتجه الإرجاع)
        let batch = [mk_key(1), mk_key(2), mk_key(1), mk_key(3), mk_key(2)];
        let results = loader.load_many(&batch);
        assert_eq!(results.len(), 5);
        assert_eq!(results[0].as_ref().unwrap().label, "Alice");
        assert_eq!(results[1].as_ref().unwrap().label, "Bob");
        assert_eq!(results[3].as_ref().unwrap().label, "Carol");
        assert_eq!(loader.batch_calls(), 1);
        assert_eq!(key_clones.load(Ordering::Relaxed), 3);
        assert_eq!(val_clones.load(Ordering::Relaxed), 5);

        // استدعاء ثانٍ من الكاش: 0 نسخ مفاتيح إضافية ونسختان فقط للقيم المُعادة
        let cached = loader.load_many(&[mk_key(1), mk_key(3)]);
        assert_eq!(cached.len(), 2);
        assert_eq!(loader.batch_calls(), 1);
        assert_eq!(key_clones.load(Ordering::Relaxed), 3);
        assert_eq!(val_clones.load(Ordering::Relaxed), 7);
    }
}
