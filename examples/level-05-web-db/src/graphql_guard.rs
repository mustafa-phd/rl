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
        if !cfg.allow_introspection && node.field.starts_with("__") {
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

        let mut children_cost = 0usize;
        for child in &node.children {
            children_cost = children_cost.saturating_add(walk(child, depth + 1, cfg, aliases)?);
        }
        let subtree_cost = node
            .cost
            .saturating_add(children_cost.saturating_mul(node.list_multiplier));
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

/// يكشف الدورات في مخطط انتشار المقاطع (`Fragment Spreads`) عبر DFS بثلاث حالات.
pub fn detect_cyclic_fragments(
    graph: &HashMap<String, Vec<String>>,
) -> Result<(), GraphqlGuardError> {
    let mut visiting = HashSet::new();
    let mut visited = HashSet::new();

    fn dfs(
        node: &str,
        graph: &HashMap<String, Vec<String>>,
        visiting: &mut HashSet<String>,
        visited: &mut HashSet<String>,
    ) -> Result<(), GraphqlGuardError> {
        if visited.contains(node) {
            return Ok(());
        }
        if !visiting.insert(node.to_string()) {
            return Err(GraphqlGuardError::CyclicFragment(node.to_string()));
        }
        if let Some(targets) = graph.get(node) {
            for next in targets {
                dfs(next, graph, visiting, visited)?;
            }
        }
        visiting.remove(node);
        visited.insert(node.to_string());
        Ok(())
    }

    for name in graph.keys() {
        dfs(name, graph, &mut visiting, &mut visited)?;
    }
    Ok(())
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
        let mut seen_missing = HashSet::new();
        for key in keys {
            if !self.cache.contains_key(key) && seen_missing.insert(key.clone()) {
                missing.push(key.clone());
            }
        }

        if !missing.is_empty() {
            self.batch_calls += 1;
            let loaded = (self.batch_fn)(&missing);
            for key in missing {
                let val = loaded.get(&key).cloned();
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
        let deep = vec![
            SelectionNode::field("org", 1).with_children(vec![SelectionNode::field("team", 1)
                .with_children(vec![SelectionNode::field("member", 1)
                    .with_children(vec![SelectionNode::field("email", 1)])])]),
        ];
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
        let costly = vec![SelectionNode::field("orders", 1)
            .with_list_multiplier(20)
            .with_children(vec![SelectionNode::field("items", 3)])];
        assert_eq!(
            validate_selection_tree(&costly, &cfg),
            Err(GraphqlGuardError::ComplexityExceeded { cost: 61, max: 50 })
        );

        // 5) استعلام سليم ضمن الميزانية
        let ok_query = vec![SelectionNode::field("orders", 1)
            .with_list_multiplier(5)
            .with_children(vec![SelectionNode::field("total", 2)])];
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
}
