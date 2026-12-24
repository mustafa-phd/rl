//! حارس شجرة الاختيار (`SelectionNode<'a>`) ومخطط انتشار المقاطع (`validate_fragment_graph`)
//! وتفويض نطاقات الحقول (`require_field_scope`) باجتياز تكراري آمن ضد تجاوز المكدس.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use thiserror::Error;

use crate::is_blocked_introspection_field;

/// أخطاء التحقق الأمني من استعلام `GraphQL` قبل التنفيذ.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

/// عقدة حقل في شجرة اختيار `GraphQL` للتحليل الساكن قبل التنفيذ.
///
/// تعتمد `Cow<'a, str>` لحقلَي `field` و`alias` حتى تتيح بناء العقد من الشرائح النصية
/// المستعارة بصفر تخصيصات كومة مع دعم الملكية (`String`) عند الحاجة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionNode<'a> {
    pub field: Cow<'a, str>,
    pub alias: Option<Cow<'a, str>>,
    pub cost: usize,
    pub list_multiplier: usize,
    pub children: Vec<SelectionNode<'a>>,
}

impl<'a> SelectionNode<'a> {
    /// ينشئ عقدة حقل قياسية بتكلفة ومضاعف قائمة محدّدين (بصفر تخصيصات عند تمرير شريحة مستعارة).
    pub fn field(name: impl Into<Cow<'a, str>>, cost: usize) -> Self {
        Self {
            field: name.into(),
            alias: None,
            cost,
            list_multiplier: 1,
            children: Vec::new(),
        }
    }

    /// يضيف اسمًا مستعارًا (`alias: field`) إلى العقدة.
    pub fn with_alias(mut self, alias: impl Into<Cow<'a, str>>) -> Self {
        self.alias = Some(alias.into());
        self
    }

    /// يضبط مضاعف القائمة (مثل `first: 50`) لاحتساب التكلفة المتداخلة بدقة.
    pub fn with_list_multiplier(mut self, mult: usize) -> Self {
        self.list_multiplier = mult.max(1);
        self
    }

    /// يضيف حقولًا فرعية متداخلة.
    pub fn with_children(mut self, children: Vec<SelectionNode<'a>>) -> Self {
        self.children = children;
        self
    }
}

impl Drop for SelectionNode<'_> {
    fn drop(&mut self) {
        if !self.children.is_empty() {
            let mut stack = std::mem::take(&mut self.children);
            while let Some(mut node) = stack.pop() {
                if !node.children.is_empty() {
                    stack.append(&mut node.children);
                }
            }
        }
    }
}

/// مكدس هجين صغير على المكدس (`N` خانة) ينسكب تلقائيًا إلى `Vec<T>` على الكومة عند تجاوز السعة،
/// مما يحقّق صفر تخصيصات كومة للأشجار الضحلة وسلامة مكدس `O(1)` للأشجار العميقة جدًا (20,000+ مستوى).
struct HybridStack<T, const N: usize> {
    inline: [Option<T>; N],
    inline_len: usize,
    heap: Vec<T>,
}

impl<T, const N: usize> HybridStack<T, N> {
    fn new() -> Self {
        Self {
            inline: [const { None }; N],
            inline_len: 0,
            heap: Vec::new(),
        }
    }

    fn push(&mut self, value: T) {
        if self.heap.is_empty() && self.inline_len < N {
            self.inline[self.inline_len] = Some(value);
            self.inline_len += 1;
        } else {
            self.heap.push(value);
        }
    }

    fn pop(&mut self) -> Option<T> {
        if let Some(val) = self.heap.pop() {
            Some(val)
        } else if self.inline_len > 0 {
            self.inline_len -= 1;
            self.inline[self.inline_len].take()
        } else {
            None
        }
    }
}

/// يفحص شجرة استعلام `GraphQL` ضد هجمات العمق والأسماء المستعارة والتعقيد والاستكشاف
/// باستخدام اجتياز تكراري بترتيب لاحق (`post-order`) على مكدس عمل صريح (`HybridStack` + `Vec`)
/// دون أي استدعاء عودي يهدّد بتجاوز مكدس الخيط (`Stack Overflow`).
pub fn validate_selection_tree(
    roots: &[SelectionNode<'_>],
    cfg: &QueryGuardConfig,
) -> Result<usize, GraphqlGuardError> {
    enum Frame<'n, 'a> {
        Enter {
            node: &'n SelectionNode<'a>,
            depth: usize,
        },
        Exit {
            cost: usize,
            multiplier: usize,
            child_count: usize,
        },
    }

    let mut total_aliases = 0usize;
    let mut total_cost = 0usize;
    let mut stack: HybridStack<Frame<'_, '_>, 16> = HybridStack::new();
    let mut costs: HybridStack<usize, 16> = HybridStack::new();

    for root in roots {
        stack.push(Frame::Enter {
            node: root,
            depth: 1,
        });

        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Enter { node, depth } => {
                    if !cfg.allow_introspection && is_blocked_introspection_field(&node.field) {
                        return Err(GraphqlGuardError::IntrospectionDisabled);
                    }
                    if depth > cfg.max_depth {
                        return Err(GraphqlGuardError::DepthExceeded {
                            depth,
                            max: cfg.max_depth,
                        });
                    }
                    if node.alias.is_some() {
                        total_aliases = total_aliases.saturating_add(1);
                        if total_aliases > cfg.max_aliases {
                            return Err(GraphqlGuardError::AliasLimitExceeded {
                                aliases: total_aliases,
                                max: cfg.max_aliases,
                            });
                        }
                    }

                    let multiplier = node.list_multiplier.max(1);
                    if node.children.is_empty() {
                        let subtree_cost = node.cost.saturating_mul(multiplier);
                        if subtree_cost > cfg.max_complexity {
                            return Err(GraphqlGuardError::ComplexityExceeded {
                                cost: subtree_cost,
                                max: cfg.max_complexity,
                            });
                        }
                        costs.push(subtree_cost);
                    } else {
                        stack.push(Frame::Exit {
                            cost: node.cost,
                            multiplier,
                            child_count: node.children.len(),
                        });
                        let next_depth = depth.saturating_add(1);
                        for child in node.children.iter().rev() {
                            stack.push(Frame::Enter {
                                node: child,
                                depth: next_depth,
                            });
                        }
                    }
                }
                Frame::Exit {
                    cost,
                    multiplier,
                    child_count,
                } => {
                    let mut children_cost = 0usize;
                    for _ in 0..child_count {
                        let child_cost = costs.pop().unwrap_or(0);
                        children_cost = children_cost.saturating_add(child_cost);
                    }
                    let subtree_cost =
                        cost.saturating_add(children_cost.saturating_mul(multiplier));
                    if subtree_cost > cfg.max_complexity {
                        return Err(GraphqlGuardError::ComplexityExceeded {
                            cost: subtree_cost,
                            max: cfg.max_complexity,
                        });
                    }
                    costs.push(subtree_cost);
                }
            }
        }

        let root_cost = costs.pop().unwrap_or(0);
        total_cost = total_cost.saturating_add(root_cost);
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
        let intro = [SelectionNode::field("__schema", 1)];
        assert_eq!(
            validate_selection_tree(&intro, &cfg),
            Err(GraphqlGuardError::IntrospectionDisabled)
        );

        // 2) رفض تجاوز العمق (عمق 4 > 3)
        let deep = [SelectionNode::field("org", 1).with_children(vec![
            SelectionNode::field("team", 1).with_children(vec![
                SelectionNode::field("member", 1)
                    .with_children(vec![SelectionNode::field("email", 1)]),
            ]),
        ])];
        assert_eq!(
            validate_selection_tree(&deep, &cfg),
            Err(GraphqlGuardError::DepthExceeded { depth: 4, max: 3 })
        );

        // 3) رفض هجوم الأسماء المستعارة (Alias Batching DoS)
        let aliased = [
            SelectionNode::field("login", 5).with_alias("a1"),
            SelectionNode::field("login", 5).with_alias("a2"),
            SelectionNode::field("login", 5).with_alias("a3"),
        ];
        assert_eq!(
            validate_selection_tree(&aliased, &cfg),
            Err(GraphqlGuardError::AliasLimitExceeded { aliases: 3, max: 2 })
        );

        // 4) رفض تضخم التعقيد مع مضاعف القائمة (1 + 20 * 3 = 61 > 50)
        let costly = [SelectionNode::field("orders", 1)
            .with_list_multiplier(20)
            .with_children(vec![SelectionNode::field("items", 3)])];
        assert_eq!(
            validate_selection_tree(&costly, &cfg),
            Err(GraphqlGuardError::ComplexityExceeded { cost: 61, max: 50 })
        );

        // 5) استعلام سليم ضمن الميزانية
        let ok_query = [SelectionNode::field("orders", 1)
            .with_list_multiplier(5)
            .with_children(vec![SelectionNode::field("total", 2)])];
        assert_eq!(validate_selection_tree(&ok_query, &cfg), Ok(11));
    }

    #[test]
    fn typename_is_allowed_while_introspection_meta_fields_are_blocked() {
        let cfg = QueryGuardConfig {
            max_depth: 4,
            max_aliases: 5,
            max_complexity: 50,
            allow_introspection: false,
        };

        let typename_query = [
            SelectionNode::field("__typename", 1),
            SelectionNode::field("node", 1).with_children(vec![
                SelectionNode::field("__typename", 1),
                SelectionNode::field("id", 1),
            ]),
        ];
        assert_eq!(validate_selection_tree(&typename_query, &cfg), Ok(4));

        for blocked in ["__schema", "__type", "__reservedMeta"] {
            let query = [SelectionNode::field(blocked, 1)];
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

        let ok_scalar_list = [SelectionNode::field("tags", 2).with_list_multiplier(10)];
        assert_eq!(validate_selection_tree(&ok_scalar_list, &cfg), Ok(20));

        let oversized_scalar_list = [SelectionNode::field("tags", 2).with_list_multiplier(30)];
        assert_eq!(
            validate_selection_tree(&oversized_scalar_list, &cfg),
            Err(GraphqlGuardError::ComplexityExceeded { cost: 60, max: 50 })
        );

        let nested_with_scalar_list = [SelectionNode::field("posts", 1)
            .with_list_multiplier(5)
            .with_children(vec![
                SelectionNode::field("tags", 1).with_list_multiplier(4),
            ])];
        assert_eq!(
            validate_selection_tree(&nested_with_scalar_list, &cfg),
            Ok(21)
        );
    }

    #[test]
    fn alias_limit_allows_queries_within_budget_and_rejects_nested_excess() {
        let cfg = QueryGuardConfig {
            max_depth: 5,
            max_aliases: 3,
            max_complexity: 100,
            allow_introspection: false,
        };

        let within_limit = [
            SelectionNode::field("order", 2)
                .with_alias("o1")
                .with_children(vec![
                    SelectionNode::field("total", 1).with_alias("t1"),
                    SelectionNode::field("currency", 1),
                ]),
            SelectionNode::field("order", 2).with_alias("o2"),
        ];
        assert_eq!(validate_selection_tree(&within_limit, &cfg), Ok(6));

        let over_limit_nested = [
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
    fn deep_selection_tree_is_stack_safe_on_small_thread_stack() {
        // خيط بمكدس مضغوط (512 KiB) للتحقق من عدم حدوث Stack Overflow مع شجرة بعمق 20,000 مستوى
        let handle = std::thread::Builder::new()
            .name("graphql-deep-tree-stack-test".into())
            .stack_size(512 * 1024)
            .spawn(|| {
                const DEPTH: usize = 20_000;
                let mut node = SelectionNode::field("leaf", 1);
                for _ in 1..DEPTH {
                    node = SelectionNode::field("nested", 1).with_children(vec![node]);
                }

                // 1) سقف أقل بواحد (19,999) يجبر الاجتياز الكامل حتى العمق 20,000 ثم الرفض بـ DepthExceeded
                let reject_cfg = QueryGuardConfig {
                    max_depth: DEPTH - 1,
                    max_aliases: 10,
                    max_complexity: 100_000,
                    allow_introspection: false,
                };
                assert_eq!(
                    validate_selection_tree(std::slice::from_ref(&node), &reject_cfg),
                    Err(GraphqlGuardError::DepthExceeded {
                        depth: DEPTH,
                        max: DEPTH - 1,
                    })
                );

                // 2) سقف مساوٍ للعمق يتحقّق من صحة تجميع التكلفة اللاحق (post-order) على 20,000 مستوى
                let accept_cfg = QueryGuardConfig {
                    max_depth: DEPTH,
                    max_aliases: 10,
                    max_complexity: 100_000,
                    allow_introspection: false,
                };
                assert_eq!(
                    validate_selection_tree(std::slice::from_ref(&node), &accept_cfg),
                    Ok(DEPTH)
                );
            })
            .expect("failed to spawn constrained-stack test thread");

        handle
            .join()
            .expect("deep selection tree overflowed or panicked on 512 KiB stack");
    }

    #[test]
    fn cyclic_fragments_diamond_bombs_and_field_scope_are_enforced() {
        let mut cyclic = HashMap::new();
        cyclic.insert("FragA".into(), vec!["FragB".into()]);
        cyclic.insert("FragB".into(), vec!["FragA".into()]);
        assert!(matches!(
            detect_cyclic_fragments(&cyclic),
            Err(GraphqlGuardError::CyclicFragment(_))
        ));

        let mut diamond_20 = HashMap::new();
        for level in 1..=20 {
            let next = format!("F{}", level + 1);
            diamond_20.insert(format!("F{level}"), vec![next.clone(), next]);
        }
        diamond_20.insert("F21".into(), vec![]);
        assert!(matches!(
            validate_fragment_graph(&diamond_20, 1_000),
            Err(GraphqlGuardError::FragmentExpansionExceeded {
                expanded,
                max: 1_000
            }) if expanded > 1_000
        ));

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
    fn deep_linear_fragment_chain_is_stack_safe_on_small_thread_stack() {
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

                assert_eq!(detect_cyclic_fragments(&chain), Ok(()));
                assert_eq!(
                    validate_fragment_graph(&chain, 1_000),
                    Err(GraphqlGuardError::FragmentExpansionExceeded {
                        expanded: 1_001,
                        max: 1_000,
                    })
                );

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
}
