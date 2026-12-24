//! حارس شجرة الاختيار (`SelectionNode<'a>`) باجتياز تكراري آمن ضد تجاوز المكدس عبر [`HybridStack`].

use std::borrow::Cow;

use crate::is_blocked_introspection_field;
use crate::policy::{GraphQlGuardError, GraphQlGuardPolicy, IntrospectionPolicy};
use crate::stack::HybridStack;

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

/// يفحص شجرة استعلام `GraphQL` ضد هجمات العمق والأسماء المستعارة والتعقيد والاستكشاف
/// باستخدام اجتياز تكراري بترتيب لاحق (`post-order`) على مكدس عمل صريح ([`HybridStack`])
/// دون أي استدعاء عودي يهدّد بتجاوز مكدس الخيط (`Stack Overflow`).
pub fn validate_selection_tree(
    roots: &[SelectionNode<'_>],
    policy: &GraphQlGuardPolicy,
) -> Result<usize, GraphQlGuardError> {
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
                    if policy.introspection == IntrospectionPolicy::Disabled
                        && is_blocked_introspection_field(&node.field)
                    {
                        return Err(GraphQlGuardError::IntrospectionDisabled);
                    }
                    if depth > policy.max_depth {
                        return Err(GraphQlGuardError::DepthExceeded {
                            depth,
                            max: policy.max_depth,
                        });
                    }
                    if node.alias.is_some() {
                        total_aliases = total_aliases.saturating_add(1);
                        if total_aliases > policy.max_aliases {
                            return Err(GraphQlGuardError::AliasLimitExceeded {
                                aliases: total_aliases,
                                max: policy.max_aliases,
                            });
                        }
                    }

                    let multiplier = node.list_multiplier.max(1);
                    if node.children.is_empty() {
                        let subtree_cost = node.cost.saturating_mul(multiplier);
                        if subtree_cost > policy.max_cost {
                            return Err(GraphQlGuardError::CostExceeded {
                                cost: subtree_cost,
                                max: policy.max_cost,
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
                    if subtree_cost > policy.max_cost {
                        return Err(GraphQlGuardError::CostExceeded {
                            cost: subtree_cost,
                            max: policy.max_cost,
                        });
                    }
                    costs.push(subtree_cost);
                }
            }
        }

        let root_cost = costs.pop().unwrap_or(0);
        total_cost = total_cost.saturating_add(root_cost);
        if total_cost > policy.max_cost {
            return Err(GraphQlGuardError::CostExceeded {
                cost: total_cost,
                max: policy.max_cost,
            });
        }
    }

    Ok(total_cost)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_rejects_introspection_depth_aliases_and_high_complexity() {
        let policy = GraphQlGuardPolicy {
            max_depth: 3,
            max_aliases: 2,
            max_cost: 50,
            introspection: IntrospectionPolicy::Disabled,
            ..GraphQlGuardPolicy::default()
        };

        // 1) رفض Introspection في الإنتاج
        let intro = [SelectionNode::field("__schema", 1)];
        assert_eq!(
            validate_selection_tree(&intro, &policy),
            Err(GraphQlGuardError::IntrospectionDisabled)
        );

        // 2) رفض تجاوز العمق (عمق 4 > 3)
        let deep = [SelectionNode::field("org", 1).with_children(vec![
            SelectionNode::field("team", 1).with_children(vec![
                SelectionNode::field("member", 1)
                    .with_children(vec![SelectionNode::field("email", 1)]),
            ]),
        ])];
        assert_eq!(
            validate_selection_tree(&deep, &policy),
            Err(GraphQlGuardError::DepthExceeded { depth: 4, max: 3 })
        );

        // 3) رفض هجوم الأسماء المستعارة (Alias Batching DoS)
        let aliased = [
            SelectionNode::field("login", 5).with_alias("a1"),
            SelectionNode::field("login", 5).with_alias("a2"),
            SelectionNode::field("login", 5).with_alias("a3"),
        ];
        assert_eq!(
            validate_selection_tree(&aliased, &policy),
            Err(GraphQlGuardError::AliasLimitExceeded { aliases: 3, max: 2 })
        );

        // 4) رفض تضخم التعقيد مع مضاعف القائمة (1 + 20 * 3 = 61 > 50)
        let costly = [SelectionNode::field("orders", 1)
            .with_list_multiplier(20)
            .with_children(vec![SelectionNode::field("items", 3)])];
        assert_eq!(
            validate_selection_tree(&costly, &policy),
            Err(GraphQlGuardError::CostExceeded { cost: 61, max: 50 })
        );

        // 5) استعلام سليم ضمن الميزانية
        let ok_query = [SelectionNode::field("orders", 1)
            .with_list_multiplier(5)
            .with_children(vec![SelectionNode::field("total", 2)])];
        assert_eq!(validate_selection_tree(&ok_query, &policy), Ok(11));
    }

    #[test]
    fn typename_is_allowed_while_introspection_meta_fields_are_blocked() {
        let policy = GraphQlGuardPolicy {
            max_depth: 4,
            max_aliases: 5,
            max_cost: 50,
            introspection: IntrospectionPolicy::Disabled,
            ..GraphQlGuardPolicy::default()
        };

        let typename_query = [
            SelectionNode::field("__typename", 1),
            SelectionNode::field("node", 1).with_children(vec![
                SelectionNode::field("__typename", 1),
                SelectionNode::field("id", 1),
            ]),
        ];
        assert_eq!(validate_selection_tree(&typename_query, &policy), Ok(4));

        for blocked in ["__schema", "__type", "__reservedMeta"] {
            let query = [SelectionNode::field(blocked, 1)];
            assert_eq!(
                validate_selection_tree(&query, &policy),
                Err(GraphQlGuardError::IntrospectionDisabled),
                "expected {blocked} to be rejected when introspection is disabled"
            );
        }
    }

    #[test]
    fn leaf_scalar_list_multiplier_is_charged_and_can_reject() {
        let policy = GraphQlGuardPolicy {
            max_depth: 4,
            max_aliases: 5,
            max_cost: 50,
            introspection: IntrospectionPolicy::Disabled,
            ..GraphQlGuardPolicy::default()
        };

        let ok_scalar_list = [SelectionNode::field("tags", 2).with_list_multiplier(10)];
        assert_eq!(validate_selection_tree(&ok_scalar_list, &policy), Ok(20));

        let oversized_scalar_list = [SelectionNode::field("tags", 2).with_list_multiplier(30)];
        assert_eq!(
            validate_selection_tree(&oversized_scalar_list, &policy),
            Err(GraphQlGuardError::CostExceeded { cost: 60, max: 50 })
        );

        let nested_with_scalar_list = [SelectionNode::field("posts", 1)
            .with_list_multiplier(5)
            .with_children(vec![
                SelectionNode::field("tags", 1).with_list_multiplier(4),
            ])];
        assert_eq!(
            validate_selection_tree(&nested_with_scalar_list, &policy),
            Ok(21)
        );
    }

    #[test]
    fn alias_limit_allows_queries_within_budget_and_rejects_nested_excess() {
        let policy = GraphQlGuardPolicy {
            max_depth: 5,
            max_aliases: 3,
            max_cost: 100,
            introspection: IntrospectionPolicy::Disabled,
            ..GraphQlGuardPolicy::default()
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
        assert_eq!(validate_selection_tree(&within_limit, &policy), Ok(6));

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
            validate_selection_tree(&over_limit_nested, &policy),
            Err(GraphQlGuardError::AliasLimitExceeded { aliases: 4, max: 3 })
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
                let reject_policy = GraphQlGuardPolicy {
                    max_depth: DEPTH - 1,
                    max_aliases: 10,
                    max_cost: 100_000,
                    introspection: IntrospectionPolicy::Disabled,
                    ..GraphQlGuardPolicy::default()
                };
                assert_eq!(
                    validate_selection_tree(std::slice::from_ref(&node), &reject_policy),
                    Err(GraphQlGuardError::DepthExceeded {
                        depth: DEPTH,
                        max: DEPTH - 1,
                    })
                );

                // 2) سقف مساوٍ للعمق يتحقّق من صحة تجميع التكلفة اللاحق (post-order) على 20,000 مستوى
                let accept_policy = GraphQlGuardPolicy {
                    max_depth: DEPTH,
                    max_aliases: 10,
                    max_cost: 100_000,
                    introspection: IntrospectionPolicy::Disabled,
                    ..GraphQlGuardPolicy::default()
                };
                assert_eq!(
                    validate_selection_tree(std::slice::from_ref(&node), &accept_policy),
                    Ok(DEPTH)
                );
            })
            .expect("failed to spawn constrained-stack test thread");

        handle
            .join()
            .expect("deep selection tree overflowed or panicked on 512 KiB stack");
    }
}
