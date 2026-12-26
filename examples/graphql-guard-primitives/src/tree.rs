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
                    if policy.introspection() == IntrospectionPolicy::Disabled
                        && is_blocked_introspection_field(&node.field)
                    {
                        return Err(GraphQlGuardError::IntrospectionDisabled);
                    }
                    if depth > policy.max_depth() {
                        return Err(GraphQlGuardError::DepthExceeded {
                            depth,
                            max: policy.max_depth(),
                        });
                    }
                    if node.alias.is_some() {
                        total_aliases = total_aliases.saturating_add(1);
                        if total_aliases > policy.max_aliases() {
                            return Err(GraphQlGuardError::AliasLimitExceeded {
                                aliases: total_aliases,
                                max: policy.max_aliases(),
                            });
                        }
                    }

                    let multiplier = node.list_multiplier.max(1);
                    if node.children.is_empty() {
                        let subtree_cost = node.cost.saturating_mul(multiplier);
                        if subtree_cost > policy.max_cost() {
                            return Err(GraphQlGuardError::CostExceeded {
                                cost: subtree_cost,
                                max: policy.max_cost(),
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
                    if subtree_cost > policy.max_cost() {
                        return Err(GraphQlGuardError::CostExceeded {
                            cost: subtree_cost,
                            max: policy.max_cost(),
                        });
                    }
                    costs.push(subtree_cost);
                }
            }
        }

        let root_cost = costs.pop().unwrap_or(0);
        total_cost = total_cost.saturating_add(root_cost);
        if total_cost > policy.max_cost() {
            return Err(GraphQlGuardError::CostExceeded {
                cost: total_cost,
                max: policy.max_cost(),
            });
        }
    }

    Ok(total_cost)
}

#[cfg(test)]
#[path = "tree_tests.rs"]
mod tests;
