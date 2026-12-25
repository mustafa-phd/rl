//! تقييم مخطط المقاطع أحادي التمريرة بزمن خطي `O(V + E)`:
//!
//! 1. **تحليل الطوبولوجيا الساكن مرّة واحدة للوثيقة كاملة (`analyze_fragment_topology`):**
//!    يكتشف الانتشارات غير المعرَّفة (`Malformed`)، والدورات (`CyclicFragment`)، وقنابل التوسعة
//!    الماسية (`FragmentExpansionExceeded`)، ويخزّن مؤقتًا `rel_depth` و`aliases` و`expanded_nodes`
//!    و`chain_depth` والتكلفة الساكنة `static_cost` وعلم `has_var_cost` لكل مقطع دون أي إعادة ضبط
//!    لكل عملية (`no fill_all`).
//! 2. **تقييم التكلفة المتغيّرة لكل عملية (`eval_fragment_cost`):**
//!    يُعيد `static_cost` بزمن `O(1)` لأي مقطع لا يعتمد على متغيرات، ويستخدم ذاكرة مؤقتة موسومة
//!    بجيل العملية (`op_gen: u32`) لتقييم العقد المعتمدة على المتغيرات فقط دون مسح حالة الطوبولوجيا.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hash};

use crate::policy::{GraphQlGuardError, GraphQlGuardPolicy, InlineLabel};
use crate::stack::{CopyHybridVec, HybridStack};

use super::arena::{DocumentArena, VarDefaults};
use super::parser::{FragmentRegistry, ParsedDocument};
use super::{GraphQlDocReport, GraphQlStats, MAX_FRAGMENT_CHAIN_DEPTH};

#[derive(Debug, Clone, Copy)]
struct StaticFragmentMetrics {
    rel_depth: usize,
    aliases: usize,
    expanded_nodes: usize,
    chain_depth: usize,
    static_cost: usize,
    has_var_cost: bool,
}

#[derive(Debug, Clone, Copy)]
enum StaticFragState {
    Unvisited,
    Visiting,
    Analyzed(StaticFragmentMetrics),
}

/// يمسح طوبولوجيا جميع المقاطع (المُشار إليها وغير المُشار إليها) مرّة واحدة فقط بزمن `O(V + E)`
/// على [`HybridStack`] دون استدعاء عودي أو إعادة تصفير بين العمليات.
fn analyze_fragment_topology(
    fragments: &FragmentRegistry<'_>,
    arena: &DocumentArena<'_>,
    max_fragment_expansions: usize,
) -> Result<CopyHybridVec<StaticFragState, 32>, GraphQlGuardError> {
    let mut states: CopyHybridVec<StaticFragState, 32> =
        CopyHybridVec::new(StaticFragState::Unvisited);
    if fragments.is_empty() {
        return Ok(states);
    }
    states.resize(fragments.len(), StaticFragState::Unvisited);

    enum TopoFrame {
        Enter(usize),
        Exit(usize),
    }

    let mut stack: HybridStack<TopoFrame, 32> = HybridStack::new();

    for root_id in 0..fragments.len() {
        if !matches!(states.get(root_id), Some(StaticFragState::Unvisited)) {
            continue;
        }
        stack.push(TopoFrame::Enter(root_id));

        while let Some(frame) = stack.pop() {
            match frame {
                TopoFrame::Enter(id) => {
                    match states.get(id).unwrap_or(StaticFragState::Unvisited) {
                        StaticFragState::Analyzed(_) => continue,
                        StaticFragState::Visiting => {
                            let name = fragments.get(id).map_or("", |e| e.name);
                            return Err(GraphQlGuardError::CyclicFragment(
                                InlineLabel::from_str_trunc(name),
                            ));
                        }
                        StaticFragState::Unvisited => {
                            let entry = fragments.get(id).ok_or(GraphQlGuardError::Malformed)?;
                            if let Some(slot) = states.get_mut(id) {
                                *slot = StaticFragState::Visiting;
                            }
                            stack.push(TopoFrame::Exit(id));
                            for sp_idx in entry.summary.spreads.range().rev() {
                                let Some(sp) = arena.spreads.get(sp_idx) else {
                                    return Err(GraphQlGuardError::Malformed);
                                };
                                let child_id = fragments
                                    .find_id(sp.name)
                                    .ok_or(GraphQlGuardError::Malformed)?;
                                match states.get(child_id).unwrap_or(StaticFragState::Unvisited) {
                                    StaticFragState::Visiting => {
                                        return Err(GraphQlGuardError::CyclicFragment(
                                            InlineLabel::from_str_trunc(sp.name),
                                        ));
                                    }
                                    StaticFragState::Analyzed(_) => {}
                                    StaticFragState::Unvisited => {
                                        stack.push(TopoFrame::Enter(child_id));
                                    }
                                }
                            }
                        }
                    }
                }
                TopoFrame::Exit(id) => {
                    if matches!(states.get(id), Some(StaticFragState::Analyzed(_))) {
                        continue;
                    }
                    let entry = fragments.get(id).ok_or(GraphQlGuardError::Malformed)?;
                    let frag = &entry.summary;
                    let mut rel_depth = frag.local_depth;
                    let mut aliases = frag.aliases;
                    let mut expanded_nodes = 1usize;
                    let mut chain_depth = 1usize;
                    let mut static_cost = frag.field_cost;
                    let mut has_var_cost = !frag.var_cost_terms.is_empty();

                    for sp_idx in frag.spreads.range() {
                        let Some(sp) = arena.spreads.get(sp_idx) else {
                            return Err(GraphQlGuardError::Malformed);
                        };
                        let child_id = fragments
                            .find_id(sp.name)
                            .ok_or(GraphQlGuardError::Malformed)?;
                        let Some(StaticFragState::Analyzed(child)) = states.get(child_id) else {
                            return Err(GraphQlGuardError::Malformed);
                        };
                        rel_depth = rel_depth.max(sp.depth_offset.saturating_add(child.rel_depth));
                        aliases = aliases.saturating_add(child.aliases);
                        expanded_nodes = expanded_nodes.saturating_add(child.expanded_nodes);
                        chain_depth = chain_depth.max(child.chain_depth.saturating_add(1));

                        if expanded_nodes > max_fragment_expansions {
                            return Err(GraphQlGuardError::FragmentExpansionExceeded {
                                expanded: expanded_nodes,
                                max: max_fragment_expansions,
                            });
                        }

                        if sp.var_mults.is_some() || child.has_var_cost {
                            has_var_cost = true;
                        } else {
                            static_cost = static_cost.saturating_add(
                                child.static_cost.saturating_mul(sp.static_mult.max(1)),
                            );
                        }
                    }

                    if expanded_nodes > max_fragment_expansions {
                        return Err(GraphQlGuardError::FragmentExpansionExceeded {
                            expanded: expanded_nodes,
                            max: max_fragment_expansions,
                        });
                    }

                    if let Some(slot) = states.get_mut(id) {
                        *slot = StaticFragState::Analyzed(StaticFragmentMetrics {
                            rel_depth,
                            aliases,
                            expanded_nodes,
                            chain_depth,
                            static_cost,
                            has_var_cost,
                        });
                    }
                }
            }
        }
    }

    Ok(states)
}

/// يقيّم تكلفة مقطع لعملية محددة باستخدام وسم جيل (`op_gen`) دون أي مسح أو إعادة ضبط لحالة الطوبولوجيا:
/// - المقاطع الساكنة (`!has_var_cost`) تُعيد `static_cost` فورًا بزمن `O(1)`.
/// - المقاطع المعتمدة على المتغيرات تُقيَّم تكراريًا على المخطط اللا دائري المثبَت وتُحفظ للجيل `op_gen`.
#[allow(clippy::too_many_arguments)]
fn eval_fragment_cost<'a, K, S>(
    root_id: usize,
    op_gen: u32,
    fragments: &FragmentRegistry<'a>,
    arena: &DocumentArena<'a>,
    topo_states: &CopyHybridVec<StaticFragState, 32>,
    var_cost_cache: &mut CopyHybridVec<(u32, usize), 32>,
    var_defaults: Option<&VarDefaults<'a>>,
    runtime_vars: Option<&HashMap<K, usize, S>>,
    unbounded_var_multiplier: usize,
) -> Result<usize, GraphQlGuardError>
where
    K: Borrow<str> + Eq + Hash,
    S: BuildHasher,
{
    let Some(StaticFragState::Analyzed(root_m)) = topo_states.get(root_id) else {
        return Err(GraphQlGuardError::Malformed);
    };
    if !root_m.has_var_cost {
        return Ok(root_m.static_cost);
    }
    if let Some((cached_gen, cached_cost)) = var_cost_cache.get(root_id)
        && cached_gen == op_gen
    {
        return Ok(cached_cost);
    }

    enum CostFrame {
        Enter(usize),
        Exit(usize),
    }

    let mut stack: HybridStack<CostFrame, 32> = HybridStack::new();
    stack.push(CostFrame::Enter(root_id));

    while let Some(frame) = stack.pop() {
        match frame {
            CostFrame::Enter(id) => {
                if let Some((cached_gen, _)) = var_cost_cache.get(id)
                    && cached_gen == op_gen
                {
                    continue;
                }
                let entry = fragments.get(id).ok_or(GraphQlGuardError::Malformed)?;
                stack.push(CostFrame::Exit(id));
                for sp_idx in entry.summary.spreads.range().rev() {
                    let Some(sp) = arena.spreads.get(sp_idx) else {
                        return Err(GraphQlGuardError::Malformed);
                    };
                    let child_id = fragments
                        .find_id(sp.name)
                        .ok_or(GraphQlGuardError::Malformed)?;
                    let Some(StaticFragState::Analyzed(child_m)) = topo_states.get(child_id) else {
                        return Err(GraphQlGuardError::Malformed);
                    };
                    if child_m.has_var_cost
                        && var_cost_cache
                            .get(child_id)
                            .is_none_or(|(g, _)| g != op_gen)
                    {
                        stack.push(CostFrame::Enter(child_id));
                    }
                }
            }
            CostFrame::Exit(id) => {
                if let Some((cached_gen, _)) = var_cost_cache.get(id)
                    && cached_gen == op_gen
                {
                    continue;
                }
                let entry = fragments.get(id).ok_or(GraphQlGuardError::Malformed)?;
                let mut cost = entry.summary.eval_cost(
                    arena,
                    var_defaults,
                    runtime_vars,
                    unbounded_var_multiplier,
                );
                for sp_idx in entry.summary.spreads.range() {
                    let Some(sp) = arena.spreads.get(sp_idx) else {
                        return Err(GraphQlGuardError::Malformed);
                    };
                    let child_id = fragments
                        .find_id(sp.name)
                        .ok_or(GraphQlGuardError::Malformed)?;
                    let Some(StaticFragState::Analyzed(child_m)) = topo_states.get(child_id) else {
                        return Err(GraphQlGuardError::Malformed);
                    };
                    let child_cost = if child_m.has_var_cost {
                        var_cost_cache
                            .get(child_id)
                            .filter(|(g, _)| *g == op_gen)
                            .map(|(_, c)| c)
                            .ok_or(GraphQlGuardError::Malformed)?
                    } else {
                        child_m.static_cost
                    };
                    let mult = arena.eval_spread_multiplier(
                        sp,
                        var_defaults,
                        runtime_vars,
                        unbounded_var_multiplier,
                    );
                    cost = cost.saturating_add(child_cost.saturating_mul(mult));
                }
                if let Some(slot) = var_cost_cache.get_mut(id) {
                    *slot = (op_gen, cost);
                }
            }
        }
    }

    var_cost_cache
        .get(root_id)
        .filter(|(g, _)| *g == op_gen)
        .map(|(_, c)| c)
        .ok_or(GraphQlGuardError::Malformed)
}

/// يقيّم الوثيقة المحلَّلة وفق سياسة الإنتاج:
/// 1. تحليل طوبولوجيا المقاطع مرّة واحدة بزمن خطي `O(V + E)`.
/// 2. تقييم العمليات ومضاعفاتها بالمتغيرات مع إعادة استخدام المقاطع الساكنة وجيل العملية.
pub(super) fn evaluate_document<'a, K, S>(
    doc: &ParsedDocument<'a>,
    base_stats: GraphQlStats,
    runtime_vars: Option<&HashMap<K, usize, S>>,
    policy: &GraphQlGuardPolicy,
) -> Result<GraphQlDocReport, GraphQlGuardError>
where
    K: Borrow<str> + Eq + Hash,
    S: BuildHasher,
{
    let topo_states =
        analyze_fragment_topology(&doc.fragments, &doc.arena, policy.max_fragment_expansions())?;

    let mut var_cost_cache: CopyHybridVec<(u32, usize), 32> = CopyHybridVec::new((0, 0));
    if !doc.fragments.is_empty() {
        var_cost_cache.resize(doc.fragments.len(), (0, 0));
    }

    let unbounded_var_multiplier = policy.max_cost().saturating_add(1);
    let mut max_depth_seen = base_stats.max_depth_seen;
    let mut aliases_seen = 0usize;
    let mut estimated_cost = 0usize;
    let mut total_expanded_nodes = 0usize;
    let mut first_budget_err: Option<GraphQlGuardError> = None;
    let mut next_custom_gen: u32 = 2;

    for op in doc.operations.iter() {
        let var_defaults_ref = op.var_defaults.as_ref();
        let op_gen = if var_defaults_ref.is_some() {
            let g = next_custom_gen;
            next_custom_gen = next_custom_gen
                .checked_add(1)
                .ok_or(GraphQlGuardError::Malformed)?;
            g
        } else {
            1
        };

        max_depth_seen = max_depth_seen.max(op.summary.local_depth);
        aliases_seen = aliases_seen.saturating_add(op.summary.aliases);
        estimated_cost = estimated_cost.saturating_add(op.summary.eval_cost(
            &doc.arena,
            var_defaults_ref,
            runtime_vars,
            unbounded_var_multiplier,
        ));

        for sp_idx in op.summary.spreads.range() {
            let Some(sp) = doc.arena.spreads.get(sp_idx) else {
                return Err(GraphQlGuardError::Malformed);
            };
            let root_id = doc
                .fragments
                .find_id(sp.name)
                .ok_or(GraphQlGuardError::Malformed)?;
            let Some(StaticFragState::Analyzed(m)) = topo_states.get(root_id) else {
                return Err(GraphQlGuardError::Malformed);
            };

            total_expanded_nodes = total_expanded_nodes.saturating_add(m.expanded_nodes);
            if total_expanded_nodes > policy.max_fragment_expansions() {
                return Err(GraphQlGuardError::FragmentExpansionExceeded {
                    expanded: total_expanded_nodes,
                    max: policy.max_fragment_expansions(),
                });
            }

            let spread_depth = sp.depth_offset.saturating_add(m.rel_depth);
            max_depth_seen = max_depth_seen.max(spread_depth);
            aliases_seen = aliases_seen.saturating_add(m.aliases);

            let frag_cost = eval_fragment_cost(
                root_id,
                op_gen,
                &doc.fragments,
                &doc.arena,
                &topo_states,
                &mut var_cost_cache,
                var_defaults_ref,
                runtime_vars,
                unbounded_var_multiplier,
            )?;
            let mult = doc.arena.eval_spread_multiplier(
                sp,
                var_defaults_ref,
                runtime_vars,
                unbounded_var_multiplier,
            );
            estimated_cost = estimated_cost.saturating_add(frag_cost.saturating_mul(mult));

            if first_budget_err.is_none() {
                if m.chain_depth > MAX_FRAGMENT_CHAIN_DEPTH {
                    first_budget_err = Some(GraphQlGuardError::DepthExceeded {
                        depth: m.chain_depth,
                        max: policy.max_depth(),
                    });
                } else if spread_depth > policy.max_depth() {
                    first_budget_err = Some(GraphQlGuardError::DepthExceeded {
                        depth: spread_depth,
                        max: policy.max_depth(),
                    });
                } else if aliases_seen > policy.max_aliases() {
                    first_budget_err = Some(GraphQlGuardError::AliasLimitExceeded {
                        aliases: aliases_seen,
                        max: policy.max_aliases(),
                    });
                } else if estimated_cost > policy.max_cost() {
                    first_budget_err = Some(GraphQlGuardError::CostExceeded {
                        cost: estimated_cost,
                        max: policy.max_cost(),
                    });
                }
            }
        }
    }

    if let Some(err) = first_budget_err {
        return Err(err);
    }
    if max_depth_seen > policy.max_depth() {
        return Err(GraphQlGuardError::DepthExceeded {
            depth: max_depth_seen,
            max: policy.max_depth(),
        });
    }
    if aliases_seen > policy.max_aliases() {
        return Err(GraphQlGuardError::AliasLimitExceeded {
            aliases: aliases_seen,
            max: policy.max_aliases(),
        });
    }
    if estimated_cost > policy.max_cost() {
        return Err(GraphQlGuardError::CostExceeded {
            cost: estimated_cost,
            max: policy.max_cost(),
        });
    }

    Ok(GraphQlDocReport {
        max_depth_seen,
        aliases_seen,
        estimated_cost,
    })
}
