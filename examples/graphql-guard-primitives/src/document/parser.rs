//! المحلّل التكراري لوثيقة `GraphQL` على [`HybridStack`] بصفر استدعاءات عودية مع فرض
//! مبكّر لحدود عدد العمليات (`max_operations`) والمقاطع (`max_fragments`) والتكلفة الجارية
//! (`max_cost`) أثناء التحليل.

use std::collections::HashMap;

use crate::policy::{GraphQlGuardError, GraphQlGuardPolicy};
use crate::stack::{CopyHybridVec, HybridStack, HybridVec};

use super::arena::{
    DocumentArena, FieldMultiplier, FragmentSpread, SelectionSummary, VarCostTerm, VarDefaults,
};
use super::lexer::GqlToken;
use super::{INLINE_FRAG_LOOKUP_THRESHOLD, INLINE_TOKEN_CAP};

pub(super) struct FragmentEntry<'a> {
    pub(super) name: &'a str,
    pub(super) summary: SelectionSummary,
}

/// سجل مقاطع مفهرَس بكثافة (`0..N`) يعمل بصفر تخصيصات كومة حتى 16 مقطعًا وبحث خطي سريع
/// حتى 32 مقطعًا، ثم يبني فهرس `HashMap` كسولًا للمستندات الضخمة لضمان زمن خطي `O(V + E)`.
pub(super) struct FragmentRegistry<'a> {
    entries: HybridVec<FragmentEntry<'a>, 16>,
    index_map: Option<HashMap<&'a str, usize>>,
}

impl<'a> FragmentRegistry<'a> {
    pub(super) fn new() -> Self {
        Self {
            entries: HybridVec::new(),
            index_map: None,
        }
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub(super) fn get(&self, id: usize) -> Option<&FragmentEntry<'a>> {
        self.entries.get(id)
    }

    #[inline]
    pub(super) fn find_id(&self, name: &str) -> Option<usize> {
        if let Some(map) = &self.index_map {
            map.get(name).copied()
        } else {
            self.entries.iter().position(|entry| entry.name == name)
        }
    }

    fn insert(
        &mut self,
        name: &'a str,
        summary: SelectionSummary,
    ) -> Result<(), GraphQlGuardError> {
        if let Some(map) = &mut self.index_map {
            let id = self.entries.len();
            if map.insert(name, id).is_some() {
                return Err(GraphQlGuardError::Malformed);
            }
            self.entries.push(FragmentEntry { name, summary });
            return Ok(());
        }

        if self.entries.iter().any(|entry| entry.name == name) {
            return Err(GraphQlGuardError::Malformed);
        }
        self.entries.push(FragmentEntry { name, summary });
        if self.entries.len() == INLINE_FRAG_LOOKUP_THRESHOLD {
            let mut map = HashMap::with_capacity(INLINE_FRAG_LOOKUP_THRESHOLD * 2);
            for (idx, entry) in self.entries.iter().enumerate() {
                map.insert(entry.name, idx);
            }
            self.index_map = Some(map);
        }
        Ok(())
    }
}

pub(super) struct ParsedOperation<'a> {
    pub(super) summary: SelectionSummary,
    pub(super) var_defaults: Option<VarDefaults<'a>>,
}

pub(super) struct ParsedDocument<'a> {
    pub(super) arena: DocumentArena<'a>,
    pub(super) fragments: FragmentRegistry<'a>,
    pub(super) operations: HybridVec<ParsedOperation<'a>, 4>,
}

fn skip_paren_group(
    tokens: &CopyHybridVec<GqlToken<'_>, INLINE_TOKEN_CAP>,
    pos: &mut usize,
) -> Result<(), GraphQlGuardError> {
    if !matches!(tokens.get(*pos), Some(GqlToken::LParen)) {
        return Ok(());
    }
    let mut pdepth = 0usize;
    while let Some(tok) = tokens.get(*pos) {
        match tok {
            GqlToken::LParen => pdepth += 1,
            GqlToken::RParen => {
                pdepth -= 1;
                *pos += 1;
                if pdepth == 0 {
                    return Ok(());
                }
                continue;
            }
            _ => {}
        }
        *pos += 1;
    }
    Err(GraphQlGuardError::Malformed)
}

/// يستخرج القيم الافتراضية الصحيحة لتعريفات متغيرات عملية GraphQL مثل `($n: Int = 10000)`
/// داخل مخزن [`VarDefaults`] المضمَّن على المكدس بصفر تخصيصات كومة حتى 8 متغيّرات.
fn parse_operation_variable_defaults<'a>(
    tokens: &CopyHybridVec<GqlToken<'a>, INLINE_TOKEN_CAP>,
    pos: &mut usize,
) -> Result<Option<VarDefaults<'a>>, GraphQlGuardError> {
    if !matches!(tokens.get(*pos), Some(GqlToken::LParen)) {
        return Ok(None);
    }

    let mut defaults: Option<VarDefaults<'a>> = None;
    let mut pdepth = 0usize;
    let mut brace_depth = 0usize;
    let mut current_var: Option<&'a str> = None;
    let mut expect_default = false;

    while let Some(tok) = tokens.get(*pos) {
        match tok {
            GqlToken::LParen => {
                pdepth += 1;
                expect_default = false;
                *pos += 1;
            }
            GqlToken::RParen => {
                pdepth -= 1;
                expect_default = false;
                *pos += 1;
                if pdepth == 0 {
                    return Ok(defaults);
                }
            }
            GqlToken::LBrace => {
                brace_depth += 1;
                expect_default = false;
                *pos += 1;
            }
            GqlToken::RBrace => {
                brace_depth = brace_depth.saturating_sub(1);
                expect_default = false;
                *pos += 1;
            }
            GqlToken::Dollar if pdepth == 1 && brace_depth == 0 => {
                expect_default = false;
                if let Some(GqlToken::Ident(name)) = tokens.get(*pos + 1) {
                    current_var = Some(name);
                    *pos += 2;
                    continue;
                }
                return Err(GraphQlGuardError::Malformed);
            }
            GqlToken::Equals if pdepth == 1 && brace_depth == 0 => {
                expect_default = current_var.is_some();
                *pos += 1;
            }
            GqlToken::Int(n) if pdepth == 1 && brace_depth == 0 && expect_default => {
                if let Some(var_name) = current_var.take() {
                    defaults
                        .get_or_insert_with(VarDefaults::new)
                        .insert(var_name, n);
                }
                expect_default = false;
                *pos += 1;
            }
            _ => {
                if pdepth == 1 && brace_depth == 0 && expect_default {
                    expect_default = false;
                }
                *pos += 1;
            }
        }
    }
    Err(GraphQlGuardError::Malformed)
}

/// يستخرج معامل مضاعفة القوائم/الترقيم (`first` / `last` / `limit`) من وسائط حقل GraphQL
/// بصيغة وسيطة مضغوطة (`FieldMultiplier`) داخل [`DocumentArena`] دون تخصيص عند غياب المتغيّرات.
fn parse_field_args_multiplier<'a>(
    tokens: &CopyHybridVec<GqlToken<'a>, INLINE_TOKEN_CAP>,
    pos: &mut usize,
    arena: &mut DocumentArena<'a>,
) -> Result<FieldMultiplier, GraphQlGuardError> {
    if !matches!(tokens.get(*pos), Some(GqlToken::LParen)) {
        return Ok(FieldMultiplier::one());
    }
    let mut pdepth = 0usize;
    let mut brace_depth = 0usize;
    let mut static_min = 1usize;
    let vars_start = arena.var_names.len();

    while let Some(tok) = tokens.get(*pos) {
        match tok {
            GqlToken::LParen => {
                pdepth += 1;
                *pos += 1;
            }
            GqlToken::RParen => {
                pdepth -= 1;
                *pos += 1;
                if pdepth == 0 {
                    let vars_len = arena.var_names.len() - vars_start;
                    if vars_len == 0 {
                        return Ok(FieldMultiplier::Static(static_min));
                    }
                    let id = arena.push_multiplier(static_min, vars_start, vars_len)?;
                    return Ok(FieldMultiplier::Dynamic(id));
                }
            }
            GqlToken::LBrace => {
                brace_depth += 1;
                *pos += 1;
            }
            GqlToken::RBrace => {
                brace_depth = brace_depth.saturating_sub(1);
                *pos += 1;
            }
            GqlToken::Ident(arg_name)
                if pdepth == 1
                    && brace_depth == 0
                    && matches!(arg_name, "first" | "last" | "limit") =>
            {
                if matches!(tokens.get(*pos + 1), Some(GqlToken::Colon)) {
                    match tokens.get(*pos + 2) {
                        Some(GqlToken::Int(n)) => {
                            static_min = static_min.max(n.max(1));
                            *pos += 3;
                            continue;
                        }
                        Some(GqlToken::Dollar) => {
                            if let Some(GqlToken::Ident(var_name)) = tokens.get(*pos + 3) {
                                arena.var_names.push(var_name);
                                *pos += 4;
                                continue;
                            }
                            return Err(GraphQlGuardError::Malformed);
                        }
                        _ => {}
                    }
                }
                *pos += 1;
            }
            _ => {
                *pos += 1;
            }
        }
    }
    Err(GraphQlGuardError::Malformed)
}

fn skip_directives(
    tokens: &CopyHybridVec<GqlToken<'_>, INLINE_TOKEN_CAP>,
    pos: &mut usize,
) -> Result<(), GraphQlGuardError> {
    while matches!(tokens.get(*pos), Some(GqlToken::At)) {
        *pos += 1;
        if !matches!(tokens.get(*pos), Some(GqlToken::Ident(_))) {
            return Err(GraphQlGuardError::Malformed);
        }
        *pos += 1;
        if matches!(tokens.get(*pos), Some(GqlToken::LParen)) {
            skip_paren_group(tokens, pos)?;
        }
    }
    Ok(())
}

struct SelectionFrame {
    base_depth: usize,
    current_depth: usize,
    has_selection: bool,
    parent_field_multiplier: Option<FieldMultiplier>,
    summary: SelectionSummary,
}

#[inline]
fn charge_running_cost(
    running_cost: &mut Option<&mut usize>,
    delta: usize,
    max_cost: usize,
) -> Result<(), GraphQlGuardError> {
    if let Some(total) = running_cost.as_deref_mut() {
        *total = total.saturating_add(delta);
        if *total > max_cost {
            return Err(GraphQlGuardError::CostExceeded {
                cost: *total,
                max: max_cost,
            });
        }
    }
    Ok(())
}

/// محلّل تكراري صريح لمجموعات الاختيار (`Selection Sets`) على [`HybridStack`] بصفر استدعاءات عودية،
/// ويُنهي التحليل مبكّرًا عند تجاوز التكلفة الجارية للعمليات (`running_op_cost > max_cost`).
fn parse_selection_set<'a>(
    tokens: &CopyHybridVec<GqlToken<'a>, INLINE_TOKEN_CAP>,
    pos: &mut usize,
    base_depth: usize,
    arena: &mut DocumentArena<'a>,
    mut running_op_cost: Option<&mut usize>,
    max_cost: usize,
) -> Result<SelectionSummary, GraphQlGuardError> {
    if !matches!(tokens.get(*pos), Some(GqlToken::LBrace)) {
        return Err(GraphQlGuardError::Malformed);
    }
    *pos += 1;

    let mut stack: HybridStack<SelectionFrame, 16> = HybridStack::new();
    let initial_depth = base_depth.saturating_add(1);
    stack.push(SelectionFrame {
        base_depth,
        current_depth: initial_depth,
        has_selection: false,
        parent_field_multiplier: None,
        summary: SelectionSummary::with_depth(initial_depth, arena)?,
    });

    while let Some(tok) = tokens.get(*pos) {
        match tok {
            GqlToken::RBrace => {
                let frame = stack.pop().ok_or(GraphQlGuardError::Malformed)?;
                if !frame.has_selection {
                    return Err(GraphQlGuardError::Malformed);
                }
                *pos += 1;
                if let Some(parent) = stack.last_mut() {
                    if let Some(FieldMultiplier::Static(static_min)) = frame.parent_field_multiplier
                    {
                        let extra_factor = static_min.max(1).saturating_sub(1);
                        if extra_factor > 0 {
                            let extra_cost = frame.summary.field_cost.saturating_mul(extra_factor);
                            charge_running_cost(&mut running_op_cost, extra_cost, max_cost)?;
                        }
                    }
                    parent.summary.merge_child(
                        frame.summary,
                        frame.parent_field_multiplier,
                        arena,
                    )?;
                } else {
                    return Ok(frame.summary);
                }
            }
            GqlToken::Spread => {
                let frame = stack.last_mut().ok_or(GraphQlGuardError::Malformed)?;
                frame.has_selection = true;
                let frame_base_depth = frame.base_depth;
                *pos += 1;
                match tokens.get(*pos) {
                    Some(GqlToken::Ident("on")) => {
                        *pos += 1;
                        if !matches!(tokens.get(*pos), Some(GqlToken::Ident(_))) {
                            return Err(GraphQlGuardError::Malformed);
                        }
                        *pos += 1;
                        skip_directives(tokens, pos)?;
                        if !matches!(tokens.get(*pos), Some(GqlToken::LBrace)) {
                            return Err(GraphQlGuardError::Malformed);
                        }
                        *pos += 1;
                        let next_depth = frame_base_depth.saturating_add(1);
                        stack.push(SelectionFrame {
                            base_depth: frame_base_depth,
                            current_depth: next_depth,
                            has_selection: false,
                            parent_field_multiplier: None,
                            summary: SelectionSummary::with_depth(next_depth, arena)?,
                        });
                    }
                    Some(GqlToken::At) | Some(GqlToken::LBrace) => {
                        skip_directives(tokens, pos)?;
                        if !matches!(tokens.get(*pos), Some(GqlToken::LBrace)) {
                            return Err(GraphQlGuardError::Malformed);
                        }
                        *pos += 1;
                        let next_depth = frame_base_depth.saturating_add(1);
                        stack.push(SelectionFrame {
                            base_depth: frame_base_depth,
                            current_depth: next_depth,
                            has_selection: false,
                            parent_field_multiplier: None,
                            summary: SelectionSummary::with_depth(next_depth, arena)?,
                        });
                    }
                    Some(GqlToken::Ident(frag_name)) => {
                        arena.push_spread(
                            &mut frame.summary.spreads,
                            FragmentSpread {
                                name: frag_name,
                                depth_offset: frame_base_depth,
                                static_mult: 1,
                                var_mults: None,
                            },
                        )?;
                        *pos += 1;
                        skip_directives(tokens, pos)?;
                    }
                    _ => return Err(GraphQlGuardError::Malformed),
                }
            }
            GqlToken::Ident(_) => {
                let frame = stack.last_mut().ok_or(GraphQlGuardError::Malformed)?;
                frame.has_selection = true;
                let frame_current_depth = frame.current_depth;
                *pos += 1;
                if matches!(tokens.get(*pos), Some(GqlToken::Colon)) {
                    frame.summary.aliases = frame.summary.aliases.saturating_add(1);
                    *pos += 1;
                    if !matches!(tokens.get(*pos), Some(GqlToken::Ident(_))) {
                        return Err(GraphQlGuardError::Malformed);
                    }
                    *pos += 1;
                }

                let field_multiplier = if matches!(tokens.get(*pos), Some(GqlToken::LParen)) {
                    parse_field_args_multiplier(tokens, pos, arena)?
                } else {
                    FieldMultiplier::one()
                };
                skip_directives(tokens, pos)?;

                if matches!(tokens.get(*pos), Some(GqlToken::LBrace)) {
                    frame.summary.field_cost = frame.summary.field_cost.saturating_add(1);
                    charge_running_cost(&mut running_op_cost, 1, max_cost)?;
                    *pos += 1;
                    let next_depth = frame_current_depth.saturating_add(1);
                    stack.push(SelectionFrame {
                        base_depth: frame_current_depth,
                        current_depth: next_depth,
                        has_selection: false,
                        parent_field_multiplier: Some(field_multiplier),
                        summary: SelectionSummary::with_depth(next_depth, arena)?,
                    });
                } else {
                    match field_multiplier {
                        FieldMultiplier::Static(static_min) => {
                            frame.summary.field_cost =
                                frame.summary.field_cost.saturating_add(static_min);
                            charge_running_cost(&mut running_op_cost, static_min, max_cost)?;
                        }
                        FieldMultiplier::Dynamic(mult_id) => {
                            charge_running_cost(&mut running_op_cost, 1, max_cost)?;
                            let factors = arena.push_factor(mult_id, None)?;
                            arena.push_var_cost_term(
                                &mut frame.summary.var_cost_terms,
                                VarCostTerm {
                                    static_cost: 1,
                                    factors: Some(factors),
                                },
                            )?;
                        }
                    }
                }
            }
            _ => return Err(GraphQlGuardError::Malformed),
        }
    }

    Err(GraphQlGuardError::Malformed)
}

/// يحلّل رموز الوثيقة إلى عمليات ومقاطع داخل [`DocumentArena`] المسطّح، مع إنهاء مبكّر
/// عند تجاوز `max_operations` أو `max_fragments` أو التكلفة الجارية `max_cost`.
pub(super) fn parse_document<'a>(
    tokens: &CopyHybridVec<GqlToken<'a>, INLINE_TOKEN_CAP>,
    policy: &GraphQlGuardPolicy,
) -> Result<ParsedDocument<'a>, GraphQlGuardError> {
    let mut arena = DocumentArena::default();
    let mut fragments = FragmentRegistry::new();
    let mut operations: HybridVec<ParsedOperation<'a>, 4> = HybridVec::new();
    let mut running_op_cost: usize = 0;
    let mut pos = 0usize;

    while let Some(tok) = tokens.get(pos) {
        match tok {
            GqlToken::Ident("fragment") => {
                let next_frags = fragments.len().saturating_add(1);
                if next_frags > policy.max_fragments {
                    return Err(GraphQlGuardError::FragmentLimitExceeded {
                        fragments: next_frags,
                        max: policy.max_fragments,
                    });
                }
                pos += 1;
                let Some(GqlToken::Ident(frag_name)) = tokens.get(pos) else {
                    return Err(GraphQlGuardError::Malformed);
                };
                if frag_name == "on" {
                    return Err(GraphQlGuardError::Malformed);
                }
                pos += 1;
                match tokens.get(pos) {
                    Some(GqlToken::Ident("on")) => pos += 1,
                    _ => return Err(GraphQlGuardError::Malformed),
                }
                if !matches!(tokens.get(pos), Some(GqlToken::Ident(_))) {
                    return Err(GraphQlGuardError::Malformed);
                }
                pos += 1;
                skip_directives(tokens, &mut pos)?;
                let summary =
                    parse_selection_set(tokens, &mut pos, 0, &mut arena, None, policy.max_cost)?;
                fragments.insert(frag_name, summary)?;
            }
            GqlToken::Ident("query" | "mutation" | "subscription") => {
                let next_ops = operations.len().saturating_add(1);
                if next_ops > policy.max_operations {
                    return Err(GraphQlGuardError::OperationLimitExceeded {
                        operations: next_ops,
                        max: policy.max_operations,
                    });
                }
                pos += 1;
                if matches!(tokens.get(pos), Some(GqlToken::Ident(_))) {
                    pos += 1;
                }
                let var_defaults = if matches!(tokens.get(pos), Some(GqlToken::LParen)) {
                    parse_operation_variable_defaults(tokens, &mut pos)?
                } else {
                    None
                };
                skip_directives(tokens, &mut pos)?;
                let summary = parse_selection_set(
                    tokens,
                    &mut pos,
                    0,
                    &mut arena,
                    Some(&mut running_op_cost),
                    policy.max_cost,
                )?;
                operations.push(ParsedOperation {
                    summary,
                    var_defaults,
                });
            }
            GqlToken::LBrace => {
                let next_ops = operations.len().saturating_add(1);
                if next_ops > policy.max_operations {
                    return Err(GraphQlGuardError::OperationLimitExceeded {
                        operations: next_ops,
                        max: policy.max_operations,
                    });
                }
                let summary = parse_selection_set(
                    tokens,
                    &mut pos,
                    0,
                    &mut arena,
                    Some(&mut running_op_cost),
                    policy.max_cost,
                )?;
                operations.push(ParsedOperation {
                    summary,
                    var_defaults: None,
                });
            }
            _ => return Err(GraphQlGuardError::Malformed),
        }
    }

    if operations.is_empty() {
        return Err(GraphQlGuardError::Malformed);
    }

    Ok(ParsedDocument {
        arena,
        fragments,
        operations,
    })
}
