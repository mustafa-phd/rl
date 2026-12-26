//! المحلّل التكراري لوثيقة `GraphQL` على [`HybridStack`] بصفر استدعاءات عودية مع فرض
//! مبكّر لحدود عدد العمليات (`max_operations`) والمقاطع (`max_fragments`) والتكلفة الجارية
//! (`max_cost`) أثناء التحليل.

use crate::policy::{GraphQlGuardError, GraphQlGuardPolicy};
use crate::stack::{CopyHybridVec, HybridStack, HybridVec};

use super::INLINE_TOKEN_CAP;
use super::arena::{DocumentArena, FieldMultiplier, FragmentSpread, SelectionSummary, VarCostTerm};
use super::lexer::GqlToken;
pub(super) use super::parser_args::{FragmentRegistry, ParsedDocument, ParsedOperation};
use super::parser_args::{
    parse_field_args_multiplier, parse_operation_variable_defaults, skip_directives,
};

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

fn close_selection_frame<'a>(
    stack: &mut HybridStack<SelectionFrame, 16>,
    pos: &mut usize,
    arena: &mut DocumentArena<'a>,
    running_op_cost: &mut Option<&mut usize>,
    max_cost: usize,
) -> Result<Option<SelectionSummary>, GraphQlGuardError> {
    let frame = stack.pop().ok_or(GraphQlGuardError::Malformed)?;
    if !frame.has_selection {
        return Err(GraphQlGuardError::Malformed);
    }
    *pos += 1;
    if let Some(parent) = stack.last_mut() {
        if let Some(FieldMultiplier::Static(static_min)) = frame.parent_field_multiplier {
            let extra_factor = static_min.max(1).saturating_sub(1);
            if extra_factor > 0 {
                let extra_cost = frame.summary.field_cost.saturating_mul(extra_factor);
                charge_running_cost(running_op_cost, extra_cost, max_cost)?;
            }
        }
        parent
            .summary
            .merge_child(frame.summary, frame.parent_field_multiplier, arena)?;
        Ok(None)
    } else {
        Ok(Some(frame.summary))
    }
}

fn parse_selection_spread<'a>(
    tokens: &CopyHybridVec<GqlToken<'a>, INLINE_TOKEN_CAP>,
    pos: &mut usize,
    stack: &mut HybridStack<SelectionFrame, 16>,
    arena: &mut DocumentArena<'a>,
) -> Result<(), GraphQlGuardError> {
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
    Ok(())
}

fn parse_selection_field<'a>(
    tokens: &CopyHybridVec<GqlToken<'a>, INLINE_TOKEN_CAP>,
    pos: &mut usize,
    stack: &mut HybridStack<SelectionFrame, 16>,
    arena: &mut DocumentArena<'a>,
    running_op_cost: &mut Option<&mut usize>,
    max_cost: usize,
) -> Result<(), GraphQlGuardError> {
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
        charge_running_cost(running_op_cost, 1, max_cost)?;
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
                frame.summary.field_cost = frame.summary.field_cost.saturating_add(static_min);
                charge_running_cost(running_op_cost, static_min, max_cost)?;
            }
            FieldMultiplier::Dynamic(mult_id) => {
                charge_running_cost(running_op_cost, 1, max_cost)?;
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
                if let Some(root_summary) =
                    close_selection_frame(&mut stack, pos, arena, &mut running_op_cost, max_cost)?
                {
                    return Ok(root_summary);
                }
            }
            GqlToken::Spread => parse_selection_spread(tokens, pos, &mut stack, arena)?,
            GqlToken::Ident(_) => parse_selection_field(
                tokens,
                pos,
                &mut stack,
                arena,
                &mut running_op_cost,
                max_cost,
            )?,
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
                if next_frags > policy.max_fragments() {
                    return Err(GraphQlGuardError::FragmentLimitExceeded {
                        fragments: next_frags,
                        max: policy.max_fragments(),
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
                    parse_selection_set(tokens, &mut pos, 0, &mut arena, None, policy.max_cost())?;
                fragments.insert(frag_name, summary)?;
            }
            GqlToken::Ident("query" | "mutation" | "subscription") => {
                let next_ops = operations.len().saturating_add(1);
                if next_ops > policy.max_operations() {
                    return Err(GraphQlGuardError::OperationLimitExceeded {
                        operations: next_ops,
                        max: policy.max_operations(),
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
                    policy.max_cost(),
                )?;
                operations.push(ParsedOperation {
                    summary,
                    var_defaults,
                });
            }
            GqlToken::LBrace => {
                let next_ops = operations.len().saturating_add(1);
                if next_ops > policy.max_operations() {
                    return Err(GraphQlGuardError::OperationLimitExceeded {
                        operations: next_ops,
                        max: policy.max_operations(),
                    });
                }
                let summary = parse_selection_set(
                    tokens,
                    &mut pos,
                    0,
                    &mut arena,
                    Some(&mut running_op_cost),
                    policy.max_cost(),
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
