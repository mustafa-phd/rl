//! محلّل وميزانية وسياسة أمان وثيقة `GraphQL` النصية وتفويض الحقول لكل محلّل.

use std::collections::{HashMap, HashSet};

use thiserror::Error;

use crate::is_blocked_introspection_field;

const MAX_FRAGMENT_CHAIN_DEPTH: usize = 64;
const MAX_FRAGMENT_EXPANSION_STEPS: usize = 4_096;

/// أخطاء التحقق من استعلامات وسياسات وتفويض `GraphQL`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GraphQlError {
    #[error("GraphQL query exceeds maximum nesting depth ({max_depth})")]
    DepthExceeded { max_depth: usize },
    #[error("GraphQL query exceeds maximum alias count ({max_aliases})")]
    AliasLimitExceeded { max_aliases: usize },
    #[error("GraphQL query exceeds maximum cost budget ({max_cost})")]
    CostExceeded { max_cost: usize },
    #[error("GraphQL batch exceeds maximum operations ({max_batch_size})")]
    BatchLimitExceeded { max_batch_size: usize },
    #[error("GraphQL introspection is disabled in production")]
    IntrospectionDisabled,
    #[error("GraphQL cyclic fragment spread detected")]
    CyclicFragment,
    #[error("GraphQL resolver field authorization denied")]
    FieldUnauthorized,
    #[error("GraphQL query has unbalanced braces")]
    Malformed,
}

/// حدود ميزانية استعلامات GraphQL ضد هجمات التداخل العميق و Alias Batching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlLimits {
    pub max_depth: usize,
    pub max_aliases: usize,
}

/// ملخص قياسات استعلام GraphQL بعد الفحص.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlStats {
    pub max_depth_seen: usize,
    pub aliases_seen: usize,
}

/// يفحص استعلام GraphQL للتحقق من عدم تجاوز عمق التداخل أو عدد الأسماء المستعارة (`alias: field`).
///
/// ملاحظة معمارية: يعمل هذا الحارس كمرشّح معجمي قبل المحلّل (pre-parser lexical guard) ويفرض
/// سقف `limits.max_depth` على كلٍّ من عمق التحديدات (`selection sets`) وعمق كائنات الإدخال
/// (`input objects`) داخل الوسائط؛ وفي الإنتاج يجب إقرانه بالتحقق على مستوى شجرة AST بعد توسعة
/// المقاطع (`fragment expansion`) لمنع التفافات التداخل عبر المقاطع الدائرية أو المتداخلة.
pub fn check_graphql_budget(
    query: &str,
    limits: GraphQlLimits,
) -> Result<GraphQlStats, GraphQlError> {
    let mut depth: usize = 0;
    let mut max_depth_seen: usize = 0;
    let mut aliases_seen: usize = 0;
    let mut paren_depth: usize = 0;
    let mut input_obj_depth: usize = 0;
    let mut in_string = false;
    let mut in_block_string = false;
    let mut escaped = false;
    let mut in_comment = false;

    let bytes = query.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];

        if in_comment {
            if b == b'\n' || b == b'\r' {
                in_comment = false;
            }
            i += 1;
            continue;
        }

        if in_block_string {
            if bytes[i..].starts_with(b"\\\"\"\"") {
                i += 4;
                continue;
            }
            if bytes[i..].starts_with(b"\"\"\"") {
                in_block_string = false;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }

        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if bytes[i..].starts_with(b"\"\"\"") {
            in_block_string = true;
            i += 3;
            continue;
        }

        match b {
            b'#' => in_comment = true,
            b'"' => in_string = true,
            b'(' => paren_depth = paren_depth.saturating_add(1),
            b')' => {
                if paren_depth == 0 || input_obj_depth != 0 {
                    return Err(GraphQlError::Malformed);
                }
                paren_depth -= 1;
            }
            b'{' => {
                if paren_depth > 0 {
                    input_obj_depth = input_obj_depth.saturating_add(1);
                    if input_obj_depth > limits.max_depth {
                        return Err(GraphQlError::DepthExceeded {
                            max_depth: limits.max_depth,
                        });
                    }
                } else {
                    depth = depth.saturating_add(1);
                    if depth > max_depth_seen {
                        max_depth_seen = depth;
                    }
                    if depth > limits.max_depth {
                        return Err(GraphQlError::DepthExceeded {
                            max_depth: limits.max_depth,
                        });
                    }
                }
            }
            b'}' => {
                if paren_depth > 0 {
                    if input_obj_depth == 0 {
                        return Err(GraphQlError::Malformed);
                    }
                    input_obj_depth -= 1;
                } else {
                    if depth == 0 {
                        return Err(GraphQlError::Malformed);
                    }
                    depth -= 1;
                }
            }
            b':' if depth > 0 && paren_depth == 0 => {
                aliases_seen = aliases_seen.saturating_add(1);
                if aliases_seen > limits.max_aliases {
                    return Err(GraphQlError::AliasLimitExceeded {
                        max_aliases: limits.max_aliases,
                    });
                }
            }
            _ => {}
        }

        i += 1;
    }

    if depth != 0 || paren_depth != 0 || input_obj_depth != 0 || in_string || in_block_string {
        return Err(GraphQlError::Malformed);
    }

    Ok(GraphQlStats {
        max_depth_seen,
        aliases_seen,
    })
}

/// سياسة أمنية شاملة لاستعلامات `GraphQL` في الإنتاج.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlPolicy {
    pub max_depth: usize,
    pub max_aliases: usize,
    pub max_cost: usize,
    pub max_batch_size: usize,
    pub allow_introspection: bool,
    pub allow_field_suggestions: bool,
}

/// تقرير التحقق الشامل من وثيقة `GraphQL` بعد توسعة المقاطع (`Fragments`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlDocReport {
    pub max_depth_seen: usize,
    pub aliases_seen: usize,
    pub estimated_cost: usize,
}

/// يفحص حجم مصفوفة التجميع (`GraphQL Batching`) لمنع تضخيم الطلبات في طلب HTTP واحد.
pub fn validate_graphql_batch(
    batch_len: usize,
    policy: &GraphQlPolicy,
) -> Result<(), GraphQlError> {
    if batch_len == 0 || batch_len > policy.max_batch_size {
        return Err(GraphQlError::BatchLimitExceeded {
            max_batch_size: policy.max_batch_size,
        });
    }
    Ok(())
}

/// يحذف تلميحات أسماء الحقول (`Did you mean ...`) من رسائل خطأ GraphQL في الإنتاج
/// لمنع تعداد المخطط (Schema Enumeration) حتى بعد تعطيل Introspection.
///
/// تعيد شريحة مستعارة `&'a str` بصفر تخصيصات كومة عبر جميع المسارات الثلاثة.
pub fn sanitize_graphql_error(message: &str, allow_field_suggestions: bool) -> &str {
    if allow_field_suggestions {
        return message;
    }
    if let Some(idx) = message.find("Did you mean") {
        message[..idx].trim_end()
    } else {
        message
    }
}

#[derive(Debug, Clone, Copy)]
enum GqlToken<'a> {
    Ident(&'a str),
    Int(usize),
    LBrace,
    RBrace,
    LParen,
    RParen,
    Colon,
    Equals,
    Spread,
    At,
    Dollar,
}

fn tokenize_graphql<'a>(query: &'a str) -> Result<Vec<GqlToken<'a>>, GraphQlError> {
    let bytes = query.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => i += 1,
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                    i += 1;
                }
            }
            b'"' if bytes[i..].starts_with(b"\"\"\"") => {
                i += 3;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i..].starts_with(b"\\\"\"\"") {
                        i += 4;
                    } else if bytes[i..].starts_with(b"\"\"\"") {
                        i += 3;
                        closed = true;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if !closed {
                    return Err(GraphQlError::Malformed);
                }
            }
            b'"' => {
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if !closed {
                    return Err(GraphQlError::Malformed);
                }
            }
            b'{' => {
                tokens.push(GqlToken::LBrace);
                i += 1;
            }
            b'}' => {
                tokens.push(GqlToken::RBrace);
                i += 1;
            }
            b'(' => {
                tokens.push(GqlToken::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(GqlToken::RParen);
                i += 1;
            }
            b':' => {
                tokens.push(GqlToken::Colon);
                i += 1;
            }
            b'=' => {
                tokens.push(GqlToken::Equals);
                i += 1;
            }
            b'@' => {
                tokens.push(GqlToken::At);
                i += 1;
            }
            b'$' => {
                tokens.push(GqlToken::Dollar);
                i += 1;
            }
            b'.' if bytes[i..].starts_with(b"...") => {
                tokens.push(GqlToken::Spread);
                i += 3;
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident =
                    std::str::from_utf8(&bytes[start..i]).map_err(|_| GraphQlError::Malformed)?;
                tokens.push(GqlToken::Ident(ident));
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let num_str =
                    std::str::from_utf8(&bytes[start..i]).map_err(|_| GraphQlError::Malformed)?;
                let val = num_str.parse::<usize>().unwrap_or(usize::MAX);
                tokens.push(GqlToken::Int(val));
            }
            _ => i += 1,
        }
    }
    Ok(tokens)
}

#[derive(Debug, Default)]
struct SelectionSummary<'a> {
    local_depth: usize,
    field_cost: usize,
    aliases: usize,
    /// `(fragment_name, depth_offset, pagination_multiplier)`
    spreads: Vec<(&'a str, usize, usize)>,
}

fn skip_paren_group(tokens: &[GqlToken<'_>], pos: &mut usize) -> Result<(), GraphQlError> {
    if !matches!(tokens.get(*pos), Some(GqlToken::LParen)) {
        return Ok(());
    }
    let mut pdepth = 0usize;
    while *pos < tokens.len() {
        match tokens[*pos] {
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
    Err(GraphQlError::Malformed)
}

/// يستخرج القيم الافتراضية الصحيحة لتعريفات متغيرات عملية GraphQL مثل `($n: Int = 10000)`.
fn parse_operation_variable_defaults<'a>(
    tokens: &[GqlToken<'a>],
    pos: &mut usize,
) -> Result<HashMap<&'a str, usize>, GraphQlError> {
    let mut defaults = HashMap::new();
    if !matches!(tokens.get(*pos), Some(GqlToken::LParen)) {
        return Ok(defaults);
    }

    let mut pdepth = 0usize;
    let mut brace_depth = 0usize;
    let mut current_var: Option<&'a str> = None;
    let mut expect_default = false;

    while *pos < tokens.len() {
        match tokens[*pos] {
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
                    current_var = Some(*name);
                    *pos += 2;
                    continue;
                }
                return Err(GraphQlError::Malformed);
            }
            GqlToken::Equals if pdepth == 1 && brace_depth == 0 => {
                expect_default = current_var.is_some();
                *pos += 1;
            }
            GqlToken::Int(n) if pdepth == 1 && brace_depth == 0 && expect_default => {
                if let Some(var_name) = current_var.take() {
                    defaults.insert(var_name, n);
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
    Err(GraphQlError::Malformed)
}

/// يستخرج معامل مضاعفة القوائم/الترقيم (`first` / `last` / `limit`) من وسائط حقل GraphQL.
fn parse_field_args_multiplier<'a>(
    tokens: &[GqlToken<'a>],
    pos: &mut usize,
    var_defaults: &HashMap<&'a str, usize>,
    runtime_vars: Option<&HashMap<String, usize>>,
    unbounded_var_multiplier: usize,
) -> Result<usize, GraphQlError> {
    if !matches!(tokens.get(*pos), Some(GqlToken::LParen)) {
        return Ok(1);
    }
    let mut pdepth = 0usize;
    let mut brace_depth = 0usize;
    let mut multiplier = 1usize;

    while *pos < tokens.len() {
        match tokens[*pos] {
            GqlToken::LParen => {
                pdepth += 1;
                *pos += 1;
            }
            GqlToken::RParen => {
                pdepth -= 1;
                *pos += 1;
                if pdepth == 0 {
                    return Ok(multiplier);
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
                            multiplier = multiplier.max((*n).max(1));
                            *pos += 3;
                            continue;
                        }
                        Some(GqlToken::Dollar) => {
                            if let Some(GqlToken::Ident(var_name)) = tokens.get(*pos + 3) {
                                let resolved = match runtime_vars {
                                    Some(vars) => vars
                                        .get(*var_name)
                                        .or_else(|| var_defaults.get(*var_name))
                                        .copied()
                                        .unwrap_or(unbounded_var_multiplier),
                                    None => unbounded_var_multiplier,
                                };
                                multiplier = multiplier.max(resolved.max(1));
                                *pos += 4;
                                continue;
                            }
                            return Err(GraphQlError::Malformed);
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
    Err(GraphQlError::Malformed)
}

fn skip_directives(tokens: &[GqlToken<'_>], pos: &mut usize) -> Result<(), GraphQlError> {
    while matches!(tokens.get(*pos), Some(GqlToken::At)) {
        *pos += 1;
        if !matches!(tokens.get(*pos), Some(GqlToken::Ident(_))) {
            return Err(GraphQlError::Malformed);
        }
        *pos += 1;
        if matches!(tokens.get(*pos), Some(GqlToken::LParen)) {
            skip_paren_group(tokens, pos)?;
        }
    }
    Ok(())
}

fn parse_selection_set<'a>(
    tokens: &[GqlToken<'a>],
    pos: &mut usize,
    base_depth: usize,
    var_defaults: &HashMap<&'a str, usize>,
    runtime_vars: Option<&HashMap<String, usize>>,
    unbounded_var_multiplier: usize,
) -> Result<SelectionSummary<'a>, GraphQlError> {
    if !matches!(tokens.get(*pos), Some(GqlToken::LBrace)) {
        return Err(GraphQlError::Malformed);
    }
    *pos += 1;
    let current_depth = base_depth + 1;
    let mut has_selection = false;
    let mut summary = SelectionSummary {
        local_depth: current_depth,
        field_cost: 0,
        aliases: 0,
        spreads: Vec::new(),
    };

    while *pos < tokens.len() {
        match tokens[*pos] {
            GqlToken::RBrace => {
                if !has_selection {
                    return Err(GraphQlError::Malformed);
                }
                *pos += 1;
                return Ok(summary);
            }
            GqlToken::Spread => {
                has_selection = true;
                *pos += 1;
                match tokens.get(*pos) {
                    Some(GqlToken::Ident("on")) => {
                        // Typed inline fragment: `... on Type @dir { ... }`
                        *pos += 1;
                        if !matches!(tokens.get(*pos), Some(GqlToken::Ident(_))) {
                            return Err(GraphQlError::Malformed);
                        }
                        *pos += 1;
                        skip_directives(tokens, pos)?;
                        let sub = parse_selection_set(
                            tokens,
                            pos,
                            base_depth,
                            var_defaults,
                            runtime_vars,
                            unbounded_var_multiplier,
                        )?;
                        summary.local_depth = summary.local_depth.max(sub.local_depth);
                        summary.field_cost = summary.field_cost.saturating_add(sub.field_cost);
                        summary.aliases = summary.aliases.saturating_add(sub.aliases);
                        summary.spreads.extend(sub.spreads);
                    }
                    Some(GqlToken::At) | Some(GqlToken::LBrace) => {
                        // Untyped inline fragment: `... @include(if: $v) { ... }` or `... { ... }`
                        skip_directives(tokens, pos)?;
                        let sub = parse_selection_set(
                            tokens,
                            pos,
                            base_depth,
                            var_defaults,
                            runtime_vars,
                            unbounded_var_multiplier,
                        )?;
                        summary.local_depth = summary.local_depth.max(sub.local_depth);
                        summary.field_cost = summary.field_cost.saturating_add(sub.field_cost);
                        summary.aliases = summary.aliases.saturating_add(sub.aliases);
                        summary.spreads.extend(sub.spreads);
                    }
                    Some(GqlToken::Ident(frag_name)) => {
                        summary.spreads.push((*frag_name, base_depth, 1));
                        *pos += 1;
                        skip_directives(tokens, pos)?;
                    }
                    _ => return Err(GraphQlError::Malformed),
                }
            }
            GqlToken::Ident(_) => {
                has_selection = true;
                *pos += 1;
                if matches!(tokens.get(*pos), Some(GqlToken::Colon)) {
                    // alias: field
                    summary.aliases = summary.aliases.saturating_add(1);
                    *pos += 1;
                    if !matches!(tokens.get(*pos), Some(GqlToken::Ident(_))) {
                        return Err(GraphQlError::Malformed);
                    }
                    *pos += 1;
                }

                // قراءة معامل مضاعفة القوائم (first/last/limit) من وسائط الحقل
                let field_multiplier = if matches!(tokens.get(*pos), Some(GqlToken::LParen)) {
                    parse_field_args_multiplier(
                        tokens,
                        pos,
                        var_defaults,
                        runtime_vars,
                        unbounded_var_multiplier,
                    )?
                } else {
                    1
                };
                skip_directives(tokens, pos)?;

                if matches!(tokens.get(*pos), Some(GqlToken::LBrace)) {
                    summary.field_cost = summary.field_cost.saturating_add(1);
                    let sub = parse_selection_set(
                        tokens,
                        pos,
                        current_depth,
                        var_defaults,
                        runtime_vars,
                        unbounded_var_multiplier,
                    )?;
                    summary.local_depth = summary.local_depth.max(sub.local_depth);
                    let scaled_sub_cost = sub.field_cost.saturating_mul(field_multiplier);
                    summary.field_cost = summary.field_cost.saturating_add(scaled_sub_cost);
                    summary.aliases = summary.aliases.saturating_add(sub.aliases);
                    summary.spreads.extend(
                        sub.spreads
                            .into_iter()
                            .map(|(n, d, m)| (n, d, m.saturating_mul(field_multiplier))),
                    );
                } else {
                    summary.field_cost = summary.field_cost.saturating_add(field_multiplier);
                }
            }
            _ => return Err(GraphQlError::Malformed),
        }
    }

    Err(GraphQlError::Malformed)
}

struct FragmentEvalCtx<'a> {
    tokens: &'a [GqlToken<'a>],
    fragment_starts: &'a HashMap<&'a str, usize>,
    var_defaults: &'a HashMap<&'a str, usize>,
    runtime_vars: Option<&'a HashMap<String, usize>>,
    unbounded_var_multiplier: usize,
    policy: &'a GraphQlPolicy,
}

fn expand_fragment_metrics<'a>(
    name: &'a str,
    depth_offset: usize,
    ctx: &FragmentEvalCtx<'a>,
    visiting: &mut HashSet<&'a str>,
    memo: &mut HashMap<&'a str, (usize, usize, usize, usize)>,
    steps: &mut usize,
) -> Result<(usize, usize, usize, usize), GraphQlError> {
    *steps = steps.saturating_add(1);
    if *steps > MAX_FRAGMENT_EXPANSION_STEPS {
        return Err(GraphQlError::CostExceeded {
            max_cost: ctx.policy.max_cost,
        });
    }

    if let Some(&(rel_depth, cost, aliases, expanded_nodes)) = memo.get(name) {
        let total_depth = depth_offset.saturating_add(rel_depth);
        if total_depth > ctx.policy.max_depth {
            return Err(GraphQlError::DepthExceeded {
                max_depth: ctx.policy.max_depth,
            });
        }
        if cost > ctx.policy.max_cost || expanded_nodes > MAX_FRAGMENT_EXPANSION_STEPS {
            return Err(GraphQlError::CostExceeded {
                max_cost: ctx.policy.max_cost,
            });
        }
        if aliases > ctx.policy.max_aliases {
            return Err(GraphQlError::AliasLimitExceeded {
                max_aliases: ctx.policy.max_aliases,
            });
        }
        return Ok((total_depth, cost, aliases, expanded_nodes));
    }

    if visiting.len() >= MAX_FRAGMENT_CHAIN_DEPTH {
        return Err(GraphQlError::DepthExceeded {
            max_depth: ctx.policy.max_depth,
        });
    }
    if !visiting.insert(name) {
        return Err(GraphQlError::CyclicFragment);
    }
    let Some(&start_pos) = ctx.fragment_starts.get(name) else {
        visiting.remove(name);
        return Err(GraphQlError::Malformed);
    };
    let mut frag_pos = start_pos;
    let frag = match parse_selection_set(
        ctx.tokens,
        &mut frag_pos,
        0,
        ctx.var_defaults,
        ctx.runtime_vars,
        ctx.unbounded_var_multiplier,
    ) {
        Ok(summary) => summary,
        Err(err) => {
            visiting.remove(name);
            return Err(err);
        }
    };

    let mut rel_max_depth = frag.local_depth;
    let mut total_cost = frag.field_cost;
    let mut total_aliases = frag.aliases;
    let mut expanded_nodes = 1usize;

    if depth_offset.saturating_add(rel_max_depth) > ctx.policy.max_depth {
        visiting.remove(name);
        return Err(GraphQlError::DepthExceeded {
            max_depth: ctx.policy.max_depth,
        });
    }
    if total_cost > ctx.policy.max_cost {
        visiting.remove(name);
        return Err(GraphQlError::CostExceeded {
            max_cost: ctx.policy.max_cost,
        });
    }
    if total_aliases > ctx.policy.max_aliases {
        visiting.remove(name);
        return Err(GraphQlError::AliasLimitExceeded {
            max_aliases: ctx.policy.max_aliases,
        });
    }

    for &(child, child_offset, child_mult) in &frag.spreads {
        let (child_total_depth, c, a, child_expanded) = expand_fragment_metrics(
            child,
            depth_offset.saturating_add(child_offset),
            ctx,
            visiting,
            memo,
            steps,
        )?;
        let child_rel_depth = child_total_depth.saturating_sub(depth_offset);
        rel_max_depth = rel_max_depth.max(child_rel_depth);
        total_cost = total_cost.saturating_add(c.saturating_mul(child_mult));
        total_aliases = total_aliases.saturating_add(a);
        expanded_nodes = expanded_nodes.saturating_add(child_expanded);
        if depth_offset.saturating_add(rel_max_depth) > ctx.policy.max_depth {
            visiting.remove(name);
            return Err(GraphQlError::DepthExceeded {
                max_depth: ctx.policy.max_depth,
            });
        }
        if total_cost > ctx.policy.max_cost || expanded_nodes > MAX_FRAGMENT_EXPANSION_STEPS {
            visiting.remove(name);
            return Err(GraphQlError::CostExceeded {
                max_cost: ctx.policy.max_cost,
            });
        }
        if total_aliases > ctx.policy.max_aliases {
            visiting.remove(name);
            return Err(GraphQlError::AliasLimitExceeded {
                max_aliases: ctx.policy.max_aliases,
            });
        }
    }

    visiting.remove(name);
    memo.insert(
        name,
        (rel_max_depth, total_cost, total_aliases, expanded_nodes),
    );
    Ok((
        depth_offset.saturating_add(rel_max_depth),
        total_cost,
        total_aliases,
        expanded_nodes,
    ))
}

/// يفحص وثيقة `GraphQL` كاملة وفق سياسة الإنتاج (تحليل ثابت بلا متغيرات وقت تشغيل):
/// - يفرض حدود العمق والأسماء المستعارة وكائنات الإدخال (`check_graphql_budget`).
/// - يرفض حقول `Introspection` (أي حقل يبدأ بـ `"__"` عدا `"__typename"`) عند تعطيلها.
/// - يكتشف **المقاطع الدائرية (`Cyclic Fragments`)** ويحسب العمق والتكلفة بعد توسعة المقاطع.
/// - يفشل بشكل مغلق على كل متغير ترقيم (`first` / `last` / `limit: $var`).
pub fn validate_graphql_document(
    query: &str,
    policy: &GraphQlPolicy,
) -> Result<GraphQlDocReport, GraphQlError> {
    validate_graphql_document_inner(query, None, policy)
}

/// يفحص وثيقة `GraphQL` كاملة مع خريطة متغيرات وقت التشغيل (`variables`) وفق سياسة الإنتاج.
pub fn validate_graphql_document_with_variables(
    query: &str,
    variables: &HashMap<String, usize>,
    policy: &GraphQlPolicy,
) -> Result<GraphQlDocReport, GraphQlError> {
    validate_graphql_document_inner(query, Some(variables), policy)
}

fn validate_graphql_document_inner(
    query: &str,
    runtime_vars: Option<&HashMap<String, usize>>,
    policy: &GraphQlPolicy,
) -> Result<GraphQlDocReport, GraphQlError> {
    let base_stats = check_graphql_budget(
        query,
        GraphQlLimits {
            max_depth: policy.max_depth,
            max_aliases: policy.max_aliases,
        },
    )?;

    let tokens = tokenize_graphql(query)?;
    if !policy.allow_introspection {
        for &tok in &tokens {
            if let GqlToken::Ident(id) = tok
                && is_blocked_introspection_field(id)
            {
                return Err(GraphQlError::IntrospectionDisabled);
            }
        }
    }

    let mut fragment_starts: HashMap<&str, usize> = HashMap::new();
    let mut operations: Vec<(SelectionSummary<'_>, HashMap<&str, usize>)> = Vec::new();
    let empty_var_defaults: HashMap<&str, usize> = HashMap::new();
    let unbounded_var_multiplier = policy.max_cost.saturating_add(1);
    let mut pos = 0usize;

    while pos < tokens.len() {
        match tokens[pos] {
            GqlToken::Ident("fragment") => {
                pos += 1;
                let Some(GqlToken::Ident(frag_name)) = tokens.get(pos).copied() else {
                    return Err(GraphQlError::Malformed);
                };
                if frag_name == "on" {
                    return Err(GraphQlError::Malformed);
                }
                pos += 1;
                match tokens.get(pos) {
                    Some(GqlToken::Ident("on")) => pos += 1,
                    _ => return Err(GraphQlError::Malformed),
                }
                if !matches!(tokens.get(pos), Some(GqlToken::Ident(_))) {
                    return Err(GraphQlError::Malformed);
                }
                pos += 1;
                skip_directives(&tokens, &mut pos)?;
                let selection_start = pos;
                let _ = parse_selection_set(
                    &tokens,
                    &mut pos,
                    0,
                    &empty_var_defaults,
                    runtime_vars,
                    unbounded_var_multiplier,
                )?;
                if fragment_starts.insert(frag_name, selection_start).is_some() {
                    return Err(GraphQlError::Malformed);
                }
            }
            GqlToken::Ident("query" | "mutation" | "subscription") => {
                pos += 1;
                if matches!(tokens.get(pos), Some(GqlToken::Ident(_))) {
                    pos += 1;
                }
                let var_defaults = if matches!(tokens.get(pos), Some(GqlToken::LParen)) {
                    parse_operation_variable_defaults(&tokens, &mut pos)?
                } else {
                    HashMap::new()
                };
                skip_directives(&tokens, &mut pos)?;
                let summary = parse_selection_set(
                    &tokens,
                    &mut pos,
                    0,
                    &var_defaults,
                    runtime_vars,
                    unbounded_var_multiplier,
                )?;
                operations.push((summary, var_defaults));
            }
            GqlToken::LBrace => {
                let summary = parse_selection_set(
                    &tokens,
                    &mut pos,
                    0,
                    &empty_var_defaults,
                    runtime_vars,
                    unbounded_var_multiplier,
                )?;
                operations.push((summary, HashMap::new()));
            }
            _ => return Err(GraphQlError::Malformed),
        }
    }

    if operations.is_empty() {
        return Err(GraphQlError::Malformed);
    }

    let mut max_depth_seen = base_stats.max_depth_seen;
    let mut aliases_seen = 0usize;
    let mut estimated_cost = 0usize;
    let mut total_expanded_nodes = 0usize;
    let mut visited_in_ops: HashSet<&str> = HashSet::new();
    let mut steps: usize = 0;

    for (op, var_defaults) in &operations {
        max_depth_seen = max_depth_seen.max(op.local_depth);
        aliases_seen = aliases_seen.saturating_add(op.aliases);
        estimated_cost = estimated_cost.saturating_add(op.field_cost);

        let ctx = FragmentEvalCtx {
            tokens: &tokens,
            fragment_starts: &fragment_starts,
            var_defaults,
            runtime_vars,
            unbounded_var_multiplier,
            policy,
        };
        let mut op_memo: HashMap<&str, (usize, usize, usize, usize)> = HashMap::new();

        for &(frag_name, offset, mult) in &op.spreads {
            let mut visiting = HashSet::new();
            let (d, c, a, expanded) = expand_fragment_metrics(
                frag_name,
                offset,
                &ctx,
                &mut visiting,
                &mut op_memo,
                &mut steps,
            )?;
            max_depth_seen = max_depth_seen.max(d);
            estimated_cost = estimated_cost.saturating_add(c.saturating_mul(mult));
            aliases_seen = aliases_seen.saturating_add(a);
            total_expanded_nodes = total_expanded_nodes.saturating_add(expanded);
            if total_expanded_nodes > MAX_FRAGMENT_EXPANSION_STEPS {
                return Err(GraphQlError::CostExceeded {
                    max_cost: policy.max_cost,
                });
            }
        }
        visited_in_ops.extend(op_memo.into_keys());
    }

    // حتى لو لم تُستخدم المقاطع في عملية، نكشف الدورات داخل تعريفات المقاطع نفسها
    let unreferenced_ctx = FragmentEvalCtx {
        tokens: &tokens,
        fragment_starts: &fragment_starts,
        var_defaults: &empty_var_defaults,
        runtime_vars,
        unbounded_var_multiplier,
        policy,
    };
    let mut unreferenced_memo: HashMap<&str, (usize, usize, usize, usize)> = HashMap::new();
    for &frag_name in fragment_starts.keys() {
        if visited_in_ops.contains(frag_name) {
            continue;
        }
        let mut visiting = HashSet::new();
        let _ = expand_fragment_metrics(
            frag_name,
            0,
            &unreferenced_ctx,
            &mut visiting,
            &mut unreferenced_memo,
            &mut steps,
        )?;
    }

    if max_depth_seen > policy.max_depth {
        return Err(GraphQlError::DepthExceeded {
            max_depth: policy.max_depth,
        });
    }
    if aliases_seen > policy.max_aliases {
        return Err(GraphQlError::AliasLimitExceeded {
            max_aliases: policy.max_aliases,
        });
    }
    if estimated_cost > policy.max_cost {
        return Err(GraphQlError::CostExceeded {
            max_cost: policy.max_cost,
        });
    }

    Ok(GraphQlDocReport {
        max_depth_seen,
        aliases_seen,
        estimated_cost,
    })
}

/// دور الفاعل المُصادَق عليه داخل سياق تفويض حقول `GraphQL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorRole {
    /// زائر غير مصادَق عليه (مسموح له بالحقول المصنَّفة [`FieldAuthzRule::Public`] فقط).
    Anonymous,
    /// مستخدم مصادَق عليه بلا امتيازات إدارية.
    Member,
    /// مدير نظام مُصرَّح له بالوصول إلى الحقول الإدارية.
    Admin,
}

/// سياق فاعل مغلَّف وقت الترجمة لتفويض حقول `GraphQL` دون تخصيصات كومة.
///
/// الحقول خاصة (`actor_id` و`role`) لمنع أي حزمة خارجية من تزوير امتيازات المدير أو هوية المالك
/// عبر حرفيات الهياكل؛ كما يُحسَب تطابق الملكية داخل [`FieldAuthzPolicy::authorize_field`] بدل
/// قبول أعلام `bool` خام من المستدعي.
///
/// # مثال صحيح
///
/// ```
/// use graphql_guard_primitives::{ActorContext, FieldAuthzPolicy, FieldAuthzRule};
///
/// let mut policy = FieldAuthzPolicy::new();
/// policy.register("User", "salary", FieldAuthzRule::OwnerOrAdmin);
///
/// let alice = ActorContext::member("user-alice").unwrap();
/// assert!(policy.authorize_field("User", "salary", &alice, Some("user-alice")).is_ok());
/// assert!(policy.authorize_field("User", "salary", &alice, Some("user-bob")).is_err());
/// ```
///
/// # إثبات وقت الترجمة: استحالة تزوير سياق فاعل بصلاحية مدير عبر حرفية هيكل
///
/// ```compile_fail,E0451
/// use graphql_guard_primitives::{ActorContext, ActorRole};
///
/// let _forged = ActorContext {
///     actor_id: Some("attacker"),
///     role: ActorRole::Admin,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActorContext<'a> {
    actor_id: Option<&'a str>,
    role: ActorRole,
}

impl<'a> ActorContext<'a> {
    /// يبني سياق زائر غير مصادَق عليه بلا معرّف مالك.
    #[inline]
    pub const fn anonymous() -> Self {
        Self {
            actor_id: None,
            role: ActorRole::Anonymous,
        }
    }

    /// يبني سياق فاعل مصادَق عليه بعد التحقق من أن معرّف الفاعل غير فارغ وأن الدور ليس `Anonymous`.
    #[inline]
    pub fn try_new(actor_id: &'a str, role: ActorRole) -> Result<Self, GraphQlError> {
        if matches!(role, ActorRole::Anonymous) || actor_id.trim().is_empty() {
            return Err(GraphQlError::FieldUnauthorized);
        }
        Ok(Self {
            actor_id: Some(actor_id),
            role,
        })
    }

    /// اختصار لبناء سياق مستخدم قياسي (`Member`) بمعرّف صالح غير فارغ.
    #[inline]
    pub fn member(actor_id: &'a str) -> Result<Self, GraphQlError> {
        Self::try_new(actor_id, ActorRole::Member)
    }

    /// اختصار لبناء سياق مدير (`Admin`) بمعرّف صالح غير فارغ.
    #[inline]
    pub fn admin(actor_id: &'a str) -> Result<Self, GraphQlError> {
        Self::try_new(actor_id, ActorRole::Admin)
    }

    /// يعيد معرّف الفاعل للقراءة فقط (`None` للزائر غير المصادَق عليه).
    #[inline]
    pub const fn actor_id(&self) -> Option<&'a str> {
        self.actor_id
    }

    /// يعيد دور الفاعل للقراءة فقط.
    #[inline]
    pub const fn role(&self) -> ActorRole {
        self.role
    }

    /// يعيد `true` فقط إذا كان دور الفاعل [`ActorRole::Admin`].
    #[inline]
    pub const fn is_admin(&self) -> bool {
        matches!(self.role, ActorRole::Admin)
    }

    /// يتحقق داخليًا من ملكية الفاعل للمورد دون تخصيصات كومة مع فشل مغلق على المعرّفات الفارغة.
    #[inline]
    pub fn owns_resource(&self, resource_owner_id: Option<&str>) -> bool {
        match (self.actor_id, resource_owner_id) {
            (Some(actor_id), Some(owner_id)) => {
                !actor_id.trim().is_empty() && !owner_id.trim().is_empty() && actor_id == owner_id
            }
            _ => false,
        }
    }
}

/// قاعدة تفويض على مستوى الحقل الواحد لكل محلّل (`Per-Resolver Field Authorization`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldAuthzRule {
    Public,
    OwnerOrAdmin,
    AdminOnly,
}

/// سياسة تفويض حقول GraphQL (Fail-Closed: الحقل غير المسجّل يُرفض افتراضيًا).
#[derive(Debug, Default)]
pub struct FieldAuthzPolicy {
    rules: HashMap<(&'static str, &'static str), FieldAuthzRule>,
}

impl FieldAuthzPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &mut self,
        type_name: &'static str,
        field_name: &'static str,
        rule: FieldAuthzRule,
    ) {
        self.rules.insert((type_name, field_name), rule);
    }

    /// يتحقق من صلاحية الفاعل لقراءة حقل معين داخل محلّل GraphQL عبر مقارنة [`ActorContext`]
    /// ومعرّف مالك المورد داخل السياسة بصفر تخصيصات كومة.
    pub fn authorize_field(
        &self,
        type_name: &str,
        field_name: &str,
        actor: &ActorContext<'_>,
        resource_owner_id: Option<&str>,
    ) -> Result<(), GraphQlError> {
        let Some(&rule) = self.rules.get(&(type_name, field_name)) else {
            return Err(GraphQlError::FieldUnauthorized);
        };
        let allowed = match rule {
            FieldAuthzRule::Public => true,
            FieldAuthzRule::OwnerOrAdmin => {
                actor.is_admin() || actor.owns_resource(resource_owner_id)
            }
            FieldAuthzRule::AdminOnly => actor.is_admin(),
        };
        if allowed {
            Ok(())
        } else {
            Err(GraphQlError::FieldUnauthorized)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_introspection_blocking_matches_tree_policy() {
        let policy = GraphQlPolicy {
            max_depth: 4,
            max_aliases: 4,
            max_cost: 20,
            max_batch_size: 5,
            allow_introspection: false,
            allow_field_suggestions: false,
        };

        // __typename مسموح وفق GraphQL Spec §4.1
        let ok = "query { viewer { __typename id } }";
        let report = validate_graphql_document(ok, &policy).unwrap();
        assert_eq!(report.max_depth_seen, 2);
        assert_eq!(report.estimated_cost, 3);

        // أي حقل محجوز يبدأ بـ __ غير __typename يُرفض عند تعطيل Introspection
        for blocked_query in [
            "query { __schema { types { name } } }",
            "query { __type(name: \"User\") { name } }",
            "query { viewer { __reservedMeta } }",
        ] {
            assert_eq!(
                validate_graphql_document(blocked_query, &policy),
                Err(GraphQlError::IntrospectionDisabled),
                "expected introspection guard to reject {blocked_query}"
            );
        }
    }

    #[test]
    fn sanitize_graphql_error_returns_borrowed_subslices() {
        let leaked = r#"Cannot query field "salry" on type "User". Did you mean "salary"?"#;
        assert_eq!(sanitize_graphql_error(leaked, true), leaked);
        assert_eq!(
            sanitize_graphql_error(leaked, false),
            r#"Cannot query field "salry" on type "User"."#
        );

        let clean = r#"Variable "$id" of required type "ID!" was not provided."#;
        assert_eq!(sanitize_graphql_error(clean, false), clean);
    }

    #[test]
    fn field_authz_policy_enforces_typed_actor_context_and_owner_comparison() {
        let mut policy = FieldAuthzPolicy::new();
        policy.register("User", "name", FieldAuthzRule::Public);
        policy.register("User", "salary", FieldAuthzRule::OwnerOrAdmin);
        policy.register("Admin", "auditLogs", FieldAuthzRule::AdminOnly);

        let anon = ActorContext::anonymous();
        let alice = ActorContext::member("user-alice").unwrap();
        let bob = ActorContext::member("user-bob").unwrap();
        let admin = ActorContext::admin("admin-root").unwrap();

        assert_eq!(anon.actor_id(), None);
        assert_eq!(anon.role(), ActorRole::Anonymous);
        assert_eq!(alice.actor_id(), Some("user-alice"));
        assert_eq!(alice.role(), ActorRole::Member);
        assert_eq!(admin.role(), ActorRole::Admin);

        // Public field allows anonymous, member, and admin
        assert!(
            policy
                .authorize_field("User", "name", &anon, Some("user-alice"))
                .is_ok()
        );
        assert!(policy.authorize_field("User", "name", &bob, None).is_ok());

        // OwnerOrAdmin computes ownership internally instead of trusting caller booleans
        assert!(
            policy
                .authorize_field("User", "salary", &alice, Some("user-alice"))
                .is_ok()
        );
        assert!(
            policy
                .authorize_field("User", "salary", &admin, Some("user-alice"))
                .is_ok()
        );
        assert_eq!(
            policy.authorize_field("User", "salary", &bob, Some("user-alice")),
            Err(GraphQlError::FieldUnauthorized)
        );
        assert_eq!(
            policy.authorize_field("User", "salary", &anon, Some("user-alice")),
            Err(GraphQlError::FieldUnauthorized)
        );
        assert_eq!(
            policy.authorize_field("User", "salary", &alice, None),
            Err(GraphQlError::FieldUnauthorized)
        );
        assert_eq!(
            policy.authorize_field("User", "salary", &alice, Some("   ")),
            Err(GraphQlError::FieldUnauthorized)
        );

        // AdminOnly rejects owners who are not admins
        assert_eq!(
            policy.authorize_field("Admin", "auditLogs", &alice, Some("user-alice")),
            Err(GraphQlError::FieldUnauthorized)
        );
        assert!(
            policy
                .authorize_field("Admin", "auditLogs", &admin, None)
                .is_ok()
        );

        // Unregistered field fails closed even for admins
        assert_eq!(
            policy.authorize_field("User", "unregisteredSecret", &admin, Some("admin-root")),
            Err(GraphQlError::FieldUnauthorized)
        );

        // Fail-closed constructors reject empty/whitespace IDs and Anonymous via try_new
        assert_eq!(
            ActorContext::member(""),
            Err(GraphQlError::FieldUnauthorized)
        );
        assert_eq!(
            ActorContext::admin("   "),
            Err(GraphQlError::FieldUnauthorized)
        );
        assert_eq!(
            ActorContext::try_new("user-alice", ActorRole::Anonymous),
            Err(GraphQlError::FieldUnauthorized)
        );
    }
}
