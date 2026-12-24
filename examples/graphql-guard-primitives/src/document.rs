//! محلّل وميزانية وسياسة أمان وثيقة `GraphQL` النصية بتمريرة معجمية موحّدة وتحليل تكراري
//! بتمثيل وسيط (`SelectionSummary<'a>`) على [`HybridStack`] دون أي استدعاء عودي أو إعادة تحليل للمقاطع.

use std::collections::HashMap;

use crate::fragment_graph::validate_fragment_graph_with;
use crate::is_blocked_introspection_field;
use crate::policy::{GraphQlGuardError, GraphQlGuardPolicy};
use crate::stack::HybridStack;

const MAX_FRAGMENT_CHAIN_DEPTH: usize = 64;

/// ملخص قياسات استعلام GraphQL بعد الفحص المعجمي السريع.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphQlStats {
    pub max_depth_seen: usize,
    pub aliases_seen: usize,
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
    policy: &GraphQlGuardPolicy,
) -> Result<(), GraphQlGuardError> {
    if batch_len == 0 || batch_len > policy.max_batch_size {
        return Err(GraphQlGuardError::BatchLimitExceeded {
            batch_size: batch_len,
            max: policy.max_batch_size,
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

/// تمريرة مسح بايت واحدة تدمج فحص الميزانية (`check_graphql_budget`) وفحص الاستكشاف
/// (`Introspection`) والتقطيع المعجمي (`tokenize`) بلا تمريرات مكرّرة.
fn scan_and_tokenize<'a>(
    query: &'a str,
    policy: &GraphQlGuardPolicy,
    collect_tokens: bool,
) -> Result<(GraphQlStats, Vec<GqlToken<'a>>), GraphQlGuardError> {
    let bytes = query.as_bytes();
    let mut tokens = Vec::new();
    let mut depth: usize = 0;
    let mut max_depth_seen: usize = 0;
    let mut aliases_seen: usize = 0;
    let mut paren_depth: usize = 0;
    let mut input_obj_depth: usize = 0;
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
                    return Err(GraphQlGuardError::Malformed);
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
                    return Err(GraphQlGuardError::Malformed);
                }
            }
            b'(' => {
                paren_depth = paren_depth.saturating_add(1);
                if collect_tokens {
                    tokens.push(GqlToken::LParen);
                }
                i += 1;
            }
            b')' => {
                if paren_depth == 0 || input_obj_depth != 0 {
                    return Err(GraphQlGuardError::Malformed);
                }
                paren_depth -= 1;
                if collect_tokens {
                    tokens.push(GqlToken::RParen);
                }
                i += 1;
            }
            b'{' => {
                if paren_depth > 0 {
                    input_obj_depth = input_obj_depth.saturating_add(1);
                    if input_obj_depth > policy.max_depth {
                        return Err(GraphQlGuardError::DepthExceeded {
                            depth: input_obj_depth,
                            max: policy.max_depth,
                        });
                    }
                } else {
                    depth = depth.saturating_add(1);
                    if depth > max_depth_seen {
                        max_depth_seen = depth;
                    }
                    if depth > policy.max_depth {
                        return Err(GraphQlGuardError::DepthExceeded {
                            depth,
                            max: policy.max_depth,
                        });
                    }
                }
                if collect_tokens {
                    tokens.push(GqlToken::LBrace);
                }
                i += 1;
            }
            b'}' => {
                if paren_depth > 0 {
                    if input_obj_depth == 0 {
                        return Err(GraphQlGuardError::Malformed);
                    }
                    input_obj_depth -= 1;
                } else {
                    if depth == 0 {
                        return Err(GraphQlGuardError::Malformed);
                    }
                    depth -= 1;
                }
                if collect_tokens {
                    tokens.push(GqlToken::RBrace);
                }
                i += 1;
            }
            b':' => {
                if depth > 0 && paren_depth == 0 {
                    aliases_seen = aliases_seen.saturating_add(1);
                    if aliases_seen > policy.max_aliases {
                        return Err(GraphQlGuardError::AliasLimitExceeded {
                            aliases: aliases_seen,
                            max: policy.max_aliases,
                        });
                    }
                }
                if collect_tokens {
                    tokens.push(GqlToken::Colon);
                }
                i += 1;
            }
            b'=' => {
                if collect_tokens {
                    tokens.push(GqlToken::Equals);
                }
                i += 1;
            }
            b'@' => {
                if collect_tokens {
                    tokens.push(GqlToken::At);
                }
                i += 1;
            }
            b'$' => {
                if collect_tokens {
                    tokens.push(GqlToken::Dollar);
                }
                i += 1;
            }
            b'.' if bytes[i..].starts_with(b"...") => {
                if collect_tokens {
                    tokens.push(GqlToken::Spread);
                }
                i += 3;
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = std::str::from_utf8(&bytes[start..i])
                    .map_err(|_| GraphQlGuardError::Malformed)?;
                if !policy.allow_introspection && is_blocked_introspection_field(ident) {
                    return Err(GraphQlGuardError::IntrospectionDisabled);
                }
                if collect_tokens {
                    tokens.push(GqlToken::Ident(ident));
                }
            }
            b'0'..=b'9' if collect_tokens => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let num_str = std::str::from_utf8(&bytes[start..i])
                    .map_err(|_| GraphQlGuardError::Malformed)?;
                let val = num_str.parse::<usize>().unwrap_or(usize::MAX);
                tokens.push(GqlToken::Int(val));
            }
            _ => i += 1,
        }
    }

    if depth != 0 || paren_depth != 0 || input_obj_depth != 0 {
        return Err(GraphQlGuardError::Malformed);
    }

    Ok((
        GraphQlStats {
            max_depth_seen,
            aliases_seen,
        },
        tokens,
    ))
}

/// يفحص استعلام GraphQL للتحقق من عدم تجاوز عمق التداخل أو عدد الأسماء المستعارة (`alias: field`)
/// بصفر تخصيصات كومة.
pub fn check_graphql_budget(
    query: &str,
    policy: &GraphQlGuardPolicy,
) -> Result<GraphQlStats, GraphQlGuardError> {
    scan_and_tokenize(query, policy, false).map(|(stats, _)| stats)
}

/// معامل مضاعفة الترقيم لحقل واحد (`first` / `last` / `limit`): إما ثابت صحيح فقط (صفر تخصيص)
/// أو يعتمد على متغيّر واحد أو أكثر يُحسَم لكل عملية دون إعادة تحليل المقاطع.
#[derive(Debug, Clone)]
struct FieldMultiplier<'a> {
    static_min: usize,
    vars: Vec<&'a str>,
}

impl<'a> FieldMultiplier<'a> {
    const fn one() -> Self {
        Self {
            static_min: 1,
            vars: Vec::new(),
        }
    }

    fn is_static(&self) -> bool {
        self.vars.is_empty()
    }

    fn resolve(
        &self,
        var_defaults: &HashMap<&'a str, usize>,
        runtime_vars: Option<&HashMap<String, usize>>,
        unbounded_var_multiplier: usize,
    ) -> usize {
        let mut mult = self.static_min.max(1);
        for &var_name in &self.vars {
            let resolved = match runtime_vars {
                Some(vars) => vars
                    .get(var_name)
                    .or_else(|| var_defaults.get(var_name))
                    .copied()
                    .unwrap_or(unbounded_var_multiplier),
                None => unbounded_var_multiplier,
            };
            mult = mult.max(resolved.max(1));
        }
        mult
    }
}

/// حدّ تكلفة مؤجَّل يعتمد على معاملات متغيّرة (`$var`)، يتيح تحليل كل مقطع مرّة واحدة فقط
/// ثم احتساب تكلفته الدقيقة لكل عملية بقيمها الافتراضية المختلفة.
#[derive(Debug, Clone)]
struct VarCostTerm<'a> {
    static_cost: usize,
    factors: Vec<FieldMultiplier<'a>>,
}

impl<'a> VarCostTerm<'a> {
    fn eval(
        &self,
        var_defaults: &HashMap<&'a str, usize>,
        runtime_vars: Option<&HashMap<String, usize>>,
        unbounded_var_multiplier: usize,
    ) -> usize {
        let mut total = self.static_cost;
        for factor in &self.factors {
            let m = factor.resolve(var_defaults, runtime_vars, unbounded_var_multiplier);
            total = total.saturating_mul(m);
        }
        total
    }
}

#[derive(Debug, Clone)]
struct FragmentSpread<'a> {
    name: &'a str,
    depth_offset: usize,
    static_mult: usize,
    var_mults: Vec<FieldMultiplier<'a>>,
}

impl<'a> FragmentSpread<'a> {
    fn eval_multiplier(
        &self,
        var_defaults: &HashMap<&'a str, usize>,
        runtime_vars: Option<&HashMap<String, usize>>,
        unbounded_var_multiplier: usize,
    ) -> usize {
        let mut mult = self.static_mult.max(1);
        for factor in &self.var_mults {
            let m = factor.resolve(var_defaults, runtime_vars, unbounded_var_multiplier);
            mult = mult.saturating_mul(m);
        }
        mult
    }
}

#[derive(Debug, Default)]
struct SelectionSummary<'a> {
    local_depth: usize,
    field_cost: usize,
    var_cost_terms: Vec<VarCostTerm<'a>>,
    aliases: usize,
    spreads: Vec<FragmentSpread<'a>>,
}

impl<'a> SelectionSummary<'a> {
    fn with_depth(local_depth: usize) -> Self {
        Self {
            local_depth,
            field_cost: 0,
            var_cost_terms: Vec::new(),
            aliases: 0,
            spreads: Vec::new(),
        }
    }

    fn eval_cost(
        &self,
        var_defaults: &HashMap<&'a str, usize>,
        runtime_vars: Option<&HashMap<String, usize>>,
        unbounded_var_multiplier: usize,
    ) -> usize {
        let mut total = self.field_cost;
        for term in &self.var_cost_terms {
            total = total.saturating_add(term.eval(
                var_defaults,
                runtime_vars,
                unbounded_var_multiplier,
            ));
        }
        total
    }

    fn merge_child(
        &mut self,
        child: SelectionSummary<'a>,
        multiplier: Option<FieldMultiplier<'a>>,
    ) {
        self.local_depth = self.local_depth.max(child.local_depth);
        self.aliases = self.aliases.saturating_add(child.aliases);

        match multiplier {
            None => {
                self.field_cost = self.field_cost.saturating_add(child.field_cost);
                self.var_cost_terms.extend(child.var_cost_terms);
                self.spreads.extend(child.spreads);
            }
            Some(mult) if mult.is_static() => {
                let factor = mult.static_min.max(1);
                self.field_cost = self
                    .field_cost
                    .saturating_add(child.field_cost.saturating_mul(factor));
                for mut term in child.var_cost_terms {
                    term.static_cost = term.static_cost.saturating_mul(factor);
                    self.var_cost_terms.push(term);
                }
                for mut sp in child.spreads {
                    sp.static_mult = sp.static_mult.saturating_mul(factor);
                    self.spreads.push(sp);
                }
            }
            Some(mult) => {
                if child.field_cost > 0 {
                    self.var_cost_terms.push(VarCostTerm {
                        static_cost: child.field_cost,
                        factors: vec![mult.clone()],
                    });
                }
                for mut term in child.var_cost_terms {
                    term.factors.push(mult.clone());
                    self.var_cost_terms.push(term);
                }
                for mut sp in child.spreads {
                    sp.var_mults.push(mult.clone());
                    self.spreads.push(sp);
                }
            }
        }
    }
}

fn skip_paren_group(tokens: &[GqlToken<'_>], pos: &mut usize) -> Result<(), GraphQlGuardError> {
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
    Err(GraphQlGuardError::Malformed)
}

/// يستخرج القيم الافتراضية الصحيحة لتعريفات متغيرات عملية GraphQL مثل `($n: Int = 10000)`.
fn parse_operation_variable_defaults<'a>(
    tokens: &[GqlToken<'a>],
    pos: &mut usize,
) -> Result<HashMap<&'a str, usize>, GraphQlGuardError> {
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
                return Err(GraphQlGuardError::Malformed);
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
    Err(GraphQlGuardError::Malformed)
}

/// يستخرج معامل مضاعفة القوائم/الترقيم (`first` / `last` / `limit`) من وسائط حقل GraphQL
/// بصيغة وسيطة (`FieldMultiplier<'a>`) دون تخصيص عند غياب المتغيّرات.
fn parse_field_args_multiplier<'a>(
    tokens: &[GqlToken<'a>],
    pos: &mut usize,
) -> Result<FieldMultiplier<'a>, GraphQlGuardError> {
    if !matches!(tokens.get(*pos), Some(GqlToken::LParen)) {
        return Ok(FieldMultiplier::one());
    }
    let mut pdepth = 0usize;
    let mut brace_depth = 0usize;
    let mut mult = FieldMultiplier::one();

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
                    return Ok(mult);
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
                            mult.static_min = mult.static_min.max((*n).max(1));
                            *pos += 3;
                            continue;
                        }
                        Some(GqlToken::Dollar) => {
                            if let Some(GqlToken::Ident(var_name)) = tokens.get(*pos + 3) {
                                mult.vars.push(*var_name);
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

fn skip_directives(tokens: &[GqlToken<'_>], pos: &mut usize) -> Result<(), GraphQlGuardError> {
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

struct SelectionFrame<'a> {
    base_depth: usize,
    current_depth: usize,
    has_selection: bool,
    parent_field_multiplier: Option<FieldMultiplier<'a>>,
    summary: SelectionSummary<'a>,
}

/// محلّل تكراري صريح لمجموعات الاختيار (`Selection Sets`) على [`HybridStack`] بصفر استدعاءات عودية.
fn parse_selection_set<'a>(
    tokens: &[GqlToken<'a>],
    pos: &mut usize,
    base_depth: usize,
) -> Result<SelectionSummary<'a>, GraphQlGuardError> {
    if !matches!(tokens.get(*pos), Some(GqlToken::LBrace)) {
        return Err(GraphQlGuardError::Malformed);
    }
    *pos += 1;

    let mut stack: HybridStack<SelectionFrame<'a>, 16> = HybridStack::new();
    let initial_depth = base_depth.saturating_add(1);
    stack.push(SelectionFrame {
        base_depth,
        current_depth: initial_depth,
        has_selection: false,
        parent_field_multiplier: None,
        summary: SelectionSummary::with_depth(initial_depth),
    });

    while *pos < tokens.len() {
        match tokens[*pos] {
            GqlToken::RBrace => {
                let frame = stack.pop().ok_or(GraphQlGuardError::Malformed)?;
                if !frame.has_selection {
                    return Err(GraphQlGuardError::Malformed);
                }
                *pos += 1;
                if let Some(parent) = stack.last_mut() {
                    parent
                        .summary
                        .merge_child(frame.summary, frame.parent_field_multiplier);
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
                        // Typed inline fragment: `... on Type @dir { ... }`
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
                            summary: SelectionSummary::with_depth(next_depth),
                        });
                    }
                    Some(GqlToken::At) | Some(GqlToken::LBrace) => {
                        // Untyped inline fragment: `... @include(if: $v) { ... }` or `... { ... }`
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
                            summary: SelectionSummary::with_depth(next_depth),
                        });
                    }
                    Some(GqlToken::Ident(frag_name)) => {
                        frame.summary.spreads.push(FragmentSpread {
                            name: frag_name,
                            depth_offset: frame_base_depth,
                            static_mult: 1,
                            var_mults: Vec::new(),
                        });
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
                    // alias: field
                    frame.summary.aliases = frame.summary.aliases.saturating_add(1);
                    *pos += 1;
                    if !matches!(tokens.get(*pos), Some(GqlToken::Ident(_))) {
                        return Err(GraphQlGuardError::Malformed);
                    }
                    *pos += 1;
                }

                let field_multiplier = if matches!(tokens.get(*pos), Some(GqlToken::LParen)) {
                    parse_field_args_multiplier(tokens, pos)?
                } else {
                    FieldMultiplier::one()
                };
                skip_directives(tokens, pos)?;

                if matches!(tokens.get(*pos), Some(GqlToken::LBrace)) {
                    frame.summary.field_cost = frame.summary.field_cost.saturating_add(1);
                    *pos += 1;
                    let next_depth = frame_current_depth.saturating_add(1);
                    stack.push(SelectionFrame {
                        base_depth: frame_current_depth,
                        current_depth: next_depth,
                        has_selection: false,
                        parent_field_multiplier: Some(field_multiplier),
                        summary: SelectionSummary::with_depth(next_depth),
                    });
                } else if field_multiplier.is_static() {
                    frame.summary.field_cost = frame
                        .summary
                        .field_cost
                        .saturating_add(field_multiplier.static_min);
                } else {
                    frame.summary.var_cost_terms.push(VarCostTerm {
                        static_cost: 1,
                        factors: vec![field_multiplier],
                    });
                }
            }
            _ => return Err(GraphQlGuardError::Malformed),
        }
    }

    Err(GraphQlGuardError::Malformed)
}

#[derive(Debug, Clone, Copy)]
struct FragmentMetrics {
    rel_depth: usize,
    cost: usize,
    aliases: usize,
    expanded_nodes: usize,
    chain_depth: usize,
}

/// تقييم تكراري لمقاييس المقاطع على [`HybridStack`] دون إعادة تحليل أي مقطع أو أي استدعاء عودي.
fn evaluate_fragment_metrics_iterative<'a>(
    root: &'a str,
    fragments: &HashMap<&'a str, SelectionSummary<'a>>,
    var_defaults: &HashMap<&'a str, usize>,
    runtime_vars: Option<&HashMap<String, usize>>,
    unbounded_var_multiplier: usize,
    policy: &GraphQlGuardPolicy,
    memo: &mut HashMap<&'a str, FragmentMetrics>,
) -> Result<FragmentMetrics, GraphQlGuardError> {
    if let Some(&cached) = memo.get(root) {
        return Ok(cached);
    }

    enum EvalFrame<'a> {
        Enter(&'a str),
        Exit(&'a str),
    }

    let mut stack: HybridStack<EvalFrame<'a>, 16> = HybridStack::new();
    stack.push(EvalFrame::Enter(root));

    while let Some(frame) = stack.pop() {
        match frame {
            EvalFrame::Enter(name) => {
                if memo.contains_key(name) {
                    continue;
                }
                let frag = fragments.get(name).ok_or(GraphQlGuardError::Malformed)?;
                stack.push(EvalFrame::Exit(name));
                for sp in frag.spreads.iter().rev() {
                    if !memo.contains_key(sp.name) {
                        stack.push(EvalFrame::Enter(sp.name));
                    }
                }
            }
            EvalFrame::Exit(name) => {
                if memo.contains_key(name) {
                    continue;
                }
                let frag = fragments.get(name).ok_or(GraphQlGuardError::Malformed)?;
                let mut rel_depth = frag.local_depth;
                let mut cost = frag.eval_cost(var_defaults, runtime_vars, unbounded_var_multiplier);
                let mut aliases = frag.aliases;
                let mut expanded_nodes = 1usize;
                let mut chain_depth = 1usize;

                for sp in &frag.spreads {
                    let child = memo.get(sp.name).ok_or(GraphQlGuardError::Malformed)?;
                    rel_depth = rel_depth.max(sp.depth_offset.saturating_add(child.rel_depth));
                    let mult =
                        sp.eval_multiplier(var_defaults, runtime_vars, unbounded_var_multiplier);
                    cost = cost.saturating_add(child.cost.saturating_mul(mult));
                    aliases = aliases.saturating_add(child.aliases);
                    expanded_nodes = expanded_nodes.saturating_add(child.expanded_nodes);
                    chain_depth = chain_depth.max(child.chain_depth.saturating_add(1));

                    if chain_depth > MAX_FRAGMENT_CHAIN_DEPTH {
                        return Err(GraphQlGuardError::DepthExceeded {
                            depth: chain_depth,
                            max: policy.max_depth,
                        });
                    }
                    if expanded_nodes > policy.max_fragment_expansions {
                        return Err(GraphQlGuardError::FragmentExpansionExceeded {
                            expanded: expanded_nodes,
                            max: policy.max_fragment_expansions,
                        });
                    }
                    if cost > policy.max_cost {
                        return Err(GraphQlGuardError::CostExceeded {
                            cost,
                            max: policy.max_cost,
                        });
                    }
                    if aliases > policy.max_aliases {
                        return Err(GraphQlGuardError::AliasLimitExceeded {
                            aliases,
                            max: policy.max_aliases,
                        });
                    }
                }

                if rel_depth > policy.max_depth {
                    return Err(GraphQlGuardError::DepthExceeded {
                        depth: rel_depth,
                        max: policy.max_depth,
                    });
                }
                if cost > policy.max_cost {
                    return Err(GraphQlGuardError::CostExceeded {
                        cost,
                        max: policy.max_cost,
                    });
                }
                if aliases > policy.max_aliases {
                    return Err(GraphQlGuardError::AliasLimitExceeded {
                        aliases,
                        max: policy.max_aliases,
                    });
                }

                memo.insert(
                    name,
                    FragmentMetrics {
                        rel_depth,
                        cost,
                        aliases,
                        expanded_nodes,
                        chain_depth,
                    },
                );
            }
        }
    }

    memo.get(root).copied().ok_or(GraphQlGuardError::Malformed)
}

/// يفحص وثيقة `GraphQL` كاملة وفق سياسة الإنتاج (تحليل ثابت بلا متغيرات وقت تشغيل):
/// - يفرض حدود العمق والأسماء المستعارة وكائنات الإدخال وحجب `Introspection` في تمريرة معجمية واحدة.
/// - يحلّل كل مقطع (`Fragment`) مرّة واحدة فقط على [`HybridStack`] دون استدعاء عودي.
/// - يكتشف **المقاطع الدائرية (`Cyclic Fragments`)** وقنابل المقاطع الماسية عبر محرّك المخطط المشترك.
/// - يفشل بشكل مغلق على كل متغير ترقيم (`first` / `last` / `limit: $var`).
pub fn validate_graphql_document(
    query: &str,
    policy: &GraphQlGuardPolicy,
) -> Result<GraphQlDocReport, GraphQlGuardError> {
    validate_graphql_document_inner(query, None, policy)
}

/// يفحص وثيقة `GraphQL` كاملة مع خريطة متغيرات وقت التشغيل (`variables`) وفق سياسة الإنتاج.
pub fn validate_graphql_document_with_variables(
    query: &str,
    variables: &HashMap<String, usize>,
    policy: &GraphQlGuardPolicy,
) -> Result<GraphQlDocReport, GraphQlGuardError> {
    validate_graphql_document_inner(query, Some(variables), policy)
}

fn validate_graphql_document_inner(
    query: &str,
    runtime_vars: Option<&HashMap<String, usize>>,
    policy: &GraphQlGuardPolicy,
) -> Result<GraphQlDocReport, GraphQlGuardError> {
    let (base_stats, tokens) = scan_and_tokenize(query, policy, true)?;

    let mut fragments: HashMap<&str, SelectionSummary<'_>> = HashMap::new();
    let mut operations: Vec<(SelectionSummary<'_>, HashMap<&str, usize>)> = Vec::new();
    let unbounded_var_multiplier = policy.max_cost.saturating_add(1);
    let mut pos = 0usize;

    while pos < tokens.len() {
        match tokens[pos] {
            GqlToken::Ident("fragment") => {
                pos += 1;
                let Some(GqlToken::Ident(frag_name)) = tokens.get(pos).copied() else {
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
                skip_directives(&tokens, &mut pos)?;
                let summary = parse_selection_set(&tokens, &mut pos, 0)?;
                if fragments.insert(frag_name, summary).is_some() {
                    return Err(GraphQlGuardError::Malformed);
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
                let summary = parse_selection_set(&tokens, &mut pos, 0)?;
                operations.push((summary, var_defaults));
            }
            GqlToken::LBrace => {
                let summary = parse_selection_set(&tokens, &mut pos, 0)?;
                operations.push((summary, HashMap::new()));
            }
            _ => return Err(GraphQlGuardError::Malformed),
        }
    }

    if operations.is_empty() {
        return Err(GraphQlGuardError::Malformed);
    }

    // التحقق من مخطط جميع المقاطع (بما فيها غير المستخدَمة) عبر المحرّك المشترك الصفرِيّ النسخ
    if !fragments.is_empty() {
        for summary in fragments.values() {
            for sp in &summary.spreads {
                if !fragments.contains_key(sp.name) {
                    return Err(GraphQlGuardError::Malformed);
                }
            }
        }
        validate_fragment_graph_with(
            fragments.keys().copied(),
            |name| {
                fragments
                    .get(name)
                    .map(|summary| summary.spreads.iter().map(|sp| sp.name))
            },
            policy.max_fragment_expansions,
        )?;
    }

    let mut max_depth_seen = base_stats.max_depth_seen;
    let mut aliases_seen = 0usize;
    let mut estimated_cost = 0usize;
    let mut total_expanded_nodes = 0usize;

    for (op, var_defaults) in &operations {
        max_depth_seen = max_depth_seen.max(op.local_depth);
        aliases_seen = aliases_seen.saturating_add(op.aliases);
        estimated_cost = estimated_cost.saturating_add(op.eval_cost(
            var_defaults,
            runtime_vars,
            unbounded_var_multiplier,
        ));

        if !op.spreads.is_empty() {
            let mut op_memo: HashMap<&str, FragmentMetrics> = HashMap::new();
            for sp in &op.spreads {
                let m = evaluate_fragment_metrics_iterative(
                    sp.name,
                    &fragments,
                    var_defaults,
                    runtime_vars,
                    unbounded_var_multiplier,
                    policy,
                    &mut op_memo,
                )?;
                let spread_depth = sp.depth_offset.saturating_add(m.rel_depth);
                if spread_depth > policy.max_depth {
                    return Err(GraphQlGuardError::DepthExceeded {
                        depth: spread_depth,
                        max: policy.max_depth,
                    });
                }
                max_depth_seen = max_depth_seen.max(spread_depth);
                let mult = sp.eval_multiplier(var_defaults, runtime_vars, unbounded_var_multiplier);
                estimated_cost = estimated_cost.saturating_add(m.cost.saturating_mul(mult));
                aliases_seen = aliases_seen.saturating_add(m.aliases);
                total_expanded_nodes = total_expanded_nodes.saturating_add(m.expanded_nodes);
                if total_expanded_nodes > policy.max_fragment_expansions {
                    return Err(GraphQlGuardError::FragmentExpansionExceeded {
                        expanded: total_expanded_nodes,
                        max: policy.max_fragment_expansions,
                    });
                }
            }
        }
    }

    if max_depth_seen > policy.max_depth {
        return Err(GraphQlGuardError::DepthExceeded {
            depth: max_depth_seen,
            max: policy.max_depth,
        });
    }
    if aliases_seen > policy.max_aliases {
        return Err(GraphQlGuardError::AliasLimitExceeded {
            aliases: aliases_seen,
            max: policy.max_aliases,
        });
    }
    if estimated_cost > policy.max_cost {
        return Err(GraphQlGuardError::CostExceeded {
            cost: estimated_cost,
            max: policy.max_cost,
        });
    }

    Ok(GraphQlDocReport {
        max_depth_seen,
        aliases_seen,
        estimated_cost,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_introspection_blocking_matches_tree_policy() {
        let policy = GraphQlGuardPolicy {
            max_depth: 4,
            max_aliases: 4,
            max_cost: 20,
            max_batch_size: 5,
            allow_introspection: false,
            allow_field_suggestions: false,
            ..GraphQlGuardPolicy::default()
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
                Err(GraphQlGuardError::IntrospectionDisabled),
                "expected introspection guard to reject {blocked_query}"
            );
            assert_eq!(
                check_graphql_budget(blocked_query, &policy),
                Err(GraphQlGuardError::IntrospectionDisabled),
                "expected check_graphql_budget to reject {blocked_query}"
            );
        }

        // check_graphql_budget يسمح بـ __typename ويرفض الاستكشاف، ويسمح به فقط عند allow_introspection = true
        let budget_ok = check_graphql_budget(ok, &policy).unwrap();
        assert_eq!(budget_ok.max_depth_seen, 2);
        let allow_policy = GraphQlGuardPolicy {
            allow_introspection: true,
            ..policy
        };
        assert!(
            check_graphql_budget("query { __schema { types { name } } }", &allow_policy).is_ok()
        );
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
    fn deep_nested_document_20000_levels_returns_depth_exceeded_without_stack_overflow() {
        let handle = std::thread::Builder::new()
            .name("graphql-deep-document-stack-test".into())
            .stack_size(512 * 1024)
            .spawn(|| {
                const DEPTH: usize = 20_000;
                let mut query = String::with_capacity(DEPTH * 6 + 16);
                query.push_str("query ");
                for _ in 0..DEPTH {
                    query.push_str("{ a ");
                }
                query.push_str("leaf");
                for _ in 0..DEPTH {
                    query.push_str(" }");
                }

                // 1) سقف إنتاجي ضيّق يرفض فورًا بـ DepthExceeded
                let strict_policy = GraphQlGuardPolicy {
                    max_depth: 6,
                    ..GraphQlGuardPolicy::default()
                };
                assert_eq!(
                    validate_graphql_document(&query, &strict_policy),
                    Err(GraphQlGuardError::DepthExceeded { depth: 7, max: 6 })
                );

                // 2) سقف 19,999 يجبر المحلّل على عبور 19,999 مستوى ثم الرفض بـ DepthExceeded
                let reject_deep_policy = GraphQlGuardPolicy {
                    max_depth: DEPTH - 1,
                    max_cost: 100_000,
                    ..GraphQlGuardPolicy::default()
                };
                assert_eq!(
                    validate_graphql_document(&query, &reject_deep_policy),
                    Err(GraphQlGuardError::DepthExceeded {
                        depth: DEPTH,
                        max: DEPTH - 1,
                    })
                );

                // 3) سقف مساوٍ للعمق (20,000) يثبت أن parse_selection_set التكراري على HybridStack
                //    يجتاز 20,000 مستوى كاملًا على مكدس 512 KiB بلا Stack Overflow
                let accept_deep_policy = GraphQlGuardPolicy {
                    max_depth: DEPTH,
                    max_cost: 100_000,
                    ..GraphQlGuardPolicy::default()
                };
                let report = validate_graphql_document(&query, &accept_deep_policy).unwrap();
                assert_eq!(report.max_depth_seen, DEPTH);
                assert_eq!(report.estimated_cost, DEPTH + 1);
            })
            .expect("failed to spawn constrained-stack document test thread");

        handle
            .join()
            .expect("20,000-level nested document overflowed or panicked on 512 KiB stack");
    }

    #[test]
    fn unreferenced_cyclic_fragment_is_still_rejected() {
        let policy = GraphQlGuardPolicy::default();
        let doc = "query { viewer { id } } fragment A on User { ...B } fragment B on User { ...A }";
        assert!(matches!(
            validate_graphql_document(doc, &policy),
            Err(GraphQlGuardError::CyclicFragment(_))
        ));
    }
}
