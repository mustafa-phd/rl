//! محلّل وميزانية وسياسة أمان وثيقة `GraphQL` النصية بتمريرة معجمية موحّدة وتحليل تكراري
//! بتمثيل وسيط (`SelectionSummary<'a>`) ومخطط مقاطع مفهرَس أحادي التمريرة على [`HybridStack`]
//! و[`CopyHybridVec`] دون أي استدعاء عودي أو إعادة تحليل للمقاطع أو تخصيصات كومة على المسار الساخن.

use std::collections::HashMap;
use std::num::NonZeroU32;

use crate::is_blocked_introspection_field;
use crate::policy::{
    FieldSuggestionPolicy, GraphQlGuardError, GraphQlGuardPolicy, InlineLabel, IntrospectionPolicy,
};
use crate::stack::{CopyHybridVec, HybridStack, HybridVec};

const MAX_FRAGMENT_CHAIN_DEPTH: usize = 64;
const INLINE_TOKEN_CAP: usize = 128;
const INLINE_FRAG_LOOKUP_THRESHOLD: usize = 32;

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
pub fn sanitize_graphql_error(message: &str, field_suggestions: FieldSuggestionPolicy) -> &str {
    if field_suggestions == FieldSuggestionPolicy::Allow {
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
/// (`Introspection`) والتقطيع المعجمي (`tokenize`) داخل مخزن [`CopyHybridVec`] المضمَّن على المكدس
/// بصفر تخصيصات كومة للاستعلامات الاعتيادية ومسارات الرفض المبكر.
fn scan_and_tokenize<'a>(
    query: &'a str,
    policy: &GraphQlGuardPolicy,
    collect_tokens: bool,
) -> Result<(GraphQlStats, CopyHybridVec<GqlToken<'a>, INLINE_TOKEN_CAP>), GraphQlGuardError> {
    let bytes = query.as_bytes();
    let mut tokens = CopyHybridVec::new(GqlToken::LBrace);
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
                if policy.introspection == IntrospectionPolicy::Disabled
                    && is_blocked_introspection_field(ident)
                {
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

/// معرّف مضغوط لمعامل مضاعفة متغيّر داخل ساحة الوثيقة المسطّحة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MultiplierId(u32);

/// معرّف مضغوط لعقدة سلسلة معاملات داخل ساحة الوثيقة (يستفيد من تحسين `Option<NonZeroU32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FactorListId(NonZeroU32);

impl FactorListId {
    #[inline]
    fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

#[derive(Debug, Clone, Copy)]
struct FieldMultiplierEntry {
    static_min: usize,
    vars_start: u32,
    vars_len: u32,
}

#[derive(Debug, Clone, Copy)]
struct FactorNode {
    mult: MultiplierId,
    next: Option<FactorListId>,
}

/// جدول قيم افتراضية مضغوط على المكدس لمتغيّرات العملية (`$var: Int = 10`) بصفر تخصيصات حتى 8 متغيّرات.
struct VarDefaults<'a> {
    entries: CopyHybridVec<(&'a str, usize), 8>,
}

impl<'a> VarDefaults<'a> {
    #[inline]
    fn new() -> Self {
        Self {
            entries: CopyHybridVec::new(("", 0)),
        }
    }

    #[inline]
    fn insert(&mut self, name: &'a str, value: usize) {
        for idx in 0..self.entries.len() {
            if let Some(entry) = self.entries.get_mut(idx)
                && entry.0 == name
            {
                entry.1 = value;
                return;
            }
        }
        self.entries.push((name, value));
    }

    #[inline]
    fn get(&self, name: &str) -> Option<usize> {
        for idx in 0..self.entries.len() {
            if let Some((k, v)) = self.entries.get(idx)
                && k == name
            {
                return Some(v);
            }
        }
        None
    }
}

/// ساحة مسطّحة مضمَّنة على المكدس على نطاق الوثيقة لتخزين أسماء المتغيّرات ومعاملات الترقيم
/// وسلاسل العوامل بصفر استنساخ متجهات وصفر تخصيصات كومة للاستعلامات الاعتيادية.
struct MultiplierArena<'a> {
    var_names: CopyHybridVec<&'a str, 16>,
    multipliers: CopyHybridVec<FieldMultiplierEntry, 16>,
    factor_nodes: CopyHybridVec<FactorNode, 32>,
}

impl Default for MultiplierArena<'_> {
    fn default() -> Self {
        Self {
            var_names: CopyHybridVec::new(""),
            multipliers: CopyHybridVec::new(FieldMultiplierEntry {
                static_min: 1,
                vars_start: 0,
                vars_len: 0,
            }),
            factor_nodes: CopyHybridVec::new(FactorNode {
                mult: MultiplierId(0),
                next: None,
            }),
        }
    }
}

impl<'a> MultiplierArena<'a> {
    fn push_multiplier(
        &mut self,
        static_min: usize,
        vars_start: usize,
        vars_len: usize,
    ) -> Result<MultiplierId, GraphQlGuardError> {
        let id = u32::try_from(self.multipliers.len()).map_err(|_| GraphQlGuardError::Malformed)?;
        let vars_start = u32::try_from(vars_start).map_err(|_| GraphQlGuardError::Malformed)?;
        let vars_len = u32::try_from(vars_len).map_err(|_| GraphQlGuardError::Malformed)?;
        self.multipliers.push(FieldMultiplierEntry {
            static_min,
            vars_start,
            vars_len,
        });
        Ok(MultiplierId(id))
    }

    fn push_factor(
        &mut self,
        mult: MultiplierId,
        next: Option<FactorListId>,
    ) -> Result<FactorListId, GraphQlGuardError> {
        let next_id = u32::try_from(self.factor_nodes.len())
            .ok()
            .and_then(|n| n.checked_add(1))
            .and_then(NonZeroU32::new)
            .ok_or(GraphQlGuardError::Malformed)?;
        self.factor_nodes.push(FactorNode { mult, next });
        Ok(FactorListId(next_id))
    }

    fn resolve_multiplier(
        &self,
        id: MultiplierId,
        var_defaults: Option<&VarDefaults<'a>>,
        runtime_vars: Option<&HashMap<String, usize>>,
        unbounded_var_multiplier: usize,
    ) -> usize {
        let Some(entry) = self.multipliers.get(id.0 as usize) else {
            return unbounded_var_multiplier;
        };
        let start = entry.vars_start as usize;
        let end = start + entry.vars_len as usize;
        let mut mult = entry.static_min.max(1);
        for idx in start..end {
            let Some(var_name) = self.var_names.get(idx) else {
                break;
            };
            let resolved = match runtime_vars {
                Some(vars) => vars
                    .get(var_name)
                    .copied()
                    .or_else(|| var_defaults.and_then(|d| d.get(var_name)))
                    .unwrap_or(unbounded_var_multiplier),
                None => unbounded_var_multiplier,
            };
            mult = mult.max(resolved.max(1));
        }
        mult
    }

    fn eval_factors(
        &self,
        initial: usize,
        mut factors: Option<FactorListId>,
        var_defaults: Option<&VarDefaults<'a>>,
        runtime_vars: Option<&HashMap<String, usize>>,
        unbounded_var_multiplier: usize,
    ) -> usize {
        let mut total = initial;
        while let Some(node_id) = factors {
            let Some(node) = self.factor_nodes.get(node_id.index()) else {
                break;
            };
            let m = self.resolve_multiplier(
                node.mult,
                var_defaults,
                runtime_vars,
                unbounded_var_multiplier,
            );
            total = total.saturating_mul(m);
            factors = node.next;
        }
        total
    }
}

/// معامل مضاعفة الترقيم لحقل واحد (`first` / `last` / `limit`): إما ثابت صحيح فقط (صفر تخصيص)
/// أو معرّف مضغوط (`Copy`) داخل [`MultiplierArena`] يُحسَم لكل عملية دون إعادة تحليل المقاطع.
#[derive(Debug, Clone, Copy)]
enum FieldMultiplier {
    Static(usize),
    Dynamic(MultiplierId),
}

impl FieldMultiplier {
    const fn one() -> Self {
        Self::Static(1)
    }
}

/// حدّ تكلفة مؤجَّل يعتمد على معاملات متغيّرة (`$var`)، يتيح تحليل كل مقطع مرّة واحدة فقط
/// ثم احتساب تكلفته الدقيقة لكل عملية بقيمها الافتراضية المختلفة.
#[derive(Debug, Clone, Copy)]
struct VarCostTerm {
    static_cost: usize,
    factors: Option<FactorListId>,
}

impl VarCostTerm {
    fn eval<'a>(
        &self,
        arena: &MultiplierArena<'a>,
        var_defaults: Option<&VarDefaults<'a>>,
        runtime_vars: Option<&HashMap<String, usize>>,
        unbounded_var_multiplier: usize,
    ) -> usize {
        arena.eval_factors(
            self.static_cost,
            self.factors,
            var_defaults,
            runtime_vars,
            unbounded_var_multiplier,
        )
    }
}

#[derive(Debug, Clone, Copy)]
struct FragmentSpread<'a> {
    name: &'a str,
    depth_offset: usize,
    static_mult: usize,
    var_mults: Option<FactorListId>,
}

impl<'a> FragmentSpread<'a> {
    fn eval_multiplier(
        &self,
        arena: &MultiplierArena<'a>,
        var_defaults: Option<&VarDefaults<'a>>,
        runtime_vars: Option<&HashMap<String, usize>>,
        unbounded_var_multiplier: usize,
    ) -> usize {
        arena.eval_factors(
            self.static_mult.max(1),
            self.var_mults,
            var_defaults,
            runtime_vars,
            unbounded_var_multiplier,
        )
    }
}

/// قائمة انتشار مقاطع مضغوطة: صفر تخصيصات كومة لـ 0 أو 1 انتشار مقطع (المسار السائد في الاستعلامات
/// وسلاسل الدورات) مع انسكاب إلى `Vec` فقط عند وجود انتشارين فأكثر داخل مجموعة الاختيار نفسها.
#[derive(Debug, Default)]
enum SpreadList<'a> {
    #[default]
    Empty,
    One(FragmentSpread<'a>),
    Many(Vec<FragmentSpread<'a>>),
}

impl<'a> SpreadList<'a> {
    #[inline]
    fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    #[inline]
    fn as_slice(&self) -> &[FragmentSpread<'a>] {
        match self {
            Self::Empty => &[],
            Self::One(sp) => std::slice::from_ref(sp),
            Self::Many(vec) => vec.as_slice(),
        }
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [FragmentSpread<'a>] {
        match self {
            Self::Empty => &mut [],
            Self::One(sp) => std::slice::from_mut(sp),
            Self::Many(vec) => vec.as_mut_slice(),
        }
    }

    #[inline]
    fn push(&mut self, spread: FragmentSpread<'a>) {
        match self {
            Self::Empty => *self = Self::One(spread),
            Self::One(existing) => {
                let first = *existing;
                *self = Self::Many(vec![first, spread]);
            }
            Self::Many(vec) => vec.push(spread),
        }
    }

    fn extend_from(&mut self, other: Self) {
        match (std::mem::take(self), other) {
            (Self::Empty, right) => *self = right,
            (left, Self::Empty) => *self = left,
            (Self::One(a), Self::One(b)) => *self = Self::Many(vec![a, b]),
            (Self::One(a), Self::Many(mut vec)) => {
                vec.push(a);
                *self = Self::Many(vec);
            }
            (Self::Many(mut vec), Self::One(b)) => {
                vec.push(b);
                *self = Self::Many(vec);
            }
            (Self::Many(mut a), Self::Many(mut b)) => {
                if a.len() < b.len() {
                    b.extend(a);
                    *self = Self::Many(b);
                } else {
                    a.extend(b);
                    *self = Self::Many(a);
                }
            }
        }
    }
}

#[derive(Debug, Default)]
struct SelectionSummary<'a> {
    local_depth: usize,
    field_cost: usize,
    var_cost_terms: Vec<VarCostTerm>,
    aliases: usize,
    spreads: SpreadList<'a>,
}

impl<'a> SelectionSummary<'a> {
    fn with_depth(local_depth: usize) -> Self {
        Self {
            local_depth,
            field_cost: 0,
            var_cost_terms: Vec::new(),
            aliases: 0,
            spreads: SpreadList::Empty,
        }
    }

    fn eval_cost(
        &self,
        arena: &MultiplierArena<'a>,
        var_defaults: Option<&VarDefaults<'a>>,
        runtime_vars: Option<&HashMap<String, usize>>,
        unbounded_var_multiplier: usize,
    ) -> usize {
        let mut total = self.field_cost;
        for term in &self.var_cost_terms {
            total = total.saturating_add(term.eval(
                arena,
                var_defaults,
                runtime_vars,
                unbounded_var_multiplier,
            ));
        }
        total
    }

    fn merge_child(
        &mut self,
        mut child: SelectionSummary<'a>,
        multiplier: Option<FieldMultiplier>,
        arena: &mut MultiplierArena<'a>,
    ) -> Result<(), GraphQlGuardError> {
        self.local_depth = self.local_depth.max(child.local_depth);
        self.aliases = self.aliases.saturating_add(child.aliases);

        match multiplier {
            None => {
                self.field_cost = self.field_cost.saturating_add(child.field_cost);
                if self.var_cost_terms.is_empty() {
                    self.var_cost_terms = child.var_cost_terms;
                } else {
                    self.var_cost_terms.extend(child.var_cost_terms);
                }
                self.spreads.extend_from(child.spreads);
            }
            Some(FieldMultiplier::Static(static_min)) => {
                let factor = static_min.max(1);
                self.field_cost = self
                    .field_cost
                    .saturating_add(child.field_cost.saturating_mul(factor));
                if self.var_cost_terms.is_empty() {
                    let mut terms = child.var_cost_terms;
                    if factor != 1 {
                        for term in &mut terms {
                            term.static_cost = term.static_cost.saturating_mul(factor);
                        }
                    }
                    self.var_cost_terms = terms;
                } else {
                    for mut term in child.var_cost_terms {
                        term.static_cost = term.static_cost.saturating_mul(factor);
                        self.var_cost_terms.push(term);
                    }
                }
                if factor != 1 {
                    for sp in child.spreads.as_mut_slice() {
                        sp.static_mult = sp.static_mult.saturating_mul(factor);
                    }
                }
                self.spreads.extend_from(child.spreads);
            }
            Some(FieldMultiplier::Dynamic(mult_id)) => {
                if self.var_cost_terms.is_empty() {
                    let mut terms = child.var_cost_terms;
                    for term in &mut terms {
                        term.factors = Some(arena.push_factor(mult_id, term.factors)?);
                    }
                    self.var_cost_terms = terms;
                } else {
                    for mut term in child.var_cost_terms {
                        term.factors = Some(arena.push_factor(mult_id, term.factors)?);
                        self.var_cost_terms.push(term);
                    }
                }
                if child.field_cost > 0 {
                    let factors = arena.push_factor(mult_id, None)?;
                    self.var_cost_terms.push(VarCostTerm {
                        static_cost: child.field_cost,
                        factors: Some(factors),
                    });
                }
                for sp in child.spreads.as_mut_slice() {
                    sp.var_mults = Some(arena.push_factor(mult_id, sp.var_mults)?);
                }
                self.spreads.extend_from(child.spreads);
            }
        }
        Ok(())
    }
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
/// بصيغة وسيطة مضغوطة (`FieldMultiplier`) داخل [`MultiplierArena`] دون تخصيص عند غياب المتغيّرات.
fn parse_field_args_multiplier<'a>(
    tokens: &CopyHybridVec<GqlToken<'a>, INLINE_TOKEN_CAP>,
    pos: &mut usize,
    arena: &mut MultiplierArena<'a>,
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

struct SelectionFrame<'a> {
    base_depth: usize,
    current_depth: usize,
    has_selection: bool,
    parent_field_multiplier: Option<FieldMultiplier>,
    summary: SelectionSummary<'a>,
}

/// محلّل تكراري صريح لمجموعات الاختيار (`Selection Sets`) على [`HybridStack`] بصفر استدعاءات عودية.
fn parse_selection_set<'a>(
    tokens: &CopyHybridVec<GqlToken<'a>, INLINE_TOKEN_CAP>,
    pos: &mut usize,
    base_depth: usize,
    arena: &mut MultiplierArena<'a>,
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

    while let Some(tok) = tokens.get(*pos) {
        match tok {
            GqlToken::RBrace => {
                let frame = stack.pop().ok_or(GraphQlGuardError::Malformed)?;
                if !frame.has_selection {
                    return Err(GraphQlGuardError::Malformed);
                }
                *pos += 1;
                if let Some(parent) = stack.last_mut() {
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
                            var_mults: None,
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
                    parse_field_args_multiplier(tokens, pos, arena)?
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
                } else {
                    match field_multiplier {
                        FieldMultiplier::Static(static_min) => {
                            frame.summary.field_cost =
                                frame.summary.field_cost.saturating_add(static_min);
                        }
                        FieldMultiplier::Dynamic(mult_id) => {
                            let factors = arena.push_factor(mult_id, None)?;
                            frame.summary.var_cost_terms.push(VarCostTerm {
                                static_cost: 1,
                                factors: Some(factors),
                            });
                        }
                    }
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

struct FragmentEntry<'a> {
    name: &'a str,
    summary: SelectionSummary<'a>,
}

/// سجل مقاطع مفهرَس بكثافة (`0..N`) يعمل بصفر تخصيصات كومة حتى 16 مقطعًا وبحث خطي سريع
/// حتى 32 مقطعًا، ثم يبني فهرس `HashMap` كسولًا للمستندات الضخمة لضمان زمن خطي `O(V + E)`.
struct FragmentRegistry<'a> {
    entries: HybridVec<FragmentEntry<'a>, 16>,
    index_map: Option<HashMap<&'a str, usize>>,
}

impl<'a> FragmentRegistry<'a> {
    fn new() -> Self {
        Self {
            entries: HybridVec::new(),
            index_map: None,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    fn get(&self, id: usize) -> Option<&FragmentEntry<'a>> {
        self.entries.get(id)
    }

    #[inline]
    fn find_id(&self, name: &str) -> Option<usize> {
        if let Some(map) = &self.index_map {
            map.get(name).copied()
        } else {
            self.entries.iter().position(|entry| entry.name == name)
        }
    }

    fn insert(
        &mut self,
        name: &'a str,
        summary: SelectionSummary<'a>,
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

#[derive(Debug, Clone, Copy)]
enum FragVisitState {
    Unvisited,
    Visiting,
    ExpandedOnly(usize),
    Evaluated(FragmentMetrics),
}

struct ParsedOperation<'a> {
    summary: SelectionSummary<'a>,
    var_defaults: Option<VarDefaults<'a>>,
}

/// تقييم أحادي التمريرة ومفهرَس لمخطط المقاطع على [`HybridStack`] يدمج:
/// 1) التحقق من تعريف كل انتشار مقطع (`Malformed`)،
/// 2) كشف الدورات (`CyclicFragment`) بصفر تخصيصات،
/// 3) كشف قنابل التوسعة الماسية (`FragmentExpansionExceeded`)،
/// 4) حساب مقاييس العمق والتكلفة والأسماء المستعارة (`FragmentMetrics`)،
///    في تمريرة خطية واحدة دون `HashMap`/`HashSet` للزيارة أو التخزين المؤقت.
#[allow(clippy::too_many_arguments)]
fn evaluate_fragment_indexed<'a>(
    root_id: usize,
    fragments: &FragmentRegistry<'a>,
    arena: &MultiplierArena<'a>,
    var_defaults: Option<&VarDefaults<'a>>,
    runtime_vars: Option<&HashMap<String, usize>>,
    unbounded_var_multiplier: usize,
    policy: &GraphQlGuardPolicy,
    states: &mut CopyHybridVec<FragVisitState, 32>,
    first_budget_err: &mut Option<GraphQlGuardError>,
) -> Result<FragmentMetrics, GraphQlGuardError> {
    if let Some(FragVisitState::Evaluated(cached)) = states.get(root_id) {
        return Ok(cached);
    }

    enum EvalFrame {
        Enter(usize),
        Exit(usize),
    }

    let mut stack: HybridStack<EvalFrame, 32> = HybridStack::new();
    stack.push(EvalFrame::Enter(root_id));

    while let Some(frame) = stack.pop() {
        match frame {
            EvalFrame::Enter(id) => match states.get(id).unwrap_or(FragVisitState::Unvisited) {
                FragVisitState::Evaluated(_) => continue,
                FragVisitState::Visiting => {
                    let name = fragments.get(id).map_or("", |e| e.name);
                    return Err(GraphQlGuardError::CyclicFragment(
                        InlineLabel::from_str_trunc(name),
                    ));
                }
                FragVisitState::Unvisited | FragVisitState::ExpandedOnly(_) => {
                    let entry = fragments.get(id).ok_or(GraphQlGuardError::Malformed)?;
                    if let Some(slot) = states.get_mut(id) {
                        *slot = FragVisitState::Visiting;
                    }
                    stack.push(EvalFrame::Exit(id));
                    for sp in entry.summary.spreads.as_slice().iter().rev() {
                        let child_id = fragments
                            .find_id(sp.name)
                            .ok_or(GraphQlGuardError::Malformed)?;
                        match states.get(child_id).unwrap_or(FragVisitState::Unvisited) {
                            FragVisitState::Visiting => {
                                return Err(GraphQlGuardError::CyclicFragment(
                                    InlineLabel::from_str_trunc(sp.name),
                                ));
                            }
                            FragVisitState::Evaluated(_) => {}
                            FragVisitState::Unvisited | FragVisitState::ExpandedOnly(_) => {
                                stack.push(EvalFrame::Enter(child_id));
                            }
                        }
                    }
                }
            },
            EvalFrame::Exit(id) => {
                if matches!(states.get(id), Some(FragVisitState::Evaluated(_))) {
                    continue;
                }
                let entry = fragments.get(id).ok_or(GraphQlGuardError::Malformed)?;
                let frag = &entry.summary;
                let mut rel_depth = frag.local_depth;
                let mut cost =
                    frag.eval_cost(arena, var_defaults, runtime_vars, unbounded_var_multiplier);
                let mut aliases = frag.aliases;
                let mut expanded_nodes = 1usize;
                let mut chain_depth = 1usize;

                for sp in frag.spreads.as_slice() {
                    let child_id = fragments
                        .find_id(sp.name)
                        .ok_or(GraphQlGuardError::Malformed)?;
                    let Some(FragVisitState::Evaluated(child)) = states.get(child_id) else {
                        return Err(GraphQlGuardError::Malformed);
                    };
                    rel_depth = rel_depth.max(sp.depth_offset.saturating_add(child.rel_depth));
                    let mult = sp.eval_multiplier(
                        arena,
                        var_defaults,
                        runtime_vars,
                        unbounded_var_multiplier,
                    );
                    cost = cost.saturating_add(child.cost.saturating_mul(mult));
                    aliases = aliases.saturating_add(child.aliases);
                    expanded_nodes = expanded_nodes.saturating_add(child.expanded_nodes);
                    chain_depth = chain_depth.max(child.chain_depth.saturating_add(1));

                    if expanded_nodes > policy.max_fragment_expansions {
                        return Err(GraphQlGuardError::FragmentExpansionExceeded {
                            expanded: expanded_nodes,
                            max: policy.max_fragment_expansions,
                        });
                    }
                    if first_budget_err.is_none() {
                        if chain_depth > MAX_FRAGMENT_CHAIN_DEPTH {
                            *first_budget_err = Some(GraphQlGuardError::DepthExceeded {
                                depth: chain_depth,
                                max: policy.max_depth,
                            });
                        } else if cost > policy.max_cost {
                            *first_budget_err = Some(GraphQlGuardError::CostExceeded {
                                cost,
                                max: policy.max_cost,
                            });
                        } else if aliases > policy.max_aliases {
                            *first_budget_err = Some(GraphQlGuardError::AliasLimitExceeded {
                                aliases,
                                max: policy.max_aliases,
                            });
                        }
                    }
                }

                if expanded_nodes > policy.max_fragment_expansions {
                    return Err(GraphQlGuardError::FragmentExpansionExceeded {
                        expanded: expanded_nodes,
                        max: policy.max_fragment_expansions,
                    });
                }
                if first_budget_err.is_none() {
                    if rel_depth > policy.max_depth {
                        *first_budget_err = Some(GraphQlGuardError::DepthExceeded {
                            depth: rel_depth,
                            max: policy.max_depth,
                        });
                    } else if cost > policy.max_cost {
                        *first_budget_err = Some(GraphQlGuardError::CostExceeded {
                            cost,
                            max: policy.max_cost,
                        });
                    } else if aliases > policy.max_aliases {
                        *first_budget_err = Some(GraphQlGuardError::AliasLimitExceeded {
                            aliases,
                            max: policy.max_aliases,
                        });
                    }
                }

                if let Some(slot) = states.get_mut(id) {
                    *slot = FragVisitState::Evaluated(FragmentMetrics {
                        rel_depth,
                        cost,
                        aliases,
                        expanded_nodes,
                        chain_depth,
                    });
                }
            }
        }
    }

    match states.get(root_id) {
        Some(FragVisitState::Evaluated(metrics)) => Ok(metrics),
        _ => Err(GraphQlGuardError::Malformed),
    }
}

/// فحص هيكلي مفهرَس لأي مقاطع غير مُشار إليها من العمليات (كشف الدورات والانتشارات غير المعرَّفة
/// وقنابل المقاطع الماسية) على المصفوفة نفسها دون أي تخصيصات إضافية.
fn validate_unvisited_fragment_indexed(
    root_id: usize,
    fragments: &FragmentRegistry<'_>,
    max_fragment_expansions: usize,
    states: &mut CopyHybridVec<FragVisitState, 32>,
) -> Result<(), GraphQlGuardError> {
    enum CheckFrame {
        Enter(usize),
        Exit(usize),
    }

    let mut stack: HybridStack<CheckFrame, 32> = HybridStack::new();
    stack.push(CheckFrame::Enter(root_id));

    while let Some(frame) = stack.pop() {
        match frame {
            CheckFrame::Enter(id) => match states.get(id).unwrap_or(FragVisitState::Unvisited) {
                FragVisitState::Evaluated(_) | FragVisitState::ExpandedOnly(_) => continue,
                FragVisitState::Visiting => {
                    let name = fragments.get(id).map_or("", |e| e.name);
                    return Err(GraphQlGuardError::CyclicFragment(
                        InlineLabel::from_str_trunc(name),
                    ));
                }
                FragVisitState::Unvisited => {
                    let entry = fragments.get(id).ok_or(GraphQlGuardError::Malformed)?;
                    if let Some(slot) = states.get_mut(id) {
                        *slot = FragVisitState::Visiting;
                    }
                    stack.push(CheckFrame::Exit(id));
                    for sp in entry.summary.spreads.as_slice().iter().rev() {
                        let child_id = fragments
                            .find_id(sp.name)
                            .ok_or(GraphQlGuardError::Malformed)?;
                        match states.get(child_id).unwrap_or(FragVisitState::Unvisited) {
                            FragVisitState::Visiting => {
                                return Err(GraphQlGuardError::CyclicFragment(
                                    InlineLabel::from_str_trunc(sp.name),
                                ));
                            }
                            FragVisitState::Evaluated(_) | FragVisitState::ExpandedOnly(_) => {}
                            FragVisitState::Unvisited => {
                                stack.push(CheckFrame::Enter(child_id));
                            }
                        }
                    }
                }
            },
            CheckFrame::Exit(id) => {
                if matches!(
                    states.get(id),
                    Some(FragVisitState::Evaluated(_) | FragVisitState::ExpandedOnly(_))
                ) {
                    continue;
                }
                let entry = fragments.get(id).ok_or(GraphQlGuardError::Malformed)?;
                let mut expanded = 1usize;
                for sp in entry.summary.spreads.as_slice() {
                    let child_id = fragments
                        .find_id(sp.name)
                        .ok_or(GraphQlGuardError::Malformed)?;
                    let child_expanded = match states.get(child_id) {
                        Some(FragVisitState::Evaluated(m)) => m.expanded_nodes,
                        Some(FragVisitState::ExpandedOnly(n)) => n,
                        _ => return Err(GraphQlGuardError::Malformed),
                    };
                    expanded = expanded.saturating_add(child_expanded);
                    if expanded > max_fragment_expansions {
                        return Err(GraphQlGuardError::FragmentExpansionExceeded {
                            expanded,
                            max: max_fragment_expansions,
                        });
                    }
                }
                if expanded > max_fragment_expansions {
                    return Err(GraphQlGuardError::FragmentExpansionExceeded {
                        expanded,
                        max: max_fragment_expansions,
                    });
                }
                if let Some(slot) = states.get_mut(id) {
                    *slot = FragVisitState::ExpandedOnly(expanded);
                }
            }
        }
    }

    Ok(())
}

/// يفحص وثيقة `GraphQL` كاملة وفق سياسة الإنتاج (تحليل ثابت بلا متغيرات وقت تشغيل):
/// - يفرض حدود العمق والأسماء المستعارة وكائنات الإدخال وحجب `Introspection` في تمريرة معجمية واحدة.
/// - يحلّل كل مقطع (`Fragment`) مرّة واحدة فقط على [`HybridStack`] دون استدعاء عودي.
/// - يكتشف **المقاطع الدائرية (`Cyclic Fragments`)** وقنابل المقاطع الماسية ويقيّم العمق والتكلفة
///   في تمريرة خطية مفهرَسة واحدة بصفر تخصيصات كومة للمسار الساخن ومسارات الرفض.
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

    let mut arena = MultiplierArena::default();
    let mut fragments = FragmentRegistry::new();
    let mut operations: HybridVec<ParsedOperation<'_>, 4> = HybridVec::new();
    let unbounded_var_multiplier = policy.max_cost.saturating_add(1);
    let mut pos = 0usize;

    while let Some(tok) = tokens.get(pos) {
        match tok {
            GqlToken::Ident("fragment") => {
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
                skip_directives(&tokens, &mut pos)?;
                let summary = parse_selection_set(&tokens, &mut pos, 0, &mut arena)?;
                fragments.insert(frag_name, summary)?;
            }
            GqlToken::Ident("query" | "mutation" | "subscription") => {
                pos += 1;
                if matches!(tokens.get(pos), Some(GqlToken::Ident(_))) {
                    pos += 1;
                }
                let var_defaults = if matches!(tokens.get(pos), Some(GqlToken::LParen)) {
                    parse_operation_variable_defaults(&tokens, &mut pos)?
                } else {
                    None
                };
                skip_directives(&tokens, &mut pos)?;
                let summary = parse_selection_set(&tokens, &mut pos, 0, &mut arena)?;
                operations.push(ParsedOperation {
                    summary,
                    var_defaults,
                });
            }
            GqlToken::LBrace => {
                let summary = parse_selection_set(&tokens, &mut pos, 0, &mut arena)?;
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

    let mut max_depth_seen = base_stats.max_depth_seen;
    let mut aliases_seen = 0usize;
    let mut estimated_cost = 0usize;
    let mut total_expanded_nodes = 0usize;
    let mut first_budget_err: Option<GraphQlGuardError> = None;

    let mut frag_states: CopyHybridVec<FragVisitState, 32> =
        CopyHybridVec::new(FragVisitState::Unvisited);
    if !fragments.is_empty() {
        frag_states.resize(fragments.len(), FragVisitState::Unvisited);
    }
    let mut evaluated_with_op_defaults = false;

    for (op_idx, op) in operations.iter().enumerate() {
        let var_defaults_ref = op.var_defaults.as_ref();
        max_depth_seen = max_depth_seen.max(op.summary.local_depth);
        aliases_seen = aliases_seen.saturating_add(op.summary.aliases);
        estimated_cost = estimated_cost.saturating_add(op.summary.eval_cost(
            &arena,
            var_defaults_ref,
            runtime_vars,
            unbounded_var_multiplier,
        ));

        if !op.summary.spreads.is_empty() {
            if op_idx > 0 && (var_defaults_ref.is_some() || evaluated_with_op_defaults) {
                frag_states.fill_all(FragVisitState::Unvisited);
            }
            for sp in op.summary.spreads.as_slice() {
                let root_id = fragments
                    .find_id(sp.name)
                    .ok_or(GraphQlGuardError::Malformed)?;
                let m = evaluate_fragment_indexed(
                    root_id,
                    &fragments,
                    &arena,
                    var_defaults_ref,
                    runtime_vars,
                    unbounded_var_multiplier,
                    policy,
                    &mut frag_states,
                    &mut first_budget_err,
                )?;
                let spread_depth = sp.depth_offset.saturating_add(m.rel_depth);
                if spread_depth > policy.max_depth && first_budget_err.is_none() {
                    first_budget_err = Some(GraphQlGuardError::DepthExceeded {
                        depth: spread_depth,
                        max: policy.max_depth,
                    });
                }
                max_depth_seen = max_depth_seen.max(spread_depth);
                let mult = sp.eval_multiplier(
                    &arena,
                    var_defaults_ref,
                    runtime_vars,
                    unbounded_var_multiplier,
                );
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
            evaluated_with_op_defaults = var_defaults_ref.is_some();
        }
    }

    // فحص أي مقاطع غير مستخدَمة من العمليات ضد الدورات والانتشارات غير المعرَّفة وقنابل التوسعة
    if !fragments.is_empty() {
        for frag_id in 0..fragments.len() {
            if matches!(frag_states.get(frag_id), Some(FragVisitState::Unvisited)) {
                validate_unvisited_fragment_indexed(
                    frag_id,
                    &fragments,
                    policy.max_fragment_expansions,
                    &mut frag_states,
                )?;
            }
        }
    }

    if let Some(err) = first_budget_err {
        return Err(err);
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
            introspection: IntrospectionPolicy::Disabled,
            field_suggestions: FieldSuggestionPolicy::Redact,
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

        // check_graphql_budget يسمح بـ __typename ويرفض الاستكشاف، ويسمح به فقط عند IntrospectionPolicy::Enabled
        let budget_ok = check_graphql_budget(ok, &policy).unwrap();
        assert_eq!(budget_ok.max_depth_seen, 2);
        let allow_policy = GraphQlGuardPolicy {
            introspection: IntrospectionPolicy::Enabled,
            ..policy
        };
        assert!(
            check_graphql_budget("query { __schema { types { name } } }", &allow_policy).is_ok()
        );
    }

    #[test]
    fn sanitize_graphql_error_returns_borrowed_subslices() {
        let leaked = r#"Cannot query field "salry" on type "User". Did you mean "salary"?"#;
        assert_eq!(
            sanitize_graphql_error(leaked, FieldSuggestionPolicy::Allow),
            leaked
        );
        assert_eq!(
            sanitize_graphql_error(leaked, FieldSuggestionPolicy::Redact),
            r#"Cannot query field "salry" on type "User"."#
        );

        let clean = r#"Variable "$id" of required type "ID!" was not provided."#;
        assert_eq!(
            sanitize_graphql_error(clean, FieldSuggestionPolicy::Redact),
            clean
        );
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

    #[test]
    fn nested_variable_multipliers_and_multi_operation_defaults_evaluate_accurately() {
        let policy = GraphQlGuardPolicy {
            max_depth: 8,
            max_aliases: 16,
            max_cost: 500,
            ..GraphQlGuardPolicy::default()
        };

        let nested = "\
            query Nested($a: Int = 2, $b: Int = 3, $c: Int = 4) { \
                orgs(first: $a) { \
                    teams(first: $b, limit: 2) { \
                        members(last: $c) { id name } \
                    } \
                } \
            }";

        // Fail-closed without runtime variables
        assert!(matches!(
            validate_graphql_document(nested, &policy),
            Err(GraphQlGuardError::CostExceeded { .. })
        ));

        // Exact multiplicative cost with runtime variables (empty map falls back to defaults):
        // orgs (1) + 2 * (teams (1) + 3 * (members (1) + 4 * 2)) = 1 + 2 * (1 + 3 * 9) = 1 + 56 = 57
        let empty_vars = HashMap::new();
        let report =
            validate_graphql_document_with_variables(nested, &empty_vars, &policy).unwrap();
        assert_eq!(report.estimated_cost, 57);
        assert_eq!(report.max_depth_seen, 4);

        // Multi-operation document reusing cleared op_memo with differing defaults on shared fragment
        let multi_op = "\
            query Small($n: Int = 2) { ...Shared } \
            query Larger($n: Int = 5) { ...Shared } \
            fragment Shared on Query { items(first: $n) { id } }";
        // Small: 1 + 2*1 = 3; Larger: 1 + 5*1 = 6; Total = 9
        let multi_report =
            validate_graphql_document_with_variables(multi_op, &empty_vars, &policy).unwrap();
        assert_eq!(multi_report.estimated_cost, 9);
    }

    #[test]
    fn spread_list_extend_from_preserves_all_spreads_in_o1_amortized_time() {
        let mk = |name: &'static str| FragmentSpread {
            name,
            depth_offset: 1,
            static_mult: 1,
            var_mults: None,
        };

        // (One, Many) appends in O(1) without shifting
        let mut lhs = SpreadList::One(mk("A"));
        lhs.extend_from(SpreadList::Many(vec![mk("B"), mk("C")]));
        let mut names: Vec<&str> = lhs.as_slice().iter().map(|s| s.name).collect();
        names.sort_unstable();
        assert_eq!(names, vec!["A", "B", "C"]);

        // (Many, Many) merges small-to-large while preserving all spreads
        let mut small = SpreadList::Many(vec![mk("D"), mk("E")]);
        small.extend_from(SpreadList::Many(vec![mk("F"), mk("G"), mk("H")]));
        let mut merged: Vec<&str> = small.as_slice().iter().map(|s| s.name).collect();
        merged.sort_unstable();
        assert_eq!(merged, vec!["D", "E", "F", "G", "H"]);
    }
}
