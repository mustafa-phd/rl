//! سجل المقاطع ومساعدات تحليل معاملات الحقول والقيم الافتراضية للمتغيّرات في `GraphQL`.

use std::collections::HashMap;

use crate::policy::GraphQlGuardError;
use crate::stack::{CopyHybridVec, HybridVec};

use super::arena::{DocumentArena, FieldMultiplier, SelectionSummary, VarDefaults};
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

    pub(super) fn insert(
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

pub(super) fn skip_paren_group(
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
pub(super) fn parse_operation_variable_defaults<'a>(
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
pub(super) fn parse_field_args_multiplier<'a>(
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

pub(super) fn skip_directives(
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
