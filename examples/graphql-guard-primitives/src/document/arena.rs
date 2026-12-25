//! ساحات التخزين المسطّحة المضمَّنة على المكدس (`DocumentArena`) وشرائحها المضغوطة
//! (`ArenaSlice`) لتخزين أسماء المتغيرات، ومعاملات الترقيم، وسلاسل العوامل، وحدود التكلفة
//! المتغيرة، وانتشارات المقاطع بصفر تخصيصات كومة للاستعلامات الاعتيادية.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hash};
use std::num::NonZeroU32;

use crate::policy::GraphQlGuardError;
use crate::stack::CopyHybridVec;

/// شريحة مضغوطة `(start, len)` تشير إلى نطاق متجاور داخل إحدى ساحات [`DocumentArena`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct ArenaSlice {
    pub(super) start: u32,
    pub(super) len: u32,
}

impl ArenaSlice {
    #[inline]
    pub(super) fn empty_at(start: usize) -> Result<Self, GraphQlGuardError> {
        let start = u32::try_from(start).map_err(|_| GraphQlGuardError::Malformed)?;
        Ok(Self { start, len: 0 })
    }

    #[inline]
    pub(super) const fn is_empty(self) -> bool {
        self.len == 0
    }

    #[inline]
    pub(super) fn range(self) -> std::ops::Range<usize> {
        let start = self.start as usize;
        start..start.saturating_add(self.len as usize)
    }

    #[inline]
    pub(super) fn extend_to(&mut self, new_end: usize) -> Result<(), GraphQlGuardError> {
        let start = self.start as usize;
        let len = new_end
            .checked_sub(start)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(GraphQlGuardError::Malformed)?;
        self.len = len;
        Ok(())
    }
}

/// معرّف مضغوط لمعامل مضاعفة متغيّر داخل ساحة الوثيقة المسطّحة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MultiplierId(u32);

/// معرّف مضغوط لعقدة سلسلة معاملات داخل ساحة الوثيقة (يستفيد من تحسين `Option<NonZeroU32>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FactorListId(NonZeroU32);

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
pub(super) struct VarDefaults<'a> {
    entries: CopyHybridVec<(&'a str, usize), 8>,
}

impl<'a> VarDefaults<'a> {
    #[inline]
    pub(super) fn new() -> Self {
        Self {
            entries: CopyHybridVec::new(("", 0)),
        }
    }

    #[inline]
    pub(super) fn insert(&mut self, name: &'a str, value: usize) {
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
    pub(super) fn get(&self, name: &str) -> Option<usize> {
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

/// معامل مضاعفة الترقيم لحقل واحد (`first` / `last` / `limit`): إما ثابت صحيح فقط (صفر تخصيص)
/// أو معرّف مضغوط (`Copy`) داخل [`DocumentArena`] يُحسَم لكل عملية دون إعادة تحليل المقاطع.
#[derive(Debug, Clone, Copy)]
pub(super) enum FieldMultiplier {
    Static(usize),
    Dynamic(MultiplierId),
}

impl FieldMultiplier {
    pub(super) const fn one() -> Self {
        Self::Static(1)
    }
}

/// حدّ تكلفة مؤجَّل يعتمد على معاملات متغيّرة (`$var`)، يُخزَّن في ساحة مسطّحة داخل [`DocumentArena`].
#[derive(Debug, Clone, Copy)]
pub(super) struct VarCostTerm {
    pub(super) static_cost: usize,
    pub(super) factors: Option<FactorListId>,
}

/// انتشار مقطع مضغوط (`Copy`) يُخزَّن في ساحة مسطّحة داخل [`DocumentArena`].
#[derive(Debug, Clone, Copy)]
pub(super) struct FragmentSpread<'a> {
    pub(super) name: &'a str,
    pub(super) depth_offset: usize,
    pub(super) static_mult: usize,
    pub(super) var_mults: Option<FactorListId>,
}

/// ساحة مسطّحة مضمَّنة على المكدس على نطاق الوثيقة لتخزين أسماء المتغيّرات ومعاملات الترقيم
/// وسلاسل العوامل وحدود التكلفة المتغيّرة وانتشارات المقاطع بصفر `Vec` لكل عقدة وصفر تخصيصات كومة
/// للاستعلامات الاعتيادية.
pub(super) struct DocumentArena<'a> {
    pub(super) var_names: CopyHybridVec<&'a str, 16>,
    multipliers: CopyHybridVec<FieldMultiplierEntry, 16>,
    factor_nodes: CopyHybridVec<FactorNode, 32>,
    pub(super) var_cost_terms: CopyHybridVec<VarCostTerm, 32>,
    pub(super) spreads: CopyHybridVec<FragmentSpread<'a>, 32>,
}

impl Default for DocumentArena<'_> {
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
            var_cost_terms: CopyHybridVec::new(VarCostTerm {
                static_cost: 0,
                factors: None,
            }),
            spreads: CopyHybridVec::new(FragmentSpread {
                name: "",
                depth_offset: 0,
                static_mult: 1,
                var_mults: None,
            }),
        }
    }
}

impl<'a> DocumentArena<'a> {
    pub(super) fn push_multiplier(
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

    pub(super) fn push_factor(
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

    pub(super) fn push_var_cost_term(
        &mut self,
        slice: &mut ArenaSlice,
        term: VarCostTerm,
    ) -> Result<(), GraphQlGuardError> {
        self.var_cost_terms.push(term);
        slice.extend_to(self.var_cost_terms.len())
    }

    pub(super) fn push_spread(
        &mut self,
        slice: &mut ArenaSlice,
        spread: FragmentSpread<'a>,
    ) -> Result<(), GraphQlGuardError> {
        self.spreads.push(spread);
        slice.extend_to(self.spreads.len())
    }

    fn resolve_multiplier<K, S>(
        &self,
        id: MultiplierId,
        var_defaults: Option<&VarDefaults<'a>>,
        runtime_vars: Option<&HashMap<K, usize, S>>,
        unbounded_var_multiplier: usize,
    ) -> usize
    where
        K: Borrow<str> + Eq + Hash,
        S: BuildHasher,
    {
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

    pub(super) fn eval_factors<K, S>(
        &self,
        initial: usize,
        mut factors: Option<FactorListId>,
        var_defaults: Option<&VarDefaults<'a>>,
        runtime_vars: Option<&HashMap<K, usize, S>>,
        unbounded_var_multiplier: usize,
    ) -> usize
    where
        K: Borrow<str> + Eq + Hash,
        S: BuildHasher,
    {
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

    pub(super) fn eval_spread_multiplier<K, S>(
        &self,
        spread: FragmentSpread<'a>,
        var_defaults: Option<&VarDefaults<'a>>,
        runtime_vars: Option<&HashMap<K, usize, S>>,
        unbounded_var_multiplier: usize,
    ) -> usize
    where
        K: Borrow<str> + Eq + Hash,
        S: BuildHasher,
    {
        self.eval_factors(
            spread.static_mult.max(1),
            spread.var_mults,
            var_defaults,
            runtime_vars,
            unbounded_var_multiplier,
        )
    }
}

/// ملخص مجموعة اختيار مضغوط (`Copy`) يشير إلى شرائح متجاورة داخل [`DocumentArena`] بصفر `Vec`.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct SelectionSummary {
    pub(super) local_depth: usize,
    pub(super) field_cost: usize,
    pub(super) var_cost_terms: ArenaSlice,
    pub(super) aliases: usize,
    pub(super) spreads: ArenaSlice,
}

impl SelectionSummary {
    pub(super) fn with_depth(
        local_depth: usize,
        arena: &DocumentArena<'_>,
    ) -> Result<Self, GraphQlGuardError> {
        Ok(Self {
            local_depth,
            field_cost: 0,
            var_cost_terms: ArenaSlice::empty_at(arena.var_cost_terms.len())?,
            aliases: 0,
            spreads: ArenaSlice::empty_at(arena.spreads.len())?,
        })
    }

    pub(super) fn eval_cost<'a, K, S>(
        &self,
        arena: &DocumentArena<'a>,
        var_defaults: Option<&VarDefaults<'a>>,
        runtime_vars: Option<&HashMap<K, usize, S>>,
        unbounded_var_multiplier: usize,
    ) -> usize
    where
        K: Borrow<str> + Eq + Hash,
        S: BuildHasher,
    {
        let mut total = self.field_cost;
        for idx in self.var_cost_terms.range() {
            let Some(term) = arena.var_cost_terms.get(idx) else {
                break;
            };
            total = total.saturating_add(arena.eval_factors(
                term.static_cost,
                term.factors,
                var_defaults,
                runtime_vars,
                unbounded_var_multiplier,
            ));
        }
        total
    }

    /// يدمج ملخص مجموعة الاختيار الابنة داخل الأب في موضعها داخل [`DocumentArena`]
    /// بزمن `O(1)` لتمديد الشريحة وبصفر تخصيصات متجهات لكل عقدة.
    pub(super) fn merge_child(
        &mut self,
        child: SelectionSummary,
        multiplier: Option<FieldMultiplier>,
        arena: &mut DocumentArena<'_>,
    ) -> Result<(), GraphQlGuardError> {
        self.local_depth = self.local_depth.max(child.local_depth);
        self.aliases = self.aliases.saturating_add(child.aliases);

        match multiplier {
            None => {
                self.field_cost = self.field_cost.saturating_add(child.field_cost);
            }
            Some(FieldMultiplier::Static(static_min)) => {
                let factor = static_min.max(1);
                self.field_cost = self
                    .field_cost
                    .saturating_add(child.field_cost.saturating_mul(factor));
                if factor != 1 {
                    for idx in child.var_cost_terms.range() {
                        if let Some(term) = arena.var_cost_terms.get_mut(idx) {
                            term.static_cost = term.static_cost.saturating_mul(factor);
                        }
                    }
                    for idx in child.spreads.range() {
                        if let Some(sp) = arena.spreads.get_mut(idx) {
                            sp.static_mult = sp.static_mult.saturating_mul(factor);
                        }
                    }
                }
            }
            Some(FieldMultiplier::Dynamic(mult_id)) => {
                for idx in child.var_cost_terms.range() {
                    if let Some(existing) = arena.var_cost_terms.get(idx) {
                        let next_factors = arena.push_factor(mult_id, existing.factors)?;
                        if let Some(slot) = arena.var_cost_terms.get_mut(idx) {
                            slot.factors = Some(next_factors);
                        }
                    }
                }
                if child.field_cost > 0 {
                    let factors = arena.push_factor(mult_id, None)?;
                    arena.var_cost_terms.push(VarCostTerm {
                        static_cost: child.field_cost,
                        factors: Some(factors),
                    });
                }
                for idx in child.spreads.range() {
                    if let Some(existing) = arena.spreads.get(idx) {
                        let next_mults = arena.push_factor(mult_id, existing.var_mults)?;
                        if let Some(slot) = arena.spreads.get_mut(idx) {
                            slot.var_mults = Some(next_mults);
                        }
                    }
                }
            }
        }

        self.var_cost_terms.extend_to(arena.var_cost_terms.len())?;
        self.spreads.extend_to(arena.spreads.len())?;
        Ok(())
    }
}
