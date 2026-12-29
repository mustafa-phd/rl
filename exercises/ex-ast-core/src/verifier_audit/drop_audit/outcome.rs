//! شبكة حالات التصفير (`DropOutcome`) ومسارات العودة المبكرة داخل تحليل `Drop::drop`.

use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::verifier_audit) enum FieldScrubState {
    Unscrubbed = 0,
    PendingVolatileZero = 1,
    Scrubbed = 2,
}

#[derive(Clone, Default)]
pub(super) struct EarlyReturnState<'a> {
    pub(super) fields: HashMap<&'a str, FieldScrubState>,
    pub(super) has_fence: bool,
}

impl<'a> EarlyReturnState<'a> {
    pub(super) fn state(&self, field: &str) -> FieldScrubState {
        self.fields
            .get(field)
            .copied()
            .unwrap_or(FieldScrubState::Unscrubbed)
    }

    pub(super) fn meet(self, other: Self) -> Self {
        Self {
            fields: intersect_field_maps(&self.fields, &other.fields),
            has_fence: self.has_fence && other.has_fence,
        }
    }

    pub(super) fn after_prefix(
        self,
        prefix_fields: &HashMap<&'a str, FieldScrubState>,
        prefix_has_fence: bool,
    ) -> Self {
        let mut combined = prefix_fields.clone();
        if self.has_fence {
            for st in combined.values_mut() {
                if *st == FieldScrubState::PendingVolatileZero {
                    *st = FieldScrubState::Scrubbed;
                }
            }
        }
        for (field, st) in self.fields {
            if st != FieldScrubState::Unscrubbed {
                combined
                    .entry(field)
                    .and_modify(|cur| *cur = (*cur).max(st))
                    .or_insert(st);
            }
        }
        Self {
            fields: combined,
            has_fence: prefix_has_fence || self.has_fence,
        }
    }
}

pub(super) fn intersect_field_maps<'a>(
    a: &HashMap<&'a str, FieldScrubState>,
    b: &HashMap<&'a str, FieldScrubState>,
) -> HashMap<&'a str, FieldScrubState> {
    let mut fields = HashMap::new();
    for (&field, &st_a) in a {
        let st_b = b.get(field).copied().unwrap_or(FieldScrubState::Unscrubbed);
        let merged = st_a.min(st_b);
        if merged != FieldScrubState::Unscrubbed {
            fields.insert(field, merged);
        }
    }
    fields
}

pub(super) fn merge_early_returns<'a>(
    a: Option<EarlyReturnState<'a>>,
    b: Option<EarlyReturnState<'a>>,
) -> Option<EarlyReturnState<'a>> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.meet(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

#[derive(Default)]
pub(super) struct DropOutcome<'a> {
    /// حالة تصفير كل حقل بالترتيب الزمني (الغائب = `Unscrubbed`).
    pub(super) fields: HashMap<&'a str, FieldScrubState>,
    /// هل ينفّذ هذا التعبير `compiler_fence(...)` دون شروط (يرقّي `PendingVolatileZero` السابقة إلى `Scrubbed`).
    pub(super) has_fence: bool,
    /// هل ينتهي هذا التعبير بإنهاء مبكر (`return`/`break`/`continue`)؟
    pub(super) exits_early: bool,
    /// هل يمكن لأي مسار داخل هذا التعبير الخروج مبكرًا من حلقة (`break`/`continue`/`return`)؟
    pub(super) may_exit_loop: bool,
    /// الحد الأدنى لحالة التصفير عبر جميع مسارات `return` المبكرة.
    pub(super) early_return: Option<EarlyReturnState<'a>>,
}

impl<'a> DropOutcome<'a> {
    pub(super) fn state(&self, field: &str) -> FieldScrubState {
        self.fields
            .get(field)
            .copied()
            .unwrap_or(FieldScrubState::Unscrubbed)
    }

    pub(super) fn final_state(&self, field: &str) -> FieldScrubState {
        match &self.early_return {
            Some(er) if self.exits_early => er.state(field),
            Some(er) => self.state(field).min(er.state(field)),
            None => self.state(field),
        }
    }

    pub(super) fn match_arm_state(&self, field: &str) -> FieldScrubState {
        match &self.early_return {
            Some(er) if er.state(field) != FieldScrubState::Scrubbed => FieldScrubState::Unscrubbed,
            Some(_) if self.exits_early => FieldScrubState::Scrubbed,
            _ => self.state(field),
        }
    }

    pub(super) fn record_return_exit(&mut self) {
        let ret_state = EarlyReturnState {
            fields: self.fields.clone(),
            has_fence: self.has_fence,
        };
        self.early_return = merge_early_returns(self.early_return.take(), Some(ret_state));
        self.exits_early = true;
        self.may_exit_loop = true;
    }

    pub(super) fn into_callee_outcome(self) -> Self {
        let (fields, has_fence) = match self.early_return {
            Some(er) if self.exits_early => (er.fields, er.has_fence),
            Some(er) => (
                intersect_field_maps(&self.fields, &er.fields),
                self.has_fence && er.has_fence,
            ),
            None => (self.fields, self.has_fence),
        };
        Self {
            fields,
            has_fence,
            exits_early: false,
            may_exit_loop: false,
            early_return: None,
        }
    }

    pub(super) fn set_state(&mut self, field: &'a str, st: FieldScrubState) {
        if st == FieldScrubState::Unscrubbed {
            return;
        }
        self.fields
            .entry(field)
            .and_modify(|cur| *cur = (*cur).max(st))
            .or_insert(st);
    }

    pub(super) fn mark_scrubbed(&mut self, field: &'a str) {
        self.set_state(field, FieldScrubState::Scrubbed);
    }

    pub(super) fn mark_pending_volatile(&mut self, field: &'a str) {
        self.set_state(field, FieldScrubState::PendingVolatileZero);
    }

    pub(super) fn promote_pending(&mut self) {
        for st in self.fields.values_mut() {
            if *st == FieldScrubState::PendingVolatileZero {
                *st = FieldScrubState::Scrubbed;
            }
        }
    }

    pub(super) fn seq(mut self, next: Self) -> Self {
        if self.exits_early {
            return self;
        }
        if let Some(next_er) = next.early_return {
            let combined_er = next_er.after_prefix(&self.fields, self.has_fence);
            self.early_return = merge_early_returns(self.early_return, Some(combined_er));
        }
        if next.has_fence {
            self.promote_pending();
        }
        for (field, st) in next.fields {
            self.set_state(field, st);
        }
        self.has_fence |= next.has_fence;
        self.exits_early = next.exits_early;
        self.may_exit_loop |= next.may_exit_loop;
        self
    }

    pub(super) fn intersect(self, other: Self) -> Self {
        let may_exit_loop = self.may_exit_loop || other.may_exit_loop;
        let early_return = merge_early_returns(self.early_return, other.early_return);
        if self.exits_early && !other.exits_early {
            return Self {
                may_exit_loop,
                early_return,
                ..other
            };
        }
        if other.exits_early && !self.exits_early {
            return Self {
                may_exit_loop,
                early_return,
                ..self
            };
        }
        let fields = intersect_field_maps(&self.fields, &other.fields);
        Self {
            fields,
            has_fence: self.has_fence && other.has_fence,
            exits_early: self.exits_early && other.exits_early,
            may_exit_loop,
            early_return,
        }
    }
}

pub(super) fn is_compound_assign_op(op: &syn::BinOp) -> bool {
    matches!(
        op,
        syn::BinOp::AddAssign(_)
            | syn::BinOp::SubAssign(_)
            | syn::BinOp::MulAssign(_)
            | syn::BinOp::DivAssign(_)
            | syn::BinOp::RemAssign(_)
            | syn::BinOp::BitXorAssign(_)
            | syn::BinOp::BitAndAssign(_)
            | syn::BinOp::BitOrAssign(_)
            | syn::BinOp::ShlAssign(_)
            | syn::BinOp::ShrAssign(_)
    )
}
