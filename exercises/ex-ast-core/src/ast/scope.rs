//! مكدس النطاقات الخالي من النسخ مع حارس RAII (`ScopeStack` / `ScopeGuard`).

use std::ops::{Deref, DerefMut};

/// مكدس نطاقات بإضافة فقط (append-only) لتتبّع الارتباطات النشطة أو المظلَّلة `(name, value)`
/// دون أي نسخ للـ `Vec` عند دخول الكتل المتداخلة.
pub(super) struct ScopeStack<T = bool> {
    entries: Vec<(String, T)>,
    scope_checkpoints: Vec<usize>,
}

impl<T> Default for ScopeStack<T> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            scope_checkpoints: Vec::new(),
        }
    }
}

/// حارس RAII يقتطع [`ScopeStack`] عند الخروج من النطاق في زمن O(1) حتى مع العودة المبكرة.
pub(super) struct ScopeGuard<'a, T = bool> {
    stack: &'a mut ScopeStack<T>,
    checkpoint: usize,
}

impl<T> ScopeStack<T> {
    pub(super) fn new() -> Self {
        Self {
            entries: Vec::new(),
            scope_checkpoints: vec![0],
        }
    }

    /// يفتح نطاقًا متداخلًا جديدًا يعيد الحالة تلقائيًا عند سقوط [`ScopeGuard`].
    pub(super) fn push_scope(&mut self) -> ScopeGuard<'_, T> {
        let checkpoint = self.entries.len();
        self.scope_checkpoints.push(checkpoint);
        ScopeGuard {
            stack: self,
            checkpoint,
        }
    }

    fn current_checkpoint(&self) -> usize {
        self.scope_checkpoints.last().copied().unwrap_or(0)
    }

    /// يسجّل ربطًا جديدًا في قمة المكدس.
    pub(super) fn bind(&mut self, name: String, value: T) {
        self.entries.push((name, value));
    }

    /// يستعلم بالمرجع عن أحدث قيمة مسجّلة للمعرّف في المكدس.
    pub(super) fn lookup_ref(&self, ident: &proc_macro2::Ident) -> Option<&T> {
        for (entry_name, value) in self.entries.iter().rev() {
            if super::ident_eq(ident, entry_name) {
                return Some(value);
            }
        }
        None
    }
}

impl<T: Copy> ScopeStack<T> {
    /// يحدّث قيمة متغيّر مُعاد تعيينه (`Expr::Assign`):
    /// - إن كان الربط في النطاق الحالي، يحدّثه في مكانه دائمًا.
    /// - إن كان الربط في نطاق خارجي وقرّرت الدالة `should_update_outer(old, new)` نفوذ التحديث،
    ///   يحدّثه في مكانه؛ وإلا يضيف تظليلًا موضعيًا داخل النطاق الحالي.
    pub(super) fn assign_with<F>(&mut self, name: &str, value: T, should_update_outer: F)
    where
        F: FnOnce(T, T) -> bool,
    {
        let current_cp = self.current_checkpoint();
        if let Some((idx, (_, entry_val))) = self
            .entries
            .iter_mut()
            .enumerate()
            .rev()
            .find(|(_, (entry_name, _))| entry_name == name)
        {
            if idx >= current_cp || should_update_outer(*entry_val, value) {
                *entry_val = value;
            } else {
                self.entries.push((name.to_string(), value));
            }
        } else {
            self.entries.push((name.to_string(), value));
        }
    }

    /// يستعلم عن أحدث قيمة مسجّلة للمعرّف في المكدس.
    pub(super) fn lookup(&self, ident: &proc_macro2::Ident) -> Option<T> {
        for (entry_name, value) in self.entries.iter().rev() {
            if super::ident_eq(ident, entry_name) {
                return Some(*value);
            }
        }
        None
    }
}

impl ScopeStack<bool> {
    /// يحدّث حالة التلوّث الثنائية لمتغيّر مُعاد تعيينه (`Expr::Assign`).
    pub(super) fn assign(&mut self, name: &str, active: bool) {
        self.assign_with(name, active, |_, new_active| new_active);
    }

    /// يتحقق مما إذا كان المعرّف نشطًا حاليًا وفق أحدث ربط غير مظلَّل في المكدس.
    pub(super) fn is_ident_active(&self, ident: &proc_macro2::Ident) -> bool {
        self.lookup(ident).unwrap_or(false)
    }
}

impl<T> Deref for ScopeGuard<'_, T> {
    type Target = ScopeStack<T>;

    fn deref(&self) -> &Self::Target {
        self.stack
    }
}

impl<T> DerefMut for ScopeGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.stack
    }
}

impl<T> Drop for ScopeGuard<'_, T> {
    fn drop(&mut self) {
        self.stack.entries.truncate(self.checkpoint);
        self.stack.scope_checkpoints.pop();
    }
}
