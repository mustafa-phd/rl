//! مكدس النطاقات المعجمي الخالي من النسخ مع حارس RAII (`LexicalScopeStack` / `ScopeGuard`).

use std::ops::{Deref, DerefMut};

use crate::shared::strip_raw_ident_str;

/// مكدس نطاقات معجمي بإضافة فقط (append-only) لتتبّع الارتباطات النشطة أو المظلَّلة `(name, value)`
/// دون أي نسخ للـ `Vec` عند دخول الكتل المتداخلة.
#[derive(Clone)]
pub struct LexicalScopeStack<T = bool> {
    names: Vec<String>,
    values: Vec<T>,
    scope_checkpoints: Vec<usize>,
}

/// اسم بديل متوافق للخلف لـ [`LexicalScopeStack`].
pub type ScopeStack<T = bool> = LexicalScopeStack<T>;

impl<T> Default for LexicalScopeStack<T> {
    fn default() -> Self {
        Self {
            names: Vec::new(),
            values: Vec::new(),
            scope_checkpoints: Vec::new(),
        }
    }
}

/// حارس RAII يقتطع [`LexicalScopeStack`] عند الخروج من النطاق في زمن O(1) حتى مع العودة المبكرة.
pub struct ScopeGuard<'a, T = bool> {
    stack: &'a mut LexicalScopeStack<T>,
    checkpoint: usize,
}

impl<T> LexicalScopeStack<T> {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.names.len()
    }

    #[must_use]
    pub fn names(&self) -> &[String] {
        &self.names
    }

    #[must_use]
    pub fn values(&self) -> &[T] {
        &self.values
    }

    /// يدخل نطاقًا جديدًا ويعيد نقطة الاستعادة (`checkpoint`) للاستخدام اليدوي مع [`Self::leave_scope`].
    #[must_use]
    pub fn enter_scope(&mut self) -> usize {
        let checkpoint = self.names.len();
        self.scope_checkpoints.push(checkpoint);
        checkpoint
    }

    /// يغادر النطاق الحالي ويقتطع الارتباطات المضافة بعد `checkpoint` في زمن O(1).
    pub fn leave_scope(&mut self, checkpoint: usize) {
        self.names.truncate(checkpoint);
        self.values.truncate(checkpoint);
        self.scope_checkpoints.pop();
    }

    /// يفتح نطاقًا متداخلًا جديدًا يعيد الحالة تلقائيًا عند سقوط [`ScopeGuard`].
    pub fn push_scope(&mut self) -> ScopeGuard<'_, T> {
        let checkpoint = self.enter_scope();
        ScopeGuard {
            stack: self,
            checkpoint,
        }
    }

    /// ينفّذ الإغلاق `f` داخل نطاق متداخل مع اقتطاع تلقائي للارتباطات عند الخروج.
    pub fn in_scope<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        let mut guard = self.push_scope();
        f(&mut guard)
    }

    fn current_checkpoint(&self) -> usize {
        self.scope_checkpoints.last().copied().unwrap_or(0)
    }

    /// يسجّل ربطًا جديدًا في قمة المكدس.
    pub fn bind(&mut self, name: String, value: T) {
        self.names.push(name);
        self.values.push(value);
    }

    /// يستعلم بالمرجع عن أحدث قيمة مسجّلة للمعرّف في المكدس.
    #[must_use]
    pub fn lookup_ref(&self, ident: &proc_macro2::Ident) -> Option<&T> {
        for (idx, entry_name) in self.names.iter().enumerate().rev() {
            if super::ident_eq(ident, entry_name) {
                return self.values.get(idx);
            }
        }
        None
    }

    /// يستعلم بالمرجع عن أحدث قيمة مسجّلة لاسم نصّي (مع إزالة بادئة `r#`) في المكدس.
    #[must_use]
    pub fn lookup_str_ref(&self, name: &str) -> Option<&T> {
        let clean = strip_raw_ident_str(name);
        self.names
            .iter()
            .enumerate()
            .rev()
            .find(|(_, entry_name)| entry_name.as_str() == clean)
            .and_then(|(idx, _)| self.values.get(idx))
    }

    /// يعيد مرجعًا قابلًا للتعديل لأحدث ربط مطابق لـ `name` في المكدس.
    pub fn lookup_str_mut(&mut self, name: &str) -> Option<&mut T> {
        let clean = strip_raw_ident_str(name);
        let idx = self
            .names
            .iter()
            .enumerate()
            .rev()
            .find(|(_, entry_name)| entry_name.as_str() == clean)
            .map(|(idx, _)| idx)?;
        self.values.get_mut(idx)
    }

    /// يحدّث أحدث ربط قائم لـ `name` في مكانه، أو يضيف ربطًا جديدًا إن لم يوجد.
    pub fn update_existing_or_bind(&mut self, name: &str, value: T) {
        let clean = strip_raw_ident_str(name);
        if let Some(slot) = self.lookup_str_mut(clean) {
            *slot = value;
        } else {
            self.bind(clean.to_owned(), value);
        }
    }
}

impl<T: Copy> LexicalScopeStack<T> {
    /// يحدّث قيمة متغيّر مُعاد تعيينه (`Expr::Assign`):
    /// - إن كان الربط في النطاق الحالي، يحدّثه في مكانه دائمًا.
    /// - إن كان الربط في نطاق خارجي وقرّرت الدالة `should_update_outer(old, new)` نفوذ التحديث،
    ///   يحدّثه في مكانه؛ وإلا يضيف تظليلًا موضعيًا داخل النطاق الحالي.
    pub fn assign_with<F>(&mut self, name: &str, value: T, should_update_outer: F)
    where
        F: FnOnce(T, T) -> bool,
    {
        let clean = strip_raw_ident_str(name);
        let current_cp = self.current_checkpoint();
        if let Some(idx) = self
            .names
            .iter()
            .enumerate()
            .rev()
            .find(|(_, entry_name)| entry_name.as_str() == clean)
            .map(|(idx, _)| idx)
        {
            if idx >= current_cp || should_update_outer(self.values[idx], value) {
                self.values[idx] = value;
            } else {
                self.bind(clean.to_owned(), value);
            }
        } else {
            self.bind(clean.to_owned(), value);
        }
    }

    /// يستعلم عن أحدث قيمة مسجّلة للمعرّف في المكدس.
    #[must_use]
    pub fn lookup(&self, ident: &proc_macro2::Ident) -> Option<T> {
        self.lookup_ref(ident).copied()
    }

    /// يستعلم عن أحدث قيمة مسجّلة لاسم نصّي في المكدس.
    #[must_use]
    pub fn lookup_str(&self, name: &str) -> Option<T> {
        self.lookup_str_ref(name).copied()
    }

    /// يربط جميع المعرّفات المستخرجة من النمط `pat` بالقيمة `value`.
    pub fn bind_pat(&mut self, pat: &syn::Pat, value: T) {
        let mut names = Vec::new();
        super::collect_pat_idents(pat, &mut names);
        for name in names {
            self.bind(name, value);
        }
    }
}

impl LexicalScopeStack<bool> {
    /// يحدّث حالة التلوّث الثنائية لمتغيّر مُعاد تعيينه (`Expr::Assign`).
    pub fn assign(&mut self, name: &str, active: bool) {
        self.assign_with(name, active, |_, new_active| new_active);
    }

    /// يتحقق مما إذا كان المعرّف نشطًا حاليًا وفق أحدث ربط غير مظلَّل في المكدس.
    #[must_use]
    pub fn is_ident_active(&self, ident: &proc_macro2::Ident) -> bool {
        self.lookup(ident).unwrap_or(false)
    }

    /// يتحقق مما إذا كان الاسم النصّي نشطًا حاليًا وفق أحدث ربط غير مظلَّل في المكدس.
    #[must_use]
    pub fn is_str_active(&self, name: &str) -> bool {
        self.lookup_str(name).unwrap_or(false)
    }
}

impl<T> Deref for ScopeGuard<'_, T> {
    type Target = LexicalScopeStack<T>;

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
        self.stack.names.truncate(self.checkpoint);
        self.stack.values.truncate(self.checkpoint);
        self.stack.scope_checkpoints.pop();
    }
}
