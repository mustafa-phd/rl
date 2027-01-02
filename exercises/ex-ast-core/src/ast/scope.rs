//! مكدس النطاقات المعجمي الخالي من النسخ مع حارس RAII (`LexicalScopeStack` / `ScopeGuard`).

use std::ops::{Deref, DerefMut};

use crate::shared::strip_raw_ident_str;

enum SinglePatKind<'a> {
    Wild,
    Ident(&'a syn::Ident),
    Complex,
}

fn unwrap_single_pat_ident(mut pat: &syn::Pat) -> SinglePatKind<'_> {
    loop {
        match pat {
            syn::Pat::Wild(_) => return SinglePatKind::Wild,
            syn::Pat::Ident(pi) if pi.subpat.is_none() => return SinglePatKind::Ident(&pi.ident),
            syn::Pat::Type(pt) => pat = &pt.pat,
            syn::Pat::Reference(pr) => pat = &pr.pat,
            syn::Pat::Paren(pp) => pat = &pp.pat,
            _ => return SinglePatKind::Complex,
        }
    }
}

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

    /// يدخل نطاقًا جديدًا ويعيد نقطة الاستعادة (`checkpoint`) للاستخدام الداخلي فقط.
    #[must_use]
    fn enter_scope(&mut self) -> usize {
        let checkpoint = self.names.len();
        self.scope_checkpoints.push(checkpoint);
        checkpoint
    }

    /// يغادر النطاق الحالي ويقتطع الارتباطات المضافة بعد `checkpoint` في زمن O(1).
    fn leave_scope(&mut self, checkpoint: usize) {
        self.names.truncate(checkpoint);
        self.values.truncate(checkpoint);
        self.scope_checkpoints.pop();
    }

    /// يفتح إطار نطاق جديدًا للمشّاءات القائمة على الاستدعاءات (`on_scope_enter`/`on_scope_exit`).
    pub fn push_frame(&mut self) {
        let _ = self.enter_scope();
    }

    /// يغلق أحدث إطار نطاق مفتوح عبر [`Self::push_frame`] ويقتطع ارتباطاته في زمن O(1).
    pub fn pop_frame(&mut self) {
        if let Some(checkpoint) = self.scope_checkpoints.pop() {
            self.names.truncate(checkpoint);
            self.values.truncate(checkpoint);
        }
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

    /// يربط معرّفًا مفردًا بعد تطبيع بادئة `r#` مع تجاهل `_`.
    pub fn bind_ident(&mut self, ident: &proc_macro2::Ident, value: T) {
        if ident != "_" {
            self.bind(super::ident_name(ident), value);
        }
    }

    /// يعيد `true` إذا كان الاسم النصّي (بعد إزالة `r#`) مسجّلًا في أي إطار نشط.
    #[must_use]
    pub fn contains_str(&self, name: &str) -> bool {
        self.lookup_str_ref(name).is_some()
    }

    /// يعيد `true` إذا كان المعرّف مسجّلًا في أي إطار نشط.
    #[must_use]
    pub fn contains_ident(&self, ident: &proc_macro2::Ident) -> bool {
        self.lookup_ref(ident).is_some()
    }

    /// يربط جميع المعرّفات المستخرجة من النمط `pat` بقيمة يُنتجها الإغلاق `make_value(name)`.
    pub fn bind_pat_with<F>(&mut self, pat: &syn::Pat, mut make_value: F)
    where
        F: FnMut(&str) -> T,
    {
        match unwrap_single_pat_ident(pat) {
            SinglePatKind::Wild => return,
            SinglePatKind::Ident(ident) => {
                if ident != "_" {
                    let name = super::ident_name(ident);
                    let value = make_value(&name);
                    self.bind(name, value);
                }
                return;
            }
            SinglePatKind::Complex => {}
        }
        let mut names = Vec::new();
        super::collect_pat_idents(pat, &mut names);
        for name in names {
            let value = make_value(&name);
            self.bind(name, value);
        }
    }

    /// يربط معرّفات جملة `let` المحلية (`syn::Local`) بقيمة مشتقة من `local` عبر الإغلاق `resolve`.
    pub fn bind_local_with<F>(&mut self, local: &syn::Local, resolve: F)
    where
        F: FnOnce(&Self, &syn::Local) -> T,
        T: Clone,
    {
        let value = resolve(self, local);
        match unwrap_single_pat_ident(&local.pat) {
            SinglePatKind::Wild => return,
            SinglePatKind::Ident(ident) => {
                if ident != "_" {
                    self.bind(super::ident_name(ident), value);
                }
                return;
            }
            SinglePatKind::Complex => {}
        }
        self.bind_pat_with(&local.pat, |_| value.clone());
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
            && let Some(slot) = self.values.get_mut(idx)
        {
            if idx >= current_cp || should_update_outer(*slot, value) {
                *slot = value;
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
        self.bind_pat_with(pat, |_| value);
    }
}

/// حارس RAII لنطاق داخل `RefCell<LexicalScopeStack<T>>` يستعيد الحالة عند السقوط دون احتجاز الاستعارة.
pub struct RefCellScopeGuard<'a, T = bool> {
    cell: &'a std::cell::RefCell<LexicalScopeStack<T>>,
    checkpoint: usize,
}

impl<T> Drop for RefCellScopeGuard<'_, T> {
    fn drop(&mut self) {
        self.cell.borrow_mut().leave_scope(self.checkpoint);
    }
}

/// يفتح نطاقًا محميًا بـ RAII داخل `RefCell<LexicalScopeStack<T>>` ويعيد حارسًا يستعيده عند السقوط.
pub fn push_refcell_scope<T>(
    cell: &std::cell::RefCell<LexicalScopeStack<T>>,
) -> RefCellScopeGuard<'_, T> {
    let checkpoint = cell.borrow_mut().enter_scope();
    RefCellScopeGuard { cell, checkpoint }
}

/// ينفّذ `f` على البنية الحاملة `owner` مع فتح نطاق RAII آمن ضد الفك (`panic!`) على مكدس واحد داخلها.
pub fn with_owner_scope<O, T, R, S>(owner: &mut O, stack: S, f: impl FnOnce(&mut O) -> R) -> R
where
    S: Fn(&mut O) -> &mut LexicalScopeStack<T>,
{
    struct Guard<'a, O, T, S: Fn(&mut O) -> &mut LexicalScopeStack<T>> {
        owner: &'a mut O,
        stack: S,
        checkpoint: usize,
    }
    impl<O, T, S: Fn(&mut O) -> &mut LexicalScopeStack<T>> Drop for Guard<'_, O, T, S> {
        fn drop(&mut self) {
            (self.stack)(self.owner).leave_scope(self.checkpoint);
        }
    }
    let checkpoint = stack(owner).enter_scope();
    let guard = Guard {
        owner,
        stack,
        checkpoint,
    };
    f(guard.owner)
}

/// ينفّذ `f` على البنية الحاملة `owner` مع فتح نطاق RAII متزامن على مكدسَين داخلها.
pub fn with_dual_owner_scope<O, A, B, R, SA, SB>(
    owner: &mut O,
    stack_a: SA,
    stack_b: SB,
    f: impl FnOnce(&mut O) -> R,
) -> R
where
    SA: Fn(&mut O) -> &mut LexicalScopeStack<A>,
    SB: Fn(&mut O) -> &mut LexicalScopeStack<B>,
{
    struct Guard<'a, O, A, B, SA, SB>
    where
        SA: Fn(&mut O) -> &mut LexicalScopeStack<A>,
        SB: Fn(&mut O) -> &mut LexicalScopeStack<B>,
    {
        owner: &'a mut O,
        stack_a: SA,
        stack_b: SB,
        cp_a: usize,
        cp_b: usize,
    }
    impl<O, A, B, SA, SB> Drop for Guard<'_, O, A, B, SA, SB>
    where
        SA: Fn(&mut O) -> &mut LexicalScopeStack<A>,
        SB: Fn(&mut O) -> &mut LexicalScopeStack<B>,
    {
        fn drop(&mut self) {
            (self.stack_b)(self.owner).leave_scope(self.cp_b);
            (self.stack_a)(self.owner).leave_scope(self.cp_a);
        }
    }
    let cp_a = stack_a(owner).enter_scope();
    let cp_b = stack_b(owner).enter_scope();
    let guard = Guard {
        owner,
        stack_a,
        stack_b,
        cp_a,
        cp_b,
    };
    f(guard.owner)
}

/// ينفّذ `f` على البنية الحاملة `owner` مع فتح نطاق RAII على مكدس وحفظ/استعادة راية `F: Copy` عند الخروج.
pub fn with_owner_scope_and_saved<O, T, F: Copy, R, S, G>(
    owner: &mut O,
    stack: S,
    saved: G,
    f: impl FnOnce(&mut O) -> R,
) -> R
where
    S: Fn(&mut O) -> &mut LexicalScopeStack<T>,
    G: Fn(&mut O) -> &mut F,
{
    struct Guard<'a, O, T, F: Copy, S, G>
    where
        S: Fn(&mut O) -> &mut LexicalScopeStack<T>,
        G: Fn(&mut O) -> &mut F,
    {
        owner: &'a mut O,
        stack: S,
        saved: G,
        checkpoint: usize,
        prev: F,
    }
    impl<O, T, F: Copy, S, G> Drop for Guard<'_, O, T, F, S, G>
    where
        S: Fn(&mut O) -> &mut LexicalScopeStack<T>,
        G: Fn(&mut O) -> &mut F,
    {
        fn drop(&mut self) {
            *(self.saved)(self.owner) = self.prev;
            (self.stack)(self.owner).leave_scope(self.checkpoint);
        }
    }
    let checkpoint = stack(owner).enter_scope();
    let prev = *saved(owner);
    let guard = Guard {
        owner,
        stack,
        saved,
        checkpoint,
        prev,
    };
    f(guard.owner)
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
