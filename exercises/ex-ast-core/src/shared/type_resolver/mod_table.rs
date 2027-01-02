//! جدول بيانات لكل وحدة معجمية (`ModTable<T>`) مدعوم بساحة الوحدات [`ModArena`].

use super::scope::{ModArena, ModId};

/// جدول بيانات لكل وحدة معجمية مدعوم بـ [`ModArena`] يضمن تزامن الطول تلقائيًا دون `resize_with` يدوي.
#[derive(Clone)]
pub struct ModTable<T> {
    arena: ModArena,
    entries: Vec<T>,
}

impl<T: Default> Default for ModTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Default> ModTable<T> {
    /// ينشئ جدول وحدات جديدًا يبدأ بعقدة الجذر [`ModId::ROOT`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            arena: ModArena::new(),
            entries: vec![T::default()],
        }
    }

    /// يسجّل مسار وحدة كاملًا ويوسّع الجدول تلقائيًا بقيم افتراضية حتى يطابق طول الساحة.
    pub fn intern_mod_path(&mut self, mod_path: &[String]) -> ModId {
        let id = self.arena.intern_mod_path(mod_path);
        if self.entries.len() < self.arena.len() {
            self.entries.resize_with(self.arena.len(), T::default);
        }
        id
    }

    /// يسجّل وحدة فرعية تحت `parent` ويوسّع الجدول تلقائيًا بقيم افتراضية.
    pub fn intern_child(&mut self, parent: ModId, name: String) -> ModId {
        let id = self.arena.intern_child(parent, name);
        if self.entries.len() < self.arena.len() {
            self.entries.resize_with(self.arena.len(), T::default);
        }
        id
    }
}

impl<T> ModTable<T> {
    /// يعيد مرجعًا للساحة الداخلية [`ModArena`].
    #[must_use]
    pub fn arena(&self) -> &ModArena {
        &self.arena
    }

    /// يعيد عدد العقد المسجَّلة في الجدول (بما في ذلك الجذر).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// يعيد `true` إذا كان الجدول فارغًا.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// يعيد مرجعًا لبيانات الوحدة ذات المعرّف `id` إن وُجدت.
    #[must_use]
    pub fn get(&self, id: ModId) -> Option<&T> {
        self.entries.get(id.index())
    }

    /// يعيد مرجعًا قابلًا للتعديل لبيانات الوحدة ذات المعرّف `id` إن وُجدت.
    pub fn get_mut(&mut self, id: ModId) -> Option<&mut T> {
        self.entries.get_mut(id.index())
    }

    /// يعيد مرجعًا لبيانات الوحدة الجذرية [`ModId::ROOT`].
    #[must_use]
    #[expect(
        clippy::indexing_slicing,
        reason = "ModTable invariant guarantees ModId::ROOT (index 0) is always allocated"
    )]
    pub fn root(&self) -> &T {
        &self.entries[ModId::ROOT.index()]
    }

    /// يعيد مرجعًا قابلًا للتعديل لبيانات الوحدة الجذرية [`ModId::ROOT`].
    #[expect(
        clippy::indexing_slicing,
        reason = "ModTable invariant guarantees ModId::ROOT (index 0) is always allocated"
    )]
    pub fn root_mut(&mut self) -> &mut T {
        &mut self.entries[ModId::ROOT.index()]
    }

    /// يعيد شريحة مسار الوحدة للمعرّف `id`.
    #[must_use]
    pub fn path_of(&self, id: ModId) -> &[String] {
        self.arena.path_of(id)
    }

    /// يعيد الوحدة الأب للمعرّف `id` إن وُجدت.
    #[must_use]
    pub fn parent_of(&self, id: ModId) -> Option<ModId> {
        self.arena.parent_of(id)
    }

    /// يعيد الوحدة الابن بالاسم `name` تحت `id` إن وُجدت.
    #[must_use]
    pub fn child_of(&self, id: ModId, name: &str) -> Option<ModId> {
        self.arena.child_of(id, name)
    }

    /// يحلّ بادئة مسار `syn::Path` نسبةً إلى `mod_path`.
    #[must_use]
    pub fn resolve_path_prefix(&self, path: &syn::Path, mod_path: &[String]) -> Option<ModId> {
        self.arena.resolve_path_prefix(path, mod_path)
    }
}

impl<T> std::ops::Index<ModId> for ModTable<T> {
    type Output = T;

    #[expect(
        clippy::indexing_slicing,
        reason = "std::ops::Index contract delegates to dense ModId slot table"
    )]
    fn index(&self, id: ModId) -> &Self::Output {
        &self.entries[id.index()]
    }
}

impl<T> std::ops::IndexMut<ModId> for ModTable<T> {
    #[expect(
        clippy::indexing_slicing,
        reason = "std::ops::IndexMut contract delegates to dense ModId slot table"
    )]
    fn index_mut(&mut self, id: ModId) -> &mut Self::Output {
        &mut self.entries[id.index()]
    }
}
