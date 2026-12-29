//! سياق شجرة الوحدات المحلية لمدقّق FFI (`FileFfiContext`, `ModNode`, `LocalTypeInfo`).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use ex_ast_core::ast::ParsedSource;
pub(super) use ex_ast_core::shared::ModId;
use ex_ast_core::shared::{ModArena, strip_raw_ident_str, with_stripped_ident};
use syn::Type;

use super::shadows::UnwindShadow;

pub(super) struct LocalTypeInfo<'a> {
    pub(super) id: u32,
    pub(super) repr_ok: bool,
    pub(super) fields: Vec<Cow<'a, Type>>,
}

#[derive(Default)]
pub(super) struct ModNode<'a> {
    local_types: HashMap<String, LocalTypeInfo<'a>>,
    pub(super) local_infallible_fns: HashSet<String>,
    pub(super) shadowed_catch_unwind: bool,
    pub(super) shadowed_panic: bool,
    pub(super) shadowed_std: bool,
    pub(super) extern_std_shadowed: bool,
}

pub(super) struct FileFfiContext<'a> {
    pub(super) parsed: Option<&'a ParsedSource>,
    pub(super) is_no_std: bool,
    pub(super) mod_arena: ModArena,
    pub(super) mods: Vec<ModNode<'a>>,
    next_type_id: u32,
    pub(super) test_fn_lines: Vec<(usize, usize)>,
}

impl Default for FileFfiContext<'_> {
    fn default() -> Self {
        Self {
            parsed: None,
            is_no_std: false,
            mod_arena: ModArena::default(),
            mods: vec![ModNode::default()],
            next_type_id: 0,
            test_fn_lines: Vec::new(),
        }
    }
}

impl<'a> FileFfiContext<'a> {
    pub(super) fn new(parsed: &'a ParsedSource, is_no_std: bool) -> Self {
        Self {
            parsed: Some(parsed),
            is_no_std,
            ..Self::default()
        }
    }

    pub(super) fn intern_mod_path(&mut self, mod_path: &[String]) -> ModId {
        let id = self.mod_arena.intern_mod_path(mod_path);
        if self.mods.len() < self.mod_arena.len() {
            self.mods
                .resize_with(self.mod_arena.len(), ModNode::default);
        }
        id
    }

    pub(super) fn mod_path_of(&self, id: ModId) -> &[String] {
        self.mod_arena.path_of(id)
    }

    pub(super) fn mod_shadow_flags(&self, mod_path: &[String]) -> (UnwindShadow, bool) {
        if self.mods.is_empty() {
            return (UnwindShadow::default(), false);
        }
        let root_extern_std = self.mods[ModId::ROOT.index()].extern_std_shadowed;
        let mut cur = ModId::ROOT;
        for seg in mod_path {
            let clean = strip_raw_ident_str(seg);
            let Some(child) = self.mod_arena.child_of(cur, clean) else {
                return (UnwindShadow::default(), root_extern_std);
            };
            cur = child;
        }
        let Some(node) = self.mods.get(cur.index()) else {
            return (UnwindShadow::default(), root_extern_std);
        };
        (
            UnwindShadow {
                catch_unwind: node.shadowed_catch_unwind,
                panic: node.shadowed_panic,
                std_mod: node.shadowed_std,
            },
            root_extern_std || node.extern_std_shadowed,
        )
    }

    pub(super) fn get_local_type(
        &self,
        path: &syn::Path,
        mod_path: &[String],
    ) -> Option<(ModId, &LocalTypeInfo<'a>)> {
        let mod_id = self.mod_arena.resolve_path_prefix(path, mod_path)?;
        let last = &path.segments.last()?.ident;
        let node = self.mods.get(mod_id.index())?;
        let info = with_stripped_ident(last, |name| node.local_types.get(name))?;
        Some((mod_id, info))
    }

    pub(super) fn is_local_infallible_fn(&self, path: &syn::Path, mod_path: &[String]) -> bool {
        let Some(mod_id) = self.mod_arena.resolve_path_prefix(path, mod_path) else {
            return false;
        };
        let Some(last) = path.segments.last() else {
            return false;
        };
        let Some(node) = self.mods.get(mod_id.index()) else {
            return false;
        };
        with_stripped_ident(&last.ident, |name| node.local_infallible_fns.contains(name))
    }

    pub(super) fn insert_local_type(
        &mut self,
        current_mod: ModId,
        name: String,
        repr_ok: bool,
        fields: Vec<Cow<'a, Type>>,
    ) {
        let id = self.next_type_id;
        self.next_type_id = self.next_type_id.wrapping_add(1);
        self.mods[current_mod.index()].local_types.insert(
            name,
            LocalTypeInfo {
                id,
                repr_ok,
                fields,
            },
        );
    }
}
