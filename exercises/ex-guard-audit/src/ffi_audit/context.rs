//! سياق شجرة الوحدات المحلية لمدقّق FFI (`FileFfiContext`, `ModNode`, `LocalTypeInfo`).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use ex_ast_core::ast::ParsedSource;
use ex_ast_core::shared::{strip_raw_ident, strip_raw_ident_str};
use syn::Type;

use super::shadows::UnwindShadow;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(super) struct ModId(pub(super) u32);

impl ModId {
    pub(super) const ROOT: Self = Self(0);
}

pub(super) struct LocalTypeInfo<'a> {
    pub(super) id: u32,
    pub(super) repr_ok: bool,
    pub(super) fields: Vec<Cow<'a, Type>>,
}

#[derive(Default)]
pub(super) struct ModNode<'a> {
    parent: Option<ModId>,
    path: Vec<String>,
    children: HashMap<String, ModId>,
    local_types: HashMap<String, LocalTypeInfo<'a>>,
    pub(super) local_infallible_fns: HashSet<String>,
    pub(super) shadowed_catch_unwind: bool,
    pub(super) shadowed_panic: bool,
    pub(super) shadowed_std: bool,
    pub(super) extern_std_shadowed: bool,
}

#[derive(Default)]
pub(super) struct FileFfiContext<'a> {
    pub(super) parsed: Option<&'a ParsedSource>,
    pub(super) is_no_std: bool,
    pub(super) mods: Vec<ModNode<'a>>,
    next_type_id: u32,
    pub(super) test_fn_lines: Vec<(usize, usize)>,
}

struct StackIdentBuf {
    buf: [u8; 128],
    len: usize,
    overflowed: bool,
}

impl std::fmt::Write for StackIdentBuf {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > self.buf.len() {
            self.overflowed = true;
            return Ok(());
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

fn with_stripped_ident<R>(ident: &syn::Ident, f: impl FnOnce(&str) -> R) -> R {
    let mut stack = StackIdentBuf {
        buf: [0; 128],
        len: 0,
        overflowed: false,
    };
    let _ = write!(&mut stack, "{ident}");
    if !stack.overflowed
        && let Ok(raw) = std::str::from_utf8(&stack.buf[..stack.len])
    {
        f(strip_raw_ident_str(raw))
    } else {
        let owned = strip_raw_ident(ident);
        f(&owned)
    }
}

impl<'a> FileFfiContext<'a> {
    pub(super) fn new(parsed: &'a ParsedSource, is_no_std: bool) -> Self {
        Self {
            parsed: Some(parsed),
            is_no_std,
            mods: vec![ModNode::default()],
            ..Self::default()
        }
    }

    fn parent_of(&self, id: ModId) -> Option<ModId> {
        self.mods.get(id.0 as usize).and_then(|node| node.parent)
    }

    fn child_of(&self, id: ModId, name: &str) -> Option<ModId> {
        self.mods
            .get(id.0 as usize)
            .and_then(|node| node.children.get(name).copied())
    }

    pub(super) fn intern_child_mod(&mut self, parent: ModId, name: String) -> ModId {
        if let Some(existing) = self.child_of(parent, &name) {
            return existing;
        }
        let mut child_path = Vec::with_capacity(self.mods[parent.0 as usize].path.len() + 1);
        for seg in &self.mods[parent.0 as usize].path {
            child_path.push(seg.to_owned());
        }
        child_path.push(name.to_owned());
        let child_id = ModId(self.mods.len() as u32);
        self.mods.push(ModNode {
            parent: Some(parent),
            path: child_path,
            ..ModNode::default()
        });
        self.mods[parent.0 as usize].children.insert(name, child_id);
        child_id
    }

    pub(super) fn mod_path_of(&self, id: ModId) -> &[String] {
        self.mods
            .get(id.0 as usize)
            .map_or(&[], |node| node.path.as_slice())
    }

    pub(super) fn mod_shadow_flags(&self, mod_path: &[String]) -> (UnwindShadow, bool) {
        if self.mods.is_empty() {
            return (UnwindShadow::default(), false);
        }
        let root_extern_std = self.mods[0].extern_std_shadowed;
        let mut cur = ModId::ROOT;
        for seg in mod_path {
            let clean = strip_raw_ident_str(seg);
            let Some(child) = self.child_of(cur, clean) else {
                return (UnwindShadow::default(), root_extern_std);
            };
            cur = child;
        }
        let node = &self.mods[cur.0 as usize];
        (
            UnwindShadow {
                catch_unwind: node.shadowed_catch_unwind,
                panic: node.shadowed_panic,
                std_mod: node.shadowed_std,
            },
            root_extern_std || node.extern_std_shadowed,
        )
    }

    fn resolve_mod_for_path(&self, path: &syn::Path, mod_path: &[String]) -> Option<ModId> {
        if self.mods.is_empty() || path.leading_colon.is_some() || path.segments.is_empty() {
            return None;
        }
        let prefix_len = path.segments.len() - 1;
        let starts_at_crate = prefix_len > 0 && path.segments[0].ident == "crate";
        let mut cur = ModId::ROOT;
        let mut extra_depth = 0usize;
        if !starts_at_crate {
            for seg in mod_path {
                if extra_depth == 0
                    && let Some(child) = self.child_of(cur, seg.as_str())
                {
                    cur = child;
                } else {
                    extra_depth += 1;
                }
            }
        }
        for (idx, seg) in path.segments.iter().take(prefix_len).enumerate() {
            if (idx == 0 && seg.ident == "crate") || seg.ident == "self" {
                continue;
            }
            if seg.ident == "super" {
                if extra_depth > 0 {
                    extra_depth -= 1;
                } else {
                    cur = self.parent_of(cur)?;
                }
                continue;
            }
            if extra_depth > 0 {
                extra_depth += 1;
            } else if let Some(child) =
                with_stripped_ident(&seg.ident, |name| self.child_of(cur, name))
            {
                cur = child;
            } else {
                extra_depth = 1;
            }
        }
        (extra_depth == 0).then_some(cur)
    }

    pub(super) fn get_local_type(
        &self,
        path: &syn::Path,
        mod_path: &[String],
    ) -> Option<(ModId, &LocalTypeInfo<'a>)> {
        let mod_id = self.resolve_mod_for_path(path, mod_path)?;
        let last = &path.segments.last()?.ident;
        let node = self.mods.get(mod_id.0 as usize)?;
        let info = with_stripped_ident(last, |name| node.local_types.get(name))?;
        Some((mod_id, info))
    }

    pub(super) fn is_local_infallible_fn(&self, path: &syn::Path, mod_path: &[String]) -> bool {
        let Some(mod_id) = self.resolve_mod_for_path(path, mod_path) else {
            return false;
        };
        let Some(last) = path.segments.last() else {
            return false;
        };
        let Some(node) = self.mods.get(mod_id.0 as usize) else {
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
        self.mods[current_mod.0 as usize].local_types.insert(
            name,
            LocalTypeInfo {
                id,
                repr_ok,
                fields,
            },
        );
    }
}
