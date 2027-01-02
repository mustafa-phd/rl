//! شجرة النطاقات المعجمية للأسماء المستعارة (`AliasScope`) لمنع تظليل الوحدات المتداخلة لأسماء النطاق الخارجي.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use syn::{GenericArgument, PathArguments, Type};

use super::subst::{MAX_SUBST_DEPTH, TypeRewriter, rewrite_type_cow, substitute_type_params};
use crate::shared::{ident_to_owned_stripped, strip_raw_ident_str, with_stripped_ident};

static NEXT_RESOLVER_ID: AtomicUsize = AtomicUsize::new(1);

pub(super) fn next_resolver_id() -> usize {
    NEXT_RESOLVER_ID.fetch_add(1, Ordering::Relaxed)
}

/// معرّف وحدة معجمية خفيف الوزن (`Copy`) داخل [`ModArena`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ModId(u32);

impl ModId {
    /// معرّف الوحدة الجذرية (مستوى الملف).
    pub const ROOT: Self = Self(0);

    /// يعيد الفهرس الرقمي لهذه الوحدة داخل [`ModArena`].
    #[must_use]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Clone, Default)]
struct ModNode {
    parent: Option<ModId>,
    path: Vec<String>,
    children: HashMap<String, ModId>,
}

/// ساحة مسارات الوحدات المعجمية بمفاتيح `Copy` (`ModId(u32)`) لمنع استنساخ `Vec<String>` لكل عنصر.
#[derive(Clone)]
pub struct ModArena {
    nodes: Vec<ModNode>,
}

impl Default for ModArena {
    fn default() -> Self {
        Self {
            nodes: vec![ModNode::default()],
        }
    }
}

impl ModArena {
    /// ينشئ ساحة وحدات جديدة تحتوي على الوحدة الجذرية [`ModId::ROOT`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// يعيد عدد العقد المُسجَّلة في الساحة (بما في ذلك الجذر).
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// يعيد `true` إذا كانت الساحة فارغة (نظريًا فقط؛ الساحة تبدأ دائمًا بالجذر).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// يسجّل مسار وحدة كاملًا (`&[String]`) ويعيد معرّف الوحدة الأعمق.
    pub fn intern_mod_path(&mut self, mod_path: &[String]) -> ModId {
        let mut cur = ModId::ROOT;
        for seg in mod_path {
            let clean = strip_raw_ident_str(seg);
            if let Some(existing) = self.child_of(cur, clean) {
                cur = existing;
            } else {
                cur = self.intern_child(cur, clean.to_owned());
            }
        }
        cur
    }

    /// يسجّل وحدة فرعية تحت `parent` ويعيد معرّفها (مع إزالة بادئة `r#`).
    pub fn intern_child(&mut self, parent: ModId, name: String) -> ModId {
        let clean = strip_raw_ident_str(&name);
        let Some(parent_node) = self.nodes.get(parent.0 as usize) else {
            return ModId::ROOT;
        };
        if let Some(&existing) = parent_node.children.get(clean) {
            return existing;
        }
        let owned_name = if clean.len() == name.len() {
            name
        } else {
            clean.to_owned()
        };
        let parent_path = &parent_node.path;
        let mut child_path = Vec::with_capacity(parent_path.len() + 1);
        for seg in parent_path {
            child_path.push(seg.to_owned());
        }
        child_path.push(owned_name.to_owned());
        let child_id = ModId(self.nodes.len() as u32);
        self.nodes.push(ModNode {
            parent: Some(parent),
            path: child_path,
            children: HashMap::new(),
        });
        if let Some(parent_mut) = self.nodes.get_mut(parent.0 as usize) {
            parent_mut.children.insert(owned_name, child_id);
        }
        child_id
    }

    /// يعيد الوحدة الأب للمعرّف `id` إن وُجدت.
    #[must_use]
    pub fn parent_of(&self, id: ModId) -> Option<ModId> {
        self.nodes.get(id.0 as usize).and_then(|n| n.parent)
    }

    /// يعيد الوحدة الابن بالاسم `name` تحت `id` إن وُجدت.
    #[must_use]
    pub fn child_of(&self, id: ModId, name: &str) -> Option<ModId> {
        self.nodes
            .get(id.0 as usize)
            .and_then(|n| n.children.get(strip_raw_ident_str(name)).copied())
    }

    /// يعيد أعمق معرّف وحدة مسجّل يطابق بادئة `mod_path`.
    #[must_use]
    pub fn deepest_mod_for_path(&self, mod_path: &[String]) -> ModId {
        let mut cur = ModId::ROOT;
        for seg in mod_path {
            let Some(next) = self.child_of(cur, strip_raw_ident_str(seg)) else {
                break;
            };
            cur = next;
        }
        cur
    }

    /// يحلّ بادئة مسار `syn::Path` نسبةً إلى `mod_path` مع دعم `crate::`/`self::`/`super::` وإزالة `r#`.
    #[must_use]
    pub fn resolve_path_prefix(&self, path: &syn::Path, mod_path: &[String]) -> Option<ModId> {
        if path.leading_colon.is_some() || path.segments.is_empty() {
            return None;
        }
        let prefix_len = path.segments.len() - 1;
        let starts_at_crate = prefix_len > 0
            && path
                .segments
                .first()
                .is_some_and(|seg| seg.ident == "crate");
        let mut cur = ModId::ROOT;
        let mut extra_depth = 0usize;
        if !starts_at_crate {
            for seg in mod_path {
                if extra_depth == 0
                    && let Some(child) = self.child_of(cur, strip_raw_ident_str(seg))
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

    /// يعيد شريحة مسار الوحدة للمعرّف `id`.
    #[must_use]
    pub fn path_of(&self, id: ModId) -> &[String] {
        self.nodes
            .get(id.0 as usize)
            .map_or(&[], |node| node.path.as_slice())
    }
}

#[derive(Clone, Copy)]
pub(super) struct ExpandCtx<'c> {
    pub(super) mods: &'c ModArena,
    pub(super) mod_path: &'c [String],
    pub(super) allow_multi_segment: bool,
}

impl<'c> ExpandCtx<'c> {
    pub(super) const fn with_mod_path(self, mod_path: &'c [String]) -> Self {
        Self { mod_path, ..self }
    }
}

#[derive(Clone)]
pub(super) struct LocalItemEntry<'a> {
    pub(super) id: usize,
    pub(super) mod_id: ModId,
    pub(super) derives_zeroize: bool,
    pub(super) fields: Vec<Cow<'a, Type>>,
}

pub(super) fn own_local_items(
    m: HashMap<ModId, HashMap<String, LocalItemEntry<'_>>>,
) -> HashMap<ModId, HashMap<String, LocalItemEntry<'static>>> {
    m.into_iter()
        .map(|(mod_id, items)| {
            let owned = items
                .into_iter()
                .map(|(k, e)| {
                    (
                        k,
                        LocalItemEntry {
                            id: e.id,
                            mod_id: e.mod_id,
                            derives_zeroize: e.derives_zeroize,
                            fields: e
                                .fields
                                .into_iter()
                                .map(|t| Cow::Owned(t.into_owned()))
                                .collect(),
                        },
                    )
                })
                .collect();
            (mod_id, owned)
        })
        .collect()
}

#[derive(Clone)]
pub(super) struct TypeAliasDef<'a> {
    pub(super) id: usize,
    pub(super) mod_id: ModId,
    pub(super) params: Vec<(String, Option<Cow<'a, Type>>)>,
    pub(super) target: Cow<'a, Type>,
}

impl TypeAliasDef<'_> {
    fn into_owned(self) -> TypeAliasDef<'static> {
        TypeAliasDef {
            id: self.id,
            mod_id: self.mod_id,
            params: self
                .params
                .into_iter()
                .map(|(p, d)| (p, d.map(|t| Cow::Owned(t.into_owned()))))
                .collect(),
            target: Cow::Owned(self.target.into_owned()),
        }
    }
}

/// شجرة نطاقات معجمية للأسماء المستعارة (`Item::Type`) بحسب وحدات `mod` المتداخلة.
#[derive(Clone, Default)]
pub(super) struct AliasScope<'a> {
    pub(super) aliases: HashMap<String, TypeAliasDef<'a>>,
    pub(super) children: BTreeMap<String, AliasScope<'a>>,
}

impl<'a> AliasScope<'a> {
    pub(super) fn total_alias_count(&self) -> usize {
        self.aliases.len()
            + self
                .children
                .values()
                .map(Self::total_alias_count)
                .sum::<usize>()
    }

    pub(super) fn into_owned(self) -> AliasScope<'static> {
        AliasScope {
            aliases: self
                .aliases
                .into_iter()
                .map(|(k, def)| (k, def.into_owned()))
                .collect(),
            children: self
                .children
                .into_iter()
                .map(|(k, child)| (k, child.into_owned()))
                .collect(),
        }
    }

    pub(super) fn scope_at_mut(&mut self, mod_path: &[String]) -> &mut Self {
        let mut cur = self;
        for seg in mod_path {
            let key = strip_raw_ident_str(seg);
            cur = cur.children.entry(key.to_owned()).or_default();
        }
        cur
    }

    fn scope_at<S: AsRef<str>>(&self, mod_path: &[S]) -> Option<&Self> {
        let mut cur = self;
        for seg in mod_path {
            cur = cur.children.get(strip_raw_ident_str(seg.as_ref()))?;
        }
        Some(cur)
    }

    /// يبحث عن اسم مستعار غير مؤهَّل في ممر واحد O(depth) من الجذر حتى `mod_path` مع حفظ أعمق تطابق.
    pub(super) fn lookup_unqualified<'s>(
        &'s self,
        mod_path: &[String],
        name: &str,
    ) -> Option<&'s TypeAliasDef<'a>> {
        let clean = strip_raw_ident_str(name);
        let mut cur = self;
        let mut best = cur.aliases.get(clean);
        for seg in mod_path {
            let Some(next) = cur.children.get(strip_raw_ident_str(seg)) else {
                break;
            };
            cur = next;
            if let Some(def) = cur.aliases.get(clean) {
                best = Some(def);
            }
        }
        best
    }

    fn lookup_nested_fallback<'s>(&'s self, name: &str) -> Option<&'s TypeAliasDef<'a>> {
        for child in self.children.values() {
            if let Some(def) = child.aliases.get(name) {
                return Some(def);
            }
            if let Some(hit) = child.lookup_nested_fallback(name) {
                return Some(hit);
            }
        }
        None
    }

    /// يبحث عن مسار نوع (أحادي أو متعدد المقاطع مثل `decoy::MyStr` أو `super::MyStr` أو `crate::decoy::MyStr`).
    pub(super) fn lookup_type_path<'s>(
        &'s self,
        mod_path: &[String],
        tp: &syn::TypePath,
        allow_last_segment_fallback: bool,
    ) -> Option<&'s TypeAliasDef<'a>> {
        let seg_count = tp.path.segments.len();
        if seg_count == 0 {
            return None;
        }
        let last_seg = tp.path.segments.last()?;
        with_stripped_ident(&last_seg.ident, |last| {
            if seg_count == 1 {
                return self.lookup_unqualified(mod_path, last);
            }

            let prefix_len = seg_count - 1;
            let mut resolved: Vec<Cow<'_, str>> = if tp
                .path
                .segments
                .first()
                .is_some_and(|seg| seg.ident == "crate")
            {
                Vec::with_capacity(prefix_len)
            } else {
                mod_path
                    .iter()
                    .map(|s| Cow::Borrowed(strip_raw_ident_str(s)))
                    .collect()
            };
            let mut exact_ok = true;
            for (idx, seg) in tp.path.segments.iter().take(prefix_len).enumerate() {
                if (idx == 0 && seg.ident == "crate") || seg.ident == "self" {
                    continue;
                }
                if seg.ident == "super" {
                    if resolved.pop().is_none() {
                        exact_ok = false;
                        break;
                    }
                    continue;
                }
                resolved.push(Cow::Owned(ident_to_owned_stripped(&seg.ident)));
            }
            if exact_ok
                && let Some(scope) = self.scope_at(&resolved)
                && let Some(def) = scope.aliases.get(last)
            {
                return Some(def);
            }

            if allow_last_segment_fallback {
                return self
                    .aliases
                    .get(last)
                    .or_else(|| self.lookup_nested_fallback(last));
            }
            None
        })
    }

    /// يفكّ اسمًا مستعارًا واحدًا مع توسيع الوسائط الفعلية أولًا (تتبّع الدورة على مكدس التوسيع النشط فقط)
    /// وحلّ المعاملات الافتراضية من اليسار إلى اليمين.
    pub(super) fn expand_alias_type<'s>(
        &'s self,
        ty: &Type,
        ctx: ExpandCtx<'_>,
        visiting: &mut HashSet<usize>,
        depth: usize,
    ) -> Option<(usize, ModId, Cow<'s, Type>)> {
        if depth >= MAX_SUBST_DEPTH {
            return None;
        }
        let Type::Path(tp) = ty else {
            return None;
        };
        if tp.qself.is_some() {
            return None;
        }
        let def = self.lookup_type_path(ctx.mod_path, tp, ctx.allow_multi_segment)?;
        self.instantiate_alias(def, tp, ctx, visiting, depth)
    }

    fn instantiate_alias<'s>(
        &'s self,
        def: &'s TypeAliasDef<'a>,
        tp: &syn::TypePath,
        ctx: ExpandCtx<'_>,
        visiting: &mut HashSet<usize>,
        depth: usize,
    ) -> Option<(usize, ModId, Cow<'s, Type>)> {
        let id = def.id;
        if visiting.contains(&id) {
            return None;
        }
        if def.params.is_empty() {
            visiting.insert(id);
            return Some((id, def.mod_id, Cow::Borrowed(def.target.as_ref())));
        }

        let seg = tp.path.segments.last()?;
        let concrete_args: Vec<Cow<'_, Type>> = match &seg.arguments {
            PathArguments::AngleBracketed(ab) => ab
                .args
                .iter()
                .filter_map(|arg| match arg {
                    GenericArgument::Type(t) => {
                        Some(self.expand_aliases_in_arg(t, ctx, visiting, depth + 1))
                    }
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };

        let mut subst: HashMap<&str, Cow<'_, Type>> = HashMap::with_capacity(def.params.len());
        for (idx, (param_name, default_ty)) in def.params.iter().enumerate() {
            if let Some(arg_ty) = concrete_args.get(idx) {
                subst.insert(param_name.as_str(), Cow::Borrowed(arg_ty.as_ref()));
            } else if let Some(default) = default_ty {
                let resolved_default = substitute_type_params(default.as_ref(), &subst, 0);
                subst.insert(param_name.as_str(), resolved_default);
            }
        }

        visiting.insert(id);
        let expanded = substitute_type_params(def.target.as_ref(), &subst, 0);
        Some((id, def.mod_id, expanded))
    }

    /// يوسّع الأسماء المستعارة عوديًا داخل وسيط نوع عام بعمق محدود وتكلفة صفرية عند غياب التطابق.
    pub(super) fn expand_aliases_in_arg<'t>(
        &self,
        ty: &'t Type,
        ctx: ExpandCtx<'_>,
        visiting: &mut HashSet<usize>,
        depth: usize,
    ) -> Cow<'t, Type> {
        let mut rewriter = AliasExpandRewriter {
            scope: self,
            ctx,
            visiting,
        };
        rewrite_type_cow(ty, &mut rewriter, depth)
    }
}

struct AliasExpandRewriter<'a, 's, 'c, 'v> {
    scope: &'s AliasScope<'a>,
    ctx: ExpandCtx<'c>,
    visiting: &'v mut HashSet<usize>,
}

impl TypeRewriter for AliasExpandRewriter<'_, '_, '_, '_> {
    fn try_rewrite(&mut self, ty: &Type, depth: usize) -> Option<Type> {
        let (id, def_mod_id, expanded) =
            self.scope
                .expand_alias_type(ty, self.ctx, self.visiting, depth)?;
        let def_ctx = self.ctx.with_mod_path(self.ctx.mods.path_of(def_mod_id));
        let fully = self
            .scope
            .expand_aliases_in_arg(expanded.as_ref(), def_ctx, self.visiting, depth + 1)
            .into_owned();
        self.visiting.remove(&id);
        Some(fully)
    }
}
