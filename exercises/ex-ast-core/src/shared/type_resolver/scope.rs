//! شجرة النطاقات المعجمية للأسماء المستعارة (`AliasScope`) لمنع تظليل الوحدات المتداخلة لأسماء النطاق الخارجي.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::ptr;

use syn::{GenericArgument, PathArguments, Type};

use super::subst::{MAX_SUBST_DEPTH, substitute_type_params};
use crate::shared::{strip_raw_ident, strip_raw_ident_str};

pub(super) fn alias_id(def: &TypeAliasDef<'_>) -> usize {
    ptr::from_ref(def).addr()
}

#[derive(Clone)]
pub(super) struct TypeAliasDef<'a> {
    pub(super) mod_path: Vec<String>,
    pub(super) params: Vec<(String, Option<Cow<'a, Type>>)>,
    pub(super) target: Cow<'a, Type>,
}

impl TypeAliasDef<'_> {
    fn into_owned(self) -> TypeAliasDef<'static> {
        TypeAliasDef {
            mod_path: self.mod_path,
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
        let last = strip_raw_ident(&tp.path.segments[seg_count - 1].ident);
        if seg_count == 1 {
            return self.lookup_unqualified(mod_path, &last);
        }

        let prefix_len = seg_count - 1;
        let mut resolved: Vec<Cow<'_, str>> = if tp.path.segments[0].ident == "crate" {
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
            resolved.push(Cow::Owned(strip_raw_ident(&seg.ident)));
        }
        if exact_ok
            && let Some(scope) = self.scope_at(&resolved)
            && let Some(def) = scope.aliases.get(&last)
        {
            return Some(def);
        }

        if allow_last_segment_fallback {
            return self
                .aliases
                .get(&last)
                .or_else(|| self.lookup_nested_fallback(&last));
        }
        None
    }

    /// يفكّ اسمًا مستعارًا واحدًا مع توسيع الوسائط الفعلية أولًا (تتبّع الدورة على مكدس التوسيع النشط فقط)
    /// وحلّ المعاملات الافتراضية من اليسار إلى اليمين.
    pub(super) fn expand_alias_type<'s>(
        &'s self,
        ty: &Type,
        mod_path: &[String],
        allow_multi_segment: bool,
        visiting: &mut Vec<usize>,
        depth: usize,
    ) -> Option<(usize, &'s [String], Cow<'s, Type>)> {
        if depth >= MAX_SUBST_DEPTH {
            return None;
        }
        let Type::Path(tp) = ty else {
            return None;
        };
        if tp.qself.is_some() {
            return None;
        }
        let def = self.lookup_type_path(mod_path, tp, allow_multi_segment)?;
        self.instantiate_alias(def, tp, mod_path, allow_multi_segment, visiting, depth)
    }

    fn instantiate_alias<'s>(
        &'s self,
        def: &'s TypeAliasDef<'a>,
        tp: &syn::TypePath,
        mod_path: &[String],
        allow_multi_segment: bool,
        visiting: &mut Vec<usize>,
        depth: usize,
    ) -> Option<(usize, &'s [String], Cow<'s, Type>)> {
        let id = alias_id(def);
        if visiting.contains(&id) {
            return None;
        }
        if def.params.is_empty() {
            visiting.push(id);
            return Some((id, def.mod_path.as_slice(), Cow::Borrowed(def.target.as_ref())));
        }

        let seg = tp.path.segments.last()?;
        let concrete_args: Vec<Cow<'_, Type>> = match &seg.arguments {
            PathArguments::AngleBracketed(ab) => ab
                .args
                .iter()
                .filter_map(|arg| match arg {
                    GenericArgument::Type(t) => Some(self.expand_aliases_in_arg(
                        t,
                        mod_path,
                        allow_multi_segment,
                        visiting,
                        depth + 1,
                    )),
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

        visiting.push(id);
        let expanded = substitute_type_params(def.target.as_ref(), &subst, 0);
        Some((id, def.mod_path.as_slice(), expanded))
    }

    fn expand_aliases_in_arg<'t>(
        &self,
        ty: &'t Type,
        mod_path: &[String],
        allow_multi_segment: bool,
        visiting: &mut Vec<usize>,
        depth: usize,
    ) -> Cow<'t, Type> {
        if depth >= MAX_SUBST_DEPTH {
            return Cow::Borrowed(ty);
        }
        if let Some((id, def_mod_path, expanded)) =
            self.expand_alias_type(ty, mod_path, allow_multi_segment, visiting, depth)
        {
            let fully = self
                .expand_aliases_in_arg(
                    expanded.as_ref(),
                    def_mod_path,
                    allow_multi_segment,
                    visiting,
                    depth + 1,
                )
                .into_owned();
            debug_assert_eq!(visiting.last().copied(), Some(id));
            visiting.pop();
            return Cow::Owned(fully);
        }
        let elem = match ty {
            Type::Array(t) => &t.elem,
            Type::Reference(t) => &t.elem,
            Type::Paren(t) => &t.elem,
            Type::Group(t) => &t.elem,
            _ => return Cow::Borrowed(ty),
        };
        let Cow::Owned(elem) =
            self.expand_aliases_in_arg(elem, mod_path, allow_multi_segment, visiting, depth + 1)
        else {
            return Cow::Borrowed(ty);
        };
        let elem = Box::new(elem);
        Cow::Owned(match ty {
            Type::Array(ta) => Type::Array(syn::TypeArray {
                bracket_token: ta.bracket_token,
                elem,
                semi_token: ta.semi_token,
                len: ta.len.clone(),
            }),
            Type::Reference(tr) => Type::Reference(syn::TypeReference {
                and_token: tr.and_token,
                lifetime: tr.lifetime.clone(),
                mutability: tr.mutability,
                elem,
            }),
            Type::Paren(tp) => Type::Paren(syn::TypeParen {
                paren_token: tp.paren_token,
                elem,
            }),
            Type::Group(tg) => Type::Group(syn::TypeGroup {
                group_token: tg.group_token,
                elem,
            }),
            _ => unreachable!(),
        })
    }
}
