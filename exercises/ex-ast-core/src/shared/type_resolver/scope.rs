//! شجرة النطاقات المعجمية للأسماء المستعارة (`AliasScope`) لمنع تظليل الوحدات المتداخلة لأسماء النطاق الخارجي.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use syn::{GenericArgument, PathArguments, Type};

use super::subst::{MAX_SUBST_DEPTH, substitute_type_params};
use crate::shared::{strip_raw_ident, strip_raw_ident_str};

#[derive(Clone)]
pub(super) struct TypeAliasDef<'a> {
    pub(super) params: Vec<(String, Option<Cow<'a, Type>>)>,
    pub(super) target: Cow<'a, Type>,
}

impl TypeAliasDef<'_> {
    fn into_owned(self) -> TypeAliasDef<'static> {
        TypeAliasDef {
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
    pub(super) children: HashMap<String, AliasScope<'a>>,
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

    fn scope_at(&self, mod_path: &[&str]) -> Option<&Self> {
        let mut cur = self;
        for &seg in mod_path {
            cur = cur.children.get(strip_raw_ident_str(seg))?;
        }
        Some(cur)
    }

    fn format_qualified_key(scope_path: &[&str], name: &str) -> String {
        if scope_path.is_empty() {
            return name.to_owned();
        }
        let mut out = String::new();
        for seg in scope_path {
            out.push_str(strip_raw_ident_str(seg));
            out.push_str("::");
        }
        out.push_str(name);
        out
    }

    /// يبحث عن اسم مستعار غير مؤهَّل بدءًا من `mod_path` صعودًا نحو النطاق الجذري.
    pub(super) fn lookup_unqualified<'s>(
        &'s self,
        mod_path: &[String],
        name: &str,
    ) -> Option<(String, &'s TypeAliasDef<'a>)> {
        let clean = strip_raw_ident_str(name);
        let path_refs: Vec<&str> = mod_path.iter().map(String::as_str).collect();
        for depth in (0..=path_refs.len()).rev() {
            let prefix = &path_refs[..depth];
            if let Some(scope) = self.scope_at(prefix)
                && let Some(def) = scope.aliases.get(clean)
            {
                return Some((Self::format_qualified_key(prefix, clean), def));
            }
        }
        None
    }

    fn lookup_nested_fallback<'s>(
        &'s self,
        prefix: &mut Vec<&'s str>,
        name: &str,
    ) -> Option<(String, &'s TypeAliasDef<'a>)> {
        for (mod_name, child) in &self.children {
            prefix.push(mod_name.as_str());
            if let Some(def) = child.aliases.get(name) {
                return Some((Self::format_qualified_key(prefix, name), def));
            }
            if let Some(hit) = child.lookup_nested_fallback(prefix, name) {
                return Some(hit);
            }
            prefix.pop();
        }
        None
    }

    /// يبحث عن مسار نوع (أحادي أو متعدد المقاطع مثل `decoy::MyStr` أو `super::MyStr` أو `crate::decoy::MyStr`).
    pub(super) fn lookup_type_path<'s>(
        &'s self,
        mod_path: &[String],
        tp: &syn::TypePath,
        allow_last_segment_fallback: bool,
    ) -> Option<(String, &'s TypeAliasDef<'a>)> {
        let segs: Vec<String> = tp
            .path
            .segments
            .iter()
            .map(|s| strip_raw_ident(&s.ident))
            .collect();
        let (last, prefix) = segs.split_last()?;
        if prefix.is_empty() {
            return self.lookup_unqualified(mod_path, last);
        }

        let mut resolved_scope: Vec<&str> = if prefix[0] == "crate" {
            Vec::new()
        } else {
            mod_path.iter().map(|s| strip_raw_ident_str(s)).collect()
        };
        let mut exact_ok = true;
        for (idx, seg) in prefix.iter().enumerate() {
            match seg.as_str() {
                "crate" if idx == 0 => {}
                "self" => {}
                "super" => {
                    if resolved_scope.pop().is_none() {
                        exact_ok = false;
                        break;
                    }
                }
                other => resolved_scope.push(other),
            }
        }
        if exact_ok
            && let Some(scope) = self.scope_at(&resolved_scope)
            && let Some(def) = scope.aliases.get(last.as_str())
        {
            return Some((Self::format_qualified_key(&resolved_scope, last), def));
        }

        if allow_last_segment_fallback {
            if let Some(def) = self.aliases.get(last.as_str()) {
                return Some((last.clone(), def));
            }
            let mut buf = Vec::new();
            return self.lookup_nested_fallback(&mut buf, last);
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
        visiting: &mut HashSet<String>,
        depth: usize,
    ) -> Option<(String, Cow<'s, Type>)> {
        if depth >= MAX_SUBST_DEPTH {
            return None;
        }
        let Type::Path(tp) = ty else {
            return None;
        };
        if tp.qself.is_some() {
            return None;
        }
        let is_single = tp.path.segments.len() == 1;
        if !allow_multi_segment && !is_single {
            let hit = self.lookup_type_path(mod_path, tp, false)?;
            return self.instantiate_alias(hit, tp, mod_path, false, visiting, depth);
        }
        let hit = self.lookup_type_path(mod_path, tp, allow_multi_segment)?;
        self.instantiate_alias(hit, tp, mod_path, allow_multi_segment, visiting, depth)
    }

    fn instantiate_alias<'s>(
        &'s self,
        (key, def): (String, &'s TypeAliasDef<'a>),
        tp: &syn::TypePath,
        mod_path: &[String],
        allow_multi_segment: bool,
        visiting: &mut HashSet<String>,
        depth: usize,
    ) -> Option<(String, Cow<'s, Type>)> {
        if visiting.contains(&key) {
            return None;
        }
        if def.params.is_empty() {
            visiting.insert(key.clone());
            return Some((key, Cow::Borrowed(def.target.as_ref())));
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

        visiting.insert(key.clone());
        let expanded = substitute_type_params(def.target.as_ref(), &subst, 0);
        Some((key, expanded))
    }

    fn expand_aliases_in_arg<'t>(
        &self,
        ty: &'t Type,
        mod_path: &[String],
        allow_multi_segment: bool,
        visiting: &mut HashSet<String>,
        depth: usize,
    ) -> Cow<'t, Type> {
        if depth >= MAX_SUBST_DEPTH {
            return Cow::Borrowed(ty);
        }
        if let Some((alias_key, expanded)) =
            self.expand_alias_type(ty, mod_path, allow_multi_segment, visiting, depth)
        {
            let fully = self
                .expand_aliases_in_arg(
                    expanded.as_ref(),
                    mod_path,
                    allow_multi_segment,
                    visiting,
                    depth + 1,
                )
                .into_owned();
            visiting.remove(&alias_key);
            return Cow::Owned(fully);
        }
        match ty {
            Type::Array(ta) => match self.expand_aliases_in_arg(
                &ta.elem,
                mod_path,
                allow_multi_segment,
                visiting,
                depth + 1,
            ) {
                Cow::Borrowed(_) => Cow::Borrowed(ty),
                Cow::Owned(elem) => {
                    let mut out = ta.clone();
                    out.elem = Box::new(elem);
                    Cow::Owned(Type::Array(out))
                }
            },
            Type::Reference(tr) => match self.expand_aliases_in_arg(
                &tr.elem,
                mod_path,
                allow_multi_segment,
                visiting,
                depth + 1,
            ) {
                Cow::Borrowed(_) => Cow::Borrowed(ty),
                Cow::Owned(elem) => {
                    let mut out = tr.clone();
                    out.elem = Box::new(elem);
                    Cow::Owned(Type::Reference(out))
                }
            },
            Type::Paren(tp) => match self.expand_aliases_in_arg(
                &tp.elem,
                mod_path,
                allow_multi_segment,
                visiting,
                depth + 1,
            ) {
                Cow::Borrowed(_) => Cow::Borrowed(ty),
                Cow::Owned(elem) => {
                    let mut out = tp.clone();
                    out.elem = Box::new(elem);
                    Cow::Owned(Type::Paren(out))
                }
            },
            Type::Group(tg) => match self.expand_aliases_in_arg(
                &tg.elem,
                mod_path,
                allow_multi_segment,
                visiting,
                depth + 1,
            ) {
                Cow::Borrowed(_) => Cow::Borrowed(ty),
                Cow::Owned(elem) => {
                    let mut out = tg.clone();
                    out.elem = Box::new(elem);
                    Cow::Owned(Type::Group(out))
                }
            },
            _ => Cow::Borrowed(ty),
        }
    }
}
