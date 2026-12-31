//! المصنّف القانوني لأنواع الأسرار الخام ومغلّفات الحجب (`SecretTypeClassifier`).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use syn::{GenericArgument, PathArguments, ReturnType, Type, TypeParamBound};

use ex_ast_core::ast::alias_resolves_to;
use ex_ast_core::shared::{LocalTypeResolver, unwrap_type_parens_groups, with_stripped_ident};

/// القائمة القانونية الموحّدة لمغلّفات الأسرار المحجوبة والمصفَّرة.
pub const REDACTED_SECRET_WRAPPERS: &[&str] = &[
    "Secret",
    "SecretKeyBytes",
    "DomainSecretKey",
    "SecretBuffer",
    "MinLenSecret",
    "SecretString",
    "SecretStr",
    "CtDigest32",
    "Zeroizing",
    "SecretBox",
    "SecretSlice",
    "BlindedKey",
    "KeyBlinder",
    "BlindedSessionRegistry",
    "KeyedTtlStore",
];

/// الحاويات الشفافة التي يُفحص محتواها العام بحثًا عن أسرار خام.
pub const TRANSPARENT_SECRET_CONTAINERS: &[&str] = &[
    "Arc", "Rc", "Box", "Option", "Result", "RwLock", "Mutex", "Cell", "RefCell", "HashMap",
    "BTreeMap", "HashSet", "BTreeSet", "Cow",
];

fn ident_is_or_aliases(ident: &str, target: &str, aliases: &HashMap<String, Vec<String>>) -> bool {
    ident == target || alias_resolves_to(ident, target, aliases)
}

#[derive(Default)]
struct SecretVisited {
    aliases: HashSet<usize>,
    items: HashSet<usize>,
}

/// مصنّف موحّد لأنواع الأسرار الخام ومغلّفات الحجب المحلية مقابل الخارجية.
pub struct SecretTypeClassifier<'a> {
    resolver: &'a LocalTypeResolver<'a>,
}

impl<'a> SecretTypeClassifier<'a> {
    /// ينشئ مصنّف أسرار يستند إلى [`LocalTypeResolver`].
    #[must_use]
    pub const fn new(resolver: &'a LocalTypeResolver<'a>) -> Self {
        Self { resolver }
    }

    /// يتحقق مما إذا كان النوع يطابق أحد مغلّفات الأسرار المحجوبة القانونية.
    #[must_use]
    pub fn is_redacted_wrapper(&self, ty: &Type) -> bool {
        self.resolver
            .type_matches_any_wrapper(ty, REDACTED_SECRET_WRAPPERS, &mut HashSet::new())
    }

    /// يتحقق مما إذا كان النوع يحمل سرًا خامًا (`String`, `str`, `[u8]`, `Vec<u8>`)
    /// مع فحص الحقول المحلية (`local_item_fields`) قبل الوثوق بأسماء المغلّفات الآمنة.
    #[must_use]
    pub fn type_contains_raw_secret(
        &self,
        ty: &Type,
        aliases: &HashMap<String, Vec<String>>,
        mod_path: &[String],
    ) -> bool {
        let mut visited = SecretVisited::default();
        self.check_raw_secret(ty, aliases, mod_path, &mut visited)
    }

    /// يتحقق مما إذا كان النوع يحمل سلسلة نصية خامًا (`String` أو `str` بما في ذلك `Box<str>` و`Cow<str>` و`&str`).
    #[must_use]
    pub fn type_contains_raw_string(
        &self,
        ty: &Type,
        aliases: &HashMap<String, Vec<String>>,
        mod_path: &[String],
        crate_resolver: Option<&LocalTypeResolver<'_>>,
        visiting: &mut HashSet<usize>,
    ) -> bool {
        self.check_raw_string(ty, aliases, mod_path, crate_resolver, visiting)
    }

    fn type_is_u8(
        &self,
        ty: &Type,
        aliases: &HashMap<String, Vec<String>>,
        mod_path: &[String],
        visited: &mut SecretVisited,
    ) -> bool {
        let inner = unwrap_type_parens_groups(ty);
        if let Some((alias, def_mod, target)) = self.resolver.resolve_alias_type_in_scope_with_mod(
            inner,
            mod_path,
            &mut visited.aliases,
        ) {
            let hit = self.type_is_u8(target.as_ref(), aliases, def_mod, visited);
            visited.aliases.remove(&alias);
            return hit;
        }
        matches!(
            inner,
            Type::Path(tp)
                if tp.qself.is_none()
                    && tp.path.segments.last().is_some_and(|last| {
                        with_stripped_ident(&last.ident, |name| {
                            ident_is_or_aliases(name, "u8", aliases)
                        })
                    })
        )
    }

    fn bound_contains_raw_secret(
        &self,
        bound: &TypeParamBound,
        aliases: &HashMap<String, Vec<String>>,
        mod_path: &[String],
        visited: &mut SecretVisited,
    ) -> bool {
        let TypeParamBound::Trait(tb) = bound else {
            return false;
        };
        tb.path.segments.iter().any(|seg| match &seg.arguments {
            PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
                GenericArgument::Type(inner) => {
                    self.check_raw_secret(inner, aliases, mod_path, visited)
                }
                GenericArgument::AssocType(at) => {
                    self.check_raw_secret(&at.ty, aliases, mod_path, visited)
                }
                GenericArgument::Constraint(c) => c
                    .bounds
                    .iter()
                    .any(|b| self.bound_contains_raw_secret(b, aliases, mod_path, visited)),
                _ => false,
            }),
            PathArguments::Parenthesized(p) => {
                p.inputs
                    .iter()
                    .any(|i| self.check_raw_secret(i, aliases, mod_path, visited))
                    || matches!(
                        &p.output,
                        ReturnType::Type(_, ret)
                            if self.check_raw_secret(ret, aliases, mod_path, visited)
                    )
            }
            PathArguments::None => false,
        })
    }

    fn check_raw_secret(
        &self,
        ty: &Type,
        aliases: &HashMap<String, Vec<String>>,
        mod_path: &[String],
        visited: &mut SecretVisited,
    ) -> bool {
        let inner = unwrap_type_parens_groups(ty);
        if let Some((alias, def_mod, target)) = self.resolver.resolve_alias_type_in_scope_with_mod(
            inner,
            mod_path,
            &mut visited.aliases,
        ) {
            let hit = self.check_raw_secret(target.as_ref(), aliases, def_mod, visited);
            visited.aliases.remove(&alias);
            if hit {
                return true;
            }
        }
        match inner {
            Type::Reference(r) => self.check_raw_secret(&r.elem, aliases, mod_path, visited),
            Type::Ptr(p) => self.check_raw_secret(&p.elem, aliases, mod_path, visited),
            Type::Array(arr) => {
                self.type_is_u8(&arr.elem, aliases, mod_path, visited)
                    || self.check_raw_secret(&arr.elem, aliases, mod_path, visited)
            }
            Type::Slice(s) => {
                self.type_is_u8(&s.elem, aliases, mod_path, visited)
                    || self.check_raw_secret(&s.elem, aliases, mod_path, visited)
            }
            Type::Tuple(t) => t
                .elems
                .iter()
                .any(|e| self.check_raw_secret(e, aliases, mod_path, visited)),
            Type::BareFn(bf) => {
                bf.inputs
                    .iter()
                    .any(|a| self.check_raw_secret(&a.ty, aliases, mod_path, visited))
                    || matches!(
                        &bf.output,
                        ReturnType::Type(_, ret)
                            if self.check_raw_secret(ret, aliases, mod_path, visited)
                    )
            }
            Type::ImplTrait(it) => it
                .bounds
                .iter()
                .any(|b| self.bound_contains_raw_secret(b, aliases, mod_path, visited)),
            Type::TraitObject(to) => to
                .bounds
                .iter()
                .any(|b| self.bound_contains_raw_secret(b, aliases, mod_path, visited)),
            Type::Path(tp) => self.check_raw_secret_path(tp, aliases, mod_path, visited),
            _ => false,
        }
    }

    fn check_raw_secret_path(
        &self,
        tp: &syn::TypePath,
        aliases: &HashMap<String, Vec<String>>,
        mod_path: &[String],
        visited: &mut SecretVisited,
    ) -> bool {
        if let Some(qself) = &tp.qself
            && self.check_raw_secret(&qself.ty, aliases, mod_path, visited)
        {
            return true;
        }
        let Some(last) = tp.path.segments.last() else {
            return false;
        };
        with_stripped_ident(&last.ident, |ident| {
            if ident_is_or_aliases(ident, "String", aliases)
                || ident_is_or_aliases(ident, "str", aliases)
            {
                return true;
            }
            // Check local struct/enum definitions BEFORE trusting safe wrapper names so a shadowed
            // local `pub struct Secret(pub String)` is inspected instead of blindly exempted.
            if let Some((item_id, item_mod, fields)) =
                self.resolver.lookup_local_item_in_scope(&tp.path, mod_path)
            {
                if visited.items.insert(item_id) {
                    let hit = fields
                        .iter()
                        .any(|f| self.check_raw_secret(f.as_ref(), aliases, item_mod, visited));
                    visited.items.remove(&item_id);
                    if hit {
                        return true;
                    }
                }
                if let PathArguments::AngleBracketed(ab) = &last.arguments
                    && ab
                        .args
                        .iter()
                        .any(|arg| self.check_secret_arg(arg, false, aliases, mod_path, visited))
                {
                    return true;
                }
                return false;
            }
            if ident_is_or_aliases(ident, "PhantomData", aliases)
                || REDACTED_SECRET_WRAPPERS
                    .iter()
                    .any(|&w| ident_is_or_aliases(ident, w, aliases))
            {
                return false;
            }
            if ident_is_or_aliases(ident, "Vec", aliases)
                || ident_is_or_aliases(ident, "VecDeque", aliases)
            {
                return matches!(
                    &last.arguments,
                    PathArguments::AngleBracketed(ab)
                        if ab.args.iter().any(|arg| {
                            self.check_secret_arg(arg, true, aliases, mod_path, visited)
                        })
                );
            }
            match &last.arguments {
                PathArguments::AngleBracketed(ab)
                    if ab.args.iter().any(|arg| {
                        self.check_secret_arg(arg, false, aliases, mod_path, visited)
                    }) =>
                {
                    return true;
                }
                PathArguments::Parenthesized(p)
                    if p.inputs
                        .iter()
                        .any(|i| self.check_raw_secret(i, aliases, mod_path, visited))
                        || matches!(
                            &p.output,
                            ReturnType::Type(_, ret)
                                if self.check_raw_secret(ret, aliases, mod_path, visited)
                        ) =>
                {
                    return true;
                }
                _ => {}
            }
            if TRANSPARENT_SECRET_CONTAINERS
                .iter()
                .any(|&w| ident_is_or_aliases(ident, w, aliases))
            {
                return false;
            }
            false
        })
    }

    fn check_secret_arg(
        &self,
        arg: &GenericArgument,
        allow_u8: bool,
        aliases: &HashMap<String, Vec<String>>,
        mod_path: &[String],
        visited: &mut SecretVisited,
    ) -> bool {
        match arg {
            GenericArgument::Type(inner) => {
                (allow_u8 && self.type_is_u8(inner, aliases, mod_path, visited))
                    || self.check_raw_secret(inner, aliases, mod_path, visited)
            }
            GenericArgument::AssocType(at) => {
                (allow_u8 && self.type_is_u8(&at.ty, aliases, mod_path, visited))
                    || self.check_raw_secret(&at.ty, aliases, mod_path, visited)
            }
            GenericArgument::Constraint(c) => c
                .bounds
                .iter()
                .any(|b| self.bound_contains_raw_secret(b, aliases, mod_path, visited)),
            _ => false,
        }
    }

    fn resolve_string_alias<'s>(
        &'s self,
        ty: &Type,
        mod_path: &[String],
        crate_resolver: Option<&'s LocalTypeResolver<'_>>,
        visiting: &mut HashSet<usize>,
    ) -> Option<(usize, &'s [String], Cow<'s, Type>)> {
        if let Some(hit) = self
            .resolver
            .resolve_alias_type_in_scope_with_mod(ty, mod_path, visiting)
        {
            return Some(hit);
        }
        crate_resolver.and_then(|c| {
            c.resolve_alias_last_segment(ty, visiting)
                .map(|(k, t)| (k, &[][..], t))
        })
    }

    fn bound_contains_raw_string(
        &self,
        bound: &TypeParamBound,
        aliases: &HashMap<String, Vec<String>>,
        mod_path: &[String],
        crate_resolver: Option<&LocalTypeResolver<'_>>,
        visiting: &mut HashSet<usize>,
    ) -> bool {
        let TypeParamBound::Trait(tb) = bound else {
            return false;
        };
        tb.path.segments.iter().any(|seg| match &seg.arguments {
            PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
                GenericArgument::Type(inner) => {
                    self.check_raw_string(inner, aliases, mod_path, crate_resolver, visiting)
                }
                GenericArgument::AssocType(at) => {
                    self.check_raw_string(&at.ty, aliases, mod_path, crate_resolver, visiting)
                }
                GenericArgument::Constraint(c) => c.bounds.iter().any(|b| {
                    self.bound_contains_raw_string(b, aliases, mod_path, crate_resolver, visiting)
                }),
                _ => false,
            }),
            PathArguments::Parenthesized(p) => {
                p.inputs.iter().any(|i| {
                    self.check_raw_string(i, aliases, mod_path, crate_resolver, visiting)
                }) || matches!(
                    &p.output,
                    ReturnType::Type(_, ret)
                        if self.check_raw_string(ret, aliases, mod_path, crate_resolver, visiting)
                )
            }
            PathArguments::None => false,
        })
    }

    fn check_raw_string(
        &self,
        ty: &Type,
        aliases: &HashMap<String, Vec<String>>,
        mod_path: &[String],
        crate_resolver: Option<&LocalTypeResolver<'_>>,
        visiting: &mut HashSet<usize>,
    ) -> bool {
        match unwrap_type_parens_groups(ty) {
            Type::Reference(r) => {
                self.check_raw_string(&r.elem, aliases, mod_path, crate_resolver, visiting)
            }
            Type::Ptr(p) => {
                self.check_raw_string(&p.elem, aliases, mod_path, crate_resolver, visiting)
            }
            Type::Slice(s) => {
                self.check_raw_string(&s.elem, aliases, mod_path, crate_resolver, visiting)
            }
            Type::Array(a) => {
                self.check_raw_string(&a.elem, aliases, mod_path, crate_resolver, visiting)
            }
            Type::Tuple(t) => t
                .elems
                .iter()
                .any(|e| self.check_raw_string(e, aliases, mod_path, crate_resolver, visiting)),
            Type::BareFn(bf) => {
                bf.inputs.iter().any(|a| {
                    self.check_raw_string(&a.ty, aliases, mod_path, crate_resolver, visiting)
                }) || matches!(
                    &bf.output,
                    ReturnType::Type(_, ret)
                        if self.check_raw_string(ret, aliases, mod_path, crate_resolver, visiting)
                )
            }
            Type::ImplTrait(it) => it.bounds.iter().any(|b| {
                self.bound_contains_raw_string(b, aliases, mod_path, crate_resolver, visiting)
            }),
            Type::TraitObject(to) => to.bounds.iter().any(|b| {
                self.bound_contains_raw_string(b, aliases, mod_path, crate_resolver, visiting)
            }),
            inner @ Type::Path(tp) => {
                if let Some(qself) = &tp.qself
                    && self.check_raw_string(&qself.ty, aliases, mod_path, crate_resolver, visiting)
                {
                    return true;
                }
                let Some(last) = tp.path.segments.last() else {
                    return false;
                };
                let is_single = tp.path.segments.len() == 1;
                if with_stripped_ident(&last.ident, |name| {
                    name == "String"
                        || name == "str"
                        || (is_single
                            && (alias_resolves_to(name, "String", aliases)
                                || alias_resolves_to(name, "str", aliases)))
                }) {
                    return true;
                }
                if let Some((alias_key, def_mod, target)) =
                    self.resolve_string_alias(inner, mod_path, crate_resolver, visiting)
                {
                    let hit = self.check_raw_string(
                        target.as_ref(),
                        aliases,
                        def_mod,
                        crate_resolver,
                        visiting,
                    );
                    visiting.remove(&alias_key);
                    if hit {
                        return true;
                    }
                }
                match &last.arguments {
                    PathArguments::AngleBracketed(ab) => {
                        return ab.args.iter().any(|arg| match arg {
                            GenericArgument::Type(t) => self.check_raw_string(
                                t,
                                aliases,
                                mod_path,
                                crate_resolver,
                                visiting,
                            ),
                            GenericArgument::AssocType(at) => self.check_raw_string(
                                &at.ty,
                                aliases,
                                mod_path,
                                crate_resolver,
                                visiting,
                            ),
                            GenericArgument::Constraint(c) => c.bounds.iter().any(|b| {
                                self.bound_contains_raw_string(
                                    b,
                                    aliases,
                                    mod_path,
                                    crate_resolver,
                                    visiting,
                                )
                            }),
                            _ => false,
                        });
                    }
                    PathArguments::Parenthesized(p) => {
                        return p.inputs.iter().any(|i| {
                            self.check_raw_string(i, aliases, mod_path, crate_resolver, visiting)
                        }) || matches!(
                            &p.output,
                            ReturnType::Type(_, ret)
                                if self.check_raw_string(
                                    ret,
                                    aliases,
                                    mod_path,
                                    crate_resolver,
                                    visiting,
                                )
                        );
                    }
                    PathArguments::None => {}
                }
                false
            }
            _ => false,
        }
    }
}
