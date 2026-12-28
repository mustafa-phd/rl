//! تحليل عودي للأنواع لاكتشاف الأسرار الخام داخل البنى والتعدادات والصفوف والحاويات والأسماء المستعارة.

use std::collections::{HashMap, HashSet};

use ex_ast_core::ast::{ParsedSource, alias_resolves_to};
use ex_ast_core::shared::{LocalTypeResolver, strip_raw_ident, unwrap_type_parens_groups};
use syn::{GenericArgument, PathArguments, Type, TypeParamBound};

fn ident_is_or_aliases(ident: &str, target: &str, aliases: &HashMap<String, Vec<String>>) -> bool {
    ident == target || alias_resolves_to(ident, target, aliases)
}

const TRANSPARENT_CONTAINERS: &[&str] = &[
    "Arc", "Rc", "Box", "Option", "Result", "RwLock", "Mutex", "Cell", "RefCell", "HashMap",
    "BTreeMap", "HashSet", "BTreeSet", "Cow",
];

const SAFE_SECRET_WRAPPERS: &[&str] = &[
    "Zeroizing",
    "SecretBox",
    "SecretSlice",
    "Secret",
    "SecretString",
    "PhantomData",
];

#[derive(Default)]
struct RawSecretVisited {
    aliases: HashSet<usize>,
    items: HashSet<String>,
}

pub(super) struct RawSecretTypeIndex<'a> {
    resolver: &'a LocalTypeResolver<'static>,
}

impl<'a> RawSecretTypeIndex<'a> {
    pub(super) fn from_parsed(parsed: &'a ParsedSource) -> Self {
        Self {
            resolver: parsed.local_type_resolver(),
        }
    }

    pub(super) fn type_contains_raw_secret(
        &self,
        ty: &Type,
        aliases: &HashMap<String, Vec<String>>,
        mod_path: &[String],
    ) -> bool {
        let mut visited = RawSecretVisited::default();
        self.check_type(ty, aliases, mod_path, &mut visited)
    }

    fn type_is_u8(
        &self,
        ty: &Type,
        aliases: &HashMap<String, Vec<String>>,
        mod_path: &[String],
        visited: &mut RawSecretVisited,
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
                        ident_is_or_aliases(&strip_raw_ident(&last.ident), "u8", aliases)
                    })
        )
    }

    fn bound_contains_raw_secret(
        &self,
        bound: &TypeParamBound,
        aliases: &HashMap<String, Vec<String>>,
        mod_path: &[String],
        visited: &mut RawSecretVisited,
    ) -> bool {
        let TypeParamBound::Trait(tb) = bound else {
            return false;
        };
        tb.path.segments.iter().any(|seg| {
            let PathArguments::AngleBracketed(ab) = &seg.arguments else {
                return false;
            };
            ab.args.iter().any(|arg| match arg {
                GenericArgument::Type(inner) => self.check_type(inner, aliases, mod_path, visited),
                GenericArgument::AssocType(at) => {
                    self.check_type(&at.ty, aliases, mod_path, visited)
                }
                _ => false,
            })
        })
    }

    fn check_type(
        &self,
        ty: &Type,
        aliases: &HashMap<String, Vec<String>>,
        mod_path: &[String],
        visited: &mut RawSecretVisited,
    ) -> bool {
        let inner = unwrap_type_parens_groups(ty);
        if let Some((alias, def_mod, target)) = self.resolver.resolve_alias_type_in_scope_with_mod(
            inner,
            mod_path,
            &mut visited.aliases,
        ) {
            let hit = self.check_type(target.as_ref(), aliases, def_mod, visited);
            visited.aliases.remove(&alias);
            if hit {
                return true;
            }
        }
        match inner {
            Type::Reference(r) => self.check_type(&r.elem, aliases, mod_path, visited),
            Type::Array(arr) => {
                self.type_is_u8(&arr.elem, aliases, mod_path, visited)
                    || self.check_type(&arr.elem, aliases, mod_path, visited)
            }
            Type::Slice(s) => {
                self.type_is_u8(&s.elem, aliases, mod_path, visited)
                    || self.check_type(&s.elem, aliases, mod_path, visited)
            }
            Type::Tuple(t) => t
                .elems
                .iter()
                .any(|e| self.check_type(e, aliases, mod_path, visited)),
            Type::ImplTrait(it) => it
                .bounds
                .iter()
                .any(|b| self.bound_contains_raw_secret(b, aliases, mod_path, visited)),
            Type::TraitObject(to) => to
                .bounds
                .iter()
                .any(|b| self.bound_contains_raw_secret(b, aliases, mod_path, visited)),
            Type::Path(tp) => self.check_path_type(tp, aliases, mod_path, visited),
            _ => false,
        }
    }

    fn check_path_type(
        &self,
        tp: &syn::TypePath,
        aliases: &HashMap<String, Vec<String>>,
        mod_path: &[String],
        visited: &mut RawSecretVisited,
    ) -> bool {
        if let Some(qself) = &tp.qself
            && self.check_type(&qself.ty, aliases, mod_path, visited)
        {
            return true;
        }
        let Some(last) = tp.path.segments.last() else {
            return false;
        };
        let ident = strip_raw_ident(&last.ident);
        if ident_is_or_aliases(&ident, "String", aliases)
            || ident_is_or_aliases(&ident, "str", aliases)
        {
            return true;
        }
        if SAFE_SECRET_WRAPPERS
            .iter()
            .any(|&w| ident_is_or_aliases(&ident, w, aliases))
        {
            return false;
        }
        let check_arg =
            |arg: &GenericArgument, allow_u8: bool, visited: &mut RawSecretVisited| -> bool {
                match arg {
                    GenericArgument::Type(inner) => {
                        (allow_u8 && self.type_is_u8(inner, aliases, mod_path, visited))
                            || self.check_type(inner, aliases, mod_path, visited)
                    }
                    GenericArgument::AssocType(at) => {
                        (allow_u8 && self.type_is_u8(&at.ty, aliases, mod_path, visited))
                            || self.check_type(&at.ty, aliases, mod_path, visited)
                    }
                    _ => false,
                }
            };
        if ident_is_or_aliases(&ident, "Vec", aliases)
            || ident_is_or_aliases(&ident, "VecDeque", aliases)
        {
            return matches!(
                &last.arguments,
                PathArguments::AngleBracketed(ab)
                    if ab.args.iter().any(|arg| check_arg(arg, true, visited))
            );
        }
        if let PathArguments::AngleBracketed(ab) = &last.arguments
            && ab.args.iter().any(|arg| check_arg(arg, false, visited))
        {
            return true;
        }
        if TRANSPARENT_CONTAINERS
            .iter()
            .any(|&w| ident_is_or_aliases(&ident, w, aliases))
        {
            return false;
        }
        if let Some(fields) = self.resolver.local_item_fields(&ident)
            && visited.items.insert(ident.clone())
        {
            let hit = fields
                .iter()
                .any(|f| self.check_type(f.as_ref(), aliases, mod_path, visited));
            visited.items.remove(&ident);
            return hit;
        }
        false
    }
}
