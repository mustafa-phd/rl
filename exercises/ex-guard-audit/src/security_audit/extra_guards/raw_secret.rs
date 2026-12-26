//! تحليل عودي للأنواع لاكتشاف الأسرار الخام داخل البنى والتعدادات والصفوف والحاويات والأسماء المستعارة.

use std::collections::{HashMap, HashSet};

use ex_guard_kit::ast::{ItemWalkOptions, ParsedSource, alias_resolves_to, walk_expanded_items};
use syn::{GenericArgument, Item, PathArguments, Type};

fn ident_is_or_aliases(ident: &str, target: &str, aliases: &HashMap<String, Vec<String>>) -> bool {
    ident == target || alias_resolves_to(ident, target, aliases)
}

pub(super) enum AliasShape {
    U8,
    RawSecret,
    Ref(Box<AliasShape>),
    ByteSeq(Box<AliasShape>),
    Tuple(Vec<AliasShape>),
    VecArgs(Vec<AliasShape>),
    WrapperArgs(Vec<AliasShape>),
    Named(String, Vec<AliasShape>),
    Other,
}

#[derive(Default)]
pub(super) struct RawSecretTypeIndex {
    type_aliases: HashMap<String, AliasShape>,
    struct_fields: HashMap<String, Vec<AliasShape>>,
    enum_variants: HashMap<String, Vec<AliasShape>>,
}

impl RawSecretTypeIndex {
    pub(super) fn from_parsed(parsed: &ParsedSource) -> Self {
        let mut index = Self::default();
        walk_expanded_items(
            parsed,
            ItemWalkOptions::default(),
            &mut |item, ctx| match item {
                Item::Type(ty_item) => {
                    index.type_aliases.insert(
                        ty_item.ident.to_string(),
                        classify_type_shape(&ty_item.ty, ctx.aliases),
                    );
                }
                Item::Struct(st) => {
                    let shapes = st
                        .fields
                        .iter()
                        .map(|f| classify_type_shape(&f.ty, ctx.aliases))
                        .collect();
                    index.struct_fields.insert(st.ident.to_string(), shapes);
                }
                Item::Enum(en) => {
                    let shapes = en
                        .variants
                        .iter()
                        .flat_map(|v| v.fields.iter())
                        .map(|f| classify_type_shape(&f.ty, ctx.aliases))
                        .collect();
                    index.enum_variants.insert(en.ident.to_string(), shapes);
                }
                _ => {}
            },
        );
        index
    }

    pub(super) fn type_contains_raw_secret(
        &self,
        ty: &Type,
        aliases: &HashMap<String, Vec<String>>,
    ) -> bool {
        let shape = classify_type_shape(ty, aliases);
        let mut visited = HashSet::new();
        self.shape_is_raw_secret(&shape, &mut visited)
    }

    fn shape_is_u8<'a>(&'a self, shape: &AliasShape, visited: &mut HashSet<&'a str>) -> bool {
        match shape {
            AliasShape::U8 => true,
            AliasShape::Named(name, args) if args.is_empty() => {
                if let Some((key, aliased)) = self.type_aliases.get_key_value(name)
                    && visited.insert(key.as_str())
                {
                    let hit = self.shape_is_u8(aliased, visited);
                    visited.remove(key.as_str());
                    return hit;
                }
                false
            }
            _ => false,
        }
    }

    fn shape_is_raw_secret<'a>(
        &'a self,
        shape: &AliasShape,
        visited: &mut HashSet<&'a str>,
    ) -> bool {
        match shape {
            AliasShape::RawSecret => true,
            AliasShape::Ref(inner) => self.shape_is_raw_secret(inner, visited),
            AliasShape::ByteSeq(inner) => {
                self.shape_is_u8(inner, visited) || self.shape_is_raw_secret(inner, visited)
            }
            AliasShape::Tuple(elems) => elems.iter().any(|e| self.shape_is_raw_secret(e, visited)),
            AliasShape::VecArgs(args) => args
                .iter()
                .any(|a| self.shape_is_u8(a, visited) || self.shape_is_raw_secret(a, visited)),
            AliasShape::WrapperArgs(args) => {
                args.iter().any(|a| self.shape_is_raw_secret(a, visited))
            }
            AliasShape::Named(name, args) => {
                if args.iter().any(|a| self.shape_is_raw_secret(a, visited)) {
                    return true;
                }
                if let Some((key, aliased)) = self.type_aliases.get_key_value(name)
                    && visited.insert(key.as_str())
                {
                    let hit = self.shape_is_raw_secret(aliased, visited);
                    visited.remove(key.as_str());
                    if hit {
                        return true;
                    }
                }
                if let Some((key, fields)) = self.struct_fields.get_key_value(name)
                    && visited.insert(key.as_str())
                {
                    let hit = fields.iter().any(|f| self.shape_is_raw_secret(f, visited));
                    visited.remove(key.as_str());
                    if hit {
                        return true;
                    }
                }
                if let Some((key, fields)) = self.enum_variants.get_key_value(name)
                    && visited.insert(key.as_str())
                {
                    let hit = fields.iter().any(|f| self.shape_is_raw_secret(f, visited));
                    visited.remove(key.as_str());
                    if hit {
                        return true;
                    }
                }
                false
            }
            AliasShape::U8 | AliasShape::Other => false,
        }
    }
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

fn classify_type_shape(ty: &Type, aliases: &HashMap<String, Vec<String>>) -> AliasShape {
    match ty {
        Type::Group(g) => classify_type_shape(&g.elem, aliases),
        Type::Paren(p) => classify_type_shape(&p.elem, aliases),
        Type::Reference(r) => AliasShape::Ref(Box::new(classify_type_shape(&r.elem, aliases))),
        Type::Array(arr) => AliasShape::ByteSeq(Box::new(classify_type_shape(&arr.elem, aliases))),
        Type::Slice(s) => AliasShape::ByteSeq(Box::new(classify_type_shape(&s.elem, aliases))),
        Type::Tuple(t) => AliasShape::Tuple(
            t.elems
                .iter()
                .map(|e| classify_type_shape(e, aliases))
                .collect(),
        ),
        Type::Path(tp) => {
            let Some(last) = tp.path.segments.last() else {
                return AliasShape::Other;
            };
            let ident = last.ident.to_string();
            if ident_is_or_aliases(&ident, "u8", aliases) {
                return AliasShape::U8;
            }
            if ident_is_or_aliases(&ident, "String", aliases)
                || ident_is_or_aliases(&ident, "str", aliases)
            {
                return AliasShape::RawSecret;
            }
            let collect_type_args = || -> Vec<AliasShape> {
                match &last.arguments {
                    PathArguments::AngleBracketed(ab) => ab
                        .args
                        .iter()
                        .filter_map(|arg| match arg {
                            GenericArgument::Type(inner) => {
                                Some(classify_type_shape(inner, aliases))
                            }
                            _ => None,
                        })
                        .collect(),
                    _ => Vec::new(),
                }
            };
            if ident_is_or_aliases(&ident, "Vec", aliases)
                || ident_is_or_aliases(&ident, "VecDeque", aliases)
            {
                return AliasShape::VecArgs(collect_type_args());
            }
            if TRANSPARENT_CONTAINERS
                .iter()
                .any(|&w| ident_is_or_aliases(&ident, w, aliases))
            {
                return AliasShape::WrapperArgs(collect_type_args());
            }
            if SAFE_SECRET_WRAPPERS
                .iter()
                .any(|&w| ident_is_or_aliases(&ident, w, aliases))
            {
                return AliasShape::Other;
            }
            AliasShape::Named(ident, collect_type_args())
        }
        _ => AliasShape::Other,
    }
}
