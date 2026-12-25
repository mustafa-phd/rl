//! وحدة فرعية مستخرجة من `mod.rs` للحفاظ على حدّ 600 سطر.

use super::*;

pub(super) fn is_bare_fn_type(ty: &Type) -> bool {
    match ty {
        Type::Group(g) => is_bare_fn_type(&g.elem),
        Type::Paren(p) => is_bare_fn_type(&p.elem),
        Type::BareFn(bf) => matches!(bf.output, ReturnType::Type(_, _)),
        _ => false,
    }
}

pub(super) fn simple_type_ident(ty: &Type) -> Option<String> {
    match ty {
        Type::Group(g) => simple_type_ident(&g.elem),
        Type::Paren(p) => simple_type_ident(&p.elem),
        Type::Path(tp) if tp.qself.is_none() && tp.path.segments.len() == 1 => {
            let seg = tp.path.segments.first()?;
            if matches!(seg.arguments, PathArguments::None) {
                Some(seg.ident.to_string())
            } else {
                None
            }
        }
        _ => None,
    }
}

pub(super) fn type_mentions_ident(ty: &Type, ident: &str) -> bool {
    match ty {
        Type::Group(g) => type_mentions_ident(&g.elem, ident),
        Type::Paren(p) => type_mentions_ident(&p.elem, ident),
        Type::Reference(r) => type_mentions_ident(&r.elem, ident),
        Type::Ptr(p) => type_mentions_ident(&p.elem, ident),
        Type::Slice(s) => type_mentions_ident(&s.elem, ident),
        Type::Array(a) => type_mentions_ident(&a.elem, ident),
        Type::Tuple(t) => t.elems.iter().any(|e| type_mentions_ident(e, ident)),
        Type::BareFn(bf) => {
            bf.inputs
                .iter()
                .any(|inp| type_mentions_ident(&inp.ty, ident))
                || matches!(&bf.output, ReturnType::Type(_, ret) if type_mentions_ident(ret, ident))
        }
        Type::Path(tp) => tp.path.segments.iter().any(|seg| {
            seg.ident == ident
                || match &seg.arguments {
                    PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
                        GenericArgument::Type(inner) => type_mentions_ident(inner, ident),
                        GenericArgument::AssocType(assoc) => type_mentions_ident(&assoc.ty, ident),
                        _ => false,
                    }),
                    PathArguments::Parenthesized(p) => {
                        p.inputs.iter().any(|i| type_mentions_ident(i, ident))
                            || matches!(&p.output, ReturnType::Type(_, ret) if type_mentions_ident(ret, ident))
                    }
                    PathArguments::None => false,
                }
        }),
        _ => false,
    }
}

pub(super) fn compact_type_display(ty: &Type) -> String {
    let raw = ty.to_token_stream().to_string();
    raw.replace(" < ", "<")
        .replace(" >", ">")
        .replace(" , ", ", ")
        .replace(" :: ", "::")
}

pub(super) fn collect_zst_structs(parsed: &ParsedSource) -> HashSet<String> {
    let mut out = HashSet::new();
    walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, _ctx| {
        if let Item::Struct(st) = item {
            let is_zst = match &st.fields {
                Fields::Unit => true,
                Fields::Named(n) => n.named.is_empty(),
                Fields::Unnamed(u) => {
                    u.unnamed.is_empty()
                        || (u.unnamed.len() == 1
                            && matches!(
                                &u.unnamed[0].ty,
                                Type::Tuple(t) if t.elems.is_empty()
                            ))
                }
            };
            if is_zst {
                out.insert(st.ident.to_string());
            }
        }
    });
    out
}

pub(super) fn items_have_concrete_state_impl(
    parsed: &ParsedSource,
    struct_name: &str,
    all_param_names: &HashSet<&str>,
) -> bool {
    let mut found = false;
    walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, _ctx| {
        if !found
            && let Item::Impl(imp) = item
            && impl_has_concrete_arg_for(imp, struct_name, all_param_names)
        {
            found = true;
        }
    });
    found
}

pub(super) fn impl_has_concrete_arg_for(
    imp: &ItemImpl,
    struct_name: &str,
    all_param_names: &HashSet<&str>,
) -> bool {
    let Type::Path(tp) = imp.self_ty.as_ref() else {
        return false;
    };
    let Some(last) = tp.path.segments.last() else {
        return false;
    };
    if last.ident != struct_name {
        return false;
    }
    let PathArguments::AngleBracketed(ab) = &last.arguments else {
        return false;
    };
    let impl_params: HashSet<String> = imp
        .generics
        .params
        .iter()
        .filter_map(|p| match p {
            GenericParam::Type(t) => Some(t.ident.to_string()),
            GenericParam::Const(c) => Some(c.ident.to_string()),
            GenericParam::Lifetime(_) => None,
        })
        .collect();
    for arg in &ab.args {
        if let GenericArgument::Type(inner) = arg
            && let Some(ident) = simple_type_ident(inner)
            && ident.starts_with(|c: char| c.is_ascii_uppercase())
            && !all_param_names.contains(ident.as_str())
            && !impl_params.contains(&ident)
        {
            return true;
        }
    }
    false
}

pub(super) fn items_instantiate_struct_with_zst(
    parsed: &ParsedSource,
    struct_name: &str,
    zst_structs: &HashSet<String>,
) -> bool {
    if zst_structs.is_empty() {
        return false;
    }
    let mut found = false;
    walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, _ctx| {
        if found || matches!(item, Item::Mod(_)) {
            return;
        }
        let ts = item.to_token_stream().to_string();
        if ts.contains(struct_name) && zst_structs.iter().any(|z| ts.contains(z.as_str())) {
            found = true;
        }
    });
    found
}

pub(super) struct BoundPathSummary {
    pub(super) direct_mod: Option<&'static str>,
    pub(super) last_ident: String,
    pub(super) alias_targets: Vec<String>,
}

pub(super) enum SealedUseImport {
    Named(&'static str, String),
    Renamed(&'static str, String, String),
    Glob(&'static str),
}

pub(super) fn collect_sealed_use_imports(
    tree: &UseTree,
    parent_mod: Option<&'static str>,
    out: &mut Vec<SealedUseImport>,
) {
    match tree {
        UseTree::Path(p) => {
            let next_mod = if p.ident == "sealed" {
                Some("sealed")
            } else if p.ident == "private" {
                Some("private")
            } else {
                None
            };
            collect_sealed_use_imports(&p.tree, next_mod, out);
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_sealed_use_imports(item, parent_mod, out);
            }
        }
        UseTree::Name(n) => {
            if let Some(mk) = parent_mod {
                out.push(SealedUseImport::Named(mk, n.ident.to_string()));
            }
        }
        UseTree::Rename(r) => {
            if let Some(mk) = parent_mod
                && r.rename != "_"
            {
                out.push(SealedUseImport::Renamed(
                    mk,
                    r.ident.to_string(),
                    r.rename.to_string(),
                ));
            }
        }
        UseTree::Glob(_) => {
            if let Some(mk) = parent_mod {
                out.push(SealedUseImport::Glob(mk));
            }
        }
    }
}

pub(super) fn extend_imported_sealed_traits<'a>(
    imports: &'a [SealedUseImport],
    sealed_pairs: &'a HashMap<&'static str, HashSet<String>>,
    crate_pairs: Option<&'a HashMap<&'static str, HashSet<String>>>,
    out: &mut HashSet<&'a str>,
) {
    let has_trait = |mk: &str, name: &str| {
        sealed_pairs.get(mk).is_some_and(|s| s.contains(name))
            || crate_pairs
                .and_then(|cp| cp.get(mk))
                .is_some_and(|s| s.contains(name))
    };
    for imp in imports {
        match imp {
            SealedUseImport::Named(mk, name) if has_trait(mk, name) => {
                out.insert(name.as_str());
            }
            SealedUseImport::Renamed(mk, orig, local) if has_trait(mk, orig) => {
                out.insert(local.as_str());
            }
            SealedUseImport::Glob(mk) => {
                if let Some(traits) = sealed_pairs.get(mk) {
                    out.extend(traits.iter().map(String::as_str));
                }
                if let Some(traits) = crate_pairs.and_then(|cp| cp.get(mk)) {
                    out.extend(traits.iter().map(String::as_str));
                }
            }
            _ => {}
        }
    }
}

pub(super) fn extract_trait_bound_summaries(
    tr: &ItemTrait,
    aliases: &HashMap<String, Vec<String>>,
) -> Vec<BoundPathSummary> {
    let mut out = Vec::new();
    let mut push_bound = |b: &TypeParamBound| {
        if let TypeParamBound::Trait(tb) = b
            && let Some(last) = tb.path.segments.last()
        {
            let len = tb.path.segments.len();
            let direct_mod = if len >= 2 {
                let mod_ident = &tb.path.segments[len - 2].ident;
                if mod_ident == "sealed" {
                    Some("sealed")
                } else if mod_ident == "private" {
                    Some("private")
                } else {
                    None
                }
            } else {
                None
            };
            let last_ident = last.ident.to_string();
            let alias_targets = if aliases.contains_key(&last_ident) {
                ex_guard_kit::ast::collect_alias_candidates(&last_ident, aliases)
                    .into_iter()
                    .skip(1)
                    .map(str::to_owned)
                    .collect()
            } else {
                Vec::new()
            };
            out.push(BoundPathSummary {
                direct_mod,
                last_ident,
                alias_targets,
            });
        }
    };
    for b in &tr.supertraits {
        push_bound(b);
    }
    if let Some(wc) = &tr.generics.where_clause {
        for pred in &wc.predicates {
            if let WherePredicate::Type(pt) = pred
                && bounded_ty_is_self(&pt.bounded_ty)
            {
                for b in &pt.bounds {
                    push_bound(b);
                }
            }
        }
    }
    out
}

fn bounded_ty_is_self(mut ty: &Type) -> bool {
    loop {
        match ty {
            Type::Group(g) => ty = &g.elem,
            Type::Paren(p) => ty = &p.elem,
            Type::Path(tp) => return tp.qself.is_none() && tp.path.is_ident("Self"),
            _ => return false,
        }
    }
}

pub(super) fn bounds_ref_any(
    bounds: &[BoundPathSummary],
    is_direct: &dyn Fn(&'static str, &str) -> bool,
    sealed_traits: &HashSet<&str>,
    extra_aliases: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    bounds.iter().any(|b| {
        if b.direct_mod
            .is_some_and(|mk| is_direct(mk, b.last_ident.as_str()))
        {
            return true;
        }
        if sealed_traits.contains(b.last_ident.as_str())
            || b.alias_targets
                .iter()
                .any(|t| sealed_traits.contains(t.as_str()))
        {
            return true;
        }
        extra_aliases.is_some_and(|aliases| {
            sealed_traits
                .iter()
                .any(|&st| ex_guard_kit::ast::alias_resolves_to(&b.last_ident, st, aliases))
        })
    })
}

#[derive(Default)]
pub(super) struct ScopeSealedData {
    sealed_pairs: HashMap<&'static str, HashSet<String>>,
    outer_traits: Vec<(String, Vec<BoundPathSummary>)>,
    sealed_uses: Vec<SealedUseImport>,
}

#[derive(Default)]
pub(super) struct ScopeSealedIndex {
    scopes: HashMap<usize, ScopeSealedData>,
}

impl ScopeSealedIndex {
    pub(super) fn from_parsed(parsed: &ParsedSource) -> Self {
        let mut index = Self::default();
        walk_expanded_items(
            parsed,
            ItemWalkOptions::default(),
            &mut |item, ctx| match item {
                Item::Trait(tr) => {
                    if let Some(mkey) = ctx.sealed_mod_kind
                        && let Some(owner_scope) = ctx.parent_scope_id
                    {
                        index
                            .scopes
                            .entry(owner_scope)
                            .or_default()
                            .sealed_pairs
                            .entry(mkey)
                            .or_default()
                            .insert(tr.ident.to_string());
                    } else if !ctx.in_sealed_mod {
                        let bounds = extract_trait_bound_summaries(tr, ctx.aliases);
                        index
                            .scopes
                            .entry(ctx.scope_id)
                            .or_default()
                            .outer_traits
                            .push((tr.ident.to_string(), bounds));
                    }
                }
                Item::Use(u) => {
                    let mut imports = Vec::new();
                    collect_sealed_use_imports(&u.tree, None, &mut imports);
                    if !imports.is_empty() {
                        index
                            .scopes
                            .entry(ctx.scope_id)
                            .or_default()
                            .sealed_uses
                            .extend(imports);
                    }
                }
                _ => {}
            },
        );
        index
    }
}

pub(super) fn has_sealed_trait_bound(
    scope_id: usize,
    sealed_index: &ScopeSealedIndex,
    type_params: &[(String, Vec<&TypeParamBound>)],
    phantom_params: &[&str],
    aliases: &HashMap<String, Vec<String>>,
    crate_ctx: Option<&CrateTypestateContext>,
) -> bool {
    let empty_pairs: HashMap<&'static str, HashSet<String>> = HashMap::new();
    let scope_data = sealed_index.scopes.get(&scope_id);
    let sealed_pairs = scope_data.map_or(&empty_pairs, |d| &d.sealed_pairs);
    let crate_pairs = crate_ctx.map(|c| &c.sealed_pairs);

    let has_crate_sealed_pairs = crate_pairs.is_some_and(|cp| cp.values().any(|s| !s.is_empty()));
    let has_crate_sealed_traits = crate_ctx.is_some_and(|c| !c.sealed_traits.is_empty());
    if sealed_pairs.values().all(HashSet::is_empty)
        && !has_crate_sealed_pairs
        && !has_crate_sealed_traits
    {
        return false;
    }

    let is_direct_sealed = |mod_key: &'static str, tr_seg: &str| -> bool {
        sealed_pairs
            .get(mod_key)
            .is_some_and(|set| set.contains(tr_seg))
            || crate_pairs
                .and_then(|cp| cp.get(mod_key))
                .is_some_and(|set| set.contains(tr_seg))
    };

    let mut sealed_traits: HashSet<&str> = HashSet::new();
    if let Some(data) = scope_data {
        extend_imported_sealed_traits(
            &data.sealed_uses,
            sealed_pairs,
            crate_pairs,
            &mut sealed_traits,
        );
    }
    if let Some(ctx) = crate_ctx {
        sealed_traits.extend(ctx.sealed_traits.iter().map(String::as_str));
    }

    if let Some(data) = scope_data {
        let mut changed = true;
        while changed {
            changed = false;
            for (tname, bounds) in &data.outer_traits {
                if !sealed_traits.contains(tname.as_str())
                    && bounds_ref_any(bounds, &is_direct_sealed, &sealed_traits, Some(aliases))
                {
                    sealed_traits.insert(tname.as_str());
                    changed = true;
                }
            }
        }
    }

    let bound_is_direct_sealed = |path: &Path| -> bool {
        let len = path.segments.len();
        if len >= 2 {
            let mod_ident = &path.segments[len - 2].ident;
            let tr_seg = path.segments[len - 1].ident.to_string();
            let mod_key = if mod_ident == "sealed" {
                "sealed"
            } else if mod_ident == "private" {
                "private"
            } else {
                return false;
            };
            return is_direct_sealed(mod_key, &tr_seg);
        }
        false
    };

    for &p in phantom_params {
        let Some((_, bounds)) = type_params.iter().find(|(n, _)| n == p) else {
            continue;
        };
        for bound in bounds {
            if let TypeParamBound::Trait(tb) = bound {
                if bound_is_direct_sealed(&tb.path) {
                    return true;
                }
                if let Some(last) = tb.path.segments.last() {
                    let lname = last.ident.to_string();
                    if sealed_traits.contains(lname.as_str())
                        || sealed_traits
                            .iter()
                            .any(|&st| ex_guard_kit::ast::alias_resolves_to(&lname, st, aliases))
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}
