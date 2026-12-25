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

pub(super) fn collect_zst_structs(items: &[&Item]) -> HashSet<String> {
    let mut out = HashSet::new();
    for &item in items {
        match item {
            Item::Struct(st) => {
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
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    let inner_refs: Vec<&Item> = inner.iter().collect();
                    out.extend(collect_zst_structs(&inner_refs));
                }
            }
            Item::Fn(func) => {
                let inner_refs = fn_block_items(func);
                if !inner_refs.is_empty() {
                    out.extend(collect_zst_structs(&inner_refs));
                }
            }
            _ => {}
        }
    }
    out
}

pub(super) fn items_have_concrete_state_impl(
    items: &[&Item],
    struct_name: &str,
    all_param_names: &HashSet<&str>,
) -> bool {
    for &item in items {
        match item {
            Item::Impl(imp) => {
                if impl_has_concrete_arg_for(imp, struct_name, all_param_names) {
                    return true;
                }
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    let inner_refs: Vec<&Item> = inner.iter().collect();
                    if items_have_concrete_state_impl(&inner_refs, struct_name, all_param_names) {
                        return true;
                    }
                }
            }
            Item::Fn(func) => {
                let inner_refs = fn_block_items(func);
                if !inner_refs.is_empty()
                    && items_have_concrete_state_impl(&inner_refs, struct_name, all_param_names)
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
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
    items: &[&Item],
    struct_name: &str,
    zst_structs: &HashSet<String>,
) -> bool {
    if zst_structs.is_empty() {
        return false;
    }
    let mut found = false;
    for &item in items {
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    let inner_refs: Vec<&Item> = inner.iter().collect();
                    if items_instantiate_struct_with_zst(&inner_refs, struct_name, zst_structs) {
                        return true;
                    }
                }
            }
            Item::Fn(func) => {
                let inner_refs = fn_block_items(func);
                if !inner_refs.is_empty()
                    && items_instantiate_struct_with_zst(&inner_refs, struct_name, zst_structs)
                {
                    return true;
                }
                let ts = func.to_token_stream().to_string();
                if ts.contains(struct_name) {
                    for z in zst_structs {
                        if ts.contains(z.as_str()) {
                            found = true;
                            break;
                        }
                    }
                }
            }
            _ => {
                let ts = item.to_token_stream().to_string();
                if ts.contains(struct_name) {
                    for z in zst_structs {
                        if ts.contains(z.as_str()) {
                            found = true;
                            break;
                        }
                    }
                }
            }
        }
        if found {
            return true;
        }
    }
    false
}

pub(super) fn has_sealed_trait_bound(
    scope_items: &[&Item],
    type_params: &[(String, Vec<&TypeParamBound>)],
    phantom_params: &[&str],
    aliases: &HashMap<String, Vec<String>>,
    crate_ctx: Option<&CrateTypestateContext>,
) -> bool {
    // Discover all (mod_name, trait_name) inside `mod sealed` / `mod private` in scope_items,
    // querying crate-scoped sibling `mod sealed` / `mod private` traits by reference when provided.
    let mut sealed_pairs: HashMap<&'static str, HashSet<String>> = HashMap::new();
    let crate_pairs = crate_ctx.map(|c| &c.sealed_pairs);
    let mut outer_traits: Vec<(String, &ItemTrait)> = Vec::new();
    let mut imported_sealed: Vec<String> = Vec::new();

    for &item in scope_items {
        match item {
            Item::Mod(m) => {
                let mod_key = if m.ident == "sealed" {
                    Some("sealed")
                } else if m.ident == "private" {
                    Some("private")
                } else {
                    None
                };
                if let Some(mkey) = mod_key
                    && let Some((_, inner)) = &m.content
                {
                    let entry = sealed_pairs.entry(mkey).or_default();
                    for sub in inner {
                        if let Item::Trait(tr) = sub {
                            entry.insert(tr.ident.to_string());
                        }
                    }
                }
            }
            Item::Trait(tr) => {
                outer_traits.push((tr.ident.to_string(), tr));
            }
            _ => {}
        }
    }
    let has_crate_sealed_pairs = crate_pairs.is_some_and(|cp| cp.values().any(|s| !s.is_empty()));
    let has_crate_sealed_traits = crate_ctx.is_some_and(|c| !c.sealed_traits.is_empty());
    if sealed_pairs.values().all(HashSet::is_empty)
        && !has_crate_sealed_pairs
        && !has_crate_sealed_traits
    {
        return false;
    }

    // Direct `use sealed::Trait` or `use sealed::*` in scope_items.
    for &item in scope_items {
        if let Item::Use(u) = item {
            collect_imported_sealed_traits(
                &u.tree,
                None,
                &sealed_pairs,
                crate_pairs,
                &mut imported_sealed,
            );
        }
    }

    let mut sealed_traits: HashSet<&str> = imported_sealed.iter().map(String::as_str).collect();
    if let Some(ctx) = crate_ctx {
        sealed_traits.extend(ctx.sealed_traits.iter().map(String::as_str));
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
            return sealed_pairs
                .get(mod_key)
                .is_some_and(|set| set.contains(&tr_seg))
                || crate_pairs
                    .and_then(|cp| cp.get(mod_key))
                    .is_some_and(|set| set.contains(&tr_seg));
        }
        false
    };

    // Outer traits whose supertraits or where-clause reference a direct sealed trait.
    for (tname, tr) in &outer_traits {
        if trait_refs_any(tr, &bound_is_direct_sealed, &sealed_traits, aliases) {
            sealed_traits.insert(tname.as_str());
        }
    }

    // Fixed-point propagation across outer traits.
    let mut changed = true;
    while changed && !sealed_traits.is_empty() {
        changed = false;
        for (tname, tr) in &outer_traits {
            if !sealed_traits.contains(tname.as_str())
                && trait_refs_any(tr, &bound_is_direct_sealed, &sealed_traits, aliases)
            {
                sealed_traits.insert(tname.as_str());
                changed = true;
            }
        }
    }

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
                            .any(|&st| crate::ast::alias_resolves_to(&lname, st, aliases))
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub(super) fn collect_imported_sealed_traits(
    tree: &UseTree,
    parent_mod: Option<&str>,
    sealed_pairs: &HashMap<&'static str, HashSet<String>>,
    crate_pairs: Option<&HashMap<&'static str, HashSet<String>>>,
    out: &mut Vec<String>,
) {
    let has_trait = |pm: &str, name: &str| {
        sealed_pairs
            .get(pm)
            .is_some_and(|traits| traits.contains(name))
            || crate_pairs
                .and_then(|cp| cp.get(pm))
                .is_some_and(|traits| traits.contains(name))
    };
    match tree {
        UseTree::Path(p) => {
            let seg = p.ident.to_string();
            collect_imported_sealed_traits(&p.tree, Some(&seg), sealed_pairs, crate_pairs, out);
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_imported_sealed_traits(item, parent_mod, sealed_pairs, crate_pairs, out);
            }
        }
        UseTree::Name(n) => {
            if let Some(pm) = parent_mod {
                let name = n.ident.to_string();
                if has_trait(pm, &name) {
                    out.push(name);
                }
            }
        }
        UseTree::Rename(r) => {
            if let Some(pm) = parent_mod
                && has_trait(pm, &r.ident.to_string())
                && r.rename != "_"
            {
                out.push(r.rename.to_string());
            }
        }
        UseTree::Glob(_) => {
            if let Some(pm) = parent_mod {
                if let Some(traits) = sealed_pairs.get(pm) {
                    out.extend(traits.iter().cloned());
                }
                if let Some(traits) = crate_pairs.and_then(|cp| cp.get(pm)) {
                    out.extend(traits.iter().cloned());
                }
            }
        }
    }
}

pub(super) fn trait_refs_any(
    tr: &ItemTrait,
    is_direct: &dyn Fn(&Path) -> bool,
    sealed_traits: &HashSet<&str>,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    let check_bound = |b: &TypeParamBound| -> bool {
        if let TypeParamBound::Trait(tb) = b {
            if is_direct(&tb.path) {
                return true;
            }
            if let Some(last) = tb.path.segments.last() {
                let lname = last.ident.to_string();
                if sealed_traits.contains(lname.as_str())
                    || sealed_traits
                        .iter()
                        .any(|&st| crate::ast::alias_resolves_to(&lname, st, aliases))
                {
                    return true;
                }
            }
        }
        false
    };
    if tr.supertraits.iter().any(check_bound) {
        return true;
    }
    tr.generics.where_clause.as_ref().is_some_and(|wc| {
        wc.predicates.iter().any(|pred| match pred {
            WherePredicate::Type(pt) => pt.bounds.iter().any(check_bound),
            _ => false,
        })
    })
}
