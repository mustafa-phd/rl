//! تدقيق انتقالات typestate الثنائية غير العامة ووسوم الحالة المختومة القابلة للإنشاء العام.

use std::collections::{HashMap, HashSet};

use syn::{Fields, GenericArgument, ImplItem, Item, PathArguments, ReturnType, Type, Visibility};

use super::{
    CrateTypestateContext, TypestateAuditFinding, TypestateAuditKind, fn_block_items,
    simple_type_ident,
};

struct SimpleStructInfo {
    in_non_sealed_mod: bool,
    has_pub_field: bool,
    line: usize,
}

fn collect_simple_structs(
    items: &[&Item],
    in_non_sealed_mod: bool,
    out: &mut HashMap<String, SimpleStructInfo>,
) {
    for &item in items {
        match item {
            Item::Struct(st) => {
                if st.generics.params.is_empty()
                    && let Fields::Named(named) = &st.fields
                {
                    let has_pub_field = named
                        .named
                        .iter()
                        .any(|f| !matches!(f.vis, Visibility::Inherited));
                    out.insert(
                        st.ident.to_string(),
                        SimpleStructInfo {
                            in_non_sealed_mod,
                            has_pub_field,
                            line: st.ident.span().start().line,
                        },
                    );
                }
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    let mname = m.ident.to_string();
                    let next_in = in_non_sealed_mod || (mname != "sealed" && mname != "private");
                    let inner_refs: Vec<&Item> = inner.iter().collect();
                    collect_simple_structs(&inner_refs, next_in, out);
                }
            }
            Item::Fn(func) => {
                let inner_refs = fn_block_items(func);
                if !inner_refs.is_empty() {
                    collect_simple_structs(&inner_refs, in_non_sealed_mod, out);
                }
            }
            _ => {}
        }
    }
}

pub(super) fn check_paired_transitions(
    items: &[&Item],
    require_inline_mod: bool,
    findings: &mut Vec<TypestateAuditFinding>,
) {
    let mut simple_structs = HashMap::new();
    collect_simple_structs(items, false, &mut simple_structs);
    if simple_structs.len() < 2 {
        return;
    }
    let mut reported: HashSet<(&str, &str)> = HashSet::new();
    scan_paired_impls(
        items,
        &simple_structs,
        require_inline_mod,
        &mut reported,
        findings,
    );
}

fn scan_paired_impls<'a>(
    items: &[&Item],
    simple_structs: &'a HashMap<String, SimpleStructInfo>,
    require_inline_mod: bool,
    reported: &mut HashSet<(&'a str, &'a str)>,
    findings: &mut Vec<TypestateAuditFinding>,
) {
    for &item in items {
        match item {
            Item::Impl(imp) if imp.trait_.is_none() => {
                let Some(src) = simple_type_ident(&imp.self_ty) else {
                    continue;
                };
                let Some((src_key, src_info)) = simple_structs.get_key_value(&src) else {
                    continue;
                };
                for ii in &imp.items {
                    let ImplItem::Fn(method) = ii else {
                        continue;
                    };
                    // Must take owned `self` / `mut self` (not `&self` / `&mut self`).
                    let takes_owned_self = matches!(
                        method.sig.inputs.first(),
                        Some(syn::FnArg::Receiver(r)) if r.reference.is_none()
                    );
                    if !takes_owned_self {
                        continue;
                    }
                    let ReturnType::Type(_, ret_ty) = &method.sig.output else {
                        continue;
                    };
                    let Some(dst) = unwrap_result_or_option_ident(ret_ty) else {
                        continue;
                    };
                    if dst == src {
                        continue;
                    }
                    let Some((dst_key, dst_info)) = simple_structs.get_key_value(&dst) else {
                        continue;
                    };
                    if !reported.insert((src_key.as_str(), dst_key.as_str())) {
                        continue;
                    }
                    let fn_name = method.sig.ident.to_string();
                    let line = method.sig.ident.span().start().line;
                    if require_inline_mod
                        && (!src_info.in_non_sealed_mod || !dst_info.in_non_sealed_mod)
                    {
                        findings.push(TypestateAuditFinding {
                            kind: TypestateAuditKind::UnencapsulatedTransition,
                            line,
                            item_name: format!("{src}::{fn_name}"),
                            detail: format!(
                                "typestate transition '{src}::{fn_name}(self) -> {dst}' must be encapsulated inside a `mod` boundary (or tag intentional demos with `// typestate-lint: allow`)"
                            ),
                        });
                    }
                    if dst_info.has_pub_field {
                        let detail = format!(
                            "typestate target struct '{dst}' must not expose `pub` fields (or tag intentional demos with `// typestate-lint: allow`)"
                        );
                        findings.push(TypestateAuditFinding {
                            kind: TypestateAuditKind::TransitionTargetPublicField,
                            line: dst_info.line,
                            item_name: dst,
                            detail,
                        });
                    }
                }
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    let inner_refs: Vec<&Item> = inner.iter().collect();
                    scan_paired_impls(
                        &inner_refs,
                        simple_structs,
                        require_inline_mod,
                        reported,
                        findings,
                    );
                }
            }
            Item::Fn(func) => {
                let inner_refs = fn_block_items(func);
                if !inner_refs.is_empty() {
                    scan_paired_impls(
                        &inner_refs,
                        simple_structs,
                        require_inline_mod,
                        reported,
                        findings,
                    );
                }
            }
            _ => {}
        }
    }
}

fn unwrap_result_or_option_ident(ty: &Type) -> Option<String> {
    match ty {
        Type::Group(g) => unwrap_result_or_option_ident(&g.elem),
        Type::Paren(p) => unwrap_result_or_option_ident(&p.elem),
        Type::Path(tp) => {
            let last = tp.path.segments.last()?;
            let name = last.ident.to_string();
            if (name == "Result" || name == "Option")
                && let PathArguments::AngleBracketed(ab) = &last.arguments
            {
                return ab.args.iter().find_map(|arg| match arg {
                    GenericArgument::Type(inner) => simple_type_ident(inner),
                    _ => None,
                });
            }
            if matches!(last.arguments, PathArguments::None) {
                Some(name)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub(super) fn check_sealed_markers(
    items: &[&Item],
    crate_ctx: Option<&CrateTypestateContext>,
    findings: &mut Vec<TypestateAuditFinding>,
) {
    let mut local_sealed_traits: HashSet<String> = HashSet::new();
    let mut local_sealed_impl_types: HashSet<String> = HashSet::new();
    collect_sealed_traits_and_impls(
        items,
        false,
        crate_ctx,
        &mut local_sealed_traits,
        &mut local_sealed_impl_types,
    );
    let has_crate_impls = crate_ctx.is_some_and(|c| !c.sealed_impl_types.is_empty());
    if local_sealed_impl_types.is_empty() && !has_crate_impls {
        return;
    }
    let mut reported: HashSet<&str> = HashSet::new();
    check_public_constructible_markers(
        items,
        &local_sealed_impl_types,
        crate_ctx,
        &mut reported,
        findings,
    );
}

fn collect_sealed_traits_and_impls(
    items: &[&Item],
    in_sealed_mod: bool,
    crate_ctx: Option<&CrateTypestateContext>,
    sealed_traits: &mut HashSet<String>,
    sealed_impl_types: &mut HashSet<String>,
) {
    // First pass: gather traits defined in `mod sealed` / `mod private`.
    for &item in items {
        match item {
            Item::Mod(m) => {
                let mname = m.ident.to_string();
                let is_sealed = in_sealed_mod || mname == "sealed" || mname == "private";
                if let Some((_, inner)) = &m.content {
                    if is_sealed {
                        for sub in inner {
                            if let Item::Trait(tr) = sub {
                                sealed_traits.insert(tr.ident.to_string());
                            }
                        }
                    }
                    let inner_refs: Vec<&Item> = inner.iter().collect();
                    collect_sealed_traits_and_impls(
                        &inner_refs,
                        is_sealed,
                        crate_ctx,
                        sealed_traits,
                        sealed_impl_types,
                    );
                }
            }
            Item::Fn(func) => {
                let inner_refs = fn_block_items(func);
                if !inner_refs.is_empty() {
                    collect_sealed_traits_and_impls(
                        &inner_refs,
                        in_sealed_mod,
                        crate_ctx,
                        sealed_traits,
                        sealed_impl_types,
                    );
                }
            }
            _ => {}
        }
    }
    // Second pass: gather `impl <sealed::Trait> for Marker`.
    for &item in items {
        if let Item::Impl(imp) = item
            && let Some((_, trait_path, _)) = &imp.trait_
            && let Some(last) = trait_path.segments.last()
        {
            let tname = last.ident.to_string();
            let segs: Vec<String> = trait_path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            let known_sealed = tname.starts_with("Sealed")
                || sealed_traits.contains(&tname)
                || crate_ctx.is_some_and(|c| c.contains_inner_sealed_trait(&tname));
            let is_qualified_sealed = segs.len() >= 2
                && matches!(
                    segs[segs.len() - 2].as_str(),
                    "sealed" | "private" | "super"
                )
                && known_sealed;
            let is_unqualified_in_sealed = in_sealed_mod && known_sealed;
            if (is_qualified_sealed || is_unqualified_in_sealed)
                && let Type::Path(tp) = imp.self_ty.as_ref()
                && let Some(self_last) = tp.path.segments.last()
            {
                sealed_impl_types.insert(self_last.ident.to_string());
            }
        }
    }
}

fn check_public_constructible_markers<'a>(
    items: &[&Item],
    local_sealed_impl_types: &'a HashSet<String>,
    crate_ctx: Option<&'a CrateTypestateContext>,
    reported: &mut HashSet<&'a str>,
    findings: &mut Vec<TypestateAuditFinding>,
) {
    for &item in items {
        match item {
            Item::Struct(st) => {
                if matches!(st.vis, Visibility::Inherited) {
                    continue;
                }
                let name = st.ident.to_string();
                let Some(key) = local_sealed_impl_types
                    .get(&name)
                    .or_else(|| crate_ctx.and_then(|c| c.sealed_impl_types.get(&name)))
                else {
                    continue;
                };
                if reported.contains(key.as_str()) {
                    continue;
                }
                let publicly_constructible = match &st.fields {
                    Fields::Unit => true,
                    Fields::Named(n) => n.named.is_empty(),
                    Fields::Unnamed(u) => {
                        u.unnamed.is_empty()
                            || (u.unnamed.len() == 1
                                && matches!(&u.unnamed[0].ty, Type::Tuple(t) if t.elems.is_empty())
                                && !matches!(u.unnamed[0].vis, Visibility::Inherited))
                    }
                };
                if publicly_constructible {
                    let detail = format!(
                        "sealed typestate marker '{name}' uses a publicly constructible marker struct instead of a private-field zero-byte tuple struct (`pub struct {name}(());`) (or tag intentional demos with `// typestate-lint: allow`)"
                    );
                    reported.insert(key.as_str());
                    findings.push(TypestateAuditFinding {
                        kind: TypestateAuditKind::PubliclyConstructibleMarker,
                        line: st.ident.span().start().line,
                        item_name: name,
                        detail,
                    });
                }
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    let inner_refs: Vec<&Item> = inner.iter().collect();
                    check_public_constructible_markers(
                        &inner_refs,
                        local_sealed_impl_types,
                        crate_ctx,
                        reported,
                        findings,
                    );
                }
            }
            Item::Fn(func) => {
                let inner_refs = fn_block_items(func);
                if !inner_refs.is_empty() {
                    check_public_constructible_markers(
                        &inner_refs,
                        local_sealed_impl_types,
                        crate_ctx,
                        reported,
                        findings,
                    );
                }
            }
            _ => {}
        }
    }
}
