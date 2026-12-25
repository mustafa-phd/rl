//! تدقيق انتقالات typestate الثنائية غير العامة ووسوم الحالة المختومة القابلة للإنشاء العام.

use std::collections::{HashMap, HashSet};

use syn::{Fields, GenericArgument, ImplItem, Item, PathArguments, ReturnType, Type, Visibility};

use ex_guard_kit::ast::{ItemWalkOptions, ParsedSource, alias_resolves_to, walk_expanded_items};

use super::{CrateTypestateContext, TypestateAuditFinding, TypestateAuditKind, simple_type_ident};

struct SimpleStructInfo {
    in_non_sealed_mod: bool,
    has_pub_field: bool,
    line: usize,
}

pub(super) fn check_paired_transitions(
    parsed: &ParsedSource,
    require_inline_mod: bool,
    findings: &mut Vec<TypestateAuditFinding>,
) {
    let mut simple_structs: HashMap<String, SimpleStructInfo> = HashMap::new();
    walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, ctx| {
        if let Item::Struct(st) = item
            && st.generics.params.is_empty()
            && let Fields::Named(named) = &st.fields
        {
            let has_pub_field = named
                .named
                .iter()
                .any(|f| !matches!(f.vis, Visibility::Inherited));
            simple_structs.insert(
                st.ident.to_string(),
                SimpleStructInfo {
                    in_non_sealed_mod: ctx.in_non_sealed_mod,
                    has_pub_field,
                    line: st.ident.span().start().line,
                },
            );
        }
    });
    if simple_structs.len() < 2 {
        return;
    }
    let mut reported: HashSet<(&str, &str)> = HashSet::new();
    walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, ctx| {
        if let Item::Impl(imp) = item
            && imp.trait_.is_none()
        {
            let Some(src) = simple_type_ident(&imp.self_ty) else {
                return;
            };
            let Some((src_key, src_info)) = simple_structs.get_key_value(&src) else {
                return;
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
                let Some(dst) = unwrap_result_or_option_ident(ret_ty, ctx.aliases) else {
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
    });
}

fn unwrap_result_or_option_ident(
    ty: &Type,
    aliases: &HashMap<String, Vec<String>>,
) -> Option<String> {
    match ty {
        Type::Group(g) => unwrap_result_or_option_ident(&g.elem, aliases),
        Type::Paren(p) => unwrap_result_or_option_ident(&p.elem, aliases),
        Type::Path(tp) => {
            let last = tp.path.segments.last()?;
            let name = last.ident.to_string();
            let is_res_or_opt = name == "Result"
                || name == "Option"
                || (tp.path.segments.len() == 1
                    && (alias_resolves_to(&name, "Result", aliases)
                        || alias_resolves_to(&name, "Option", aliases)));
            if is_res_or_opt && let PathArguments::AngleBracketed(ab) = &last.arguments {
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
    parsed: &ParsedSource,
    crate_ctx: Option<&CrateTypestateContext>,
    findings: &mut Vec<TypestateAuditFinding>,
) {
    let mut local_sealed_traits: HashSet<String> = HashSet::new();
    walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, ctx| {
        if let Item::Trait(tr) = item
            && ctx.in_sealed_mod
        {
            local_sealed_traits.insert(tr.ident.to_string());
        }
    });

    let mut local_sealed_impl_types: HashSet<String> = HashSet::new();
    walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, ctx| {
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
                || local_sealed_traits.contains(&tname)
                || crate_ctx.is_some_and(|c| c.contains_inner_sealed_trait(&tname))
                || (segs.len() == 1
                    && local_sealed_traits
                        .iter()
                        .any(|st| alias_resolves_to(&tname, st, ctx.aliases)));
            let is_qualified_sealed = segs.len() >= 2
                && matches!(
                    segs[segs.len() - 2].as_str(),
                    "sealed" | "private" | "super"
                )
                && known_sealed;
            let is_unqualified_in_sealed = ctx.in_sealed_mod && known_sealed;
            if (is_qualified_sealed || is_unqualified_in_sealed)
                && let Type::Path(tp) = imp.self_ty.as_ref()
                && let Some(self_last) = tp.path.segments.last()
            {
                local_sealed_impl_types.insert(self_last.ident.to_string());
            }
        }
    });

    let has_crate_impls = crate_ctx.is_some_and(|c| !c.sealed_impl_types.is_empty());
    if local_sealed_impl_types.is_empty() && !has_crate_impls {
        return;
    }

    let findings_start = findings.len();
    walk_expanded_items(parsed, ItemWalkOptions::default(), &mut |item, _ctx| {
        if let Item::Struct(st) = item {
            if matches!(st.vis, Visibility::Inherited) {
                return;
            }
            let name = st.ident.to_string();
            let is_marker = local_sealed_impl_types.contains(&name)
                || crate_ctx.is_some_and(|c| c.sealed_impl_types.contains(&name));
            if !is_marker
                || findings[findings_start..]
                    .iter()
                    .any(|f| f.item_name == name)
            {
                return;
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
                findings.push(TypestateAuditFinding {
                    kind: TypestateAuditKind::PubliclyConstructibleMarker,
                    line: st.ident.span().start().line,
                    item_name: name,
                    detail,
                });
            }
        }
    });
}
