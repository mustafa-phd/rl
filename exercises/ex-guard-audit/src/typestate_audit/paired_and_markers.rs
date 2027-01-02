//! تدقيق انتقالات typestate الثنائية غير العامة ووسوم الحالة المختومة القابلة للإنشاء العام.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use syn::spanned::Spanned;
use syn::{
    Fields, GenericArgument, ImplItem, Item, Path, PathArguments, ReturnType, Type, Visibility,
};

use ex_ast_core::ast::{ItemWalkOptions, ParsedSource, alias_resolves_to, walk_expanded_items};
use ex_ast_core::shared::{LocalTypeResolver, ident_eq_raw, with_stripped_ident};

use super::{CrateTypestateContext, TypestateAuditFinding, TypestateAuditKind, simple_type_ident};

fn is_phantom_data_path(path: &Path, aliases: &HashMap<String, Vec<String>>) -> bool {
    let Some(last) = path.segments.last() else {
        return false;
    };
    ident_eq_raw(&last.ident, "PhantomData")
        || (!aliases.is_empty()
            && path.segments.len() == 1
            && with_stripped_ident(&last.ident, |name| {
                alias_resolves_to(name, "PhantomData", aliases)
            }))
}

const MAX_PHANTOM_DEPTH: usize = 16;

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_phantom_data_inners<'a>(
    ty: &'a Type,
    resolver: &'a LocalTypeResolver<'static>,
    mod_path: &[String],
    aliases: &HashMap<String, Vec<String>>,
    fallback_line: usize,
    visiting: &mut HashSet<usize>,
    depth: usize,
    out: &mut Vec<(Cow<'a, Type>, usize)>,
) {
    if depth >= MAX_PHANTOM_DEPTH {
        return;
    }
    match ty {
        Type::Group(g) => collect_phantom_data_inners(
            &g.elem,
            resolver,
            mod_path,
            aliases,
            fallback_line,
            visiting,
            depth + 1,
            out,
        ),
        Type::Paren(p) => collect_phantom_data_inners(
            &p.elem,
            resolver,
            mod_path,
            aliases,
            fallback_line,
            visiting,
            depth + 1,
            out,
        ),
        Type::Tuple(t) => {
            for elem in &t.elems {
                collect_phantom_data_inners(
                    elem,
                    resolver,
                    mod_path,
                    aliases,
                    fallback_line,
                    visiting,
                    depth + 1,
                    out,
                );
            }
        }
        Type::Array(a) => collect_phantom_data_inners(
            &a.elem,
            resolver,
            mod_path,
            aliases,
            fallback_line,
            visiting,
            depth + 1,
            out,
        ),
        Type::Path(tp) if is_phantom_data_path(&tp.path, aliases) => {
            if let Some(last) = tp.path.segments.last()
                && let PathArguments::AngleBracketed(ab) = &last.arguments
            {
                for arg in &ab.args {
                    if let GenericArgument::Type(inner) = arg {
                        let span_line = inner.span().start().line;
                        let line = if span_line > 0 {
                            span_line
                        } else {
                            fallback_line
                        };
                        out.push((Cow::Borrowed(inner), line));
                    }
                }
            }
        }
        Type::Path(tp) if tp.qself.is_none() => {
            let expanded = resolver
                .resolve_alias_type_in_scope_with_mod(ty, mod_path, visiting)
                .or_else(|| {
                    resolver.resolve_alias_last_segment_in_scope_with_mod(ty, mod_path, visiting)
                });
            if let Some((alias_key, def_mod, target)) = expanded {
                match target {
                    Cow::Borrowed(borrowed_target) => {
                        collect_phantom_data_inners(
                            borrowed_target,
                            resolver,
                            def_mod,
                            aliases,
                            fallback_line,
                            visiting,
                            depth + 1,
                            out,
                        );
                    }
                    Cow::Owned(owned_target) => {
                        let mut nested = Vec::new();
                        collect_phantom_data_inners(
                            &owned_target,
                            resolver,
                            def_mod,
                            aliases,
                            fallback_line,
                            visiting,
                            depth + 1,
                            &mut nested,
                        );
                        out.extend(
                            nested
                                .into_iter()
                                .map(|(c, line)| (Cow::Owned(c.into_owned()), line)),
                        );
                    }
                }
                visiting.remove(&alias_key);
            }
        }
        _ => {}
    }
}

struct SimpleStructInfo {
    in_non_sealed_mod: bool,
    has_pub_field: bool,
    line: usize,
}

pub(super) fn check_paired_transitions(
    parsed: &ParsedSource,
    require_inline_mod: bool,
    skip_cfg_test: bool,
    findings: &mut Vec<TypestateAuditFinding>,
) {
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    let mut simple_structs: HashMap<String, SimpleStructInfo> = HashMap::new();
    walk_expanded_items(parsed, opts, &mut |item, ctx| {
        if let Item::Struct(st) = item
            && st.generics.params.is_empty()
            && let Fields::Named(named) = &st.fields
        {
            let has_pub_field = named
                .named
                .iter()
                .any(|f| !matches!(f.vis, Visibility::Inherited));
            simple_structs.insert(
                ex_ast_core::shared::ident_to_owned(&st.ident),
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
    walk_expanded_items(parsed, opts, &mut |item, ctx| {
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
                let fn_name = ex_ast_core::shared::ident_to_owned(&method.sig.ident);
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
            let is_res_or_opt = ex_ast_core::shared::with_raw_ident(&last.ident, |name| {
                name == "Result"
                    || name == "Option"
                    || (tp.path.segments.len() == 1
                        && (alias_resolves_to(name, "Result", aliases)
                            || alias_resolves_to(name, "Option", aliases)))
            });
            if is_res_or_opt && let PathArguments::AngleBracketed(ab) = &last.arguments {
                return ab.args.iter().find_map(|arg| match arg {
                    GenericArgument::Type(inner) => simple_type_ident(inner),
                    _ => None,
                });
            }
            if matches!(last.arguments, PathArguments::None) {
                Some(ex_ast_core::shared::ident_to_owned(&last.ident))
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
    skip_cfg_test: bool,
    findings: &mut Vec<TypestateAuditFinding>,
) {
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    let mut local_sealed_traits: HashSet<String> = HashSet::new();
    walk_expanded_items(parsed, opts, &mut |item, ctx| {
        if let Item::Trait(tr) = item
            && ctx.in_sealed_mod
        {
            local_sealed_traits.insert(ex_ast_core::shared::ident_to_owned(&tr.ident));
        }
    });

    let mut local_sealed_impl_types: HashSet<String> = HashSet::new();
    walk_expanded_items(parsed, opts, &mut |item, ctx| {
        if let Item::Impl(imp) = item
            && let Some((_, trait_path, _)) = &imp.trait_
            && let Some(last) = trait_path.segments.last()
        {
            let seg_len = trait_path.segments.len();
            let matches_sealed = ex_ast_core::shared::with_raw_ident(&last.ident, |tname| {
                let known_sealed = tname.starts_with("Sealed")
                    || local_sealed_traits.contains(tname)
                    || crate_ctx.is_some_and(|c| c.contains_inner_sealed_trait(tname))
                    || (seg_len == 1
                        && local_sealed_traits
                            .iter()
                            .any(|st| alias_resolves_to(tname, st, ctx.aliases)));
                let is_qualified_sealed =
                    trait_path.segments.iter().rev().nth(1).is_some_and(|s| {
                        ex_ast_core::shared::with_raw_ident(&s.ident, |prev| {
                            matches!(prev, "sealed" | "private" | "super")
                        })
                    }) && known_sealed;
                let is_unqualified_in_sealed = ctx.in_sealed_mod && known_sealed;
                is_qualified_sealed || is_unqualified_in_sealed
            });
            if matches_sealed
                && let Type::Path(tp) = imp.self_ty.as_ref()
                && let Some(self_last) = tp.path.segments.last()
            {
                local_sealed_impl_types
                    .insert(ex_ast_core::shared::ident_to_owned(&self_last.ident));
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
            let is_marker =
                ex_ast_core::shared::ident_in_string_set(&st.ident, &local_sealed_impl_types)
                    || crate_ctx.is_some_and(|c| {
                        ex_ast_core::shared::ident_in_string_set(&st.ident, &c.sealed_impl_types)
                    });
            if !is_marker
                || ex_ast_core::shared::with_raw_ident(&st.ident, |name| {
                    findings
                        .iter()
                        .skip(findings_start)
                        .any(|f| f.item_name == name)
                })
            {
                return;
            }
            let name = ex_ast_core::shared::ident_to_owned(&st.ident);
            let publicly_constructible = match &st.fields {
                Fields::Unit => true,
                Fields::Named(n) => n.named.is_empty(),
                Fields::Unnamed(u) => {
                    u.unnamed.is_empty()
                        || (u.unnamed.len() == 1
                            && u.unnamed.first().is_some_and(|f| {
                                matches!(&f.ty, Type::Tuple(t) if t.elems.is_empty())
                                    && !matches!(f.vis, Visibility::Inherited)
                            }))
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
