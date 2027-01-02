//! وحدة فرعية مستخرجة من `verifier_audit.rs` للحفاظ على حدّ 600 سطر.

mod body_scan;
mod secret_types;

use super::*;
pub(super) use body_scan::{
    debug_impl_reads_secret_field, partial_eq_impl_has_short_circuit_secret_cmp,
};
use ex_ast_core::shared::{
    LocalTypeResolver, ident_eq_raw, ident_to_owned, ident_to_owned_stripped, with_stripped_ident,
};
use secret_types::is_redacted;
pub(super) use secret_types::{enum_raw_secret_info, struct_raw_secret_info, type_is_phantom_data};

type FieldTypeRefs = Vec<(String, Vec<(String, bool)>)>;

pub(super) fn collect_guarded_structs_with_resolver(
    view: &FilteredAstView<'_>,
    verifier_impl_structs: &HashSet<String>,
    cached_resolver: Option<&LocalTypeResolver<'_>>,
) -> HashMap<String, GuardedStructInfo> {
    let owned_resolver;
    let resolver = match cached_resolver {
        Some(r) => r,
        None => {
            owned_resolver = LocalTypeResolver::from_file(view.file());
            &owned_resolver
        }
    };
    let mut name_to_idx: HashMap<String, usize> = HashMap::new();
    let mut infos: Vec<GuardedStructInfo> = Vec::new();
    let mut raw_refs: Vec<(usize, FieldTypeRefs)> = Vec::new();
    visit_view_prod_items(view, &mut |item, _| {
        let (name, info, refs) = match item {
            Item::Struct(node) => {
                let n = ident_to_owned(&node.ident);
                let i = struct_raw_secret_info(node, verifier_impl_structs.contains(&n), resolver);
                (n, i, collect_field_type_refs(&node.fields, resolver))
            }
            Item::Enum(node) => {
                let n = ident_to_owned(&node.ident);
                let i = enum_raw_secret_info(node, verifier_impl_structs.contains(&n), resolver);
                let r = node
                    .variants
                    .iter()
                    .flat_map(|v| {
                        let v_name = ident_to_owned_stripped(&v.ident);
                        collect_field_type_refs(&v.fields, resolver)
                            .into_iter()
                            .map(move |(k, refs)| (format!("{v_name}::{k}"), refs))
                    })
                    .collect();
                (n, i, r)
            }
            _ => return,
        };
        let idx = *name_to_idx.entry(name).or_insert_with(|| {
            infos.push(GuardedStructInfo::default());
            infos.len() - 1
        });
        if (info.secret_kind.is_guarded() || info.has_unwrapped_owned_secret)
            && let Some(e) = infos.get_mut(idx)
        {
            e.secret_kind.has_owned |= info.secret_kind.has_owned;
            e.secret_kind.has_borrowed |= info.secret_kind.has_borrowed;
            e.has_unwrapped_owned_secret |= info.has_unwrapped_owned_secret;
            for (k, f) in info.secret_fields {
                e.mark_field(k, f);
            }
        }
        if !refs.is_empty() {
            raw_refs.push((idx, refs));
        }
    });

    let mut edges = Vec::new();
    for (owner_idx, fields) in raw_refs {
        for (field_key, refs) in fields {
            let resolved: Vec<_> = refs
                .into_iter()
                .filter_map(|(t, u)| name_to_idx.get(&t).map(|&i| (i, u)))
                .collect();
            if !resolved.is_empty() {
                edges.push((owner_idx, Some(field_key), resolved));
            }
        }
    }

    let mut changed = true;
    while changed {
        changed = false;
        for (owner_idx, field_key, refs) in &mut edges {
            let mut fk = RawSecretKind::default();
            for &(target_idx, under_ref) in refs.iter() {
                let Some(target) = infos.get(target_idx) else {
                    continue;
                };
                let inner = target.secret_kind;
                if inner.is_guarded() || target.has_unwrapped_owned_secret {
                    fk.has_borrowed |= under_ref || inner.has_borrowed;
                    fk.has_owned |= !under_ref && inner.has_owned;
                }
            }
            if fk.is_guarded()
                && let Some(e) = infos.get_mut(*owner_idx)
            {
                let prev = (e.secret_kind.has_owned, e.secret_kind.has_borrowed);
                e.secret_kind.has_owned |= fk.has_owned;
                e.secret_kind.has_borrowed |= fk.has_borrowed;
                let added = field_key
                    .take()
                    .is_some_and(|k| e.mark_field(k, FIELD_SECRET));
                changed |= added || prev != (e.secret_kind.has_owned, e.secret_kind.has_borrowed);
            }
        }
    }

    name_to_idx
        .into_iter()
        .filter_map(|(name, idx)| {
            let info = std::mem::take(infos.get_mut(idx)?);
            (info.secret_kind.is_guarded() || info.has_unwrapped_owned_secret)
                .then_some((name, info))
        })
        .collect()
}

fn collect_field_type_refs(fields: &Fields, resolver: &LocalTypeResolver<'_>) -> FieldTypeRefs {
    fields
        .iter()
        .enumerate()
        .filter(|(_, f)| !type_is_phantom_data(&f.ty) && !is_redacted(&f.ty, resolver))
        .map(|(i, f)| {
            let key = f
                .ident
                .as_ref()
                .map_or_else(|| i.to_string(), ident_to_owned_stripped);
            let mut refs = Vec::new();
            collect_type_idents(&f.ty, false, &mut refs);
            (key, refs)
        })
        .collect()
}

fn collect_type_idents(ty: &Type, under_ref: bool, out: &mut Vec<(String, bool)>) {
    match ex_ast_core::shared::unwrap_type_parens_groups(ty) {
        Type::Reference(tr) => collect_type_idents(&tr.elem, true, out),
        Type::Slice(ts) => collect_type_idents(&ts.elem, under_ref, out),
        Type::Array(ta) => collect_type_idents(&ta.elem, under_ref, out),
        Type::Tuple(tt) => tt
            .elems
            .iter()
            .for_each(|e| collect_type_idents(e, under_ref, out)),
        Type::Path(tp) if let Some(last) = tp.path.segments.last() => {
            out.push((ident_to_owned(&last.ident), under_ref));
            if let PathArguments::AngleBracketed(ab) = &last.arguments {
                ab.args.iter().for_each(|arg| {
                    if let GenericArgument::Type(inner) = arg {
                        collect_type_idents(inner, under_ref, out);
                    }
                });
            }
        }
        _ => {}
    }
}

pub(super) fn partial_eq_is_for_self(trait_path: &Path, struct_name: &str) -> bool {
    match trait_path.segments.last().map(|s| &s.arguments) {
        Some(PathArguments::None) => true,
        Some(PathArguments::AngleBracketed(ab)) => {
            let mut tys = ab.args.iter().filter_map(|a| match a {
                GenericArgument::Type(ty) => Some(ty),
                _ => None,
            });
            match (tys.next(), tys.next()) {
                (None, _) => true,
                (Some(ty), None) => {
                    type_is_self(ty)
                        || ex_ast_core::shared::last_type_ident(ty)
                            .is_some_and(|id| ident_eq_raw(id, struct_name))
                }
                _ => false,
            }
        }
        _ => false,
    }
}

pub(super) fn collect_safe_partial_eq_structs(
    view: &FilteredAstView<'_>,
    guarded_structs: &HashMap<String, GuardedStructInfo>,
) -> HashSet<String> {
    let (mut safe, mut unsafe_set) = (HashSet::new(), HashSet::new());
    visit_view_prod_items(view, &mut |item, aliases| {
        if let Item::Impl(node) = item
            && let Some((None, trait_path, _)) = &node.trait_
            && resolve_audited_secret_trait(trait_path, aliases) == Some("PartialEq")
            && let Some(self_ident) = ex_ast_core::shared::last_type_ident(&node.self_ty)
        {
            with_stripped_ident(self_ident, |name| {
                if let Some(info) = guarded_structs.get(name)
                    && partial_eq_is_for_self(trait_path, name)
                {
                    if partial_eq_impl_has_short_circuit_secret_cmp(node, info) {
                        unsafe_set.insert(name.to_owned());
                    } else {
                        safe.insert(name.to_owned());
                    }
                }
            });
        }
    });
    safe.retain(|name| !unsafe_set.contains(name));
    safe
}

pub(super) use ex_ast_core::shared::unwrap_expr;

pub(super) fn expr_root_ident(expr: &Expr) -> Option<String> {
    match unwrap_expr(expr) {
        Expr::Path(ep) if ep.qself.is_none() => ep.path.get_ident().map(ToString::to_string),
        _ => None,
    }
}

pub(super) fn field_access_is_secret(
    ef: &syn::ExprField,
    info: &GuardedStructInfo,
    allowed_bases: Option<&HashSet<String>>,
) -> bool {
    let base_ok = allowed_bases
        .is_none_or(|bases| expr_root_ident(&ef.base).is_some_and(|id| bases.contains(&id)));
    base_ok
        && match &ef.member {
            Member::Named(id) => {
                with_stripped_ident(id, |name| info.secret_fields.contains_key(name))
            }
            Member::Unnamed(idx) => {
                super::guarded::with_tuple_index_key(idx.index as usize, |key| {
                    info.secret_fields.contains_key(key)
                })
            }
        }
}

pub(super) fn extend_pat_idents(pat: &Pat, out: &mut HashSet<String>) {
    let mut bound = Vec::new();
    collect_pat_idents(pat, &mut bound);
    out.extend(bound);
}
