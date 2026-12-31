//! تصنيف حقول الأسرار الخام في البنى والتعدادات المستخرجة من `verifier_audit/helpers.rs`.

use std::collections::HashSet;

use syn::{Fields, GenericArgument, ItemEnum, ItemStruct, PathArguments, Type};

use super::super::{
    FIELD_MOVE_ONLY_HEAP, FIELD_OPTION, FIELD_SECRET, FIELD_UNWRAPPED_OWNED, GuardedStructInfo,
    RawSecretKind,
};
use super::collect_field_type_refs;
use crate::secret_taxonomy::{
    has_strong_secret_type_word, is_explicit_secret_name, is_secret_type_name,
    is_unconditional_non_secret_type_name,
};
use crate::security::secret::SecretTypeClassifier;
use ex_ast_core::shared::{
    LocalTypeResolver, ident_to_owned_stripped, type_is_option, with_stripped_ident,
};

fn name_looks_secret(name: &str) -> bool {
    is_secret_type_name(name)
}

pub(super) fn is_redacted(ty: &Type, resolver: &LocalTypeResolver<'_>) -> bool {
    SecretTypeClassifier::new(resolver).is_redacted_wrapper(ty)
}

fn type_is_raw_byte_payload(
    ty: &Type,
    resolver: &LocalTypeResolver<'_>,
    visiting: &mut HashSet<usize>,
) -> bool {
    let inner_ty = ex_ast_core::shared::unwrap_type_parens_groups(ty);
    if let Some((alias, target)) = resolver.resolve_alias_type(inner_ty, visiting) {
        let hit = type_is_raw_byte_payload(target.as_ref(), resolver, visiting);
        visiting.remove(&alias);
        return hit;
    }
    match inner_ty {
        Type::Array(ta) => resolver.type_is_ident_resolved(&ta.elem, "u8", visiting),
        Type::Path(tp) if let Some(last) = tp.path.segments.last() => {
            with_stripped_ident(&last.ident, |id| {
                if id == "Vec"
                    && let PathArguments::AngleBracketed(ab) = &last.arguments
                {
                    ab.args.iter().any(|a| match a {
                        GenericArgument::Type(i) => {
                            resolver.type_is_ident_resolved(i, "u8", visiting)
                        }
                        _ => false,
                    })
                } else if matches!(id, "Option" | "Box")
                    && let PathArguments::AngleBracketed(ab) = &last.arguments
                {
                    ab.args.iter().any(|a| match a {
                        GenericArgument::Type(i) => type_is_raw_byte_payload(i, resolver, visiting),
                        _ => false,
                    })
                } else {
                    false
                }
            })
        }
        _ => false,
    }
}

fn scan_fields_raw_secrets(
    fields: &Fields,
    variant_prefix: Option<&str>,
    container_looks_secret: bool,
    container_has_strong_non_uncond: bool,
    strict_field_names: bool,
    resolver: &LocalTypeResolver<'_>,
    info: &mut GuardedStructInfo,
) {
    let is_plain = |f: &syn::Field| !type_is_phantom_data(&f.ty) && !is_redacted(&f.ty, resolver);
    for (idx, field) in fields.iter().enumerate().filter(|(_, f)| is_plain(f)) {
        let check = field.ident.as_ref().map_or_else(
            || {
                container_looks_secret
                    || (container_has_strong_non_uncond
                        && type_is_raw_byte_payload(&field.ty, resolver, &mut HashSet::new()))
            },
            |id| {
                with_stripped_ident(id, |id_str| {
                    let field_is_secret = if strict_field_names {
                        is_explicit_secret_name(id_str)
                    } else {
                        crate::secret_taxonomy::is_secret_field_name(id_str)
                    };
                    field_is_secret
                        || ((container_looks_secret
                            || (container_has_strong_non_uncond
                                && type_is_raw_byte_payload(
                                    &field.ty,
                                    resolver,
                                    &mut HashSet::new(),
                                )))
                            && !crate::secret_taxonomy::is_non_secret_metadata_or_public_field(
                                id_str,
                            ))
                })
            },
        );
        let mut fk = RawSecretKind::default();
        if check {
            classify_raw_secret_type(&field.ty, false, resolver, &mut HashSet::new(), &mut fk);
        }
        if fk.is_guarded() {
            info.secret_kind.has_owned |= fk.has_owned;
            info.secret_kind.has_borrowed |= fk.has_borrowed;
            info.has_unwrapped_owned_secret |= fk.has_owned;
            let bare_key = field
                .ident
                .as_ref()
                .map_or_else(|| idx.to_string(), ident_to_owned_stripped);
            let key = match variant_prefix {
                Some(v) => format!("{v}::{bare_key}"),
                None => bare_key,
            };
            let mut flags = FIELD_SECRET;
            if fk.has_owned {
                flags |= FIELD_UNWRAPPED_OWNED;
                if type_is_option(&field.ty, resolver) {
                    flags |= FIELD_OPTION;
                }
                if fk.has_move_only_owned && !fk.has_copy_owned {
                    flags |= FIELD_MOVE_ONLY_HEAP;
                }
            }
            info.mark_field(key, flags);
        }
    }
}

pub(in crate::verifier_audit) fn struct_raw_secret_info(
    node: &ItemStruct,
    is_verifier_impl: bool,
    resolver: &LocalTypeResolver<'_>,
) -> GuardedStructInfo {
    let (looks_secret, is_uncond_non_secret, has_strong_non_uncond) =
        with_stripped_ident(&node.ident, |struct_name| {
            let is_uncond = is_unconditional_non_secret_type_name(struct_name);
            (
                name_looks_secret(struct_name),
                is_uncond,
                has_strong_secret_type_word(struct_name) && !is_uncond,
            )
        });
    let mut info = GuardedStructInfo::default();
    scan_fields_raw_secrets(
        &node.fields,
        None,
        looks_secret,
        has_strong_non_uncond,
        is_uncond_non_secret,
        resolver,
        &mut info,
    );
    if is_verifier_impl {
        info.secret_kind.has_owned = true;
        if info.secret_fields.is_empty() {
            info.secret_fields.extend(
                collect_field_type_refs(&node.fields, resolver)
                    .into_iter()
                    .map(|(k, _)| (k, FIELD_SECRET)),
            );
        }
    }
    info
}

pub(in crate::verifier_audit) fn enum_raw_secret_info(
    node: &ItemEnum,
    is_verifier_impl: bool,
    resolver: &LocalTypeResolver<'_>,
) -> GuardedStructInfo {
    let (enum_looks_secret, enum_is_uncond, enum_has_strong_non_uncond) =
        with_stripped_ident(&node.ident, |enum_name| {
            let is_uncond = is_unconditional_non_secret_type_name(enum_name);
            (
                name_looks_secret(enum_name),
                is_uncond,
                has_strong_secret_type_word(enum_name) && !is_uncond,
            )
        });
    let mut info = GuardedStructInfo::default();
    for variant in &node.variants {
        with_stripped_ident(&variant.ident, |variant_name| {
            let variant_looks_secret = if enum_is_uncond {
                is_explicit_secret_name(variant_name)
            } else {
                enum_looks_secret || name_looks_secret(variant_name)
            };
            let variant_has_strong_non_uncond = enum_has_strong_non_uncond
                || (has_strong_secret_type_word(variant_name)
                    && !is_unconditional_non_secret_type_name(variant_name));
            scan_fields_raw_secrets(
                &variant.fields,
                Some(variant_name),
                variant_looks_secret,
                variant_has_strong_non_uncond,
                enum_is_uncond,
                resolver,
                &mut info,
            );
        });
    }
    if is_verifier_impl {
        info.secret_kind.has_owned = true;
        if info.secret_fields.is_empty() {
            info.secret_fields
                .extend(node.variants.iter().flat_map(|v| {
                    let v_name = ident_to_owned_stripped(&v.ident);
                    collect_field_type_refs(&v.fields, resolver)
                        .into_iter()
                        .map(move |(k, _)| (format!("{v_name}::{k}"), FIELD_SECRET))
                }));
        }
    }
    info
}

pub(in crate::verifier_audit) fn classify_raw_secret_type(
    ty: &Type,
    under_ref: bool,
    resolver: &LocalTypeResolver<'_>,
    visiting: &mut HashSet<usize>,
    out: &mut RawSecretKind,
) {
    classify_raw_secret_type_inner(ty, under_ref, false, resolver, visiting, out);
}

fn classify_raw_secret_type_inner(
    ty: &Type,
    under_ref: bool,
    under_heap: bool,
    resolver: &LocalTypeResolver<'_>,
    visiting: &mut HashSet<usize>,
    out: &mut RawSecretKind,
) {
    let inner_ty = ex_ast_core::shared::unwrap_type_parens_groups(ty);
    if let Some((alias, target)) = resolver.resolve_alias_type(inner_ty, visiting) {
        classify_raw_secret_type_inner(
            target.as_ref(),
            under_ref,
            under_heap,
            resolver,
            visiting,
            out,
        );
        visiting.remove(&alias);
        return;
    }
    match inner_ty {
        Type::Reference(tr) => {
            classify_raw_secret_type_inner(&tr.elem, true, under_heap, resolver, visiting, out);
        }
        Type::Tuple(tt) => tt.elems.iter().for_each(|e| {
            classify_raw_secret_type_inner(e, under_ref, under_heap, resolver, visiting, out);
        }),
        Type::Slice(ts) if resolver.type_is_ident_resolved(&ts.elem, "u8", visiting) => {
            out.record(under_ref, under_heap);
        }
        Type::Array(ta) if resolver.type_is_ident_resolved(&ta.elem, "u8", visiting) => {
            out.record(under_ref, under_heap);
        }
        Type::Path(tp) if let Some(last) = tp.path.segments.last() => {
            with_stripped_ident(&last.ident, |id| {
                if id == "String" {
                    out.record(under_ref, true);
                } else if id == "str" {
                    out.record(under_ref, under_heap);
                } else if matches!(id, "Vec" | "Option" | "Box" | "Arc" | "Rc")
                    && let PathArguments::AngleBracketed(ab) = &last.arguments
                {
                    let child_heap = match id {
                        "Vec" | "Box" => true,
                        "Option" => under_heap,
                        _ => false,
                    };
                    for a in &ab.args {
                        let GenericArgument::Type(i) = a else {
                            continue;
                        };
                        if id == "Vec" && resolver.type_is_ident_resolved(i, "u8", visiting) {
                            out.record(under_ref, true);
                        } else {
                            classify_raw_secret_type_inner(
                                i, under_ref, child_heap, resolver, visiting, out,
                            );
                        }
                    }
                }
            });
        }
        _ => {}
    }
}

pub(in crate::verifier_audit) fn type_is_phantom_data(ty: &Type) -> bool {
    matches!(
        ex_ast_core::shared::unwrap_type_parens_groups(ty),
        Type::Path(tp) if tp.path.segments.last().is_some_and(|s| s.ident == "PhantomData")
    )
}
