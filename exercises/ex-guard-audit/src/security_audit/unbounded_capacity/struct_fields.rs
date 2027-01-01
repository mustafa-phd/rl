//! تدقيق AST للهياكل ذات الحالة التي تحتوي على خرائط أو مجموعات أو طوابير غير محدودة السعة.

use std::collections::HashMap;

use ex_ast_core::ast::{ItemWalkOptions, walk_expanded_items};
use ex_ast_core::shared::ident_to_owned_stripped;
use syn::{GenericArgument, ImplItem, Item, PathArguments, Type};

use super::match_collection_type;
use crate::security_audit::SecurityAuditFinding;

fn peel_wrapper_ty(ty: &Type) -> Option<(&Type, bool)> {
    match ty {
        Type::Paren(p) => Some((&p.elem, false)),
        Type::Group(g) => Some((&g.elem, false)),
        Type::Array(arr) => Some((&arr.elem, false)),
        Type::Path(tp) => {
            let seg = tp.path.segments.last()?;
            let n = ident_to_owned_stripped(&seg.ident);
            let is_cell = matches!(n.as_str(), "RefCell" | "Mutex" | "RwLock");
            let is_container = is_cell || matches!(n.as_str(), "Arc" | "Rc" | "Box" | "Option");
            if !is_container {
                return None;
            }
            let PathArguments::AngleBracketed(ab) = &seg.arguments else {
                return None;
            };
            match ab.args.first() {
                Some(GenericArgument::Type(inner)) => Some((inner, is_cell)),
                _ => None,
            }
        }
        _ => None,
    }
}

fn unwrap_leaf_ty(mut ty: &Type) -> (&Type, bool) {
    let mut has_interior_mut = false;
    while let Some((inner, is_cell)) = peel_wrapper_ty(ty) {
        has_interior_mut |= is_cell;
        ty = inner;
    }
    (ty, has_interior_mut)
}

fn extract_unbounded_collection_type(ty: &Type) -> Option<(&'static str, bool)> {
    let (leaf, has_interior_mut) = unwrap_leaf_ty(ty);
    let Type::Path(tp) = leaf else { return None };
    let m = match_collection_type(&ident_to_owned_stripped(&tp.path.segments.last()?.ident))?;
    (!matches!(m, "Vec" | "String")).then_some((m, has_interior_mut))
}

fn extract_cell_inner_struct_name(ty: &Type) -> Option<String> {
    let (leaf, has_interior_mut) = unwrap_leaf_ty(ty);
    if !has_interior_mut {
        return None;
    }
    let Type::Path(tp) = leaf else { return None };
    let seg = tp.path.segments.last()?;
    Some(ident_to_owned_stripped(&seg.ident))
}

fn field_is_capacity_bound(field: &syn::Field) -> bool {
    const EXACT: &[&str] = &[
        "max",
        "cap",
        "capacity",
        "limit",
        "limits",
        "bound",
        "bounds",
        "budget",
        "config",
        "policy",
        "cluster_size",
    ];
    const SUFFIX: &[&str] = &[
        "_max",
        "_cap",
        "_capacity",
        "_limit",
        "_limits",
        "_bound",
        "_bounds",
        "_budget",
    ];
    const TY_SUB: &[&str] = &[
        "Config", "Limits", "Policy", "Budget", "Bounded", "Cache", "TtlStore",
    ];
    if let Some(id) = &field.ident {
        let s = ident_to_owned_stripped(id).to_ascii_lowercase();
        if s.starts_with("max_")
            || EXACT.contains(&s.as_str())
            || SUFFIX.iter().any(|x| s.ends_with(x))
        {
            return true;
        }
    }
    matches!(&field.ty, Type::Path(tp) if tp.path.segments.last().is_some_and(|seg| {
        let t = ident_to_owned_stripped(&seg.ident);
        TY_SUB.iter().any(|k| t.contains(k))
    }))
}

struct StructAuditInfo {
    is_pub: bool,
    line: usize,
    has_bound: bool,
    has_interior_mut_collection: bool,
    unbounded_fields: Vec<(String, &'static str)>,
    cell_inners: Vec<String>,
}

pub(super) fn audit_unbounded_struct_fields(
    ctx: &crate::AuditContext<'_>,
    opts: ItemWalkOptions,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut structs: HashMap<String, StructAuditInfo> = HashMap::new();
    let mut struct_methods: HashMap<String, bool> = HashMap::new();
    let skip_test = ctx.skip_cfg_test();
    walk_expanded_items(ctx.parsed, opts, &mut |item, _| match item {
        Item::Struct(s) if !(skip_test && ex_ast_core::ast::attrs_is_test_only(&s.attrs)) => {
            let fields_iter: Vec<(String, &syn::Field)> = match &s.fields {
                syn::Fields::Named(named) => named
                    .named
                    .iter()
                    .map(|f| {
                        let fname = f
                            .ident
                            .as_ref()
                            .map_or_else(String::new, ident_to_owned_stripped);
                        (fname, f)
                    })
                    .collect(),
                syn::Fields::Unnamed(unnamed) => unnamed
                    .unnamed
                    .iter()
                    .enumerate()
                    .map(|(idx, f)| (idx.to_string(), f))
                    .collect(),
                syn::Fields::Unit => return,
            };
            let mut info = StructAuditInfo {
                is_pub: matches!(s.vis, syn::Visibility::Public(_)),
                line: s.ident.span().start().line.max(1),
                has_bound: false,
                has_interior_mut_collection: false,
                unbounded_fields: Vec::new(),
                cell_inners: Vec::new(),
            };
            for (fname, f) in fields_iter {
                info.has_bound |= field_is_capacity_bound(f);
                if let Some((coll, has_interior_mut)) = extract_unbounded_collection_type(&f.ty) {
                    info.has_interior_mut_collection |= has_interior_mut;
                    info.unbounded_fields.push((fname, coll));
                }
                if let Some(inner_name) = extract_cell_inner_struct_name(&f.ty) {
                    info.cell_inners.push(inner_name);
                }
            }
            structs.insert(ident_to_owned_stripped(&s.ident), info);
        }
        Item::Impl(imp) if imp.trait_.is_none() => {
            let Type::Path(tp) = imp.self_ty.as_ref() else {
                return;
            };
            let Some(seg) = tp.path.segments.last() else {
                return;
            };
            let (mut has_any, mut has_mut) = (false, false);
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !(skip_test && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                    && let Some(syn::FnArg::Receiver(r)) = m.sig.inputs.first()
                {
                    has_any = true;
                    has_mut |= r.mutability.is_some();
                }
            }
            if has_any {
                struct_methods
                    .entry(ident_to_owned_stripped(&seg.ident))
                    .and_modify(|m| *m |= has_mut)
                    .or_insert(has_mut);
            }
        }
        _ => {}
    });
    let mut entries: Vec<(String, StructAuditInfo)> = structs.into_iter().collect();
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut cell_bounded: HashMap<&str, bool> = HashMap::new();
    for (outer, info) in &entries {
        if info.is_pub && struct_methods.contains_key(outer) {
            for inner in &info.cell_inners {
                cell_bounded
                    .entry(inner.as_str())
                    .and_modify(|b| *b |= info.has_bound)
                    .or_insert(info.has_bound);
            }
        }
    }
    let flagged_indices: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter_map(|(idx, (name, info))| {
            let has_mut_method = struct_methods.get(name.as_str()) == Some(&true);
            let has_any_method = struct_methods.contains_key(name.as_str());
            let pub_stateful = info.is_pub
                && (has_mut_method || (has_any_method && info.has_interior_mut_collection));
            let is_flagged = !info.unbounded_fields.is_empty()
                && !info.has_bound
                && !name.ends_with("Scratch")
                && (pub_stateful || cell_bounded.get(name.as_str()) == Some(&false));
            is_flagged.then_some(idx)
        })
        .collect();
    drop(cell_bounded);
    for idx in flagged_indices {
        let (name, info) = &mut entries[idx];
        let desc: Vec<String> = info
            .unbounded_fields
            .iter()
            .map(|(f, c)| format!("`{f}: {c}`"))
            .collect();
        let detail = format!(
            "bounded-security-maps lint: stateful struct `{name}` has unbounded collection field(s) {} without a capacity bound field or bounded wrapper",
            desc.join(", ")
        );
        findings.push(SecurityAuditFinding {
            audit: "unbounded_capacity",
            kind: "unbounded_struct_collection",
            line: info.line,
            item_name: std::mem::take(name),
            detail,
        });
    }
}
