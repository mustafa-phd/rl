//! تدقيق AST للهياكل ذات الحالة التي تحتوي على خرائط أو مجموعات أو طوابير غير محدودة السعة.

use std::collections::HashMap;

use ex_ast_core::ast::{ItemWalkOptions, walk_expanded_items};
use ex_ast_core::shared::ident_to_owned_stripped;
use syn::{GenericArgument, ImplItem, Item, PathArguments, Type};

use super::match_collection_type;
use crate::security_audit::SecurityAuditFinding;

fn cell_inner_ty(ty: &Type, allow_opt_box: bool) -> Option<&Type> {
    let Type::Path(tp) = ty else { return None };
    let seg = tp.path.segments.last()?;
    let n = ident_to_owned_stripped(&seg.ident);
    let ok = matches!(n.as_str(), "RefCell" | "Mutex" | "RwLock")
        || (allow_opt_box && matches!(n.as_str(), "Option" | "Box"));
    match (ok, &seg.arguments) {
        (true, PathArguments::AngleBracketed(ab)) => match ab.args.first() {
            Some(GenericArgument::Type(inner)) => Some(inner),
            _ => None,
        },
        _ => None,
    }
}

fn extract_unbounded_collection_type(ty: &Type) -> Option<&'static str> {
    if let Type::Array(arr) = ty {
        return extract_unbounded_collection_type(&arr.elem);
    }
    if let Some(inner) = cell_inner_ty(ty, true) {
        return extract_unbounded_collection_type(inner);
    }
    let Type::Path(tp) = ty else { return None };
    let m = match_collection_type(&ident_to_owned_stripped(&tp.path.segments.last()?.ident))?;
    (!matches!(m, "Vec" | "String")).then_some(m)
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
            let syn::Fields::Named(named) = &s.fields else {
                return;
            };
            let mut info = StructAuditInfo {
                is_pub: matches!(s.vis, syn::Visibility::Public(_)),
                line: s.ident.span().start().line.max(1),
                has_bound: false,
                unbounded_fields: Vec::new(),
                cell_inners: Vec::new(),
            };
            for f in &named.named {
                info.has_bound |= field_is_capacity_bound(f);
                if let Some(coll) = extract_unbounded_collection_type(&f.ty) {
                    let fname = f
                        .ident
                        .as_ref()
                        .map_or_else(String::new, ident_to_owned_stripped);
                    info.unbounded_fields.push((fname, coll));
                }
                if let Some(Type::Path(inner)) = cell_inner_ty(&f.ty, false)
                    && let Some(seg) = inner.path.segments.last()
                {
                    info.cell_inners.push(ident_to_owned_stripped(&seg.ident));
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
            let is_flagged = !info.unbounded_fields.is_empty()
                && !info.has_bound
                && !name.ends_with("Scratch")
                && ((info.is_pub && struct_methods.get(name.as_str()) == Some(&true))
                    || cell_bounded.get(name.as_str()) == Some(&false));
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
