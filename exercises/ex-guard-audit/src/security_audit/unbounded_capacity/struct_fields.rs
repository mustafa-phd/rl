//! تدقيق AST للهياكل ذات الحالة التي تحتوي على خرائط أو مجموعات أو طوابير أو `Vec` قابلة للنمو غير محدودة السعة.

use std::collections::{HashMap, HashSet};

use ex_ast_core::ast::{ItemWalkOptions, walk_expanded_items};
use ex_ast_core::shared::ident_to_owned_stripped;
use syn::{Block, Expr, GenericArgument, ImplItem, Item, PathArguments, Stmt, Type};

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

fn extract_collection_type(ty: &Type) -> Option<(&'static str, bool)> {
    let (leaf, has_interior_mut) = unwrap_leaf_ty(ty);
    let Type::Path(tp) = leaf else { return None };
    let m = match_collection_type(&ident_to_owned_stripped(&tp.path.segments.last()?.ident))?;
    (m != "String").then_some((m, has_interior_mut))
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

/// يتحقق مما إذا كان الحقل يمثّل سقف سعة على مستوى الهيكل كله (مثل `max_*` أو `Config`/`Limits`/`Policy`/`Budget`).
///
/// الأنواع المغلّفة ذاتية التقييد (`TtlStore`، `Bounded`، `Cache`) تقيّد نفسها فقط ولا تُعفي
/// الخرائط أو المتجهات الخام المجاورة لها داخل الهيكل نفسه.
fn field_is_struct_capacity_bound(field: &syn::Field) -> bool {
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
    const STRUCT_BOUND_TY_SUB: &[&str] = &["Config", "Limits", "Policy", "Budget"];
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
        STRUCT_BOUND_TY_SUB.iter().any(|k| t.contains(k))
    }))
}

fn method_name_is_append_verb(name: &str) -> bool {
    const VERBS: &[&str] = &[
        "push", "insert", "register", "append", "extend", "record", "enqueue", "add", "put", "log",
        "emit", "store",
    ];
    VERBS
        .iter()
        .any(|v| name == *v || name.starts_with(&format!("{v}_")))
}

fn extract_self_field_root(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Field(ef) => {
            if let Expr::Path(ep) = ef.base.as_ref()
                && ep.path.is_ident("self")
            {
                return match &ef.member {
                    syn::Member::Named(id) => Some(ident_to_owned_stripped(id)),
                    syn::Member::Unnamed(idx) => Some(idx.index.to_string()),
                };
            }
            extract_self_field_root(&ef.base)
        }
        Expr::MethodCall(mc) => extract_self_field_root(&mc.receiver),
        Expr::Try(et) => extract_self_field_root(&et.expr),
        Expr::Paren(ep) => extract_self_field_root(&ep.expr),
        Expr::Group(eg) => extract_self_field_root(&eg.expr),
        Expr::Reference(er) => extract_self_field_root(&er.expr),
        Expr::Unary(eu) => extract_self_field_root(&eu.expr),
        _ => None,
    }
}

fn scan_expr_vec_appends(expr: &Expr, out: &mut HashSet<String>) {
    match expr {
        Expr::MethodCall(mc) => {
            let method = ident_to_owned_stripped(&mc.method);
            if matches!(
                method.as_str(),
                "push" | "extend" | "append" | "insert" | "extend_from_slice"
            ) && let Some(field_name) = extract_self_field_root(&mc.receiver)
            {
                out.insert(field_name);
            }
            scan_expr_vec_appends(&mc.receiver, out);
            for arg in &mc.args {
                scan_expr_vec_appends(arg, out);
            }
        }
        Expr::Block(eb) => scan_block_vec_appends(&eb.block, out),
        Expr::If(ei) => {
            scan_expr_vec_appends(&ei.cond, out);
            scan_block_vec_appends(&ei.then_branch, out);
            if let Some((_, else_e)) = &ei.else_branch {
                scan_expr_vec_appends(else_e, out);
            }
        }
        Expr::Match(em) => {
            scan_expr_vec_appends(&em.expr, out);
            for arm in &em.arms {
                scan_expr_vec_appends(&arm.body, out);
            }
        }
        Expr::ForLoop(ef) => {
            scan_expr_vec_appends(&ef.expr, out);
            scan_block_vec_appends(&ef.body, out);
        }
        Expr::While(ew) => {
            scan_expr_vec_appends(&ew.cond, out);
            scan_block_vec_appends(&ew.body, out);
        }
        Expr::Loop(el) => scan_block_vec_appends(&el.body, out),
        Expr::Closure(ec) => scan_expr_vec_appends(&ec.body, out),
        Expr::Async(ea) => scan_block_vec_appends(&ea.block, out),
        Expr::Call(ec) => {
            scan_expr_vec_appends(&ec.func, out);
            for arg in &ec.args {
                scan_expr_vec_appends(arg, out);
            }
        }
        Expr::Try(et) => scan_expr_vec_appends(&et.expr, out),
        Expr::Paren(ep) => scan_expr_vec_appends(&ep.expr, out),
        Expr::Group(eg) => scan_expr_vec_appends(&eg.expr, out),
        Expr::Return(er) => {
            if let Some(e) = &er.expr {
                scan_expr_vec_appends(e, out);
            }
        }
        _ => {}
    }
}

fn scan_block_vec_appends(block: &Block, out: &mut HashSet<String>) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    scan_expr_vec_appends(&init.expr, out);
                    if let Some((_, div)) = &init.diverge {
                        scan_expr_vec_appends(div, out);
                    }
                }
            }
            Stmt::Expr(expr, _) => scan_expr_vec_appends(expr, out),
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
}

#[derive(Default)]
struct StructMethodInfo {
    has_any_inherent: bool,
    has_mut_inherent: bool,
    has_vec_mut_method: bool,
    has_vec_interior_mut_method: bool,
    mutated_fields: HashSet<String>,
}

struct StructAuditInfo {
    is_pub: bool,
    line: usize,
    has_bound: bool,
    has_interior_mut_assoc: bool,
    unbounded_assoc_fields: Vec<(String, &'static str)>,
    unbounded_vec_fields: Vec<(String, bool)>,
    cell_inners: Vec<String>,
}

fn collect_struct_fields(s: &syn::ItemStruct) -> Option<StructAuditInfo> {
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
        syn::Fields::Unit => return None,
    };
    let mut info = StructAuditInfo {
        is_pub: matches!(s.vis, syn::Visibility::Public(_)),
        line: s.ident.span().start().line.max(1),
        has_bound: false,
        has_interior_mut_assoc: false,
        unbounded_assoc_fields: Vec::new(),
        unbounded_vec_fields: Vec::new(),
        cell_inners: Vec::new(),
    };
    for (fname, f) in fields_iter {
        info.has_bound |= field_is_struct_capacity_bound(f);
        if let Some((coll, has_interior_mut)) = extract_collection_type(&f.ty) {
            if coll == "Vec" {
                info.unbounded_vec_fields.push((fname, has_interior_mut));
            } else {
                info.has_interior_mut_assoc |= has_interior_mut;
                info.unbounded_assoc_fields.push((fname, coll));
            }
        }
        if let Some(inner_name) = extract_cell_inner_struct_name(&f.ty) {
            info.cell_inners.push(inner_name);
        }
    }
    Some(info)
}

fn record_impl_methods(
    imp: &syn::ItemImpl,
    skip_test: bool,
    struct_methods: &mut HashMap<String, StructMethodInfo>,
) {
    let Type::Path(tp) = imp.self_ty.as_ref() else {
        return;
    };
    let Some(seg) = tp.path.segments.last() else {
        return;
    };
    let struct_name = ident_to_owned_stripped(&seg.ident);
    let is_inherent = imp.trait_.is_none();
    let entry = struct_methods.entry(struct_name).or_default();
    for ii in &imp.items {
        let ImplItem::Fn(m) = ii else { continue };
        if skip_test && ex_ast_core::ast::attrs_is_test_only(&m.attrs) {
            continue;
        }
        let Some(syn::FnArg::Receiver(r)) = m.sig.inputs.first() else {
            continue;
        };
        let is_mut = r.mutability.is_some();
        if is_inherent {
            entry.has_any_inherent = true;
            entry.has_mut_inherent |= is_mut;
        }
        let fn_name = ident_to_owned_stripped(&m.sig.ident);
        let mut mutated_fields = HashSet::new();
        scan_block_vec_appends(&m.block, &mut mutated_fields);
        entry.mutated_fields.extend(mutated_fields);
        if method_name_is_append_verb(&fn_name) {
            if is_mut {
                entry.has_vec_mut_method = true;
            } else {
                entry.has_vec_interior_mut_method = true;
            }
        }
    }
}

pub(super) fn audit_unbounded_struct_fields(
    ctx: &crate::AuditContext<'_>,
    opts: ItemWalkOptions,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut structs: HashMap<String, StructAuditInfo> = HashMap::new();
    let mut struct_methods: HashMap<String, StructMethodInfo> = HashMap::new();
    let skip_test = ctx.skip_cfg_test();
    walk_expanded_items(ctx.parsed, opts, &mut |item, _| match item {
        Item::Struct(s) if !(skip_test && ex_ast_core::ast::attrs_is_test_only(&s.attrs)) => {
            if let Some(info) = collect_struct_fields(s) {
                structs.insert(ident_to_owned_stripped(&s.ident), info);
            }
        }
        Item::Impl(imp) => record_impl_methods(imp, skip_test, &mut struct_methods),
        _ => {}
    });
    let mut entries: Vec<(String, StructAuditInfo)> = structs.into_iter().collect();
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut cell_bounded: HashMap<&str, bool> = HashMap::new();
    for (outer, info) in &entries {
        if info.is_pub
            && struct_methods
                .get(outer)
                .is_some_and(|m| m.has_any_inherent)
        {
            for inner in &info.cell_inners {
                cell_bounded
                    .entry(inner.as_str())
                    .and_modify(|b| *b |= info.has_bound)
                    .or_insert(info.has_bound);
            }
        }
    }
    let flagged: Vec<(usize, String)> = entries
        .iter()
        .enumerate()
        .filter_map(|(idx, (name, info))| {
            if info.has_bound || name.ends_with("Scratch") {
                return None;
            }
            let methods = struct_methods.get(name.as_str());
            let has_any = methods.is_some_and(|m| m.has_any_inherent);
            let has_mut = methods.is_some_and(|m| m.has_mut_inherent);
            let is_unbounded_cell_inner = cell_bounded.get(name.as_str()) == Some(&false);
            let mut bad_fields: Vec<(&str, &'static str)> = Vec::new();
            let pub_assoc_stateful =
                info.is_pub && (has_mut || (has_any && info.has_interior_mut_assoc));
            if !info.unbounded_assoc_fields.is_empty()
                && (pub_assoc_stateful || is_unbounded_cell_inner)
            {
                bad_fields.extend(
                    info.unbounded_assoc_fields
                        .iter()
                        .map(|(f, c)| (f.as_str(), *c)),
                );
            }
            let has_vec_mut = methods.is_some_and(|m| m.has_vec_mut_method);
            let has_vec_interior = methods.is_some_and(|m| m.has_vec_interior_mut_method);
            for (fname, is_interior_mut) in &info.unbounded_vec_fields {
                let directly_mutated = methods.is_some_and(|m| m.mutated_fields.contains(fname));
                let vec_stateful = if *is_interior_mut {
                    info.is_pub && (has_vec_interior || has_vec_mut || directly_mutated)
                } else {
                    info.is_pub && (has_vec_mut || directly_mutated)
                };
                if vec_stateful || (is_unbounded_cell_inner && (has_vec_mut || has_vec_interior)) {
                    bad_fields.push((fname.as_str(), "Vec"));
                }
            }
            if bad_fields.is_empty() {
                return None;
            }
            let desc: Vec<String> = bad_fields
                .iter()
                .map(|(f, c)| format!("`{f}: {c}`"))
                .collect();
            let detail = format!(
                "bounded-security-maps lint: stateful struct `{name}` has unbounded collection field(s) {} without a capacity bound field or bounded wrapper",
                desc.join(", ")
            );
            Some((idx, detail))
        })
        .collect();
    drop(cell_bounded);
    for (idx, detail) in flagged {
        let (name, info) = &mut entries[idx];
        findings.push(SecurityAuditFinding {
            audit: "unbounded_capacity",
            kind: "unbounded_struct_collection",
            line: info.line,
            item_name: std::mem::take(name),
            detail,
        });
    }
}
