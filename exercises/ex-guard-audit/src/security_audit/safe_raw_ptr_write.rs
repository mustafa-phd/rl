//! تدقيق AST لمنع الدوال الآمنة (`fn` غير `unsafe fn`) التي تقبل مؤشرات خام
//! (`*const T` / `*mut T` / `NonNull<T>` أو أسماءها المستعارة المحلية) وتنفّذ
//! عمليات فكّ إشارة أو كتابة/نسخ/إزاحة/تبديل داخل `unsafe { ... }`.

use std::collections::HashSet;

use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, attrs_is_false_in_prod, attrs_is_test_only, collect_pat_idents,
    walk_expanded_items,
};
use ex_ast_core::shared::{LocalTypeResolver, attrs_have_test_fn_attr, strip_raw_ident};
use syn::{
    Block, Expr, FnArg, GenericArgument, ImplItem, Item, PathArguments, Stmt, TraitItem, Type,
    UnOp, UseTree,
};

use crate::security_audit::SecurityAuditFinding;

const PTR_FREE_OPS: &[&str] = &[
    "write",
    "write_bytes",
    "write_unaligned",
    "write_volatile",
    "copy",
    "copy_nonoverlapping",
    "read",
    "read_unaligned",
    "read_volatile",
    "replace",
    "swap",
    "swap_nonoverlapping",
];

const SLICE_FREE_OPS: &[&str] = &["from_raw_parts", "from_raw_parts_mut"];

const PTR_METHOD_OPS: &[&str] = &[
    "write",
    "write_bytes",
    "write_unaligned",
    "write_volatile",
    "copy_to",
    "copy_to_nonoverlapping",
    "copy_from",
    "copy_from_nonoverlapping",
    "read",
    "read_unaligned",
    "read_volatile",
    "replace",
    "swap",
    "as_mut",
    "as_ref",
    "offset",
    "add",
    "sub",
    "byte_add",
    "byte_sub",
    "byte_offset",
];

#[derive(Clone, Default)]
struct PtrSliceImports {
    ptr_ops: HashSet<String>,
    slice_ops: HashSet<String>,
    ptr_mod_aliases: HashSet<String>,
    slice_mod_aliases: HashSet<String>,
    fn_ptr_aliases: HashSet<String>,
    ptr_glob: bool,
    slice_glob: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UsePathState {
    Root,
    StdOrCore,
    PtrMod,
    SliceMod,
    Other,
}

impl PtrSliceImports {
    fn collect_use_tree(&mut self, tree: &UseTree, state: UsePathState) {
        match tree {
            UseTree::Path(p) => {
                let id = strip_raw_ident(&p.ident);
                let next = match (state, id.as_str()) {
                    (UsePathState::Root, "core" | "std") => UsePathState::StdOrCore,
                    (UsePathState::Root | UsePathState::StdOrCore, "ptr") => UsePathState::PtrMod,
                    (UsePathState::Root | UsePathState::StdOrCore, "slice") => {
                        UsePathState::SliceMod
                    }
                    _ => UsePathState::Other,
                };
                self.collect_use_tree(&p.tree, next);
            }
            UseTree::Name(n) => {
                let id = strip_raw_ident(&n.ident);
                match state {
                    UsePathState::PtrMod if PTR_FREE_OPS.contains(&id.as_str()) => {
                        self.ptr_ops.insert(id);
                    }
                    UsePathState::SliceMod if SLICE_FREE_OPS.contains(&id.as_str()) => {
                        self.slice_ops.insert(id);
                    }
                    UsePathState::StdOrCore if id == "ptr" => {
                        self.ptr_mod_aliases.insert(id);
                    }
                    UsePathState::StdOrCore if id == "slice" => {
                        self.slice_mod_aliases.insert(id);
                    }
                    _ => {}
                }
            }
            UseTree::Rename(r) => {
                let orig = strip_raw_ident(&r.ident);
                let alias = strip_raw_ident(&r.rename);
                match state {
                    UsePathState::PtrMod if PTR_FREE_OPS.contains(&orig.as_str()) => {
                        self.ptr_ops.insert(alias);
                    }
                    UsePathState::SliceMod if SLICE_FREE_OPS.contains(&orig.as_str()) => {
                        self.slice_ops.insert(alias);
                    }
                    UsePathState::Root | UsePathState::StdOrCore if orig == "ptr" => {
                        self.ptr_mod_aliases.insert(alias);
                    }
                    UsePathState::Root | UsePathState::StdOrCore if orig == "slice" => {
                        self.slice_mod_aliases.insert(alias);
                    }
                    _ => {}
                }
            }
            UseTree::Glob(_) => match state {
                UsePathState::PtrMod => self.ptr_glob = true,
                UsePathState::SliceMod => self.slice_glob = true,
                _ => {}
            },
            UseTree::Group(g) => {
                for item in &g.items {
                    self.collect_use_tree(item, state);
                }
            }
        }
    }

    fn is_ptr_mod(&self, ident: &str) -> bool {
        ident == "ptr" || self.ptr_mod_aliases.contains(ident)
    }

    fn is_slice_mod(&self, ident: &str) -> bool {
        ident == "slice" || self.slice_mod_aliases.contains(ident)
    }

    fn is_imported_free_op(&self, ident: &str) -> bool {
        self.ptr_ops.contains(ident)
            || self.slice_ops.contains(ident)
            || self.fn_ptr_aliases.contains(ident)
            || (self.ptr_glob && PTR_FREE_OPS.contains(&ident))
            || (self.slice_glob && SLICE_FREE_OPS.contains(&ident))
    }
}

fn unwrap_pg(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            _ => return expr,
        }
    }
}

fn type_contains_raw_ptr(
    ty: &Type,
    resolver: &LocalTypeResolver<'_>,
    visiting: &mut HashSet<String>,
) -> bool {
    resolver.type_matches_resolved(ty, visiting, &mut |inner, v| match inner {
        Type::Ptr(_) => true,
        Type::Reference(r) => type_contains_raw_ptr(&r.elem, resolver, v),
        Type::Slice(s) => type_contains_raw_ptr(&s.elem, resolver, v),
        Type::Array(a) => type_contains_raw_ptr(&a.elem, resolver, v),
        Type::Tuple(t) => t
            .elems
            .iter()
            .any(|e| type_contains_raw_ptr(e, resolver, v)),
        Type::Path(tp) => {
            if resolver.qself_matches(tp, v, &mut |q, qv| type_contains_raw_ptr(q, resolver, qv)) {
                return true;
            }
            tp.path.segments.iter().any(|seg| {
                strip_raw_ident(&seg.ident) == "NonNull"
                    || matches!(
                        &seg.arguments,
                        PathArguments::AngleBracketed(ab)
                            if ab.args.iter().any(|arg| matches!(
                                arg,
                                GenericArgument::Type(arg_ty) if type_contains_raw_ptr(arg_ty, resolver, v)
                            ))
                    )
            })
        }
        _ => false,
    })
}

fn sig_accepts_raw_ptr(sig: &syn::Signature, resolver: &LocalTypeResolver<'_>) -> bool {
    sig.inputs.iter().any(|arg| {
        matches!(
            arg,
            FnArg::Typed(pt) if type_contains_raw_ptr(&pt.ty, resolver, &mut HashSet::new())
        )
    })
}

fn expr_is_raw_ptr_fn_ref(
    expr: &Expr,
    imports: &PtrSliceImports,
    resolver: &LocalTypeResolver<'_>,
) -> bool {
    let mut cur = unwrap_pg(expr);
    loop {
        match cur {
            Expr::Cast(ec) => cur = unwrap_pg(&ec.expr),
            Expr::Reference(er) => cur = unwrap_pg(&er.expr),
            _ => break,
        }
    }
    let Expr::Path(ep) = cur else {
        return false;
    };
    let Some(last) = ep.path.segments.last() else {
        return false;
    };
    let last_name = strip_raw_ident(&last.ident);
    if let Some(qs) = &ep.qself
        && type_contains_raw_ptr(&qs.ty, resolver, &mut HashSet::new())
        && PTR_METHOD_OPS.contains(&last_name.as_str())
    {
        return true;
    }
    let seg_count = ep.path.segments.len();
    if seg_count == 1 && ep.qself.is_none() && ep.path.leading_colon.is_none() {
        return imports.is_imported_free_op(&last_name);
    }
    if seg_count >= 2 {
        let prev = strip_raw_ident(&ep.path.segments[seg_count - 2].ident);
        if imports.is_ptr_mod(&prev) && PTR_FREE_OPS.contains(&last_name.as_str()) {
            return true;
        }
        if imports.is_slice_mod(&prev) && SLICE_FREE_OPS.contains(&last_name.as_str()) {
            return true;
        }
        if prev == "NonNull" && PTR_METHOD_OPS.contains(&last_name.as_str()) {
            return true;
        }
    }
    false
}

fn call_is_raw_ptr_op(
    ec: &syn::ExprCall,
    imports: &PtrSliceImports,
    resolver: &LocalTypeResolver<'_>,
) -> bool {
    expr_is_raw_ptr_fn_ref(&ec.func, imports, resolver)
}

fn method_call_is_raw_ptr_op(mc: &syn::ExprMethodCall) -> bool {
    let mname = strip_raw_ident(&mc.method);
    if PTR_METHOD_OPS.contains(&mname.as_str()) {
        return true;
    }
    matches!(
        unwrap_pg(&mc.receiver),
        Expr::MethodCall(inner) if inner.args.is_empty() && strip_raw_ident(&inner.method) == "as_ptr"
    )
}

fn block_has_raw_ptr_op(
    block: &Block,
    in_unsafe: bool,
    imports: &PtrSliceImports,
    resolver: &LocalTypeResolver<'_>,
) -> bool {
    let needs_local_env = block.stmts.iter().any(|s| {
        matches!(
            s,
            Stmt::Local(_) | Stmt::Item(Item::Use(_) | Item::Const(_) | Item::Static(_))
        )
    });
    let mut local_imports = if needs_local_env {
        let mut cloned = imports.clone();
        for stmt in &block.stmts {
            match stmt {
                Stmt::Item(Item::Use(u)) => cloned.collect_use_tree(&u.tree, UsePathState::Root),
                Stmt::Item(Item::Const(c))
                    if expr_is_raw_ptr_fn_ref(&c.expr, &cloned, resolver) =>
                {
                    cloned.fn_ptr_aliases.insert(strip_raw_ident(&c.ident));
                }
                Stmt::Item(Item::Static(s))
                    if expr_is_raw_ptr_fn_ref(&s.expr, &cloned, resolver) =>
                {
                    cloned.fn_ptr_aliases.insert(strip_raw_ident(&s.ident));
                }
                _ => {}
            }
        }
        Some(cloned)
    } else {
        None
    };
    for stmt in &block.stmts {
        let active = local_imports.as_ref().unwrap_or(imports);
        let hit = match stmt {
            Stmt::Local(loc) => {
                let expr_hit = loc.init.as_ref().is_some_and(|init| {
                    expr_has_raw_ptr_op(&init.expr, in_unsafe, active, resolver)
                        || init.diverge.as_ref().is_some_and(|(_, d)| {
                            expr_has_raw_ptr_op(d, in_unsafe, active, resolver)
                        })
                });
                if let Some(init) = &loc.init
                    && let Some(env) = local_imports.as_mut()
                    && expr_is_raw_ptr_fn_ref(&init.expr, env, resolver)
                {
                    let mut names = Vec::new();
                    collect_pat_idents(&loc.pat, &mut names);
                    env.fn_ptr_aliases.extend(names);
                }
                expr_hit
            }
            Stmt::Expr(expr, _) => expr_has_raw_ptr_op(expr, in_unsafe, active, resolver),
            Stmt::Item(Item::Fn(nested)) => block_has_raw_ptr_op(
                &nested.block,
                in_unsafe || nested.sig.unsafety.is_some(),
                active,
                resolver,
            ),
            Stmt::Item(Item::Impl(imp)) => imp.items.iter().any(|ii| {
                matches!(
                    ii,
                    ImplItem::Fn(m)
                        if block_has_raw_ptr_op(
                            &m.block,
                            in_unsafe || m.sig.unsafety.is_some(),
                            active,
                            resolver,
                        )
                )
            }),
            Stmt::Item(_) | Stmt::Macro(_) => false,
        };
        if hit {
            return true;
        }
    }
    false
}

fn expr_has_raw_ptr_op(
    expr: &Expr,
    in_unsafe: bool,
    imports: &PtrSliceImports,
    resolver: &LocalTypeResolver<'_>,
) -> bool {
    if in_unsafe {
        match expr {
            Expr::Unary(eu) if matches!(eu.op, UnOp::Deref(_)) => return true,
            Expr::Call(ec) if call_is_raw_ptr_op(ec, imports, resolver) => return true,
            Expr::MethodCall(mc) if method_call_is_raw_ptr_op(mc) => return true,
            _ => {}
        }
    }
    match expr {
        Expr::Unsafe(eu) => block_has_raw_ptr_op(&eu.block, true, imports, resolver),
        Expr::Block(eb) => block_has_raw_ptr_op(&eb.block, in_unsafe, imports, resolver),
        Expr::Paren(ep) => expr_has_raw_ptr_op(&ep.expr, in_unsafe, imports, resolver),
        Expr::Group(eg) => expr_has_raw_ptr_op(&eg.expr, in_unsafe, imports, resolver),
        Expr::Unary(eu) => expr_has_raw_ptr_op(&eu.expr, in_unsafe, imports, resolver),
        Expr::Reference(er) => expr_has_raw_ptr_op(&er.expr, in_unsafe, imports, resolver),
        Expr::Cast(ec) => expr_has_raw_ptr_op(&ec.expr, in_unsafe, imports, resolver),
        Expr::Try(et) => expr_has_raw_ptr_op(&et.expr, in_unsafe, imports, resolver),
        Expr::Field(ef) => expr_has_raw_ptr_op(&ef.base, in_unsafe, imports, resolver),
        Expr::Binary(eb) => {
            expr_has_raw_ptr_op(&eb.left, in_unsafe, imports, resolver)
                || expr_has_raw_ptr_op(&eb.right, in_unsafe, imports, resolver)
        }
        Expr::Assign(ea) => {
            expr_has_raw_ptr_op(&ea.left, in_unsafe, imports, resolver)
                || expr_has_raw_ptr_op(&ea.right, in_unsafe, imports, resolver)
        }
        Expr::Index(ei) => {
            expr_has_raw_ptr_op(&ei.expr, in_unsafe, imports, resolver)
                || expr_has_raw_ptr_op(&ei.index, in_unsafe, imports, resolver)
        }
        Expr::Call(ec) => {
            expr_has_raw_ptr_op(&ec.func, in_unsafe, imports, resolver)
                || ec
                    .args
                    .iter()
                    .any(|a| expr_has_raw_ptr_op(a, in_unsafe, imports, resolver))
        }
        Expr::MethodCall(mc) => {
            expr_has_raw_ptr_op(&mc.receiver, in_unsafe, imports, resolver)
                || mc
                    .args
                    .iter()
                    .any(|a| expr_has_raw_ptr_op(a, in_unsafe, imports, resolver))
        }
        Expr::If(ei) => {
            expr_has_raw_ptr_op(&ei.cond, in_unsafe, imports, resolver)
                || block_has_raw_ptr_op(&ei.then_branch, in_unsafe, imports, resolver)
                || ei
                    .else_branch
                    .as_ref()
                    .is_some_and(|(_, e)| expr_has_raw_ptr_op(e, in_unsafe, imports, resolver))
        }
        Expr::Let(el) => expr_has_raw_ptr_op(&el.expr, in_unsafe, imports, resolver),
        Expr::While(ew) => {
            expr_has_raw_ptr_op(&ew.cond, in_unsafe, imports, resolver)
                || block_has_raw_ptr_op(&ew.body, in_unsafe, imports, resolver)
        }
        Expr::ForLoop(ef) => {
            expr_has_raw_ptr_op(&ef.expr, in_unsafe, imports, resolver)
                || block_has_raw_ptr_op(&ef.body, in_unsafe, imports, resolver)
        }
        Expr::Loop(el) => block_has_raw_ptr_op(&el.body, in_unsafe, imports, resolver),
        Expr::Match(em) => {
            expr_has_raw_ptr_op(&em.expr, in_unsafe, imports, resolver)
                || em.arms.iter().any(|arm| {
                    arm.guard
                        .as_ref()
                        .is_some_and(|(_, g)| expr_has_raw_ptr_op(g, in_unsafe, imports, resolver))
                        || expr_has_raw_ptr_op(&arm.body, in_unsafe, imports, resolver)
                })
        }
        Expr::Closure(ec) => expr_has_raw_ptr_op(&ec.body, in_unsafe, imports, resolver),
        Expr::Tuple(et) => et
            .elems
            .iter()
            .any(|e| expr_has_raw_ptr_op(e, in_unsafe, imports, resolver)),
        Expr::Array(ea) => ea
            .elems
            .iter()
            .any(|e| expr_has_raw_ptr_op(e, in_unsafe, imports, resolver)),
        Expr::Repeat(er) => {
            expr_has_raw_ptr_op(&er.expr, in_unsafe, imports, resolver)
                || expr_has_raw_ptr_op(&er.len, in_unsafe, imports, resolver)
        }
        Expr::Struct(es) => {
            es.fields
                .iter()
                .any(|f| expr_has_raw_ptr_op(&f.expr, in_unsafe, imports, resolver))
                || es
                    .rest
                    .as_deref()
                    .is_some_and(|r| expr_has_raw_ptr_op(r, in_unsafe, imports, resolver))
        }
        Expr::Return(er) => er
            .expr
            .as_deref()
            .is_some_and(|e| expr_has_raw_ptr_op(e, in_unsafe, imports, resolver)),
        Expr::Break(eb) => eb
            .expr
            .as_deref()
            .is_some_and(|e| expr_has_raw_ptr_op(e, in_unsafe, imports, resolver)),
        _ => false,
    }
}

fn fn_is_skipped(attrs: &[syn::Attribute], skip_cfg_test: bool) -> bool {
    attrs_is_false_in_prod(attrs)
        || attrs_have_test_fn_attr(attrs)
        || (skip_cfg_test && attrs_is_test_only(attrs))
}

fn check_safe_fn(
    sig: &syn::Signature,
    attrs: &[syn::Attribute],
    block: &Block,
    skip_cfg_test: bool,
    imports: &PtrSliceImports,
    resolver: &LocalTypeResolver<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if sig.unsafety.is_some()
        || fn_is_skipped(attrs, skip_cfg_test)
        || !sig_accepts_raw_ptr(sig, resolver)
    {
        return;
    }
    if block_has_raw_ptr_op(block, false, imports, resolver) {
        let name = sig.ident.to_string();
        let detail = format!(
            "safe-raw-ptr-write lint: safe `fn {name}` accepts a caller-supplied raw pointer (`*const T` / `*mut T` / `NonNull<T>`) and performs raw-pointer dereference/write/copy/offset inside `unsafe {{ ... }}`; either mark the function `unsafe fn` with a `# Safety` contract or accept a safe slice/reference (e.g. `&mut [MaybeUninit<u8>]`)"
        );
        findings.push(SecurityAuditFinding {
            audit: "safe_raw_ptr_write",
            kind: "safe_raw_ptr_write",
            line: sig.ident.span().start().line.max(1),
            item_name: name,
            detail,
        });
    }
}

/// يدقّق الدوال الآمنة لاكتشاف أي دالة تقبل مؤشرًا خامًا وتفكّ إشارته أو تكتب عبره داخل `unsafe { ... }`.
#[must_use]
pub fn audit_safe_raw_ptr_write(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let resolver = LocalTypeResolver::from_file(parsed.file());
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    let mut imports = PtrSliceImports::default();
    walk_expanded_items(parsed, opts, &mut |item, _ctx| match item {
        Item::Use(u) => imports.collect_use_tree(&u.tree, UsePathState::Root),
        Item::Const(c) if expr_is_raw_ptr_fn_ref(&c.expr, &imports, &resolver) => {
            imports.fn_ptr_aliases.insert(strip_raw_ident(&c.ident));
        }
        Item::Static(s) if expr_is_raw_ptr_fn_ref(&s.expr, &imports, &resolver) => {
            imports.fn_ptr_aliases.insert(strip_raw_ident(&s.ident));
        }
        _ => {}
    });

    let mut findings = Vec::new();
    walk_expanded_items(parsed, opts, &mut |item, _ctx| match item {
        Item::Fn(f) => check_safe_fn(
            &f.sig,
            &f.attrs,
            &f.block,
            skip_cfg_test,
            &imports,
            &resolver,
            &mut findings,
        ),
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    check_safe_fn(
                        &m.sig,
                        &m.attrs,
                        &m.block,
                        skip_cfg_test,
                        &imports,
                        &resolver,
                        &mut findings,
                    );
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && let Some(block) = &m.default
                {
                    check_safe_fn(
                        &m.sig,
                        &m.attrs,
                        block,
                        skip_cfg_test,
                        &imports,
                        &resolver,
                        &mut findings,
                    );
                }
            }
        }
        _ => {}
    });
    findings
}
