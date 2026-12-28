//! وحدة فرعية مستخرجة من `async_blocking.rs` للحفاظ على حدّ 600 سطر.

use super::*;

pub(super) fn scan_block_blocking(
    block: &Block,
    in_async: bool,
    fn_name: &str,
    scope: &AsyncBlockingScope<'_>,
    skip_cfg_test: bool,
    sig: &mut BlockingSignals,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let local_scope;
    let active = if block_has_local_use(block) {
        local_scope = scope_for_block(block, scope);
        &local_scope
    } else {
        scope
    };
    scan_block_stmts_blocking(
        block,
        in_async,
        fn_name,
        active,
        skip_cfg_test,
        sig,
        findings,
    );
}

use ex_ast_core::shared::unwrap_expr_parens_groups as unwrap_transparent_arg;

fn scan_spawn_blocking_arg(
    arg: &Expr,
    in_async: bool,
    fn_name: &str,
    scope: &AsyncBlockingScope<'_>,
    skip_cfg_test: bool,
    sig: &mut BlockingSignals,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    match unwrap_transparent_arg(arg) {
        Expr::Closure(_) => {}
        Expr::Block(eb) => {
            let local_scope;
            let active = if block_has_local_use(&eb.block) {
                local_scope = scope_for_block(&eb.block, scope);
                &local_scope
            } else {
                scope
            };
            let stmts = &eb.block.stmts;
            let (eager_stmts, tail_is_closure) = match stmts.last() {
                Some(Stmt::Expr(tail, None))
                    if matches!(unwrap_transparent_arg(tail), Expr::Closure(_)) =>
                {
                    (&stmts[..stmts.len() - 1], true)
                }
                _ => (stmts.as_slice(), false),
            };
            if tail_is_closure {
                for stmt in eager_stmts {
                    match stmt {
                        Stmt::Local(loc) => {
                            if let Some(init) = &loc.init {
                                scan_expr_blocking(
                                    &init.expr,
                                    in_async,
                                    fn_name,
                                    active,
                                    skip_cfg_test,
                                    sig,
                                    findings,
                                );
                                if let Some((_, diverge)) = &init.diverge {
                                    scan_expr_blocking(
                                        diverge,
                                        in_async,
                                        fn_name,
                                        active,
                                        skip_cfg_test,
                                        sig,
                                        findings,
                                    );
                                }
                            }
                        }
                        Stmt::Expr(e, _) => {
                            scan_expr_blocking(
                                e,
                                in_async,
                                fn_name,
                                active,
                                skip_cfg_test,
                                sig,
                                findings,
                            );
                        }
                        Stmt::Item(it) => {
                            audit_items_blocking_in_async(
                                std::slice::from_ref(it),
                                skip_cfg_test,
                                active,
                                true,
                                findings,
                            );
                        }
                        Stmt::Macro(_) => {}
                    }
                }
            } else {
                scan_block_stmts_blocking(
                    &eb.block,
                    in_async,
                    fn_name,
                    active,
                    skip_cfg_test,
                    sig,
                    findings,
                );
            }
        }
        other => scan_expr_blocking(
            other,
            in_async,
            fn_name,
            scope,
            skip_cfg_test,
            sig,
            findings,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_blocking_event(
    ev: AstEvent<'_>,
    root_block: Option<*const Block>,
    in_async: bool,
    fn_name: &str,
    scope: &AsyncBlockingScope<'_>,
    skip_cfg_test: bool,
    sig: &mut BlockingSignals,
    findings: &mut Vec<SecurityAuditFinding>,
) -> WalkAction {
    match ev {
        AstEvent::Block(b)
            if root_block.is_none_or(|rb| !std::ptr::eq(b, rb)) && block_has_local_use(b) =>
        {
            scan_block_blocking(b, in_async, fn_name, scope, skip_cfg_test, sig, findings);
            WalkAction::SkipChildren
        }
        AstEvent::Stmt(Stmt::Item(it)) => {
            audit_items_blocking_in_async(
                std::slice::from_ref(it),
                skip_cfg_test,
                scope,
                true,
                findings,
            );
            WalkAction::SkipChildren
        }
        AstEvent::ExprAsync(a) => {
            if in_async {
                scan_block_blocking(&a.block, true, fn_name, scope, skip_cfg_test, sig, findings);
            } else {
                let mut inner_sig = BlockingSignals::default();
                scan_block_blocking(
                    &a.block,
                    true,
                    fn_name,
                    scope,
                    skip_cfg_test,
                    &mut inner_sig,
                    findings,
                );
                emit_blocking_findings(
                    fn_name,
                    a.async_token.span.start().line,
                    &inner_sig,
                    findings,
                );
            }
            WalkAction::SkipChildren
        }
        AstEvent::ExprClosure(cl) if cl.asyncness.is_some() => {
            if in_async {
                scan_expr_blocking(&cl.body, true, fn_name, scope, skip_cfg_test, sig, findings);
            } else {
                let mut inner_sig = BlockingSignals::default();
                scan_expr_blocking(
                    &cl.body,
                    true,
                    fn_name,
                    scope,
                    skip_cfg_test,
                    &mut inner_sig,
                    findings,
                );
                emit_blocking_findings(
                    fn_name,
                    cl.asyncness
                        .as_ref()
                        .map_or_else(|| cl.or1_token.span.start().line, |a| a.span.start().line),
                    &inner_sig,
                    findings,
                );
            }
            WalkAction::SkipChildren
        }
        AstEvent::ExprCall(c) => {
            if in_async {
                if expr_is_spawn_blocking_callee(&c.func, scope) {
                    for arg in &c.args {
                        scan_spawn_blocking_arg(
                            arg,
                            in_async,
                            fn_name,
                            scope,
                            skip_cfg_test,
                            sig,
                            findings,
                        );
                    }
                    return WalkAction::SkipChildren;
                }
                if let Expr::Path(ep) = c.func.as_ref() {
                    if let Some(qself) = &ep.qself
                        && let syn::Type::Path(tp) = qself.ty.as_ref()
                    {
                        check_blocking_path(&tp.path, true, scope, sig);
                    }
                    check_blocking_path(&ep.path, true, scope, sig);
                }
            }
            WalkAction::Continue
        }
        AstEvent::ExprMethodCall(mc) => {
            if in_async && mc.method == "spawn_blocking" {
                scan_expr_blocking(
                    &mc.receiver,
                    in_async,
                    fn_name,
                    scope,
                    skip_cfg_test,
                    sig,
                    findings,
                );
                for arg in &mc.args {
                    scan_spawn_blocking_arg(
                        arg,
                        in_async,
                        fn_name,
                        scope,
                        skip_cfg_test,
                        sig,
                        findings,
                    );
                }
                return WalkAction::SkipChildren;
            }
            WalkAction::Continue
        }
        AstEvent::Stmt(Stmt::Local(loc)) if in_async => {
            if let syn::Pat::Type(pt) = &loc.pat
                && let syn::Type::Path(tp) = pt.ty.as_ref()
            {
                check_blocking_path(&tp.path, true, scope, sig);
            }
            WalkAction::Continue
        }
        AstEvent::ExprPath(ep) if in_async => {
            if let Some(qself) = &ep.qself
                && let syn::Type::Path(tp) = qself.ty.as_ref()
            {
                check_blocking_path(&tp.path, true, scope, sig);
            }
            check_blocking_path(&ep.path, false, scope, sig);
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    }
}

pub(super) fn scan_block_stmts_blocking(
    block: &Block,
    in_async: bool,
    fn_name: &str,
    active: &AsyncBlockingScope<'_>,
    skip_cfg_test: bool,
    sig: &mut BlockingSignals,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let _ = walk_block_prunable(block, true, |ev, _| {
        handle_blocking_event(
            ev,
            Some(block),
            in_async,
            fn_name,
            active,
            skip_cfg_test,
            sig,
            findings,
        )
    });
}

pub(super) fn scan_expr_blocking(
    expr: &Expr,
    in_async: bool,
    fn_name: &str,
    scope: &AsyncBlockingScope<'_>,
    skip_cfg_test: bool,
    sig: &mut BlockingSignals,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let _ = walk_expr_prunable(expr, true, |ev, _| {
        handle_blocking_event(
            ev,
            None,
            in_async,
            fn_name,
            scope,
            skip_cfg_test,
            sig,
            findings,
        )
    });
}

pub(super) fn emit_blocking_findings(
    name: &str,
    line: usize,
    sig: &BlockingSignals,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    for (hit, label) in [
        (sig.std_fs, "std::fs::*"),
        (sig.std_thread_sleep, "std::thread::sleep"),
        (sig.std_net_tcp, "std::net::Tcp*"),
    ] {
        if hit {
            findings.push(SecurityAuditFinding {
                audit: "security",
                kind: "blocking_in_async",
                line,
                item_name: name.to_owned(),
                detail: format!(
                    "security-drift lint: positive `async fn {name}` calls blocking `{label}` directly on the async runtime; use async Tokio I/O (`tokio::fs` / `tokio::time::sleep` / `tokio::net`) or offload via `tokio::task::spawn_blocking`"
                ),
            });
        }
    }
}

pub(super) fn audit_fn_body_blocking(
    sig: &syn::Signature,
    block: &Block,
    enclosing_scope: &AsyncBlockingScope<'_>,
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let local_scope;
    let fn_scope = if block_has_local_use(block) {
        local_scope = scope_for_block(block, enclosing_scope);
        &local_scope
    } else {
        enclosing_scope
    };
    let name = sig.ident.to_string();
    let is_async = sig.asyncness.is_some();
    let mut signals = BlockingSignals::default();
    scan_block_stmts_blocking(
        block,
        is_async,
        &name,
        fn_scope,
        skip_cfg_test,
        &mut signals,
        findings,
    );
    if is_async {
        emit_blocking_findings(&name, sig.ident.span().start().line, &signals, findings);
    }
}

pub(super) fn audit_items_blocking_in_async(
    items: &[Item],
    skip_cfg_test: bool,
    enclosing_scope: &AsyncBlockingScope<'_>,
    inherit_enclosing: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let local_scope;
    let scope = if inherit_enclosing
        || !items.iter().any(|it| {
            !(skip_cfg_test && item_has_cfg_test(it)) && matches!(it, Item::Use(_) | Item::Fn(_))
        }) {
        enclosing_scope
    } else {
        local_scope = scope_for_items(items, skip_cfg_test, enclosing_scope);
        &local_scope
    };

    for item in items {
        if skip_cfg_test && item_has_cfg_test(item) {
            continue;
        }
        match item {
            Item::Fn(f) => {
                audit_fn_body_blocking(&f.sig, &f.block, scope, skip_cfg_test, findings);
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        if skip_cfg_test && attrs_have_cfg_test(&m.attrs) {
                            continue;
                        }
                        audit_fn_body_blocking(&m.sig, &m.block, scope, skip_cfg_test, findings);
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let syn::TraitItem::Fn(m) = ti
                        && let Some(blk) = &m.default
                    {
                        if skip_cfg_test && attrs_have_cfg_test(&m.attrs) {
                            continue;
                        }
                        audit_fn_body_blocking(&m.sig, blk, scope, skip_cfg_test, findings);
                    }
                }
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    audit_items_blocking_in_async(inner, skip_cfg_test, scope, false, findings);
                }
            }
            _ => {}
        }
    }
}

/// يرصد استدعاءات `std::fs::*` و`std::thread::sleep` و`std::net::Tcp*` المحجوبة داخل `async fn` وكتل `async`.
#[must_use]
pub fn audit_blocking_in_async(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let root_scope = AsyncBlockingScope::default();
    audit_items_blocking_in_async(
        &parsed.file().items,
        skip_cfg_test,
        &root_scope,
        false,
        &mut findings,
    );
    findings
}

// ---------------------------------------------------------------------------
// 8. Generic `*Builder<...>` with `Option<...>` + `fn build` `.unwrap_or_default()`
// ---------------------------------------------------------------------------

use ex_ast_core::shared::type_is_option_with_aliases as type_is_option;

pub(super) fn find_unwrap_or_default_line_in_block(block: &Block) -> Option<usize> {
    let mut found = None;
    let _ = walk_block_prunable(block, true, |ev, _| match ev {
        AstEvent::Stmt(Stmt::Item(_)) => WalkAction::SkipChildren,
        AstEvent::ExprMethodCall(mc) if mc.method == "unwrap_or_default" && mc.args.is_empty() => {
            found = Some(mc.method.span().start().line);
            WalkAction::Break
        }
        _ => WalkAction::Continue,
    });
    found
}

/// يرصد بناة آلات الحالة العامة `*Builder<...>` التي تخزّن حقولًا في `Option<...>`
/// وتستدعي `.unwrap_or_default()` داخل `fn build`.
#[must_use]
pub fn audit_typestate_builder_option(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut option_builders: HashMap<String, usize> = HashMap::new();
    let opts = ex_ast_core::ast::ItemWalkOptions::default().with_fn_blocks(true);
    ex_ast_core::ast::walk_expanded_items(parsed, opts, &mut |item, ctx| {
        if let Item::Struct(st) = item {
            let name = st.ident.to_string();
            let has_type_param = st
                .generics
                .params
                .iter()
                .any(|p| matches!(p, GenericParam::Type(_)));
            if name.ends_with("Builder")
                && has_type_param
                && let Fields::Named(named) = &st.fields
                && named
                    .named
                    .iter()
                    .any(|f| type_is_option(&f.ty, ctx.aliases))
            {
                option_builders.insert(name, st.ident.span().start().line);
            }
        }
    });
    if option_builders.is_empty() {
        return Vec::new();
    }

    let mut reported: HashSet<&str> = HashSet::new();
    let mut findings = Vec::new();

    super::super::visit_impls(parsed, &mut |imp: &ItemImpl, _ctx| {
        let Some(builder_name) = last_type_ident(&imp.self_ty).map(ToString::to_string) else {
            return;
        };
        let Some((builder_key, &struct_line)) = option_builders.get_key_value(&builder_name) else {
            return;
        };
        if reported.contains(builder_key.as_str()) {
            return;
        }
        for ii in &imp.items {
            if let ImplItem::Fn(m) = ii
                && m.sig.ident == "build"
                && let Some(uod_line) = find_unwrap_or_default_line_in_block(&m.block)
            {
                reported.insert(builder_key.as_str());
                let detail = format!(
                    "typestate-builder-option lint: generic typestate builder `{builder_name}` (defined at line {struct_line}) stores fields in `Option<...>` and calls `.unwrap_or_default()` inside `fn build`; carry field values directly in sealed `Set<T>(T)` state types instead of `Option<T>` + `unwrap_or_default()`"
                );
                findings.push(SecurityAuditFinding {
                    audit: "security",
                    kind: "typestate_builder_option",
                    line: uod_line,
                    item_name: builder_name,
                    detail,
                });
                break;
            }
        }
    });

    findings
}
