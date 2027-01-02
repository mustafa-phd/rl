//! فحص حراسة `std::panic::catch_unwind` ومنع تظليلها عبر `use` أو `mod std`/`mod panic` أو مسارات مزيفة.

use ex_ast_core::shared::{ident_in_raw, with_stripped_ident};
use syn::{Expr, Item, Stmt};

use super::FileFfiContext;
use super::effects::{
    LocalTypeEnv, ProvenType, infer_expr_type, operands_have_matching_primitive_or_ptr,
};
pub(super) use super::shadows::UnwindShadow;
use super::shadows::{use_tree_shadows_catch_unwind, use_tree_shadows_panic, use_tree_shadows_std};

pub(super) use ex_ast_core::shared::unwrap_expr_parens_groups as unwrap_pg;

const RESULT_HELPER_PREFIXES: &[&[&str]] = &[
    &[],
    &["Result"],
    &["result", "Result"],
    &["core", "result", "Result"],
    &["std", "result", "Result"],
];
const OPTION_HELPER_PREFIXES: &[&[&str]] = &[
    &[],
    &["Option"],
    &["option", "Option"],
    &["core", "option", "Option"],
    &["std", "option", "Option"],
];
const PANIC_HELPER_PREFIXES: &[&[&str]] = &[&[], &["panic"], &["std", "panic"], &["core", "panic"]];
const PTR_HELPER_PREFIXES: &[&[&str]] = &[&[], &["ptr"], &["core", "ptr"], &["std", "ptr"]];
const MEM_HELPER_PREFIXES: &[&[&str]] = &[&[], &["mem"], &["core", "mem"], &["std", "mem"]];

pub(super) fn call_is_safe_helper(
    ec: &syn::ExprCall,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    local_shadows: &[String],
) -> bool {
    let Expr::Path(ep) = unwrap_pg(&ec.func) else {
        return false;
    };
    if ep.qself.is_some() {
        return false;
    }
    let Some(last) = ep.path.segments.last() else {
        return false;
    };
    let first_shadowed = ep.path.segments.first().is_some_and(|s| {
        with_stripped_ident(&s.ident, |seg| local_shadows.iter().any(|sh| sh == seg))
    });
    if !first_shadowed && ctx.is_local_infallible_fn(&ep.path, mod_path) {
        return true;
    }
    if ex_ast_core::ast::symbol_resolver::path_is_process_terminator(ep, ctx.parsed, local_shadows)
    {
        return true;
    }
    with_stripped_ident(&last.ident, |n| {
        let prefixes = match n {
            "Ok" | "Err" => RESULT_HELPER_PREFIXES,
            "Some" => OPTION_HELPER_PREFIXES,
            "AssertUnwindSafe" => PANIC_HELPER_PREFIXES,
            "null" | "null_mut" => PTR_HELPER_PREFIXES,
            "size_of" | "align_of" => MEM_HELPER_PREFIXES,
            _ => return false,
        };
        ex_ast_core::ast::symbol_resolver::path_matches_canonical(
            ep,
            prefixes,
            n,
            ctx.parsed,
            local_shadows,
        )
    })
}

pub(super) fn is_genuine_catch_unwind(
    ec: &syn::ExprCall,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    sh: UnwindShadow,
) -> bool {
    use ex_ast_core::shared::ident_eq_raw;
    let (1, Expr::Path(ep)) = (ec.args.len(), unwrap_pg(&ec.func)) else {
        return false;
    };
    if ep.qself.is_some() {
        return false;
    }
    let (mod_sh, extern_std_shadowed) = ctx.mod_shadow_flags(mod_path);
    let std_shadowed = sh.std_mod || mod_sh.std_mod;
    let panic_shadowed = sh.panic || mod_sh.panic;
    let mut segs = ep.path.segments.iter();
    match (segs.next(), segs.next(), segs.next(), segs.next()) {
        (Some(s0), None, None, None)
            if ep.path.leading_colon.is_none() && ident_eq_raw(&s0.ident, "catch_unwind") =>
        {
            !sh.catch_unwind && !mod_sh.catch_unwind && !std_shadowed
        }
        (Some(s0), Some(s1), None, None)
            if ep.path.leading_colon.is_none()
                && ident_eq_raw(&s0.ident, "panic")
                && ident_eq_raw(&s1.ident, "catch_unwind") =>
        {
            !panic_shadowed && !std_shadowed
        }
        (Some(s0), Some(s1), Some(s2), None)
            if ident_eq_raw(&s0.ident, "std")
                && ident_eq_raw(&s1.ident, "panic")
                && ident_eq_raw(&s2.ident, "catch_unwind") =>
        {
            if ep.path.leading_colon.is_some() {
                !extern_std_shadowed
            } else {
                !std_shadowed
            }
        }
        _ => false,
    }
}

pub(super) fn stmt_shadow_update(s: &Stmt, sh: &mut UnwindShadow) -> bool {
    use ex_ast_core::shared::ident_eq_raw;
    let before = (sh.catch_unwind, sh.panic, sh.std_mod);
    match s {
        Stmt::Item(Item::Fn(f)) if ident_eq_raw(&f.sig.ident, "catch_unwind") => {
            sh.catch_unwind = true;
        }
        Stmt::Item(Item::Const(c)) if ident_eq_raw(&c.ident, "catch_unwind") => {
            sh.catch_unwind = true;
        }
        Stmt::Item(Item::Static(st)) if ident_eq_raw(&st.ident, "catch_unwind") => {
            sh.catch_unwind = true;
        }
        Stmt::Item(Item::Mod(m)) => {
            sh.panic |= ident_eq_raw(&m.ident, "panic");
            sh.std_mod |= ident_eq_raw(&m.ident, "std");
        }
        Stmt::Item(Item::ExternCrate(ec)) => {
            if let Some((_, alias)) = &ec.rename {
                sh.panic |= ident_eq_raw(alias, "panic");
                sh.std_mod |= ident_eq_raw(alias, "std");
            }
        }
        Stmt::Item(Item::Use(u)) => {
            sh.catch_unwind |= use_tree_shadows_catch_unwind(&u.tree);
            sh.panic |= use_tree_shadows_panic(&u.tree);
            sh.std_mod |= use_tree_shadows_std(&u.tree);
        }
        _ => {}
    }
    before != (sh.catch_unwind, sh.panic, sh.std_mod)
}

pub(super) fn catch_unwind_wraps_closure(
    arg: &Expr,
    ctx: &FileFfiContext<'_>,
    local_shadows: &[String],
) -> bool {
    let mut inner = unwrap_pg(arg);
    if let Expr::Call(w) = inner
        && w.args.len() == 1
        && let Some(arg0) = w.args.first()
        && matches!(
            unwrap_pg(&w.func),
            Expr::Path(p)
                if ex_ast_core::ast::symbol_resolver::path_matches_canonical(
                    p,
                    PANIC_HELPER_PREFIXES,
                    "AssertUnwindSafe",
                    ctx.parsed,
                    local_shadows,
                )
        )
    {
        inner = unwrap_pg(arg0);
    }
    matches!(inner, Expr::Closure(_))
}

pub(super) fn block_is_unwind_safe(
    block: &syn::Block,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    parent_sh: UnwindShadow,
    local_shadows: &mut ex_ast_core::ast::symbol_resolver::LexicalShadowScope,
    type_env: &mut LocalTypeEnv,
) -> bool {
    let mut sh = parent_sh;
    local_shadows.in_scope(|ls| {
        type_env.in_scope(|env| {
            for stmt in &block.stmts {
                stmt_shadow_update(stmt, &mut sh);
                if let Stmt::Item(item) = stmt {
                    ls.push_item_shadows(item);
                }
            }
            !ex_ast_core::ast::walk_reachable_block(block, 0, |ev, _| {
                unwind_event_action(ev, ctx, mod_path, &mut sh, ls, env)
            })
        })
    })
}

fn expr_is_unwind_safe(
    expr: &Expr,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    sh: &mut UnwindShadow,
    local_shadows: &mut ex_ast_core::ast::symbol_resolver::LexicalShadowScope,
    type_env: &mut LocalTypeEnv,
) -> bool {
    !ex_ast_core::ast::walk_reachable_expr(expr, 0, |ev, _| {
        unwind_event_action(ev, ctx, mod_path, sh, local_shadows, type_env)
    })
}

fn bind_cond_let_shadows(
    cond: &Expr,
    sh: &mut UnwindShadow,
    ls: &mut ex_ast_core::ast::symbol_resolver::LexicalShadowScope,
    env: &mut LocalTypeEnv,
) {
    match unwrap_pg(cond) {
        Expr::Let(el) => {
            sh.catch_unwind |= ex_ast_core::ast::pat_binds_ident(&el.pat, "catch_unwind");
            ls.push_pat(&el.pat);
            env.bind_pat_unknown(&el.pat);
        }
        Expr::Binary(eb) if matches!(eb.op, syn::BinOp::And(_)) => {
            bind_cond_let_shadows(&eb.left, sh, ls, env);
            bind_cond_let_shadows(&eb.right, sh, ls, env);
        }
        _ => {}
    }
}

fn is_catch_unwind_result_method(
    mc: &syn::ExprMethodCall,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    sh: UnwindShadow,
    local_shadows: &[String],
) -> bool {
    if !ident_in_raw(
        &mc.method,
        &["unwrap_or", "map_or", "ok", "is_ok", "is_err"],
    ) {
        return false;
    }
    matches!(
        unwrap_pg(&mc.receiver),
        Expr::Call(ec)
            if is_genuine_catch_unwind(ec, ctx, mod_path, sh)
                && ec
                    .args
                    .first()
                    .is_some_and(|a| catch_unwind_wraps_closure(a, ctx, local_shadows))
    )
}

fn unwind_event_action(
    ev: ex_ast_core::ast::ReachableEvent<'_>,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    sh: &mut UnwindShadow,
    local_shadows: &mut ex_ast_core::ast::symbol_resolver::LexicalShadowScope,
    type_env: &mut LocalTypeEnv,
) -> ex_ast_core::ast::walker::WalkAction {
    use ex_ast_core::ast::ReachableEvent;
    use ex_ast_core::ast::walker::WalkAction;
    let so = |c, alt| if c { WalkAction::SkipChildren } else { alt };
    match ev {
        ReachableEvent::Macro(_) => WalkAction::Break,
        ReachableEvent::Stmt(s) => {
            stmt_shadow_update(s, sh);
            if let Stmt::Local(l) = s {
                let is_cu_res = l.init.as_ref().is_some_and(|init| {
                    matches!(
                        unwrap_pg(&init.expr),
                        Expr::Call(ec)
                            if is_genuine_catch_unwind(ec, ctx, mod_path, *sh)
                                && ec.args.first().is_some_and(|a| {
                                    catch_unwind_wraps_closure(a, ctx, local_shadows.as_slice())
                                })
                    )
                });
                sh.catch_unwind |= ex_ast_core::ast::pat_binds_ident(&l.pat, "catch_unwind");
                local_shadows.push_pat(&l.pat);
                if is_cu_res {
                    type_env.bind_pat_with_type(&l.pat, ProvenType::OptionPrimitive);
                } else {
                    type_env.bind_local(l, ctx, mod_path);
                }
            }
            WalkAction::Continue
        }
        ReachableEvent::Expr(e) => match e {
            Expr::Block(b) if b.block.stmts.iter().any(stmt_adds_any_shadow) => so(
                block_is_unwind_safe(&b.block, ctx, mod_path, *sh, local_shadows, type_env),
                WalkAction::Break,
            ),
            Expr::If(ei) => {
                let mut cond_sh = *sh;
                let ok = local_shadows.in_scope(|ls| {
                    type_env.in_scope(|env| {
                        if !expr_is_unwind_safe(&ei.cond, ctx, mod_path, &mut cond_sh, ls, env) {
                            return false;
                        }
                        bind_cond_let_shadows(&ei.cond, &mut cond_sh, ls, env);
                        if !block_is_unwind_safe(&ei.then_branch, ctx, mod_path, cond_sh, ls, env) {
                            return false;
                        }
                        ei.else_branch.as_ref().is_none_or(|(_, else_e)| {
                            let mut else_sh = *sh;
                            expr_is_unwind_safe(else_e, ctx, mod_path, &mut else_sh, ls, env)
                        })
                    })
                });
                so(ok, WalkAction::Break)
            }
            Expr::While(ew) => {
                let mut loop_sh = *sh;
                let ok = local_shadows.in_scope(|ls| {
                    type_env.in_scope(|env| {
                        if !expr_is_unwind_safe(&ew.cond, ctx, mod_path, &mut loop_sh, ls, env) {
                            return false;
                        }
                        bind_cond_let_shadows(&ew.cond, &mut loop_sh, ls, env);
                        block_is_unwind_safe(&ew.body, ctx, mod_path, loop_sh, ls, env)
                    })
                });
                so(ok, WalkAction::Break)
            }
            Expr::Loop(el) => so(
                block_is_unwind_safe(&el.body, ctx, mod_path, *sh, local_shadows, type_env),
                WalkAction::Break,
            ),
            Expr::Closure(c) => {
                let mut csh = *sh;
                let bad = local_shadows.in_scope(|ls| {
                    type_env.in_scope(|env| {
                        for pat in &c.inputs {
                            ls.push_pat(pat);
                            env.bind_pat_unknown(pat);
                        }
                        ex_ast_core::ast::walk_reachable_expr(&c.body, 0, |ce, _| {
                            unwind_event_action(ce, ctx, mod_path, &mut csh, ls, env)
                        })
                    })
                });
                so(!bad, WalkAction::Break)
            }
            Expr::Match(em) => {
                for arm in &em.arms {
                    sh.catch_unwind |= ex_ast_core::ast::pat_binds_ident(&arm.pat, "catch_unwind");
                    local_shadows.push_pat(&arm.pat);
                    type_env.bind_pat_unknown(&arm.pat);
                }
                WalkAction::Continue
            }
            Expr::Call(ec) if is_genuine_catch_unwind(ec, ctx, mod_path, *sh) => so(
                ec.args
                    .first()
                    .is_some_and(|a| catch_unwind_wraps_closure(a, ctx, local_shadows.as_slice())),
                WalkAction::Continue,
            ),
            Expr::Call(ec) if call_is_safe_helper(ec, ctx, mod_path, local_shadows.as_slice()) => {
                WalkAction::Continue
            }
            Expr::MethodCall(mc)
                if is_catch_unwind_result_method(
                    mc,
                    ctx,
                    mod_path,
                    *sh,
                    local_shadows.as_slice(),
                ) || super::infallible::method_is_infallible(mc, type_env, ctx, mod_path) =>
            {
                WalkAction::Continue
            }
            e if is_infallible_expr(e, type_env, ctx, mod_path) => WalkAction::Continue,
            _ => WalkAction::Break,
        },
    }
}

fn is_infallible_expr(
    e: &Expr,
    env: &LocalTypeEnv,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
) -> bool {
    match e {
        Expr::Unary(u) => match u.op {
            syn::UnOp::Not(_) => matches!(
                infer_expr_type(&u.expr, env, ctx, mod_path),
                ProvenType::Bool | ProvenType::PrimitiveInt
            ),
            syn::UnOp::Neg(_) => matches!(unwrap_pg(&u.expr), Expr::Lit(_)),
            _ => false,
        },
        Expr::Binary(b) => match b.op {
            syn::BinOp::And(_) | syn::BinOp::Or(_) => true,
            syn::BinOp::Eq(_)
            | syn::BinOp::Ne(_)
            | syn::BinOp::Lt(_)
            | syn::BinOp::Le(_)
            | syn::BinOp::Gt(_)
            | syn::BinOp::Ge(_) => {
                let l = infer_expr_type(&b.left, env, ctx, mod_path);
                let r = infer_expr_type(&b.right, env, ctx, mod_path);
                operands_have_matching_primitive_or_ptr(l, r)
            }
            syn::BinOp::BitXor(_) | syn::BinOp::BitAnd(_) | syn::BinOp::BitOr(_) => {
                let l = infer_expr_type(&b.left, env, ctx, mod_path);
                let r = infer_expr_type(&b.right, env, ctx, mod_path);
                matches!(
                    (l, r),
                    (ProvenType::PrimitiveInt, ProvenType::PrimitiveInt)
                        | (ProvenType::Bool, ProvenType::Bool)
                )
            }
            _ => false,
        },
        _ => matches!(
            e,
            Expr::Lit(_)
                | Expr::Path(_)
                | Expr::Paren(_)
                | Expr::Group(_)
                | Expr::Cast(_)
                | Expr::Field(_)
                | Expr::Reference(_)
                | Expr::Return(_)
                | Expr::Let(_)
                | Expr::Tuple(_)
                | Expr::Array(_)
                | Expr::Struct(_)
                | Expr::Block(_)
                | Expr::If(_)
                | Expr::While(_)
                | Expr::Loop(_)
                | Expr::Match(_)
        ),
    }
}

pub(super) fn stmt_adds_any_shadow(s: &Stmt) -> bool {
    matches!(s, Stmt::Local(_) | Stmt::Item(_))
}

fn block_has_reachable_catch_unwind(
    block: &syn::Block,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    parent_sh: UnwindShadow,
    local_shadows: &mut ex_ast_core::ast::symbol_resolver::LexicalShadowScope,
) -> bool {
    use ex_ast_core::ast::ReachableEvent;
    use ex_ast_core::ast::walker::WalkAction;

    let mut sh = parent_sh;
    local_shadows.in_scope(|ls| {
        for stmt in &block.stmts {
            stmt_shadow_update(stmt, &mut sh);
            if let Stmt::Item(item) = stmt {
                ls.push_item_shadows(item);
            }
        }
        ex_ast_core::ast::walk_reachable_block(block, 0, |ev, _| match ev {
            ReachableEvent::Stmt(s) => {
                stmt_shadow_update(s, &mut sh);
                if let Stmt::Local(l) = s {
                    sh.catch_unwind |= ex_ast_core::ast::pat_binds_ident(&l.pat, "catch_unwind");
                    ls.push_pat(&l.pat);
                }
                WalkAction::Continue
            }
            ReachableEvent::Expr(Expr::Block(b))
                if b.block.stmts.iter().any(stmt_adds_any_shadow) =>
            {
                if block_has_reachable_catch_unwind(&b.block, ctx, mod_path, sh, ls) {
                    WalkAction::Break
                } else {
                    WalkAction::SkipChildren
                }
            }
            ReachableEvent::Expr(Expr::Loop(el))
                if el.body.stmts.iter().any(stmt_adds_any_shadow) =>
            {
                if block_has_reachable_catch_unwind(&el.body, ctx, mod_path, sh, ls) {
                    WalkAction::Break
                } else {
                    WalkAction::SkipChildren
                }
            }
            ReachableEvent::Expr(Expr::Call(ec))
                if is_genuine_catch_unwind(ec, ctx, mod_path, sh)
                    && ec
                        .args
                        .first()
                        .is_some_and(|a| catch_unwind_wraps_closure(a, ctx, ls.as_slice())) =>
            {
                WalkAction::Break
            }
            _ => WalkAction::Continue,
        })
    })
}

/// يتحقق من أن جسم الدالة محروس بالكامل ضد الفك (`block_is_unwind_safe`)
/// ويحتوي فعلًا على استدعاء `catch_unwind` حقيقي وقابل للوصول يغلّف إغلاقًا.
pub(crate) fn block_is_guarded_by_catch_unwind(
    sig: &syn::Signature,
    block: &syn::Block,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
) -> bool {
    let param_sh = UnwindShadow {
        catch_unwind: sig.inputs.iter().any(|a| {
            matches!(
                a,
                syn::FnArg::Typed(p) if ex_ast_core::ast::pat_binds_ident(&p.pat, "catch_unwind")
            )
        }),
        ..UnwindShadow::default()
    };
    let mut local_shadows = ex_ast_core::ast::symbol_resolver::LexicalShadowScope::new();
    local_shadows.push_sig_params(sig);
    let mut type_env = LocalTypeEnv::from_sig(sig, ctx, mod_path);
    if !block_is_unwind_safe(
        block,
        ctx,
        mod_path,
        param_sh,
        &mut local_shadows,
        &mut type_env,
    ) {
        return false;
    }
    let mut reach_shadows = ex_ast_core::ast::symbol_resolver::LexicalShadowScope::new();
    reach_shadows.push_sig_params(sig);
    block_has_reachable_catch_unwind(block, ctx, mod_path, param_sh, &mut reach_shadows)
}
