//! فحص حراسة `std::panic::catch_unwind` ومنع تظليلها عبر `use` أو `mod std`/`mod panic` أو مسارات مزيفة.

use ex_ast_core::shared::strip_raw_ident;
use syn::{Expr, Item, Stmt, UseTree};

use super::{FileFfiContext, resolve_local_ffi_key};

#[derive(Clone, Copy, Default)]
pub(super) struct UnwindShadow {
    pub(super) catch_unwind: bool,
    pub(super) panic: bool,
    pub(super) std_mod: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StdPanicPathState {
    Root,
    Std,
    StdPanic,
    Other,
}

fn use_tree_shadows_catch_unwind_state(tree: &UseTree, state: StdPanicPathState) -> bool {
    match tree {
        UseTree::Path(p) => {
            let id = strip_raw_ident(&p.ident);
            let next = match state {
                StdPanicPathState::Root if id == "std" => StdPanicPathState::Std,
                StdPanicPathState::Std if id == "panic" => StdPanicPathState::StdPanic,
                _ => StdPanicPathState::Other,
            };
            use_tree_shadows_catch_unwind_state(&p.tree, next)
        }
        UseTree::Name(n) => {
            strip_raw_ident(&n.ident) == "catch_unwind" && state != StdPanicPathState::StdPanic
        }
        UseTree::Rename(r) => {
            strip_raw_ident(&r.rename) == "catch_unwind"
                && !(state == StdPanicPathState::StdPanic
                    && strip_raw_ident(&r.ident) == "catch_unwind")
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|t| use_tree_shadows_catch_unwind_state(t, state)),
        UseTree::Glob(_) => state != StdPanicPathState::StdPanic,
    }
}

pub(super) fn use_tree_shadows_catch_unwind(tree: &UseTree) -> bool {
    use_tree_shadows_catch_unwind_state(tree, StdPanicPathState::Root)
}

fn use_tree_shadows_panic_state(tree: &UseTree, state: StdPanicPathState) -> bool {
    match tree {
        UseTree::Path(p) => {
            let id = strip_raw_ident(&p.ident);
            let next = match state {
                StdPanicPathState::Root if id == "std" => StdPanicPathState::Std,
                _ => StdPanicPathState::Other,
            };
            use_tree_shadows_panic_state(&p.tree, next)
        }
        UseTree::Name(n) => strip_raw_ident(&n.ident) == "panic" && state != StdPanicPathState::Std,
        UseTree::Rename(r) => {
            strip_raw_ident(&r.rename) == "panic"
                && !(state == StdPanicPathState::Std && strip_raw_ident(&r.ident) == "panic")
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|t| use_tree_shadows_panic_state(t, state)),
        UseTree::Glob(_) => state != StdPanicPathState::Std,
    }
}

pub(super) fn use_tree_shadows_panic(tree: &UseTree) -> bool {
    use_tree_shadows_panic_state(tree, StdPanicPathState::Root)
}

fn use_tree_shadows_std_state(tree: &UseTree, at_root: bool) -> bool {
    match tree {
        UseTree::Path(p) => use_tree_shadows_std_state(&p.tree, false),
        UseTree::Name(n) => !at_root && strip_raw_ident(&n.ident) == "std",
        UseTree::Rename(r) => {
            strip_raw_ident(&r.rename) == "std" && !(at_root && strip_raw_ident(&r.ident) == "std")
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|t| use_tree_shadows_std_state(t, at_root)),
        UseTree::Glob(_) => !at_root,
    }
}

pub(super) fn use_tree_shadows_std(tree: &UseTree) -> bool {
    use_tree_shadows_std_state(tree, true)
}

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
    let n = strip_raw_ident(&last.ident);
    let first_shadowed = ep.path.segments.first().is_some_and(|s| {
        local_shadows
            .iter()
            .any(|sh| sh == &strip_raw_ident(&s.ident))
    });
    if !first_shadowed
        && let Some(key) = resolve_local_ffi_key(&ep.path, mod_path)
        && ctx.local_infallible_fns.contains(&key)
    {
        return true;
    }
    if ex_ast_core::ast::symbol_resolver::path_is_process_terminator(ep, ctx.parsed, local_shadows)
    {
        return true;
    }
    let prefixes = match n.as_str() {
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
        &n,
        ctx.parsed,
        local_shadows,
    )
}

pub(super) fn is_genuine_catch_unwind(
    ec: &syn::ExprCall,
    ctx: &FileFfiContext<'_>,
    sh: UnwindShadow,
) -> bool {
    let (1, Expr::Path(ep)) = (ec.args.len(), unwrap_pg(&ec.func)) else {
        return false;
    };
    if ep.qself.is_some() {
        return false;
    }
    let std_shadowed = sh.std_mod || ctx.shadowed_std;
    let panic_shadowed = sh.panic || ctx.shadowed_panic;
    let segs: Vec<String> = ep
        .path
        .segments
        .iter()
        .map(|s| strip_raw_ident(&s.ident))
        .collect();
    let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    match seg_refs.as_slice() {
        ["catch_unwind"] if ep.path.leading_colon.is_none() => {
            !sh.catch_unwind && !ctx.shadowed_catch_unwind && !std_shadowed
        }
        ["panic", "catch_unwind"] if ep.path.leading_colon.is_none() => {
            !panic_shadowed && !std_shadowed
        }
        ["std", "panic", "catch_unwind"] => {
            if ep.path.leading_colon.is_some() {
                !ctx.extern_std_shadowed
            } else {
                !std_shadowed
            }
        }
        _ => false,
    }
}

pub(super) fn stmt_shadow_update(s: &Stmt, sh: &mut UnwindShadow) -> bool {
    let before = (sh.catch_unwind, sh.panic, sh.std_mod);
    match s {
        Stmt::Item(Item::Fn(f)) if strip_raw_ident(&f.sig.ident) == "catch_unwind" => {
            sh.catch_unwind = true;
        }
        Stmt::Item(Item::Const(c)) if strip_raw_ident(&c.ident) == "catch_unwind" => {
            sh.catch_unwind = true;
        }
        Stmt::Item(Item::Static(st)) if strip_raw_ident(&st.ident) == "catch_unwind" => {
            sh.catch_unwind = true;
        }
        Stmt::Item(Item::Mod(m)) => {
            let mn = strip_raw_ident(&m.ident);
            sh.panic |= mn == "panic";
            sh.std_mod |= mn == "std";
        }
        Stmt::Item(Item::ExternCrate(ec)) => {
            if let Some((_, alias)) = &ec.rename {
                let a = strip_raw_ident(alias);
                sh.panic |= a == "panic";
                sh.std_mod |= a == "std";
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
        inner = unwrap_pg(&w.args[0]);
    }
    matches!(inner, Expr::Closure(_))
}

pub(super) fn block_is_unwind_safe(
    block: &syn::Block,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    parent_sh: UnwindShadow,
    local_shadows: &mut ex_ast_core::ast::symbol_resolver::LexicalShadowScope,
) -> bool {
    let mut sh = parent_sh;
    local_shadows.in_scope(|ls| {
        for stmt in &block.stmts {
            stmt_shadow_update(stmt, &mut sh);
            if let Stmt::Item(item) = stmt {
                ls.push_item_shadows(item);
            }
        }
        !ex_ast_core::ast::walk_reachable_block(block, 0, |ev, _| {
            unwind_event_action(ev, ctx, mod_path, &mut sh, ls)
        })
    })
}

fn unwind_event_action(
    ev: ex_ast_core::ast::ReachableEvent<'_>,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    sh: &mut UnwindShadow,
    local_shadows: &mut ex_ast_core::ast::symbol_resolver::LexicalShadowScope,
) -> ex_ast_core::ast::walker::WalkAction {
    use ex_ast_core::ast::ReachableEvent;
    use ex_ast_core::ast::walker::WalkAction;
    let so = |c, alt| if c { WalkAction::SkipChildren } else { alt };
    match ev {
        ReachableEvent::Macro(_) => WalkAction::Break,
        ReachableEvent::Stmt(s) => {
            stmt_shadow_update(s, sh);
            if let Stmt::Local(l) = s {
                sh.catch_unwind |= ex_ast_core::ast::pat_binds_ident(&l.pat, "catch_unwind");
                local_shadows.push_pat(&l.pat);
            }
            WalkAction::Continue
        }
        ReachableEvent::Expr(e) => match e {
            Expr::Block(b) if b.block.stmts.iter().any(stmt_adds_any_shadow) => so(
                block_is_unwind_safe(&b.block, ctx, mod_path, *sh, local_shadows),
                WalkAction::Break,
            ),
            Expr::Closure(c) => {
                let mut csh = *sh;
                let bad = local_shadows.in_scope(|ls| {
                    for pat in &c.inputs {
                        ls.push_pat(pat);
                    }
                    ex_ast_core::ast::walk_reachable_expr(&c.body, 0, |ce, _| {
                        unwind_event_action(ce, ctx, mod_path, &mut csh, ls)
                    })
                });
                so(!bad, WalkAction::Break)
            }
            Expr::Match(em) => {
                for arm in &em.arms {
                    sh.catch_unwind |= ex_ast_core::ast::pat_binds_ident(&arm.pat, "catch_unwind");
                    local_shadows.push_pat(&arm.pat);
                }
                WalkAction::Continue
            }
            Expr::Call(ec) if is_genuine_catch_unwind(ec, ctx, *sh) => so(
                catch_unwind_wraps_closure(&ec.args[0], ctx, local_shadows.as_slice()),
                WalkAction::Continue,
            ),
            Expr::Call(ec) if call_is_safe_helper(ec, ctx, mod_path, local_shadows.as_slice()) => {
                WalkAction::Continue
            }
            Expr::MethodCall(mc) if super::infallible::method_name_is_infallible(mc) => {
                WalkAction::Continue
            }
            e if is_infallible_expr(e) => WalkAction::Continue,
            _ => WalkAction::Break,
        },
    }
}

#[rustfmt::skip]
fn is_infallible_expr(e: &Expr) -> bool {
    match e {
        Expr::Unary(u) => matches!(u.op, syn::UnOp::Not(_)) || (matches!(u.op, syn::UnOp::Neg(_)) && matches!(unwrap_pg(&u.expr), Expr::Lit(_))),
        Expr::Binary(b) => matches!(b.op, syn::BinOp::BitXor(_) | syn::BinOp::BitAnd(_) | syn::BinOp::BitOr(_) | syn::BinOp::And(_) | syn::BinOp::Or(_)
            | syn::BinOp::Eq(_) | syn::BinOp::Ne(_) | syn::BinOp::Lt(_) | syn::BinOp::Le(_) | syn::BinOp::Gt(_) | syn::BinOp::Ge(_)),
        _ => matches!(e, Expr::Lit(_) | Expr::Path(_) | Expr::Paren(_) | Expr::Group(_) | Expr::Cast(_)
            | Expr::Field(_) | Expr::Reference(_) | Expr::Return(_) | Expr::Let(_) | Expr::Tuple(_)
            | Expr::Array(_) | Expr::Struct(_) | Expr::Block(_) | Expr::If(_) | Expr::While(_)
            | Expr::Loop(_) | Expr::Match(_)),
    }
}

pub(super) fn stmt_adds_any_shadow(s: &Stmt) -> bool {
    matches!(s, Stmt::Local(_) | Stmt::Item(_))
}
