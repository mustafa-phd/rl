//! فحوصات أجسام الدوال في `symbol_index`: `todo!`/`unimplemented!` و `fn main() -> Result<...>`.

use syn::{Block, Expr, ReturnType, Signature, Stmt, Type};

pub(in crate::symbol_index) fn block_has_todo_or_unimplemented(block: &Block) -> bool {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(l) => {
                if let Some(init) = &l.init {
                    if expr_has_todo_or_unimplemented(&init.expr) {
                        return true;
                    }
                    if let Some((_, d)) = &init.diverge
                        && expr_has_todo_or_unimplemented(d)
                    {
                        return true;
                    }
                }
            }
            Stmt::Expr(e, _) => {
                if expr_has_todo_or_unimplemented(e) {
                    return true;
                }
            }
            Stmt::Macro(m) => {
                if mac_is_todo_or_unimplemented(&m.mac) {
                    return true;
                }
            }
            Stmt::Item(_) => {}
        }
    }
    false
}

fn expr_has_todo_or_unimplemented(expr: &Expr) -> bool {
    match expr {
        Expr::Macro(m) => mac_is_todo_or_unimplemented(&m.mac),
        Expr::Block(b) => block_has_todo_or_unimplemented(&b.block),
        Expr::Unsafe(u) => block_has_todo_or_unimplemented(&u.block),
        Expr::Async(a) => block_has_todo_or_unimplemented(&a.block),
        Expr::If(i) => {
            expr_has_todo_or_unimplemented(&i.cond)
                || block_has_todo_or_unimplemented(&i.then_branch)
                || i.else_branch
                    .as_ref()
                    .is_some_and(|(_, e)| expr_has_todo_or_unimplemented(e))
        }
        Expr::Match(m) => {
            expr_has_todo_or_unimplemented(&m.expr)
                || m.arms
                    .iter()
                    .any(|a| expr_has_todo_or_unimplemented(&a.body))
        }
        Expr::Loop(l) => block_has_todo_or_unimplemented(&l.body),
        Expr::While(w) => {
            expr_has_todo_or_unimplemented(&w.cond) || block_has_todo_or_unimplemented(&w.body)
        }
        Expr::ForLoop(f) => {
            expr_has_todo_or_unimplemented(&f.expr) || block_has_todo_or_unimplemented(&f.body)
        }
        Expr::Closure(cl) => expr_has_todo_or_unimplemented(&cl.body),
        Expr::Call(c) => {
            expr_has_todo_or_unimplemented(&c.func)
                || c.args.iter().any(expr_has_todo_or_unimplemented)
        }
        Expr::MethodCall(mc) => {
            expr_has_todo_or_unimplemented(&mc.receiver)
                || mc.args.iter().any(expr_has_todo_or_unimplemented)
        }
        Expr::Return(r) => r
            .expr
            .as_deref()
            .is_some_and(expr_has_todo_or_unimplemented),
        Expr::Paren(p) => expr_has_todo_or_unimplemented(&p.expr),
        Expr::Group(g) => expr_has_todo_or_unimplemented(&g.expr),
        Expr::Try(t) => expr_has_todo_or_unimplemented(&t.expr),
        Expr::Await(a) => expr_has_todo_or_unimplemented(&a.base),
        Expr::Reference(r) => expr_has_todo_or_unimplemented(&r.expr),
        Expr::Unary(u) => expr_has_todo_or_unimplemented(&u.expr),
        Expr::Binary(b) => {
            expr_has_todo_or_unimplemented(&b.left) || expr_has_todo_or_unimplemented(&b.right)
        }
        _ => false,
    }
}

fn mac_is_todo_or_unimplemented(mac: &syn::Macro) -> bool {
    mac.path
        .segments
        .last()
        .is_some_and(|s| s.ident == "todo" || s.ident == "unimplemented")
}

fn type_contains_result(ty: &Type) -> bool {
    match ty {
        Type::Path(tp) => tp.path.segments.iter().any(|s| s.ident == "Result"),
        Type::Paren(p) => type_contains_result(&p.elem),
        Type::Group(g) => type_contains_result(&g.elem),
        _ => false,
    }
}

fn expr_is_ok_unit(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => expr_is_ok_unit(&p.expr),
        Expr::Group(g) => expr_is_ok_unit(&g.expr),
        Expr::Call(call) => {
            let Expr::Path(ep) = call.func.as_ref() else {
                return false;
            };
            if ep.path.segments.last().is_none_or(|s| s.ident != "Ok") || call.args.len() != 1 {
                return false;
            }
            let mut arg = &call.args[0];
            loop {
                match arg {
                    Expr::Paren(p) => arg = &p.expr,
                    Expr::Group(g) => arg = &g.expr,
                    Expr::Tuple(t) => return t.elems.is_empty(),
                    _ => return false,
                }
            }
        }
        _ => false,
    }
}

fn macro_path_is_fallible(path: &syn::Path) -> bool {
    path.segments
        .last()
        .is_some_and(|s| s.ident == "bail" || s.ident == "ensure")
}

pub(in crate::symbol_index) fn fn_is_infallible_result_main(
    sig: &Signature,
    block: Option<&Block>,
    in_fn_body: bool,
) -> bool {
    if in_fn_body || sig.ident != "main" {
        return false;
    }
    let ReturnType::Type(_, ret_ty) = &sig.output else {
        return false;
    };
    if !type_contains_result(ret_ty) {
        return false;
    }
    let Some(block) = block else {
        return false;
    };
    let tail_is_ok_unit = match block.stmts.last() {
        Some(Stmt::Expr(expr, None)) => expr_is_ok_unit(expr),
        Some(Stmt::Expr(Expr::Return(ret), _)) => ret.expr.as_deref().is_some_and(expr_is_ok_unit),
        _ => false,
    };
    if !tail_is_ok_unit {
        return false;
    }
    let mut fallible = false;
    let _ = ex_ast_core::ast::walker::walk_block_prunable(block, true, |ev, _| {
        if fallible {
            return ex_ast_core::ast::walker::WalkAction::SkipChildren;
        }
        match ev {
            ex_ast_core::ast::walker::AstEvent::Item(_)
            | ex_ast_core::ast::walker::AstEvent::Expr(Expr::Closure(_) | Expr::Async(_)) => {
                ex_ast_core::ast::walker::WalkAction::SkipChildren
            }
            ex_ast_core::ast::walker::AstEvent::Expr(Expr::Try(_)) => {
                fallible = true;
                ex_ast_core::ast::walker::WalkAction::SkipChildren
            }
            ex_ast_core::ast::walker::AstEvent::Stmt(Stmt::Macro(sm))
                if macro_path_is_fallible(&sm.mac.path) =>
            {
                fallible = true;
                ex_ast_core::ast::walker::WalkAction::SkipChildren
            }
            ex_ast_core::ast::walker::AstEvent::Expr(Expr::Macro(em))
                if macro_path_is_fallible(&em.mac.path) =>
            {
                fallible = true;
                ex_ast_core::ast::walker::WalkAction::SkipChildren
            }
            ex_ast_core::ast::walker::AstEvent::Expr(Expr::Call(call)) => {
                if let Expr::Path(ep) = call.func.as_ref()
                    && ep.path.segments.last().is_some_and(|s| s.ident == "Err")
                {
                    fallible = true;
                    return ex_ast_core::ast::walker::WalkAction::SkipChildren;
                }
                ex_ast_core::ast::walker::WalkAction::Continue
            }
            ex_ast_core::ast::walker::AstEvent::Expr(Expr::Return(ret)) => {
                if !ret.expr.as_deref().is_some_and(expr_is_ok_unit) {
                    fallible = true;
                    return ex_ast_core::ast::walker::WalkAction::SkipChildren;
                }
                ex_ast_core::ast::walker::WalkAction::Continue
            }
            _ => ex_ast_core::ast::walker::WalkAction::Continue,
        }
    });
    !fallible
}
