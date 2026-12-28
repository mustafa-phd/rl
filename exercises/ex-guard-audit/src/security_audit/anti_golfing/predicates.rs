//! محمولات فحص شجرة الـ AST لمدقّق أنماط ضغط الشيفرة (Anti-Golfing — Wave 24B + Wave 28C).

use ex_ast_core::shared::{is_compound_assign_op, strip_raw_ident, unwrap_expr_parens_groups};
use syn::spanned::Spanned;
use syn::{Attribute, Block, Expr, Lit, Pat, Stmt};

pub(super) fn is_single_line(sp: proc_macro2::Span) -> bool {
    let start = sp.start().line;
    let end = sp.end().line;
    start > 0 && start == end
}

pub(super) fn stmt_has_semicolon_or_non_expr(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Local(_) | Stmt::Item(_) => true,
        Stmt::Expr(_, semi) => semi.is_some(),
        Stmt::Macro(m) => m.semi_token.is_some(),
    }
}

fn expr_is_control_flow_jump(expr: &Expr) -> bool {
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_)
    )
}

fn branch_is_control_flow_jump(block: &Block) -> bool {
    matches!(
        block.stmts.as_slice(),
        [Stmt::Expr(expr, None)] if expr_is_control_flow_jump(expr)
    )
}

fn expr_is_statement_like(expr: &Expr) -> bool {
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::Loop(_) | Expr::While(_) | Expr::ForLoop(_)
    ) || expr_is_assign_or_compound(expr)
}

fn stmt_is_compressed_if_body(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Local(_) | Stmt::Item(_) | Stmt::Macro(_) => true,
        Stmt::Expr(expr, semi) => semi.is_some() || expr_is_statement_like(expr),
    }
}

pub(super) fn branch_is_compressed_if_else(block: &Block) -> bool {
    block.stmts.len() >= 2 || block.stmts.first().is_some_and(stmt_is_compressed_if_body)
}

pub(super) fn is_compressed_if_else(ei: &syn::ExprIf) -> bool {
    if !is_single_line(ei.span()) {
        return false;
    }
    if ei.else_branch.is_none() {
        return !ei.then_branch.stmts.is_empty();
    }
    if branch_is_compressed_if_else(&ei.then_branch) {
        return true;
    }
    let Some((_, else_expr)) = &ei.else_branch else {
        return false;
    };
    match unwrap_expr_parens_groups(else_expr) {
        Expr::If(_) => true,
        Expr::Block(eb) => {
            branch_is_compressed_if_else(&eb.block)
                || (branch_is_control_flow_jump(&ei.then_branch)
                    && branch_is_control_flow_jump(&eb.block))
        }
        _ => false,
    }
}

pub(super) fn expr_is_assign_or_compound(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Assign(_) => true,
        Expr::Binary(eb) => is_compound_assign_op(&eb.op),
        _ => false,
    }
}

pub(super) fn expr_is_side_effect_golf(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Call(_) | Expr::MethodCall(_) | Expr::Macro(_) | Expr::Assign(_) => true,
        Expr::Binary(eb) => is_compound_assign_op(&eb.op),
        _ => false,
    }
}

pub(super) fn is_destructuring_tuple_golf(ea: &syn::ExprAssign) -> bool {
    let Expr::Tuple(lhs_tup) = unwrap_expr_parens_groups(&ea.left) else {
        return false;
    };
    if lhs_tup
        .elems
        .iter()
        .any(|e| matches!(unwrap_expr_parens_groups(e), Expr::Infer(_)))
    {
        return true;
    }
    if let Expr::Tuple(rhs_tup) = unwrap_expr_parens_groups(&ea.right) {
        return rhs_tup.elems.iter().any(expr_is_side_effect_golf);
    }
    false
}

fn unwrap_pat_wrappers(mut pat: &Pat) -> &Pat {
    loop {
        match pat {
            Pat::Paren(p) => pat = &p.pat,
            Pat::Type(t) => pat = &t.pat,
            _ => return pat,
        }
    }
}

fn pat_is_bool_lit(pat: &Pat) -> bool {
    matches!(
        unwrap_pat_wrappers(pat),
        Pat::Lit(lit) if matches!(lit.lit, syn::Lit::Bool(_))
    )
}

/// Rule A: `let true/false = ... else { ... };` on a single line (or with a single-line `else` block).
pub(super) fn is_single_line_bool_let_else(local: &syn::Local) -> bool {
    let Some(init) = &local.init else {
        return false;
    };
    let Some((_, diverge_expr)) = &init.diverge else {
        return false;
    };
    if !pat_is_bool_lit(&local.pat) {
        return false;
    }
    is_single_line(local.span()) || is_single_line(diverge_expr.span())
}

fn expr_is_unit(expr: &Expr) -> bool {
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::Tuple(t) if t.elems.is_empty()
    )
}

fn expr_is_negated_bool(expr: &Expr) -> bool {
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Not(_))
    )
}

/// Rule B: `.then_some(())` guard chains and negated-receiver `(!(...)).then_some(...)` guards.
pub(super) fn is_then_some_guard_chain(mc: &syn::ExprMethodCall) -> bool {
    if strip_raw_ident(&mc.method) != "then_some" {
        return false;
    }
    let has_unit_arg = mc.args.len() == 1 && expr_is_unit(&mc.args[0]);
    has_unit_arg || expr_is_negated_bool(&mc.receiver)
}

/// Statement-position side-effect `cond.then(|| ...);` or `bool::then(cond, || ...);`.
pub(super) fn is_statement_bool_then(expr: &Expr) -> Option<usize> {
    match unwrap_expr_parens_groups(expr) {
        Expr::MethodCall(mc) => {
            if strip_raw_ident(&mc.method) != "then" || mc.args.len() != 1 {
                return None;
            }
            matches!(unwrap_expr_parens_groups(&mc.args[0]), Expr::Closure(_))
                .then(|| mc.method.span().start().line)
        }
        Expr::Call(ec) if ec.args.len() == 2 => {
            let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func) else {
                return None;
            };
            let last = ep.path.segments.last()?;
            if strip_raw_ident(&last.ident) != "then" {
                return None;
            }
            let is_bool_receiver = ep.qself.as_ref().is_some_and(|qs| {
                matches!(
                    ex_ast_core::shared::unwrap_type_parens_groups(&qs.ty),
                    syn::Type::Path(tp) if tp.qself.is_none() && tp.path.is_ident("bool")
                )
            }) || (ep.path.segments.len() >= 2
                && strip_raw_ident(&ep.path.segments[ep.path.segments.len() - 2].ident) == "bool");
            (is_bool_receiver && matches!(unwrap_expr_parens_groups(&ec.args[1]), Expr::Closure(_)))
                .then(|| last.ident.span().start().line)
        }
        _ => None,
    }
}

fn expr_is_single_char_str_lit(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Lit(el) => matches!(&el.lit, Lit::Str(s) if s.value().chars().count() == 1),
        Expr::MethodCall(mc)
            if mc.args.is_empty()
                && matches!(
                    strip_raw_ident(&mc.method).as_str(),
                    "to_string" | "to_owned" | "into"
                ) =>
        {
            expr_is_single_char_str_lit(&mc.receiver)
        }
        Expr::Call(ec) if ec.args.len() == 1 => {
            if let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func)
                && ep
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| strip_raw_ident(&s.ident) == "from")
            {
                return expr_is_single_char_str_lit(&ec.args[0]);
            }
            false
        }
        _ => false,
    }
}

fn closure_returns_single_char_str_lit(expr: &Expr) -> bool {
    let Expr::Closure(ec) = unwrap_expr_parens_groups(expr) else {
        return false;
    };
    let body = unwrap_expr_parens_groups(&ec.body);
    if expr_is_single_char_str_lit(body) {
        return true;
    }
    if let Expr::Block(eb) = body
        && eb.block.stmts.len() == 1
        && let Stmt::Expr(inner, None) = &eb.block.stmts[0]
    {
        return expr_is_single_char_str_lit(inner);
    }
    false
}

/// Flags `Err("e")`, `Err("m".into())`, etc.
pub(super) fn is_single_char_err_call(call: &syn::ExprCall) -> Option<usize> {
    if call.args.len() != 1 {
        return None;
    }
    let Expr::Path(ep) = unwrap_expr_parens_groups(&call.func) else {
        return None;
    };
    let last = ep.path.segments.last()?;
    if strip_raw_ident(&last.ident) != "Err" {
        return None;
    }
    expr_is_single_char_str_lit(&call.args[0]).then(|| last.ident.span().start().line)
}

/// Flags `.ok_or("h")`, `.ok_or_else(|| "e")`, `.map_err(|_| "i")`.
pub(super) fn is_single_char_err_method_call(mc: &syn::ExprMethodCall) -> Option<usize> {
    if mc.args.len() != 1 {
        return None;
    }
    let hit = match strip_raw_ident(&mc.method).as_str() {
        "ok_or" => expr_is_single_char_str_lit(&mc.args[0]),
        "ok_or_else" | "map_err" => closure_returns_single_char_str_lit(&mc.args[0]),
        _ => false,
    };
    hit.then(|| mc.method.span().start().line)
}

/// Flags outer attributes (excluding `doc`) placed on the same line as the item declaration.
pub(super) fn find_inline_outer_attr_line(attrs: &[Attribute], decl_line: usize) -> Option<usize> {
    if decl_line == 0 {
        return None;
    }
    for attr in attrs {
        if !matches!(attr.style, syn::AttrStyle::Outer) || attr.path().is_ident("doc") {
            continue;
        }
        let attr_line = attr.span().end().line;
        if attr_line == decl_line {
            return Some(attr_line);
        }
    }
    None
}

/// Returns `(decl_line, item_name)` for an `Item` to check inline outer attributes.
pub(super) fn item_decl_line_and_name(item: &syn::Item) -> Option<(usize, String)> {
    use ex_ast_core::shared::last_type_ident;
    use syn::Item;
    match item {
        Item::Fn(f) => Some((f.sig.fn_token.span.start().line, f.sig.ident.to_string())),
        Item::Impl(i) => Some((
            i.impl_token.span.start().line,
            last_type_ident(&i.self_ty).map_or_else(|| "impl".to_owned(), ToString::to_string),
        )),
        Item::Trait(t) => Some((t.trait_token.span.start().line, t.ident.to_string())),
        Item::Struct(s) => Some((s.struct_token.span.start().line, s.ident.to_string())),
        Item::Enum(e) => Some((e.enum_token.span.start().line, e.ident.to_string())),
        Item::Const(c) => Some((c.const_token.span.start().line, c.ident.to_string())),
        Item::Static(s) => Some((s.static_token.span.start().line, s.ident.to_string())),
        Item::Mod(m) => Some((m.mod_token.span.start().line, m.ident.to_string())),
        Item::Type(t) => Some((t.type_token.span.start().line, t.ident.to_string())),
        Item::Use(u) => Some((u.use_token.span.start().line, "use".to_owned())),
        _ => None,
    }
}

/// Rule C1: single-line `for ... { ... }` loop whose header and body sit on the same line.
pub(super) fn is_single_line_for_loop(ef: &syn::ExprForLoop) -> bool {
    is_single_line(ef.span())
}

/// Single-line `while ... { ... }` loop whose header and body sit on the same line.
pub(super) fn is_single_line_while_loop(ew: &syn::ExprWhile) -> bool {
    is_single_line(ew.span())
}

/// Rule C2: closure with a single-line block body containing a semicolon or multiple statements.
pub(super) fn is_semicolon_packed_closure(ec: &syn::ExprClosure) -> Option<usize> {
    let Expr::Block(eb) = unwrap_expr_parens_groups(&ec.body) else {
        return None;
    };
    if !is_single_line(eb.block.span()) {
        return None;
    }
    let has_semi_or_multi =
        eb.block.stmts.len() >= 2 || eb.block.stmts.iter().any(stmt_has_semicolon_or_non_expr);
    has_semi_or_multi.then(|| eb.block.brace_token.span.open().start().line)
}

/// Rule D: `let (a, b) = (e1, e2);` packing two or more bindings with a tuple literal initializer.
pub(super) fn is_tuple_literal_packing_local(local: &syn::Local) -> bool {
    let Some(init) = &local.init else {
        return false;
    };
    let Pat::Tuple(pt) = unwrap_pat_wrappers(&local.pat) else {
        return false;
    };
    let Expr::Tuple(et) = unwrap_expr_parens_groups(&init.expr) else {
        return false;
    };
    pt.elems.len() >= 2 && et.elems.len() >= 2
}

fn count_and_conditions(expr: &Expr) -> usize {
    match unwrap_expr_parens_groups(expr) {
        Expr::Binary(eb) if matches!(eb.op, syn::BinOp::And(_)) => {
            count_and_conditions(&eb.left) + count_and_conditions(&eb.right)
        }
        _ => 1,
    }
}

/// Flags single-line `assert!` / `debug_assert!` combining 3+ independent conditions via `&&`.
pub(super) fn chained_assert_condition_count(mac: &syn::Macro) -> Option<usize> {
    let last = mac.path.segments.last()?;
    if !matches!(
        strip_raw_ident(&last.ident).as_str(),
        "assert" | "debug_assert"
    ) || !is_single_line(mac.span())
    {
        return None;
    }
    let cond: Expr = mac
        .parse_body_with(|input: syn::parse::ParseStream<'_>| {
            let expr: Expr = input.parse()?;
            let _ = input.parse::<proc_macro2::TokenStream>();
            Ok(expr)
        })
        .ok()?;
    let count = count_and_conditions(&cond);
    (count >= 3).then_some(count)
}
