//! محمولات فحص شجرة الـ AST لمدقّق أنماط ضغط الشيفرة (Anti-Golfing — Wave 24B + Wave 28C).

use ex_ast_core::shared::{
    ident_eq_raw, ident_in_raw, is_compound_assign_op, unwrap_expr_parens_groups,
};
use syn::spanned::Spanned;
use syn::{Attribute, Block, Expr, Lit, Pat, Stmt};

#[derive(Clone, Copy)]
pub(super) enum ItemName<'a> {
    Ident(&'a syn::Ident),
    Static(&'static str),
}

impl ItemName<'_> {
    pub(super) fn to_owned_name(self) -> String {
        match self {
            Self::Ident(id) => id.to_string(),
            Self::Static(s) => s.to_owned(),
        }
    }
}

impl std::fmt::Display for ItemName<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ident(id) => std::fmt::Display::fmt(id, f),
            Self::Static(s) => f.write_str(s),
        }
    }
}

pub(super) fn lines_are_single_line(start: usize, end: usize) -> bool {
    start > 0 && start == end
}

pub(super) fn block_is_single_line(block: &Block) -> bool {
    lines_are_single_line(
        block.brace_token.span.open().start().line,
        block.brace_token.span.close().end().line,
    )
}

pub(super) fn expr_if_end_line(ei: &syn::ExprIf) -> usize {
    match &ei.else_branch {
        None => ei.then_branch.brace_token.span.close().end().line,
        Some((_, else_expr)) => match unwrap_expr_parens_groups(else_expr) {
            Expr::Block(eb) => eb.block.brace_token.span.close().end().line,
            Expr::If(nested) => expr_if_end_line(nested),
            other => other.span().end().line,
        },
    }
}

pub(super) fn macro_delimiter_end_line(delim: &syn::MacroDelimiter) -> usize {
    match delim {
        syn::MacroDelimiter::Paren(p) => p.span.close().end().line,
        syn::MacroDelimiter::Brace(b) => b.span.close().end().line,
        syn::MacroDelimiter::Bracket(b) => b.span.close().end().line,
    }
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

fn expr_is_cramped_branch_expr(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Call(_)
        | Expr::MethodCall(_)
        | Expr::Macro(_)
        | Expr::Match(_)
        | Expr::Closure(_)
        | Expr::Try(_) => true,
        Expr::Binary(eb) => {
            expr_is_cramped_branch_expr(&eb.left) || expr_is_cramped_branch_expr(&eb.right)
        }
        Expr::Unary(eu) => expr_is_cramped_branch_expr(&eu.expr),
        _ => false,
    }
}

fn branch_is_cramped_single_expr(block: &Block) -> bool {
    matches!(
        block.stmts.as_slice(),
        [Stmt::Expr(expr, None)] if expr_is_cramped_branch_expr(expr)
    )
}

pub(super) fn is_compressed_if_else(ei: &syn::ExprIf) -> bool {
    let if_line = ei.if_token.span.start().line;
    let end_line = expr_if_end_line(ei);
    if !lines_are_single_line(if_line, end_line) {
        if ei.else_branch.is_some()
            && lines_are_single_line(if_line, ei.then_branch.brace_token.span.close().end().line)
            && (branch_is_compressed_if_else(&ei.then_branch)
                || branch_is_control_flow_jump(&ei.then_branch))
        {
            return true;
        }
        return false;
    }
    if ei.else_branch.is_none() {
        return !ei.then_branch.stmts.is_empty();
    }
    if branch_is_compressed_if_else(&ei.then_branch)
        || branch_is_cramped_single_expr(&ei.then_branch)
    {
        return true;
    }
    let Some((_, else_expr)) = &ei.else_branch else {
        return false;
    };
    match unwrap_expr_parens_groups(else_expr) {
        Expr::If(_) => true,
        Expr::Block(eb) => {
            branch_is_compressed_if_else(&eb.block)
                || branch_is_cramped_single_expr(&eb.block)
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

fn expr_bare_ident(expr: &Expr) -> Option<&syn::Ident> {
    let Expr::Path(ep) = unwrap_expr_parens_groups(expr) else {
        return None;
    };
    if ep.qself.is_some() || ep.path.segments.len() != 1 {
        return None;
    }
    Some(&ep.path.segments[0].ident)
}

fn is_pure_two_var_swap(lhs: &syn::ExprTuple, rhs: &syn::ExprTuple) -> bool {
    if lhs.elems.len() != 2 || rhs.elems.len() != 2 {
        return false;
    }
    let (Some(l0), Some(l1), Some(r0), Some(r1)) = (
        expr_bare_ident(&lhs.elems[0]),
        expr_bare_ident(&lhs.elems[1]),
        expr_bare_ident(&rhs.elems[0]),
        expr_bare_ident(&rhs.elems[1]),
    ) else {
        return false;
    };
    l0 == r1 && l1 == r0 && l0 != l1
}

fn expr_is_pure_var_or_lit(expr: &Expr) -> bool {
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::Path(_) | Expr::Lit(_)
    )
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
        if is_pure_two_var_swap(lhs_tup, rhs_tup) {
            return false;
        }
        let pure_var_tuple = lhs_tup.elems.len() >= 2
            && rhs_tup.elems.len() >= 2
            && lhs_tup.elems.iter().all(expr_is_pure_var_or_lit)
            && rhs_tup.elems.iter().all(expr_is_pure_var_or_lit);
        return pure_var_tuple || rhs_tup.elems.iter().any(expr_is_side_effect_golf);
    }
    false
}

pub(super) fn unwrap_pat_wrappers(mut pat: &Pat) -> &Pat {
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
    let local_single = lines_are_single_line(
        local.let_token.span.start().line,
        local.semi_token.span.end().line,
    );
    let diverge_single = match unwrap_expr_parens_groups(diverge_expr) {
        Expr::Block(eb) => block_is_single_line(&eb.block),
        other => {
            let sp = other.span();
            lines_are_single_line(sp.start().line, sp.end().line)
        }
    };
    local_single || diverge_single
}

pub(super) use super::then_guards::{
    is_bool_then_unit_call, is_discard_bool_then_local, is_statement_bool_then,
    is_then_some_guard_chain,
};

fn expr_is_single_char_str_lit(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Lit(el) => matches!(&el.lit, Lit::Str(s) if s.value().chars().count() == 1),
        Expr::MethodCall(mc)
            if mc.args.is_empty()
                && ident_in_raw(&mc.method, &["to_string", "to_owned", "into"]) =>
        {
            expr_is_single_char_str_lit(&mc.receiver)
        }
        Expr::Call(ec) if ec.args.len() == 1 => {
            if let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func)
                && ep
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| ident_eq_raw(&s.ident, "from"))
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
    if !ident_eq_raw(&last.ident, "Err") {
        return None;
    }
    expr_is_single_char_str_lit(&call.args[0]).then(|| last.ident.span().start().line)
}

/// Flags `.ok_or("h")`, `.ok_or_else(|| "e")`, `.map_err(|_| "i")`.
pub(super) fn is_single_char_err_method_call(mc: &syn::ExprMethodCall) -> Option<usize> {
    if mc.args.len() != 1 {
        return None;
    }
    let hit = if ident_eq_raw(&mc.method, "ok_or") {
        expr_is_single_char_str_lit(&mc.args[0])
    } else if ident_in_raw(&mc.method, &["ok_or_else", "map_err"]) {
        closure_returns_single_char_str_lit(&mc.args[0])
    } else {
        false
    };
    hit.then(|| mc.method.span().start().line)
}

/// Flags outer attributes (excluding `doc`) placed on the same line as the item declaration.
pub(super) fn find_inline_outer_attr_line(attrs: &[Attribute], decl_line: usize) -> Option<usize> {
    if decl_line == 0 {
        return None;
    }
    for attr in attrs {
        if !matches!(attr.style, syn::AttrStyle::Outer)
            || super::super::attr_has_effective_ident(
                attr,
                "doc",
                ex_ast_core::ast::cfg::CfgPolarity::MayHold,
            )
        {
            continue;
        }
        let attr_line = attr.bracket_token.span.close().end().line;
        if attr_line == decl_line {
            return Some(attr_line);
        }
    }
    None
}

/// Returns `(decl_line, item_name)` for an `Item` to check inline outer attributes without allocating.
pub(super) fn item_decl_line_and_name(item: &syn::Item) -> Option<(usize, ItemName<'_>)> {
    use ex_ast_core::shared::last_type_ident;
    use syn::Item;
    match item {
        Item::Fn(f) => Some((
            f.sig.fn_token.span.start().line,
            ItemName::Ident(&f.sig.ident),
        )),
        Item::Impl(i) => Some((
            i.impl_token.span.start().line,
            last_type_ident(&i.self_ty).map_or(ItemName::Static("impl"), ItemName::Ident),
        )),
        Item::Trait(t) => Some((t.trait_token.span.start().line, ItemName::Ident(&t.ident))),
        Item::Struct(s) => Some((s.struct_token.span.start().line, ItemName::Ident(&s.ident))),
        Item::Enum(e) => Some((e.enum_token.span.start().line, ItemName::Ident(&e.ident))),
        Item::Const(c) => Some((c.const_token.span.start().line, ItemName::Ident(&c.ident))),
        Item::Static(s) => Some((s.static_token.span.start().line, ItemName::Ident(&s.ident))),
        Item::Mod(m) => Some((m.mod_token.span.start().line, ItemName::Ident(&m.ident))),
        Item::Type(t) => Some((t.type_token.span.start().line, ItemName::Ident(&t.ident))),
        Item::Use(u) => Some((u.use_token.span.start().line, ItemName::Static("use"))),
        _ => None,
    }
}

/// Rule C1: single-line `for ... { ... }` loop whose header and body sit on the same line.
pub(super) fn is_single_line_for_loop(ef: &syn::ExprForLoop) -> bool {
    lines_are_single_line(
        ef.for_token.span.start().line,
        ef.body.brace_token.span.close().end().line,
    )
}

/// Single-line `while ... { ... }` loop whose header and body sit on the same line.
pub(super) fn is_single_line_while_loop(ew: &syn::ExprWhile) -> bool {
    lines_are_single_line(
        ew.while_token.span.start().line,
        ew.body.brace_token.span.close().end().line,
    )
}

/// Rule C2: closure with a single-line block body containing a semicolon or multiple statements.
pub(super) fn is_semicolon_packed_closure(ec: &syn::ExprClosure) -> Option<usize> {
    let Expr::Block(eb) = unwrap_expr_parens_groups(&ec.body) else {
        return None;
    };
    if !block_is_single_line(&eb.block) {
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
    if !ident_in_raw(&last.ident, &["assert", "debug_assert"])
        || !lines_are_single_line(
            mac.bang_token.span.start().line,
            macro_delimiter_end_line(&mac.delimiter),
        )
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
