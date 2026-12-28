//! تصنيف أحداث الـ AST المفردة لمدقّق أنماط ضغط الشيفرة (Anti-Golfing).

use ex_ast_core::ast::walker::AstEvent;
use ex_ast_core::shared::unwrap_expr_parens_groups;
use syn::{Expr, Stmt};

use super::extended_rules::{count_bool_chain, is_packed_tuple_assert};
use super::predicates::{
    chained_assert_condition_count, expr_is_assign_or_compound, is_bool_then_unit_call,
    is_compressed_if_else, is_destructuring_tuple_golf, is_semicolon_packed_closure,
    is_single_char_err_call, is_statement_bool_then, lines_are_single_line,
};

pub(super) fn classify_single_event(ev: AstEvent<'_>) -> Option<(&'static str, usize, String)> {
    match ev {
        AstEvent::Stmt(Stmt::Expr(expr, Some(_))) => is_statement_bool_then(expr).map(|line| {
            (
                "anti_golfing_then_stmt",
                line,
                "anti-golfing lint: statement-position `bool::then(|| ...);` abuses option combinators for side effects; use an explicit `if` statement instead".to_owned(),
            )
        }),
        AstEvent::ExprMatch(m)
            if !m.arms.is_empty()
                && lines_are_single_line(
                    m.match_token.span.start().line,
                    m.brace_token.span.close().end().line,
                ) =>
        {
            Some((
                "anti_golfing_single_line_match",
                m.match_token.span.start().line,
                format!(
                    "anti-golfing lint: `match` expression with {} arm(s) is compressed onto a single line; put each arm on its own line",
                    m.arms.len()
                ),
            ))
        }
        AstEvent::Macro(mac) => {
            if let Some(count) = chained_assert_condition_count(mac) {
                Some((
                    "anti_golfing_chained_assert",
                    mac.bang_token.span.start().line,
                    format!(
                        "anti-golfing lint: single-line assertion chains {count} conditions with `&&`; split into separate assertions or format across multiple lines"
                    ),
                ))
            } else if is_packed_tuple_assert(mac) {
                Some((
                    "anti_golfing_packed_tuple_assert",
                    mac.bang_token.span.start().line,
                    "anti-golfing lint: packed tuple assertion `assert_eq!((a, b), (c, d))` combines unrelated checks; split into separate assertions".to_owned(),
                ))
            } else {
                None
            }
        }
        AstEvent::ExprClosure(ec) => is_semicolon_packed_closure(ec).map(|line| {
            (
                "anti_golfing_semicolon_closure",
                line,
                "anti-golfing lint: closure packs statements/semicolons into a single-line block; expand the closure body across multiple lines".to_owned(),
            )
        }),
        AstEvent::ExprCall(call) => is_single_char_err_call(call)
            .map(|line| {
                (
                    "anti_golfing_single_char_error",
                    line,
                    "anti-golfing lint: single-character string error literal obscures diagnostics; use a descriptive error message or typed error variant".to_owned(),
                )
            })
            .or_else(|| {
                is_bool_then_unit_call(call).map(|line| {
                    (
                        "anti_golfing_then_some_guard",
                        line,
                        "anti-golfing lint: `bool::then(..., || ())` control-flow guard chain obscures branching; use an explicit multi-line `if` statement instead".to_owned(),
                    )
                })
            }),
        AstEvent::ExprIf(ei) if is_compressed_if_else(ei) => Some((
            "anti_golfing_compressed_if_else",
            ei.if_token.span.start().line,
            "anti-golfing lint: single-line `if`/`else` statement or mutating branch is compressed onto one line; format across multiple lines".to_owned(),
        )),
        AstEvent::ExprIf(ei) => {
            let count = count_bool_chain(&ei.cond);
            (count >= 4).then(|| {
                (
                    "anti_golfing_chained_bool_guard",
                    ei.if_token.span.start().line,
                    format!(
                        "anti-golfing lint: `if` guard chains {count} boolean conditions together; split into separate guard clauses with clear errors"
                    ),
                )
            })
        }
        AstEvent::ExprField(ef)
            if matches!(unwrap_expr_parens_groups(&ef.base), Expr::Tuple(_)) =>
        {
            Some((
                "anti_golfing_tuple_golf",
                ef.dot_token.span.start().line,
                "anti-golfing lint: indexing a tuple literal `(e1, e2).N` compresses multiple expressions into a single expression; use separate statements instead".to_owned(),
            ))
        }
        AstEvent::ExprAssign(ea) if is_destructuring_tuple_golf(ea) => Some((
            "anti_golfing_tuple_golf",
            ea.eq_token.span.start().line,
            "anti-golfing lint: destructuring tuple assignment `(_, ...) = (...)` or side-effecting tuple assignment is expression golfing; split into separate statements".to_owned(),
        )),
        AstEvent::Expr(Expr::Tuple(t)) if t.elems.iter().any(expr_is_assign_or_compound) => Some((
            "anti_golfing_tuple_golf",
            t.paren_token.span.open().start().line,
            "anti-golfing lint: assignment inside a tuple expression `(x = ..., ...)` is expression golfing; split into separate statements".to_owned(),
        )),
        _ => None,
    }
}
