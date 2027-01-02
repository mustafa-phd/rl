//! فحص نصي وللرموز لـ `ORDER BY` داخل `format!` و`format_args!` و`write!` و`writeln!` (مع `concat!` والتعليقات).

use super::super::collect_concat_literals_cursor;

pub(super) fn skip_sql_ws_and_comments(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim_start();
        if let Some(after) = trimmed.strip_prefix("/*") {
            let Some(end) = after.find("*/") else {
                return "";
            };
            s = &after[end + 2..];
            continue;
        }
        if let Some(after) = trimmed.strip_prefix("--") {
            let Some(nl) = after.find('\n') else {
                return "";
            };
            s = &after[nl + 1..];
            continue;
        }
        return trimmed;
    }
}

pub(super) fn contains_order_by_ws(s: &str) -> bool {
    let bytes = s.as_bytes();
    for (i, _) in s.char_indices() {
        let Some(order_slice) = bytes.get(i..i + 5) else {
            break;
        };
        if order_slice.eq_ignore_ascii_case(b"ORDER")
            && let Some(rest) = s.get(i + 5..)
        {
            let skipped = skip_sql_ws_and_comments(rest);
            if skipped.len() < rest.len()
                && skipped
                    .as_bytes()
                    .get(..2)
                    .is_some_and(|b| b.eq_ignore_ascii_case(b"BY"))
            {
                return true;
            }
        }
    }
    false
}

pub(super) fn format_macro_has_order_by_interpolation(mac: &syn::Macro) -> bool {
    fn scan_cursor(
        mut cursor: syn::buffer::Cursor<'_>,
        has_order_by: &mut bool,
        has_brace: &mut bool,
    ) {
        while !cursor.eof() {
            if let Some((lit, next)) = cursor.literal() {
                if let Ok(ls) =
                    syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit).into())
                {
                    let val = ls.value();
                    *has_brace |= val.contains('{');
                    *has_order_by |= contains_order_by_ws(&val);
                }
                cursor = next;
            } else if let Some((id, next)) = cursor.ident() {
                if id == "concat"
                    && let Some((p, after_bang)) = next.punct()
                    && p.as_char() == '!'
                    && let Some((inner, _, _, after_group)) = after_bang.any_group()
                {
                    let mut joined = String::new();
                    collect_concat_literals_cursor(inner, &mut joined);
                    *has_brace |= joined.contains('{');
                    *has_order_by |= contains_order_by_ws(&joined);
                    cursor = after_group;
                    if *has_order_by && *has_brace {
                        return;
                    }
                    continue;
                }
                cursor = next;
            } else if let Some((inner, _, _, next)) = cursor.any_group() {
                scan_cursor(inner, has_order_by, has_brace);
                cursor = next;
            } else if let Some((_, next)) = cursor.token_tree() {
                cursor = next;
            } else {
                break;
            }
            if *has_order_by && *has_brace {
                return;
            }
        }
    }
    let (mut has_order_by, mut has_brace) = (false, false);
    let _ = ex_ast_core::ast::with_macro_cursor(mac, |cursor| {
        scan_cursor(cursor, &mut has_order_by, &mut has_brace);
    });
    has_order_by && has_brace
}
