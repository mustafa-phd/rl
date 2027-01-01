//! فحص نصي وللرموز لـ `ORDER BY` داخل `format!` و`format_args!` و`write!` و`writeln!` (مع `concat!` والتعليقات).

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
        if i + 5 > bytes.len() {
            break;
        }
        if bytes[i..i + 5].eq_ignore_ascii_case(b"ORDER") {
            let rest = &s[i + 5..];
            let skipped = skip_sql_ws_and_comments(rest);
            if skipped.len() < rest.len()
                && skipped.len() >= 2
                && skipped.as_bytes()[..2].eq_ignore_ascii_case(b"BY")
            {
                return true;
            }
        }
    }
    false
}

pub(super) fn collect_concat_literals_cursor(
    mut cursor: syn::buffer::Cursor<'_>,
    out: &mut String,
) {
    while !cursor.eof() {
        if let Some((lit, next)) = cursor.literal() {
            if let Ok(ls) = syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit).into())
            {
                out.push_str(&ls.value());
            }
            cursor = next;
        } else if let Some((id, next)) = cursor.ident() {
            if id == "concat"
                && let Some((p, after_bang)) = next.punct()
                && p.as_char() == '!'
                && let Some((inner, _, _, after_group)) = after_bang.any_group()
            {
                collect_concat_literals_cursor(inner, out);
                cursor = after_group;
                continue;
            }
            cursor = next;
        } else if let Some((inner, _, _, next)) = cursor.any_group() {
            collect_concat_literals_cursor(inner, out);
            cursor = next;
        } else if let Some((_, next)) = cursor.token_tree() {
            cursor = next;
        } else {
            break;
        }
    }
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
    let _ = mac.parse_body_with(|input: syn::parse::ParseStream<'_>| {
        input.step(|cursor| {
            scan_cursor(*cursor, &mut has_order_by, &mut has_brace);
            Ok(((), syn::buffer::Cursor::empty()))
        })
    });
    has_order_by && has_brace
}
