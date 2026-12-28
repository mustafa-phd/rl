//! فحص استيفاء `ORDER BY` الديناميكي داخل `format!` و`format_args!` و`write!` و`writeln!` (مع `concat!` والتعليقات المضمّنة).

pub(super) use ex_ast_core::index::collect_full_path_use_aliases;
pub(super) use ex_ast_core::security::format_macro::macro_is_format;

fn skip_sql_ws_and_comments(mut s: &str) -> &str {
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

fn contains_order_by_ws(s: &str) -> bool {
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

fn collect_concat_literals(stream: proc_macro2::TokenStream, out: &mut String) {
    let mut iter = stream.into_iter().peekable();
    while let Some(tt) = iter.next() {
        match tt {
            proc_macro2::TokenTree::Literal(lit) => {
                if let Ok(ls) =
                    syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit).into())
                {
                    out.push_str(&ls.value());
                }
            }
            proc_macro2::TokenTree::Ident(id) if id == "concat" => {
                if matches!(iter.peek(), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == '!')
                {
                    iter.next();
                    if let Some(proc_macro2::TokenTree::Group(g)) = iter.next() {
                        collect_concat_literals(g.stream(), out);
                    }
                }
            }
            proc_macro2::TokenTree::Group(g) => collect_concat_literals(g.stream(), out),
            _ => {}
        }
    }
}

pub(super) fn format_macro_has_order_by_interpolation(tokens: &proc_macro2::TokenStream) -> bool {
    fn scan(stream: proc_macro2::TokenStream, has_order_by: &mut bool, has_brace: &mut bool) {
        let mut iter = stream.into_iter().peekable();
        while let Some(tt) = iter.next() {
            match tt {
                proc_macro2::TokenTree::Literal(lit) => {
                    if let Ok(ls) =
                        syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit).into())
                    {
                        let val = ls.value();
                        *has_brace |= val.contains('{');
                        *has_order_by |= contains_order_by_ws(&val);
                    }
                }
                proc_macro2::TokenTree::Ident(id) if id == "concat" => {
                    if matches!(iter.peek(), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == '!')
                    {
                        iter.next();
                        if let Some(proc_macro2::TokenTree::Group(g)) = iter.next() {
                            let mut joined = String::new();
                            collect_concat_literals(g.stream(), &mut joined);
                            *has_brace |= joined.contains('{');
                            *has_order_by |= contains_order_by_ws(&joined);
                        }
                    }
                }
                proc_macro2::TokenTree::Group(g) => scan(g.stream(), has_order_by, has_brace),
                _ => {}
            }
            if *has_order_by && *has_brace {
                return;
            }
        }
    }
    let (mut has_order_by, mut has_brace) = (false, false);
    scan(tokens.clone(), &mut has_order_by, &mut has_brace);
    has_order_by && has_brace
}
