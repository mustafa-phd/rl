//! دوال استخراج النصوص وفحص قوالب التمارين غير المحلولة في `exercise_inspect`.

use super::*;

pub(super) fn collect_expr_strings(
    expr: &Expr,
    raw_src: &str,
    binding: Option<&str>,
    out: &mut Vec<DrillStringCandidate>,
) {
    let _ = walk_expr_prunable(expr, true, |ev, _| match ev {
        AstEvent::Stmt(Stmt::Item(_)) => WalkAction::SkipChildren,
        AstEvent::Stmt(Stmt::Local(l)) => {
            let bn = pat_binding_name(&l.pat);
            if let Some(init) = &l.init {
                collect_expr_strings(&init.expr, raw_src, bn.as_deref().or(binding), out);
                if let Some((_, div)) = &init.diverge {
                    collect_expr_strings(div, raw_src, binding, out);
                }
            }
            WalkAction::SkipChildren
        }
        AstEvent::Expr(Expr::ForLoop(fl)) => {
            let bn = pat_binding_name(&fl.pat);
            collect_expr_strings(&fl.expr, raw_src, bn.as_deref().or(binding), out);
            collect_block_strings(&fl.body, raw_src, None, out);
            WalkAction::SkipChildren
        }
        AstEvent::Expr(Expr::While(w)) => {
            collect_expr_strings(&w.cond, raw_src, binding, out);
            collect_block_strings(&w.body, raw_src, None, out);
            WalkAction::SkipChildren
        }
        AstEvent::Expr(Expr::Loop(l)) => {
            collect_block_strings(&l.body, raw_src, None, out);
            WalkAction::SkipChildren
        }
        AstEvent::Macro(m) => {
            collect_macro_strings(m, raw_src, binding, out);
            WalkAction::SkipChildren
        }
        AstEvent::ExprLit(el) => {
            if let Lit::Str(ls) = &el.lit {
                let line = ls.span().start().line;
                let kind = if lit_str_is_raw(ls, raw_src) {
                    "raw"
                } else {
                    "str"
                };
                out.push(DrillStringCandidate {
                    line,
                    kind,
                    value: ls.value(),
                    binding: binding.map(ToOwned::to_owned),
                });
            }
            WalkAction::SkipChildren
        }
        _ => WalkAction::Continue,
    });
}

pub(super) fn collect_macro_strings(
    mac: &Macro,
    raw_src: &str,
    binding: Option<&str>,
    out: &mut Vec<DrillStringCandidate>,
) {
    let Some(last) = mac.path.segments.last() else {
        return;
    };
    let (is_concat, is_format) = (last.ident == "concat", last.ident == "format");
    let line = mac.path.span().start().line;

    let _ = mac.parse_body_with(|input: syn::parse::ParseStream<'_>| {
        if is_concat {
            let fork = input.fork();
            let (mut parts, mut valid) = (Vec::new(), true);
            while !fork.is_empty() {
                if let Ok(ls) = fork.parse::<syn::LitStr>() {
                    parts.push(ls.value());
                } else if fork.parse::<syn::Token![,]>().is_err() {
                    valid = false;
                    break;
                }
            }
            if valid && !parts.is_empty() {
                out.push(DrillStringCandidate {
                    line,
                    kind: "concat",
                    value: parts.concat(),
                    binding: binding.map(ToOwned::to_owned),
                });
                let _ = input.parse::<proc_macro2::TokenStream>();
                return Ok(());
            }
        }
        if is_format {
            let fork = input.fork();
            if let Ok(ls) = fork.parse::<syn::LitStr>() {
                out.push(DrillStringCandidate {
                    line,
                    kind: "format",
                    value: ls.value().replace("{{", "{").replace("}}", "}"),
                    binding: binding.map(ToOwned::to_owned),
                });
                collect_parse_stream_strings(&fork, raw_src, binding, out);
                let _ = input.parse::<proc_macro2::TokenStream>();
                return Ok(());
            }
        }
        collect_parse_stream_strings(input, raw_src, binding, out);
        Ok(())
    });
}

pub(super) fn collect_parse_stream_strings(
    input: syn::parse::ParseStream<'_>,
    raw_src: &str,
    binding: Option<&str>,
    out: &mut Vec<DrillStringCandidate>,
) {
    while let Ok(tt) = input.parse::<proc_macro2::TokenTree>() {
        match tt {
            proc_macro2::TokenTree::Group(g) => {
                let _ = syn::parse::Parser::parse2(
                    |inner: syn::parse::ParseStream<'_>| {
                        collect_parse_stream_strings(inner, raw_src, binding, out);
                        Ok(())
                    },
                    g.stream(),
                );
            }
            proc_macro2::TokenTree::Literal(lit) => {
                if let Ok(ls) =
                    syn::parse2::<syn::LitStr>(proc_macro2::TokenTree::Literal(lit).into())
                {
                    out.push(DrillStringCandidate {
                        line: ls.span().start().line,
                        kind: if lit_str_is_raw(&ls, raw_src) {
                            "raw"
                        } else {
                            "str"
                        },
                        value: ls.value(),
                        binding: binding.map(ToOwned::to_owned),
                    });
                }
            }
            _ => {}
        }
    }
}

pub(super) fn lit_str_is_raw(ls: &syn::LitStr, _raw_src: &str) -> bool {
    ls.token().to_string().starts_with('r')
}

pub(super) fn pat_binding_name(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(pi.ident.to_string()),
        Pat::Type(pt) => pat_binding_name(&pt.pat),
        Pat::Reference(pr) => pat_binding_name(&pr.pat),
        Pat::Paren(pp) => pat_binding_name(&pp.pat),
        _ => None,
    }
}

pub(super) fn extract_type_ident(ty: &Type) -> Option<&syn::Ident> {
    match ty {
        Type::Group(g) => extract_type_ident(&g.elem),
        Type::Paren(p) => extract_type_ident(&p.elem),
        Type::Reference(r) => extract_type_ident(&r.elem),
        Type::Path(tp) => tp.path.segments.last().map(|s| &s.ident),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Unsolved stub detection
// ---------------------------------------------------------------------------

pub(super) fn compute_line_starts(src: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

pub(super) fn line_col_to_byte(
    src: &str,
    line_starts: &[usize],
    lc: proc_macro2::LineColumn,
) -> usize {
    let line_idx = lc.line.saturating_sub(1);
    let Some(&base) = line_starts.get(line_idx) else {
        return src.len();
    };
    let rest = &src[base..];
    let mut offset = 0usize;
    for (ci, ch) in rest.chars().enumerate() {
        if ci >= lc.column {
            break;
        }
        offset += ch.len_utf8();
    }
    (base + offset).min(src.len())
}

pub(super) fn block_is_unsolved_stub(block: &Block, raw_src: &str, line_starts: &[usize]) -> bool {
    if block_has_stub_macro(block) {
        return true;
    }
    // Also check raw source span of the block for broken-stub comment markers.
    let start = line_col_to_byte(raw_src, line_starts, block.brace_token.span.open().start());
    let end = line_col_to_byte(raw_src, line_starts, block.brace_token.span.close().end());
    start < end && end <= raw_src.len() && slice_has_broken_stub_comment(&raw_src[start..end])
}

pub(super) fn block_has_stub_macro(block: &Block) -> bool {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(l) => {
                if let Some(init) = &l.init {
                    if expr_has_stub_macro(&init.expr) {
                        return true;
                    }
                    if let Some((_, d)) = &init.diverge
                        && expr_has_stub_macro(d)
                    {
                        return true;
                    }
                }
            }
            Stmt::Expr(e, _) => {
                if expr_has_stub_macro(e) {
                    return true;
                }
            }
            Stmt::Macro(m) => {
                if macro_is_stub(&m.mac) {
                    return true;
                }
            }
            Stmt::Item(_) => {}
        }
    }
    false
}

pub(super) fn expr_has_stub_macro(expr: &Expr) -> bool {
    match expr {
        Expr::Macro(m) => macro_is_stub(&m.mac),
        Expr::Block(b) => block_has_stub_macro(&b.block),
        Expr::Unsafe(u) => block_has_stub_macro(&u.block),
        Expr::Async(a) => block_has_stub_macro(&a.block),
        Expr::If(i) => {
            expr_has_stub_macro(&i.cond)
                || block_has_stub_macro(&i.then_branch)
                || i.else_branch
                    .as_ref()
                    .is_some_and(|(_, e)| expr_has_stub_macro(e))
        }
        Expr::Match(m) => {
            expr_has_stub_macro(&m.expr) || m.arms.iter().any(|a| expr_has_stub_macro(&a.body))
        }
        Expr::Loop(l) => block_has_stub_macro(&l.body),
        Expr::While(w) => expr_has_stub_macro(&w.cond) || block_has_stub_macro(&w.body),
        Expr::ForLoop(f) => expr_has_stub_macro(&f.expr) || block_has_stub_macro(&f.body),
        Expr::Closure(cl) => expr_has_stub_macro(&cl.body),
        Expr::Call(c) => expr_has_stub_macro(&c.func) || c.args.iter().any(expr_has_stub_macro),
        Expr::MethodCall(mc) => {
            expr_has_stub_macro(&mc.receiver) || mc.args.iter().any(expr_has_stub_macro)
        }
        Expr::Return(r) => r.expr.as_deref().is_some_and(expr_has_stub_macro),
        Expr::Paren(p) => expr_has_stub_macro(&p.expr),
        Expr::Group(g) => expr_has_stub_macro(&g.expr),
        Expr::Try(t) => expr_has_stub_macro(&t.expr),
        Expr::Await(a) => expr_has_stub_macro(&a.base),
        Expr::Reference(r) => expr_has_stub_macro(&r.expr),
        Expr::Unary(u) => expr_has_stub_macro(&u.expr),
        Expr::Binary(b) => expr_has_stub_macro(&b.left) || expr_has_stub_macro(&b.right),
        _ => false,
    }
}

pub(super) fn macro_is_stub(mac: &Macro) -> bool {
    let Some(last) = mac.path.segments.last() else {
        return false;
    };
    let name = last.ident.to_string();
    if name == "todo" || name == "unimplemented" {
        return true;
    }
    if name == "panic" {
        let text = mac.tokens.to_string();
        return text_has_panic_stub_phrase(&text);
    }
    false
}

pub(super) fn text_has_panic_stub_phrase(text: &str) -> bool {
    let lower = text.to_lowercase();
    if lower.contains("not yet implemented") || contains_word(&lower, "unimplemented") {
        return true;
    }
    // Arabic: `غير منفذ بعد` (with optional diacritics)
    let stripped: String = text
        .chars()
        .filter(|&c| !('\u{064B}'..='\u{065F}').contains(&c))
        .collect();
    let collapsed: String = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.contains("غير منفذ بعد")
}

pub(super) fn slice_has_broken_stub_comment(slice: &str) -> bool {
    // Only inspect comments inside the block slice.
    let bytes = slice.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i + 1 < len {
        if bytes[i] == b'/' && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            if comment_has_broken_stub_phrase(&slice[start..i]) {
                return true;
            }
        } else if bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i + 1 < len && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if comment_has_broken_stub_phrase(&slice[start..i.min(len)]) {
                return true;
            }
        } else {
            i += 1;
        }
    }
    false
}

pub(super) fn comment_has_broken_stub_phrase(comment: &str) -> bool {
    let lower = comment.to_lowercase();
    if lower.contains("intentionally broken") || lower.contains("broken stub") {
        return true;
    }
    let stripped: String = comment
        .chars()
        .filter(|&c| !('\u{064B}'..='\u{065F}').contains(&c))
        .collect();
    let collapsed: String = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.contains("مكسور عمدا") || collapsed.contains("مكسورة عمدا")
}

pub(super) fn contains_word(haystack: &str, word: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let before_ok = abs == 0
            || !haystack[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        let after = abs + word.len();
        let after_ok = after == haystack.len()
            || !haystack[after..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}
