//! دوال استخراج النصوص وفحص قوالب التمارين غير المحلولة في `exercise_inspect`.

use super::*;

pub(super) fn collect_macro_strings(
    mac: &Macro,
    raw_src: &str,
    binding: Option<&Arc<str>>,
    out: &mut Vec<DrillStringCandidate>,
) {
    let Some(last) = mac.path.segments.last() else {
        return;
    };
    let (is_concat, is_format) = (last.ident == "concat", last.ident == "format");
    let line = mac.path.span().start().line;

    let _ = ex_ast_core::ast::parse_macro_body_with(mac, |input: syn::parse::ParseStream<'_>| {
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
                    binding: binding.map(Arc::clone),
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
                    binding: binding.map(Arc::clone),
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
    binding: Option<&Arc<str>>,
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
                        binding: binding.map(Arc::clone),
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

pub(super) fn pat_binding_name(pat: &Pat) -> Option<Arc<str>> {
    match pat {
        Pat::Ident(pi) => Some(Arc::from(ident_to_owned(&pi.ident))),
        Pat::Type(pt) => pat_binding_name(&pt.pat),
        Pat::Reference(pr) => pat_binding_name(&pr.pat),
        Pat::Paren(pp) => pat_binding_name(&pp.pat),
        _ => None,
    }
}

pub(super) use ex_ast_core::shared::{
    compute_line_starts, extract_type_ident, line_col_to_byte_clamped as line_col_to_byte,
};

pub(super) fn block_is_unsolved_stub(block: &Block, raw_src: &str, line_starts: &[usize]) -> bool {
    if block_has_stub_macro(block) {
        return true;
    }
    // Also check raw source span of the block for broken-stub comment markers.
    let start = line_col_to_byte(raw_src, line_starts, block.brace_token.span.open().start());
    let end = line_col_to_byte(raw_src, line_starts, block.brace_token.span.close().end());
    start < end
        && raw_src
            .get(start..end)
            .is_some_and(slice_has_broken_stub_comment)
}

struct StubMacroFinder {
    found: bool,
}

impl<'ast> AstTraversalKernel<'ast> for StubMacroFinder {
    type Ctx = ();

    #[inline]
    fn should_stop(&self) -> bool {
        self.found
    }

    fn visit_macro(&mut self, mac: &'ast Macro, _ctx: ()) {
        if macro_is_stub(mac) {
            self.found = true;
        }
    }
}

pub(super) fn block_has_stub_macro(block: &Block) -> bool {
    let mut finder = StubMacroFinder { found: false };
    finder.walk_block(block, ());
    finder.found
}

pub(super) fn macro_is_stub(mac: &Macro) -> bool {
    let Some(last) = mac.path.segments.last() else {
        return false;
    };
    with_raw_ident(&last.ident, |name| {
        if name == "todo" || name == "unimplemented" {
            return true;
        }
        if name == "panic" {
            let text = mac.tokens.to_string();
            return text_has_panic_stub_phrase(&text);
        }
        false
    })
}

fn contains_arabic_phrase_streaming(text: &str, phrase: &str) -> bool {
    let mut needle_chars = phrase.chars();
    let Some(first_needle) = needle_chars.next() else {
        return true;
    };
    let needle_tail = needle_chars.as_str();
    let mut prev_ws = false;
    let mut iter = text.chars();
    while let Some(c) = iter.next() {
        if ('\u{064B}'..='\u{065F}').contains(&c) {
            continue;
        }
        let norm = if c.is_whitespace() {
            if prev_ws {
                continue;
            }
            prev_ws = true;
            ' '
        } else {
            prev_ws = false;
            c
        };
        if norm != first_needle {
            continue;
        }
        let mut probe = iter.as_str().chars();
        let mut probe_ws = prev_ws;
        let mut matched = true;
        for want in needle_tail.chars() {
            let next_norm = loop {
                match probe.next() {
                    Some(pc) if ('\u{064B}'..='\u{065F}').contains(&pc) => continue,
                    Some(pc) if pc.is_whitespace() => {
                        if probe_ws {
                            continue;
                        }
                        probe_ws = true;
                        break Some(' ');
                    }
                    Some(pc) => {
                        probe_ws = false;
                        break Some(pc);
                    }
                    None => break None,
                }
            };
            if next_norm != Some(want) {
                matched = false;
                break;
            }
        }
        if matched {
            return true;
        }
    }
    false
}

pub(super) fn text_has_panic_stub_phrase(text: &str) -> bool {
    let lower = text.to_lowercase();
    if lower.contains("not yet implemented") || contains_word(&lower, "unimplemented") {
        return true;
    }
    // Arabic: `غير منفذ بعد` (with optional diacritics)
    contains_arabic_phrase_streaming(text, "غير منفذ بعد")
}

pub(super) fn slice_has_broken_stub_comment(slice: &str) -> bool {
    // Only inspect comments inside the block slice.
    let bytes = slice.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i + 1 < len {
        if bytes.get(i..i + 2) == Some(b"//") {
            let start = i;
            i += 2;
            while bytes.get(i).is_some_and(|&c| c != b'\n') {
                i += 1;
            }
            if slice
                .get(start..i)
                .is_some_and(comment_has_broken_stub_phrase)
            {
                return true;
            }
        } else if bytes.get(i..i + 2) == Some(b"/*") {
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i + 1 < len && depth > 0 {
                if bytes.get(i..i + 2) == Some(b"/*") {
                    depth += 1;
                    i += 2;
                } else if bytes.get(i..i + 2) == Some(b"*/") {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if slice
                .get(start..i.min(len))
                .is_some_and(comment_has_broken_stub_phrase)
            {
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
    contains_arabic_phrase_streaming(comment, "مكسور عمدا")
        || contains_arabic_phrase_streaming(comment, "مكسورة عمدا")
}

pub(super) fn contains_word(haystack: &str, word: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = haystack.get(start..).and_then(|s| s.find(word)) {
        let abs = start + pos;
        let before_ok = abs == 0
            || !haystack
                .get(..abs)
                .and_then(|s| s.chars().next_back())
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        let after = abs + word.len();
        let after_ok = after == haystack.len()
            || !haystack
                .get(after..)
                .and_then(|s| s.chars().next())
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}
