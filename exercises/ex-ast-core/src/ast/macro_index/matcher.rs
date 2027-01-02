//! مطابقة أذرع `macro_rules!` واستبدال المعاملات (`$name:frag`) واستخراج الاستدعاءات المتداخلة.

use std::borrow::Cow;

use proc_macro2::{Group, TokenStream, TokenTree};

use crate::shared::StackIdentBuf;

pub(super) enum MatcherElem {
    MetaVar { name: String, frag: String },
    Literal(TokenTree),
}

fn token_streams_equal(a: TokenStream, b: TokenStream) -> bool {
    let mut ia = a.into_iter();
    let mut ib = b.into_iter();
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return true,
            (Some(ta), Some(tb)) if token_trees_equal(&ta, &tb) => {}
            _ => return false,
        }
    }
}

fn token_trees_equal(a: &TokenTree, b: &TokenTree) -> bool {
    match (a, b) {
        (TokenTree::Ident(ia), TokenTree::Ident(ib)) => ia == ib,
        (TokenTree::Punct(pa), TokenTree::Punct(pb)) => pa.as_char() == pb.as_char(),
        (TokenTree::Literal(la), TokenTree::Literal(lb)) => la.to_string() == lb.to_string(),
        (TokenTree::Group(ga), TokenTree::Group(gb)) => {
            ga.delimiter() == gb.delimiter() && token_streams_equal(ga.stream(), gb.stream())
        }
        _ => false,
    }
}

pub(super) fn macro_tokens_to_vec(mac: &syn::Macro) -> Vec<TokenTree> {
    crate::ast::macros::collect_macro_token_trees(mac)
}

/// يستخرج عناصر النمط (معاملات `$name:frag` والرموز الحرفية البادئة أو الفاصلة) من ذراع `macro_rules!`.
pub(super) fn parse_matcher_elems(matcher: TokenStream) -> Option<Vec<MatcherElem>> {
    let mut elems = Vec::new();
    let mut iter = matcher.into_iter().peekable();
    while let Some(tt) = iter.next() {
        match tt {
            TokenTree::Punct(p) if p.as_char() == '$' => {
                let Some(TokenTree::Ident(name)) = iter.next() else {
                    return None;
                };
                let Some(TokenTree::Punct(colon)) = iter.next() else {
                    return None;
                };
                if colon.as_char() != ':' {
                    return None;
                }
                let Some(TokenTree::Ident(frag)) = iter.next() else {
                    return None;
                };
                elems.push(MatcherElem::MetaVar {
                    name: name.to_string(),
                    frag: frag.to_string(),
                });
            }
            other => elems.push(MatcherElem::Literal(other)),
        }
    }
    Some(elems)
}

fn slice_starts_with_literals(call_tokens: &[TokenTree], lits: &[&TokenTree]) -> bool {
    call_tokens.len() >= lits.len()
        && call_tokens
            .iter()
            .zip(lits.iter())
            .all(|(ct, lt)| token_trees_equal(ct, lt))
}

fn match_arm_tokens<'a, 'b>(
    elems: &'a [MatcherElem],
    call_tokens: &'b [TokenTree],
) -> Option<Vec<(&'a str, &'b [TokenTree])>> {
    let mut bindings: Vec<(&'a str, &'b [TokenTree])> = Vec::new();
    let mut pat_idx = 0usize;
    let mut call_idx = 0usize;

    while let Some(elem) = elems.get(pat_idx) {
        match elem {
            MatcherElem::Literal(lit) => {
                let ct = call_tokens.get(call_idx)?;
                if !token_trees_equal(lit, ct) {
                    return None;
                }
                pat_idx += 1;
                call_idx += 1;
            }
            MatcherElem::MetaVar { name, frag } => {
                let start = call_idx;
                let next_pat = elems.get(pat_idx + 1);
                let end = match frag.as_str() {
                    "ident" => {
                        if !matches!(call_tokens.get(call_idx), Some(TokenTree::Ident(_))) {
                            return None;
                        }
                        call_idx + 1
                    }
                    "block" => {
                        if !matches!(
                            call_tokens.get(call_idx),
                            Some(TokenTree::Group(g)) if g.delimiter() == proc_macro2::Delimiter::Brace
                        ) {
                            return None;
                        }
                        call_idx + 1
                    }
                    "tt" => {
                        call_tokens.get(call_idx)?;
                        call_idx + 1
                    }
                    "literal" => match call_tokens.get(call_idx) {
                        Some(TokenTree::Literal(_)) => call_idx + 1,
                        Some(TokenTree::Punct(p))
                            if p.as_char() == '-'
                                && matches!(
                                    call_tokens.get(call_idx + 1),
                                    Some(TokenTree::Literal(_))
                                ) =>
                        {
                            call_idx + 2
                        }
                        _ => return None,
                    },
                    _ => match next_pat {
                        None => {
                            if call_idx >= call_tokens.len() {
                                return None;
                            }
                            call_tokens.len()
                        }
                        Some(MatcherElem::Literal(_)) => {
                            let mut lits = Vec::new();
                            let mut j = pat_idx + 1;
                            while let Some(MatcherElem::Literal(lt)) = elems.get(j) {
                                lits.push(lt);
                                j += 1;
                            }
                            let mut pos = call_idx + 1;
                            let mut found = None;
                            while let Some(tail) = call_tokens.get(pos..)
                                && tail.len() >= lits.len()
                            {
                                if slice_starts_with_literals(tail, &lits) {
                                    found = Some(pos);
                                    break;
                                }
                                pos += 1;
                            }
                            found?
                        }
                        Some(MatcherElem::MetaVar { .. }) => {
                            call_tokens.get(call_idx)?;
                            call_idx + 1
                        }
                    },
                };
                let slice = call_tokens.get(start..end)?;
                match bindings.binary_search_by_key(&name.as_str(), |(k, _)| *k) {
                    Ok(idx) => {
                        if let Some(entry) = bindings.get_mut(idx) {
                            entry.1 = slice;
                        }
                    }
                    Err(idx) => bindings.insert(idx, (name.as_str(), slice)),
                }
                call_idx = end;
                pat_idx += 1;
            }
        }
    }

    if call_idx != call_tokens.len() {
        return None;
    }
    Some(bindings)
}

pub(super) fn substitute_indexed_arm_trees<'a>(
    elems: Option<&[MatcherElem]>,
    transcriber: &'a [TokenTree],
    call_vec: &[TokenTree],
) -> Option<Cow<'a, [TokenTree]>> {
    let bindings = match elems {
        Some(elems) => match_arm_tokens(elems, call_vec)?,
        None => Vec::new(),
    };
    if bindings.is_empty() {
        Some(Cow::Borrowed(transcriber))
    } else {
        Some(Cow::Owned(replace_metavars_from_slice(
            transcriber,
            &bindings,
        )))
    }
}

fn lookup_binding<'a>(
    map: &[(&str, &'a [TokenTree])],
    id: &proc_macro2::Ident,
) -> Option<&'a [TokenTree]> {
    let buf = StackIdentBuf::format_ident(id);
    if let Some(raw) = buf.as_raw_str() {
        map.binary_search_by_key(&raw, |(k, _)| *k)
            .ok()
            .and_then(|idx| map.get(idx))
            .map(|entry| entry.1)
    } else {
        let owned = id.to_string();
        map.binary_search_by_key(&owned.as_str(), |(k, _)| *k)
            .ok()
            .and_then(|idx| map.get(idx))
            .map(|entry| entry.1)
    }
}

fn replace_metavars_from_slice(
    trees: &[TokenTree],
    map: &[(&str, &[TokenTree])],
) -> Vec<TokenTree> {
    let mut out: Vec<TokenTree> = Vec::with_capacity(trees.len());
    let mut idx = 0;
    while let Some(tt) = trees.get(idx) {
        match tt {
            TokenTree::Punct(p) if p.as_char() == '$' => {
                if let Some(TokenTree::Ident(id)) = trees.get(idx + 1)
                    && let Some(replacement) = lookup_binding(map, id)
                {
                    out.extend_from_slice(replacement);
                    idx += 2;
                    continue;
                }
                out.push(tt.clone());
            }
            TokenTree::Group(g) => {
                let inner: TokenStream = replace_metavars_to_trees(g.stream(), map)
                    .into_iter()
                    .collect();
                let mut rebuilt = Group::new(g.delimiter(), inner);
                rebuilt.set_span(g.span());
                out.push(TokenTree::Group(rebuilt));
            }
            other => out.push(other.clone()),
        }
        idx += 1;
    }
    out
}

fn replace_metavars_to_trees(stream: TokenStream, map: &[(&str, &[TokenTree])]) -> Vec<TokenTree> {
    let mut out: Vec<TokenTree> = Vec::new();
    let mut iter = stream.into_iter().peekable();
    while let Some(tt) = iter.next() {
        match tt {
            TokenTree::Punct(ref p) if p.as_char() == '$' => {
                if let Some(TokenTree::Ident(id)) = iter.peek()
                    && let Some(replacement) = lookup_binding(map, id)
                {
                    iter.next();
                    out.extend_from_slice(replacement);
                    continue;
                }
                out.push(tt);
            }
            TokenTree::Group(g) => {
                let inner: TokenStream = replace_metavars_to_trees(g.stream(), map)
                    .into_iter()
                    .collect();
                let mut rebuilt = Group::new(g.delimiter(), inner);
                rebuilt.set_span(g.span());
                out.push(TokenTree::Group(rebuilt));
            }
            other => out.push(other),
        }
    }
    out
}

/// يستخرج استدعاءات الماكرو البسيطة (`ident!(...)`) من شريحة رموز مُوسَّعة لدعم التوسيع المتداخل دون استنساخ التيار.
pub(super) fn collect_nested_macro_calls_from_trees(
    trees: &[TokenTree],
) -> Vec<(String, TokenStream)> {
    let mut out = Vec::new();
    let mut idx = 0;
    while let Some(tt) = trees.get(idx) {
        match tt {
            TokenTree::Ident(id) => {
                if let Some(TokenTree::Punct(p)) = trees.get(idx + 1)
                    && p.as_char() == '!'
                {
                    idx += 1;
                    if let Some(TokenTree::Group(g)) = trees.get(idx + 1) {
                        out.push((id.to_string(), g.stream()));
                    }
                }
            }
            TokenTree::Group(g) => {
                collect_nested_macro_calls_inner(g.stream(), &mut out);
            }
            _ => {}
        }
        idx += 1;
    }
    out
}

fn collect_nested_macro_calls_inner(stream: TokenStream, out: &mut Vec<(String, TokenStream)>) {
    let mut iter = stream.into_iter().peekable();
    while let Some(tt) = iter.next() {
        match tt {
            TokenTree::Ident(id) => {
                if let Some(TokenTree::Punct(p)) = iter.peek()
                    && p.as_char() == '!'
                {
                    iter.next();
                    if let Some(TokenTree::Group(g)) = iter.peek() {
                        let args = g.stream();
                        out.push((id.to_string(), args));
                    }
                }
            }
            TokenTree::Group(g) => {
                collect_nested_macro_calls_inner(g.stream(), out);
            }
            _ => {}
        }
    }
}
