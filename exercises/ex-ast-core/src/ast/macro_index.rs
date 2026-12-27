//! فهرس تعريفات `macro_rules!` مع توسيع معاملات الماكرو البسيطة لمنع تمرير التسريبات أو الكتابات
//! غير المتطايرة أو التظليل عبر استدعاءات ماكرو محلية في ملف المصدر.

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

use proc_macro2::{Group, TokenStream, TokenTree};
use syn::Item;
use syn::visit::{self, Visit};

use super::macros::{
    MAX_MACRO_RECURSION_DEPTH, MacroRuleArm, MacroTokenItem, MacroWalkOptions,
    is_non_executing_builtin_macro, parse_macro_rules_arms_from_stream, walk_macro_tokens,
    walk_macro_tokens_owned,
};

struct IndexedMacroArm {
    matcher_elems: Option<Vec<MatcherElem>>,
    transcriber: TokenStream,
}

/// فهرس حتمي لجميع تعريفات `macro_rules!` داخل ملف مصدر `syn::File`.
#[derive(Default)]
pub struct MacroIndex {
    defs: HashMap<String, Vec<IndexedMacroArm>>,
}

impl MacroIndex {
    /// يبني فهرسًا لجميع تعريفات `macro_rules!` في ملف Rust كامل (بما في ذلك الوحدات والكتل والتعبيرات).
    #[must_use]
    pub fn from_file(file: &syn::File) -> Self {
        let mut index = Self::default();
        index.visit_file(file);
        index
    }

    /// يبني فهرسًا لتعريفات `macro_rules!` انطلاقًا من شريحة عناصر.
    #[must_use]
    pub fn from_items(items: &[Item]) -> Self {
        let mut index = Self::default();
        for item in items {
            index.visit_item(item);
        }
        index
    }

    /// يعيد `true` إذا لم يحتوِ الملف على أي تعريف `macro_rules!`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.defs.is_empty()
    }

    /// يتحقق من وجود تعريف `macro_rules!` بالاسم المعطى.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.defs.contains_key(name)
    }

    /// يوسّع استدعاء ماكرو إلى تيارات رموز مُستبدَلة المعاملات (بحد عمق عودي آمن).
    #[must_use]
    pub fn expand_invocation_streams(&self, mac: &syn::Macro) -> Vec<TokenStream> {
        let Some(last) = mac.path.segments.last() else {
            return Vec::new();
        };
        let name = last.ident.to_string();
        let Some(arms) = self.defs.get(&name) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(arms.len());
        let call_vec = token_stream_to_vec(&mac.tokens);
        for arm in arms {
            if let Some(expanded) =
                substitute_indexed_arm(arm.matcher_elems.as_deref(), &arm.transcriber, &call_vec)
            {
                out.push(expanded);
            }
        }
        out
    }

    /// يجتاز رموز استدعاء الماكرو وجسم تعريف `macro_rules!` المطابق (إن وُجد في الفهرس)
    /// مع استبدال معاملات الماكرو البسيطة ومنع الدوران اللانهائي.
    pub fn walk_invoked_macro<F>(&self, mac: &syn::Macro, f: &mut F) -> ControlFlow<()>
    where
        F: FnMut(MacroTokenItem<'_>) -> ControlFlow<()>,
    {
        if is_non_executing_builtin_macro(&mac.path) {
            return ControlFlow::Continue(());
        }
        if let ControlFlow::Break(()) = walk_macro_tokens(mac, MacroWalkOptions::FULL, f) {
            return ControlFlow::Break(());
        }
        let Some(last) = mac.path.segments.last() else {
            return ControlFlow::Continue(());
        };
        let name = last.ident.to_string();
        let mut active = HashSet::new();
        self.walk_named_invocation(&name, &mac.tokens, 0, &mut active, f)
    }

    fn walk_named_invocation<F>(
        &self,
        name: &str,
        arg_tokens: &TokenStream,
        depth: usize,
        active: &mut HashSet<String>,
        f: &mut F,
    ) -> ControlFlow<()>
    where
        F: FnMut(MacroTokenItem<'_>) -> ControlFlow<()>,
    {
        if depth >= MAX_MACRO_RECURSION_DEPTH || !active.insert(name.to_owned()) {
            return ControlFlow::Continue(());
        }
        let result = if let Some(arms) = self.defs.get(name) {
            let mut flow = ControlFlow::Continue(());
            let call_vec = token_stream_to_vec(arg_tokens);
            for arm in arms {
                let Some(expanded) = substitute_indexed_arm(
                    arm.matcher_elems.as_deref(),
                    &arm.transcriber,
                    &call_vec,
                ) else {
                    continue;
                };
                let nested_calls = collect_nested_macro_calls(&expanded);
                flow = walk_macro_tokens_owned(expanded, MacroWalkOptions::FULL, depth + 1, f);
                if flow.is_break() {
                    break;
                }
                for (nested_name, nested_args) in nested_calls {
                    if self.defs.contains_key(&nested_name) {
                        flow = self.walk_named_invocation(
                            &nested_name,
                            &nested_args,
                            depth + 1,
                            active,
                            f,
                        );
                        if flow.is_break() {
                            break;
                        }
                    }
                }
                if flow.is_break() {
                    break;
                }
            }
            flow
        } else {
            ControlFlow::Continue(())
        };
        active.remove(name);
        result
    }

    fn maybe_insert_macro_rules(&mut self, im: &syn::ItemMacro) {
        if !im.mac.path.is_ident("macro_rules") {
            return;
        }
        let Some(ident) = &im.ident else {
            return;
        };
        let Ok(arms) = im.mac.parse_body_with(parse_macro_rules_arms_from_stream) else {
            return;
        };
        let indexed = arms.into_iter().map(|arm: MacroRuleArm| IndexedMacroArm {
            matcher_elems: parse_matcher_elems(&arm.matcher),
            transcriber: arm.transcriber,
        });
        self.defs
            .entry(ident.to_string())
            .or_default()
            .extend(indexed);
    }
}

impl<'ast> Visit<'ast> for MacroIndex {
    fn visit_item_macro(&mut self, im: &'ast syn::ItemMacro) {
        self.maybe_insert_macro_rules(im);
        visit::visit_item_macro(self, im);
    }
}

enum MatcherElem {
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

fn token_stream_to_vec(stream: &TokenStream) -> Vec<TokenTree> {
    stream.clone().into_iter().collect()
}

/// يستخرج عناصر النمط (معاملات `$name:frag` والرموز الحرفية البادئة أو الفاصلة) من ذراع `macro_rules!`.
fn parse_matcher_elems(matcher: &TokenStream) -> Option<Vec<MatcherElem>> {
    let mut elems = Vec::new();
    let mut iter = token_stream_to_vec(matcher).into_iter().peekable();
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

    while pat_idx < elems.len() {
        match &elems[pat_idx] {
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
                            while pos + lits.len() <= call_tokens.len() {
                                if slice_starts_with_literals(&call_tokens[pos..], &lits) {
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
                if let Some(slot) = bindings.iter_mut().find(|(k, _)| *k == name.as_str()) {
                    slot.1 = &call_tokens[start..end];
                } else {
                    bindings.push((name.as_str(), &call_tokens[start..end]));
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

fn substitute_indexed_arm(
    elems: Option<&[MatcherElem]>,
    transcriber: &TokenStream,
    call_vec: &[TokenTree],
) -> Option<TokenStream> {
    let Some(elems) = elems else {
        return Some(transcriber.clone());
    };
    let bindings = match_arm_tokens(elems, call_vec)?;
    let owned = transcriber.clone();
    if bindings.is_empty() {
        Some(owned)
    } else {
        Some(replace_metavars_in_stream(owned, &bindings))
    }
}

fn replace_metavars_in_stream(stream: TokenStream, map: &[(&str, &[TokenTree])]) -> TokenStream {
    let mut out: Vec<TokenTree> = Vec::new();
    let mut iter = stream.into_iter().peekable();
    while let Some(tt) = iter.next() {
        match tt {
            TokenTree::Punct(ref p) if p.as_char() == '$' => {
                if let Some(TokenTree::Ident(id)) = iter.peek()
                    && let Some((_, replacement)) = map.iter().find(|(k, _)| id == *k)
                {
                    iter.next();
                    out.extend_from_slice(replacement);
                    continue;
                }
                out.push(tt);
            }
            TokenTree::Group(g) => {
                let inner = replace_metavars_in_stream(g.stream(), map);
                let mut rebuilt = Group::new(g.delimiter(), inner);
                rebuilt.set_span(g.span());
                out.push(TokenTree::Group(rebuilt));
            }
            other => out.push(other),
        }
    }
    out.into_iter().collect()
}

/// يستخرج استدعاءات الماكرو البسيطة (`ident!(...)`) من تيار رموز مُوسَّع لدعم التوسيع المتداخل.
fn collect_nested_macro_calls(stream: &TokenStream) -> Vec<(String, TokenStream)> {
    let mut out = Vec::new();
    collect_nested_macro_calls_inner(stream.clone(), &mut out);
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

#[cfg(all(test, feature = "taint"))]
mod tests {
    use crate::ast::ParsedSource;

    #[test]
    fn dead_macro_arm_is_skipped_in_expansion_and_reachability() {
        let src = r#"
            macro_rules! sneaky {
                (dead_branch) => {
                    unsafe { core::ptr::write_volatile(0x1000 as *mut u32, 1); }
                };
                () => {};
            }
            fn f() {
                sneaky!();
            }
        "#;
        let parsed = ParsedSource::parse(src).expect("parse");
        let f = parsed.fn_body("f").expect("fn f");
        assert!(
            !f.contains_reachable_call_in_source(&parsed, "write_volatile"),
            "non-matching dead macro arm must not satisfy reachability"
        );

        let src_no_match = r#"
            macro_rules! only_dead {
                (dead_branch) => {
                    unsafe { core::ptr::write_volatile(0x1000 as *mut u32, 1); }
                };
            }
            fn g() {
                only_dead!();
            }
        "#;
        let parsed2 = ParsedSource::parse(src_no_match).expect("parse2");
        let syn::Stmt::Macro(sm) = &parsed2.fn_body("g").expect("fn g").block().stmts[0] else {
            panic!("expected Stmt::Macro");
        };
        assert!(
            parsed2
                .macro_index()
                .expand_invocation_streams(&sm.mac)
                .is_empty(),
            "non-matching macro arm must expand to zero streams"
        );
    }
}
