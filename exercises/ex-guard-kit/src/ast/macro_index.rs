//! فهرس تعريفات `macro_rules!` مع توسيع معاملات الماكرو البسيطة لمنع تمرير التسريبات أو الكتابات
//! غير المتطايرة أو التظليل عبر استدعاءات ماكرو محلية في ملف المصدر.

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

use proc_macro2::{Group, TokenStream, TokenTree};
use syn::{Block, Expr, ImplItem, Item, Stmt, TraitItem};

use super::macros::{
    MAX_MACRO_RECURSION_DEPTH, MacroRuleArm, MacroTokenItem, MacroWalkOptions,
    is_non_executing_builtin_macro, parse_macro_rules_arms_from_stream, walk_macro_tokens,
    walk_macro_tokens_owned,
};

/// فهرس حتمي لجميع تعريفات `macro_rules!` داخل ملف مصدر `syn::File`.
#[derive(Default)]
pub struct MacroIndex {
    defs: HashMap<String, Vec<MacroRuleArm>>,
}

impl MacroIndex {
    /// يبني فهرسًا لجميع تعريفات `macro_rules!` في ملف Rust كامل (بما في ذلك الوحدات والكتل).
    #[must_use]
    pub fn from_file(file: &syn::File) -> Self {
        Self::from_items(&file.items)
    }

    /// يبني فهرسًا لتعريفات `macro_rules!` انطلاقًا من شريحة عناصر.
    #[must_use]
    pub fn from_items(items: &[Item]) -> Self {
        let mut index = Self::default();
        index.collect_items(items);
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
        for arm in arms {
            let expanded = substitute_arm_tokens(&arm.matcher, &arm.transcriber, &mac.tokens);
            out.push(expanded);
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
            for arm in arms {
                let expanded = substitute_arm_tokens(&arm.matcher, &arm.transcriber, arg_tokens);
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

    fn collect_items(&mut self, items: &[Item]) {
        for item in items {
            match item {
                Item::Macro(im) => self.maybe_insert_macro_rules(im),
                Item::Mod(m) => {
                    if let Some((_, inner)) = &m.content {
                        self.collect_items(inner);
                    }
                }
                Item::Fn(f) => self.collect_block(&f.block),
                Item::Impl(imp) => {
                    for ii in &imp.items {
                        if let ImplItem::Fn(m) = ii {
                            self.collect_block(&m.block);
                        }
                    }
                }
                Item::Trait(tr) => {
                    for ti in &tr.items {
                        if let TraitItem::Fn(m) = ti
                            && let Some(blk) = &m.default
                        {
                            self.collect_block(blk);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn collect_block(&mut self, block: &Block) {
        for stmt in &block.stmts {
            match stmt {
                Stmt::Item(item) => self.collect_items(std::slice::from_ref(item)),
                Stmt::Expr(expr, _) => self.collect_expr(expr),
                Stmt::Local(loc) => {
                    if let Some(init) = &loc.init {
                        self.collect_expr(&init.expr);
                        if let Some((_, div)) = &init.diverge {
                            self.collect_expr(div);
                        }
                    }
                }
                Stmt::Macro(_) => {}
            }
        }
    }

    fn collect_expr(&mut self, expr: &Expr) {
        match expr {
            Expr::Block(eb) => self.collect_block(&eb.block),
            Expr::Unsafe(eu) => self.collect_block(&eu.block),
            Expr::If(ei) => {
                self.collect_block(&ei.then_branch);
                if let Some((_, eb)) = &ei.else_branch {
                    self.collect_expr(eb);
                }
            }
            Expr::Loop(el) => self.collect_block(&el.body),
            Expr::While(ew) => self.collect_block(&ew.body),
            Expr::ForLoop(ef) => self.collect_block(&ef.body),
            Expr::Match(em) => {
                for arm in &em.arms {
                    self.collect_expr(&arm.body);
                }
            }
            Expr::Closure(ec) => self.collect_expr(&ec.body),
            _ => {}
        }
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
        self.defs.entry(ident.to_string()).or_default().extend(arms);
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

/// يستخرج عناصر النمط (معاملات `$name:frag` والرموز الحرفية البادئة أو الفاصلة) من ذراع `macro_rules!`.
fn parse_matcher_elems(matcher: &TokenStream) -> Option<Vec<MatcherElem>> {
    let mut elems = Vec::new();
    let mut has_metavar = false;
    let mut iter = matcher.clone().into_iter().peekable();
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
                has_metavar = true;
                elems.push(MatcherElem::MetaVar {
                    name: name.to_string(),
                    frag: frag.to_string(),
                });
            }
            other => elems.push(MatcherElem::Literal(other)),
        }
    }
    has_metavar.then_some(elems)
}

fn slice_starts_with_literals(call_tokens: &[TokenTree], lits: &[&TokenTree]) -> bool {
    call_tokens.len() >= lits.len()
        && call_tokens
            .iter()
            .zip(lits.iter())
            .all(|(ct, lt)| token_trees_equal(ct, lt))
}

fn match_arm_tokens(
    elems: &[MatcherElem],
    call_tokens: &[TokenTree],
) -> Option<HashMap<String, TokenStream>> {
    let mut bindings: HashMap<String, TokenStream> = HashMap::new();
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
                let captured: TokenStream = call_tokens[start..end].iter().cloned().collect();
                bindings.insert(name.clone(), captured);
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

/// يستبدل المتغيرات `$name` داخل جسم التحويل بقيم الوسائط المقابلة عند تطابق النمط (بما في ذلك البوادئ والفواصل الحرفية).
pub(crate) fn substitute_arm_tokens(
    matcher: &TokenStream,
    transcriber: &TokenStream,
    call_tokens: &TokenStream,
) -> TokenStream {
    let owned = transcriber.clone();
    let Some(elems) = parse_matcher_elems(matcher) else {
        return owned;
    };
    let call_vec: Vec<TokenTree> = call_tokens.clone().into_iter().collect();
    let Some(bindings) = match_arm_tokens(&elems, &call_vec) else {
        return owned;
    };
    let map: HashMap<&str, &TokenStream> = bindings.iter().map(|(k, v)| (k.as_str(), v)).collect();
    replace_metavars_in_stream(owned, &map)
}

fn replace_metavars_in_stream(
    stream: TokenStream,
    map: &HashMap<&str, &TokenStream>,
) -> TokenStream {
    let mut out: Vec<TokenTree> = Vec::new();
    let mut iter = stream.into_iter().peekable();
    while let Some(tt) = iter.next() {
        match tt {
            TokenTree::Punct(ref p) if p.as_char() == '$' => {
                if let Some(TokenTree::Ident(id)) = iter.peek() {
                    let key = id.to_string();
                    if let Some(replacement) = map.get(key.as_str()) {
                        iter.next();
                        out.extend((*replacement).clone());
                        continue;
                    }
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
