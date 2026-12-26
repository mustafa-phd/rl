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

/// يستخرج أسماء المعاملات البسيطة (`$x:expr`, `$n:ident`, ...) من نمط ذراع `macro_rules!`.
fn extract_simple_param_names(matcher: &TokenStream) -> Option<(Vec<String>, char)> {
    let mut params = Vec::new();
    let mut sep: Option<char> = None;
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
                let Some(TokenTree::Ident(_frag)) = iter.next() else {
                    return None;
                };
                params.push(name.to_string());
                if let Some(TokenTree::Punct(next_p)) = iter.peek() {
                    let ch = next_p.as_char();
                    if ch == ',' || ch == ';' {
                        if let Some(prev) = sep
                            && prev != ch
                        {
                            return None;
                        }
                        sep = Some(ch);
                        iter.next();
                    }
                }
            }
            _ => return None,
        }
    }
    Some((params, sep.unwrap_or(',')))
}

/// يقسّم تيار رموز الاستدعاء على الفاصل العلوي المحدّد (`','` أو `';'`).
fn split_top_level_args(tokens: &TokenStream, sep: char) -> Vec<TokenStream> {
    let mut args = Vec::new();
    let mut current: Vec<TokenTree> = Vec::new();
    for tt in tokens.clone() {
        if let TokenTree::Punct(p) = &tt
            && p.as_char() == sep
        {
            args.push(current.into_iter().collect());
            current = Vec::new();
            continue;
        }
        current.push(tt);
    }
    if !current.is_empty() {
        args.push(current.into_iter().collect());
    }
    args
}

/// يستبدل المتغيرات `$name` داخل جسم التحويل بقيم الوسائط المقابلة عند تطابق عددها.
pub(crate) fn substitute_arm_tokens(
    matcher: &TokenStream,
    transcriber: &TokenStream,
    call_tokens: &TokenStream,
) -> TokenStream {
    let Some((params, sep)) = extract_simple_param_names(matcher) else {
        return transcriber.clone();
    };
    if params.is_empty() {
        return transcriber.clone();
    }
    let args = split_top_level_args(call_tokens, sep);
    if args.len() != params.len() {
        return transcriber.clone();
    }
    let map: HashMap<&str, &TokenStream> = params
        .iter()
        .zip(args.iter())
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    replace_metavars_in_stream(transcriber, &map)
}

fn replace_metavars_in_stream(
    stream: &TokenStream,
    map: &HashMap<&str, &TokenStream>,
) -> TokenStream {
    let mut out: Vec<TokenTree> = Vec::new();
    let mut iter = stream.clone().into_iter().peekable();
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
                let inner = replace_metavars_in_stream(&g.stream(), map);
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
    collect_nested_macro_calls_inner(stream, &mut out);
    out
}

fn collect_nested_macro_calls_inner(stream: &TokenStream, out: &mut Vec<(String, TokenStream)>) {
    let mut iter = stream.clone().into_iter().peekable();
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
                collect_nested_macro_calls_inner(&g.stream(), out);
            }
            _ => {}
        }
    }
}
