//! مساعدات قابلية الوصول المشتركة: عدّ الاستدعاءات القابلة للوصول واجتياز الدوال المساعدة
//! والعناصر القابلة للاستدعاء عبر فهرس [`ex_ast_core::ast::CallableIndex`] الموحّد بزمن `O(1)`.

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

use ex_ast_core::ast::walker::WalkAction;
use ex_ast_core::ast::{
    CallableIndex, CallableRef, FnBody, MacroTokenItem, ParsedSource, ReachableEvent,
    collect_alias_candidates, ident_eq, ident_matches_with_aliases, walk_macro_cursor_tokens,
    walk_reachable_block, walk_reachable_expr,
};
use ex_ast_core::shared::with_stripped_ident;
use syn::{Block, Expr, Stmt};

const MAX_MACRO_EXPANSION_DEPTH: usize = 4;
const CLOSURE_WRAPPER_CALLEES: &[&str] = &["new", "Some", "Ok"];

fn unwrap_parens_groups(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(ep) => expr = &ep.expr,
            Expr::Group(eg) => expr = &eg.expr,
            _ => return expr,
        }
    }
}

fn unwrap_closure_expr(mut expr: &Expr) -> Option<&syn::ExprClosure> {
    loop {
        match unwrap_parens_groups(expr) {
            Expr::Closure(closure) => return Some(closure),
            Expr::Reference(er) => expr = &er.expr,
            Expr::Call(ec) if ec.args.len() == 1 => {
                let is_wrapper = matches!(
                    unwrap_parens_groups(&ec.func),
                    Expr::Path(ep) if ep.path.segments.last().is_some_and(|seg| {
                        CLOSURE_WRAPPER_CALLEES.iter().any(|&w| ident_eq(&seg.ident, w))
                    })
                );
                if is_wrapper {
                    expr = &ec.args[0];
                } else {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

fn count_calls_in_expr_event(
    expr: &Expr,
    callee: &str,
    aliases: &HashMap<String, Vec<String>>,
) -> usize {
    match expr {
        Expr::Call(ec) => {
            if let Expr::Path(ep) = unwrap_parens_groups(&ec.func)
                && ep
                    .path
                    .segments
                    .last()
                    .is_some_and(|seg| ident_matches_with_aliases(&seg.ident, callee, aliases))
            {
                1
            } else {
                0
            }
        }
        Expr::MethodCall(mc) if ident_eq(&mc.method, callee) => 1,
        _ => 0,
    }
}

fn count_calls_in_macro(
    parsed: &ParsedSource,
    mac: &syn::Macro,
    callee: &str,
    aliases: &HashMap<String, Vec<String>>,
    macro_depth: usize,
) -> usize {
    let mut count = 0usize;
    let mut expanded_any = false;
    if macro_depth < MAX_MACRO_EXPANSION_DEPTH {
        let _ = parsed
            .macro_index()
            .walk_expanded_expr_or_stmt_macro(mac, &mut |tok| {
                expanded_any = true;
                match tok {
                    MacroTokenItem::Expr(expr) => {
                        count +=
                            count_calls_in_expr(parsed, expr, callee, aliases, macro_depth + 1);
                    }
                    MacroTokenItem::Block(block) => {
                        count +=
                            count_calls_in_block(parsed, &block, callee, aliases, macro_depth + 1);
                    }
                    MacroTokenItem::Stmt(stmt) => match *stmt {
                        Stmt::Expr(expr, _) => {
                            count += count_calls_in_expr(
                                parsed,
                                &expr,
                                callee,
                                aliases,
                                macro_depth + 1,
                            );
                        }
                        Stmt::Local(local) => {
                            if let Some(init) = &local.init {
                                count += count_calls_in_expr(
                                    parsed,
                                    &init.expr,
                                    callee,
                                    aliases,
                                    macro_depth + 1,
                                );
                                if let Some((_, div)) = &init.diverge {
                                    count += count_calls_in_expr(
                                        parsed,
                                        div,
                                        callee,
                                        aliases,
                                        macro_depth + 1,
                                    );
                                }
                            }
                        }
                        Stmt::Macro(sm) => {
                            count += count_calls_in_macro(
                                parsed,
                                &sm.mac,
                                callee,
                                aliases,
                                macro_depth + 1,
                            );
                        }
                        Stmt::Item(_) => {}
                    },
                    _ => {}
                }
                ControlFlow::Continue(())
            });
    }
    if !expanded_any {
        if let Ok(args) = mac
            .parse_body_with(syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated)
        {
            for expr in &args {
                count += count_calls_in_expr(parsed, expr, callee, aliases, macro_depth);
            }
        } else {
            let _ = walk_macro_cursor_tokens(mac, |cursor| {
                if let Some((ident, next)) = cursor.ident()
                    && ident_matches_with_aliases(&ident, callee, aliases)
                    && next.group(proc_macro2::Delimiter::Parenthesis).is_some()
                {
                    count += 1;
                }
                ControlFlow::<()>::Continue(())
            });
        }
    }
    count
}

fn count_calls_in_block(
    parsed: &ParsedSource,
    block: &Block,
    callee: &str,
    aliases: &HashMap<String, Vec<String>>,
    macro_depth: usize,
) -> usize {
    let mut count = 0usize;
    walk_reachable_block(block, 0, |ev, _| {
        match ev {
            ReachableEvent::Expr(expr) => {
                count += count_calls_in_expr_event(expr, callee, aliases);
            }
            ReachableEvent::Macro(mac) => {
                count += count_calls_in_macro(parsed, mac, callee, aliases, macro_depth);
            }
            ReachableEvent::Stmt(_) => {}
        }
        WalkAction::Continue
    });
    count
}

fn count_calls_in_expr(
    parsed: &ParsedSource,
    expr: &Expr,
    callee: &str,
    aliases: &HashMap<String, Vec<String>>,
    macro_depth: usize,
) -> usize {
    let mut count = 0usize;
    walk_reachable_expr(expr, 0, |ev, _| {
        match ev {
            ReachableEvent::Expr(e) => {
                count += count_calls_in_expr_event(e, callee, aliases);
            }
            ReachableEvent::Macro(mac) => {
                count += count_calls_in_macro(parsed, mac, callee, aliases, macro_depth);
            }
            ReachableEvent::Stmt(_) => {}
        }
        WalkAction::Continue
    });
    count
}

/// يعدّ استدعاءات `callee` القابلة للوصول فقط داخل `body` (مع تشذيب الفروع الميتة ساكنًا
/// مثل `if false` و`while false` و`for _ in 0..0` وما بعد `return`/`break` والإغلاقات غير
/// المستدعاة، ومع حلّ الأسماء المستعارة `use ... as` من `parsed`).
///
/// ```
/// use ex_guard_kit::{ParsedSource, count_reachable_calls_in_source};
///
/// let src = r#"
/// pub fn f() {
///     work();
///     if false { work(); }
///     let _dead = || { work(); };
/// }
/// "#;
/// let parsed = ParsedSource::parse(src).expect("parse");
/// let body = parsed.fn_body("f").expect("f");
/// assert_eq!(count_reachable_calls_in_source(&parsed, &body, "work"), 1);
/// ```
pub fn count_reachable_calls_in_source(
    parsed: &ParsedSource,
    body: &FnBody<'_>,
    callee: &str,
) -> usize {
    count_calls_in_block(parsed, body.block(), callee, parsed.use_aliases(), 0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CallableScope {
    PrivateOnly,
    AllCallables,
}

impl CallableScope {
    fn includes(self, entry: &CallableRef<'_>) -> bool {
        match self {
            Self::PrivateOnly => entry.is_private_helper(),
            Self::AllCallables => true,
        }
    }
}

fn format_callable_label(entry: &CallableRef<'_>, callee_name: &str) -> String {
    match entry.owner {
        Some(owner) => format!("{owner}::{callee_name}"),
        None => callee_name.to_owned(),
    }
}

struct ReachabilityState<'a> {
    parsed: &'a ParsedSource,
    index: &'a CallableIndex,
    scope: CallableScope,
    visited_blocks: HashSet<usize>,
    out: Vec<(String, FnBody<'a>)>,
    queue: Vec<FnBody<'a>>,
    macro_depth: usize,
}

impl<'a> ReachabilityState<'a> {
    fn visit_callee(&mut self, callee_name: &str) {
        let file = self.parsed.file();
        for entry in self.index.resolve_by_name(file, callee_name) {
            if !self.scope.includes(&entry) {
                continue;
            }
            if self
                .visited_blocks
                .insert(std::ptr::from_ref(entry.body.block()) as usize)
            {
                self.out
                    .push((format_callable_label(&entry, callee_name), entry.body));
                self.queue.push(entry.body);
            }
        }
    }

    fn visit_ident_with_aliases(&mut self, ident: &syn::Ident) {
        let aliases = self.parsed.use_aliases();
        with_stripped_ident(ident, |name| {
            self.visit_callee(name);
            if !aliases.is_empty() && aliases.contains_key(name) {
                for cand in collect_alias_candidates(name, aliases).into_iter().skip(1) {
                    self.visit_callee(cand);
                }
            }
        });
    }

    fn scan_macro(&mut self, mac: &syn::Macro) {
        let _ = walk_macro_cursor_tokens(mac, |cursor| {
            if let Some((ident, _)) = cursor.ident() {
                self.visit_ident_with_aliases(&ident);
            }
            ControlFlow::<()>::Continue(())
        });
        if self.macro_depth >= MAX_MACRO_EXPANSION_DEPTH {
            return;
        }
        self.macro_depth += 1;
        let macro_index = self.parsed.macro_index();
        let _ = macro_index.walk_expanded_expr_or_stmt_macro(mac, &mut |tok| {
            match tok {
                MacroTokenItem::Expr(expr) => self.scan_expr(expr),
                MacroTokenItem::Block(block) => self.scan_block(&block),
                MacroTokenItem::Stmt(stmt) => match *stmt {
                    syn::Stmt::Expr(expr, _) => self.scan_expr(&expr),
                    syn::Stmt::Local(local) => {
                        if let Some(init) = &local.init {
                            self.scan_expr(&init.expr);
                            if let Some((_, div)) = &init.diverge {
                                self.scan_expr(div);
                            }
                        }
                    }
                    syn::Stmt::Macro(sm) => self.scan_macro(&sm.mac),
                    syn::Stmt::Item(_) => {}
                },
                _ => {}
            }
            ControlFlow::Continue(())
        });
        self.macro_depth -= 1;
    }

    fn handle_event(&mut self, ev: ReachableEvent<'_>) {
        match ev {
            ReachableEvent::Expr(expr) => match expr {
                Expr::Call(ec) => {
                    if let Expr::Path(ep) = unwrap_parens_groups(&ec.func)
                        && let Some(seg) = ep.path.segments.last()
                    {
                        self.visit_ident_with_aliases(&seg.ident);
                    }
                    // Bound closures (`let f = || ...; f()`) and eager/consumed inline closures
                    // are traversed by `walk_reachable_block`; scan remaining inline closure args
                    // for unknown higher-order functions (e.g. `unknown_hof(|| helper())`).
                    for arg in &ec.args {
                        if let Some(closure) = unwrap_closure_expr(arg) {
                            self.scan_expr(&closure.body);
                        }
                    }
                }
                Expr::MethodCall(mc) => {
                    with_stripped_ident(&mc.method, |name| {
                        self.visit_callee(name);
                    });
                    for arg in &mc.args {
                        if let Some(closure) = unwrap_closure_expr(arg) {
                            self.scan_expr(&closure.body);
                        }
                    }
                }
                Expr::Path(ep) => {
                    if let Some(seg) = ep.path.segments.last() {
                        self.visit_ident_with_aliases(&seg.ident);
                    }
                }
                _ => {}
            },
            ReachableEvent::Macro(mac) => self.scan_macro(mac),
            ReachableEvent::Stmt(_) => {}
        }
    }

    fn scan_block(&mut self, block: &Block) {
        walk_reachable_block(block, 0, |ev, _| {
            self.handle_event(ev);
            WalkAction::Continue
        });
    }

    fn scan_expr(&mut self, expr: &Expr) {
        walk_reachable_expr(expr, 0, |ev, _| {
            self.handle_event(ev);
            WalkAction::Continue
        });
    }
}

fn reachable_bodies_with_scope<'a>(
    parsed: &'a ParsedSource,
    root: &FnBody<'a>,
    scope: CallableScope,
) -> Vec<(String, FnBody<'a>)> {
    let index = parsed.callable_index();
    if index.is_empty() {
        return Vec::new();
    }

    let mut visited_blocks: HashSet<usize> = HashSet::new();
    visited_blocks.insert(std::ptr::from_ref(root.block()) as usize);

    let mut state = ReachabilityState {
        parsed,
        index,
        scope,
        visited_blocks,
        out: Vec::new(),
        queue: vec![*root],
        macro_depth: 0,
    };

    let mut idx = 0usize;
    while idx < state.queue.len() {
        let cur = state.queue[idx];
        idx += 1;
        state.scan_block(cur.block());
    }

    state.out
}

/// يجمع جميع الدوال المساعدة المحلية غير العامة (الدوال الحرة والأساليب الذاتية غير `pub`) القابلة
/// للوصول تعدّيًا انطلاقًا من `root` داخل نفس الملف `parsed`، مع تفادي الحلقات المتبادلة.
///
/// ```
/// use ex_guard_kit::{ParsedSource, reachable_private_helper_bodies};
///
/// let src = r#"
/// fn h2(x: usize) -> usize { x + 1 }
/// fn h1(x: usize) -> usize { h2(x) }
/// fn unused() { panic!("dead"); }
/// pub fn entry(x: usize) -> usize { h1(x) }
/// "#;
/// let parsed = ParsedSource::parse(src).expect("parse");
/// let entry = parsed.fn_body("entry").expect("entry");
/// let helpers = reachable_private_helper_bodies(&parsed, &entry);
/// let names: Vec<&str> = helpers.iter().map(|(n, _)| n.as_str()).collect();
/// assert_eq!(names, vec!["h1", "h2"]);
/// ```
pub fn reachable_private_helper_bodies<'a>(
    parsed: &'a ParsedSource,
    root: &FnBody<'a>,
) -> Vec<(String, FnBody<'a>)> {
    reachable_bodies_with_scope(parsed, root, CallableScope::PrivateOnly)
}

/// يجمع جميع العناصر القابلة للاستدعاء الإنتاجية داخل نفس الملف `parsed` القابلة للوصول تعدّيًا
/// انطلاقًا من `root` بغضّ النظر عن الرؤية (`pub` أو خاص) أو النوع (دالة حرة، أسلوب ذاتي،
/// أسلوب تطبيق سمة، أسلوب سمة افتراضي، أو دالة متداخلة داخل جسم دالة) بترتيب BFS حتمي.
pub fn reachable_callable_bodies<'a>(
    parsed: &'a ParsedSource,
    root: &FnBody<'a>,
) -> Vec<(String, FnBody<'a>)> {
    reachable_bodies_with_scope(parsed, root, CallableScope::AllCallables)
}

/// مرادف موحّد لـ [`reachable_callable_bodies`] يجمع جميع الدوال والأساليب المحلية القابلة للوصول
/// (بما فيها `pub fn` والأساليب العامة وتطبيقات السمات والسمات الافتراضية والدوال المتداخلة)
/// عبر فهرس `CallableIndex` المشترك بزمن `O(1)`.
pub fn reachable_local_helper_bodies<'a>(
    parsed: &'a ParsedSource,
    root: &FnBody<'a>,
) -> Vec<(String, FnBody<'a>)> {
    reachable_callable_bodies(parsed, root)
}

#[path = "reachability_spectre.rs"]
mod spectre;

pub(crate) use spectre::spectre_mask_dataflow;
