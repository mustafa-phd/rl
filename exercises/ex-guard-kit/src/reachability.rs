//! مساعدات قابلية الوصول المشتركة: عدّ الاستدعاءات القابلة للوصول واجتياز الدوال المساعدة
//! والعناصر القابلة للاستدعاء عبر فهرس [`ex_ast_core::ast::CallableIndex`] الموحّد بزمن `O(1)`.

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

use ex_ast_core::ast::walker::WalkAction;
use ex_ast_core::ast::{
    CallableIndex, CallableRef, FnBody, MacroExpandConfig, MacroExpandingWalker, MacroIndex,
    ParsedSource, ReachableEvent, collect_alias_candidates, ident_eq, ident_matches_with_aliases,
    walk_macro_cursor_tokens, walk_reachable_block, walk_reachable_expr,
};
use ex_ast_core::shared::{unwrap_closure_expr, unwrap_expr_parens_groups, with_stripped_ident};
use syn::{Block, Expr};

const MAX_MACRO_EXPANSION_DEPTH: usize = 4;

fn count_calls_in_expr_event(
    expr: &Expr,
    callee: &str,
    aliases: &HashMap<String, Vec<String>>,
) -> usize {
    match expr {
        Expr::Call(ec) => {
            if let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func)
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

struct ReachableCallCounter<'a> {
    parsed: &'a ParsedSource,
    callee: &'a str,
    aliases: &'a HashMap<String, Vec<String>>,
    macro_depth: usize,
    count: usize,
}

impl ReachableCallCounter<'_> {
    fn handle_event(&mut self, ev: ReachableEvent<'_>) {
        match ev {
            ReachableEvent::Expr(expr) => {
                self.count += count_calls_in_expr_event(expr, self.callee, self.aliases);
            }
            ReachableEvent::Macro(mac) => self.visit_macro(mac, ()),
            ReachableEvent::Stmt(_) => {}
        }
    }
}

impl<'a> MacroExpandingWalker<'a> for ReachableCallCounter<'a> {
    type Ctx = ();

    fn macro_index(&self) -> Option<&'a MacroIndex> {
        Some(self.parsed.macro_index())
    }

    fn macro_expand_config(&self) -> MacroExpandConfig {
        MacroExpandConfig::new(MAX_MACRO_EXPANSION_DEPTH)
    }

    fn macro_depth_mut(&mut self) -> &mut usize {
        &mut self.macro_depth
    }

    fn visit_block(&mut self, block: &Block, (): ()) {
        walk_reachable_block(block, 0, |ev, _| {
            self.handle_event(ev);
            WalkAction::Continue
        });
    }

    fn visit_expr(&mut self, expr: &Expr, (): ()) {
        walk_reachable_expr(expr, 0, |ev, _| {
            self.handle_event(ev);
            WalkAction::Continue
        });
    }

    fn visit_macro(&mut self, mac: &syn::Macro, (): ()) {
        if self.walk_macro_default(mac, ()) {
            return;
        }
        if let Ok(args) = mac
            .parse_body_with(syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated)
        {
            for expr in &args {
                self.visit_expr(expr, ());
            }
        } else {
            let _ = walk_macro_cursor_tokens(mac, |cursor| {
                if let Some((ident, next)) = cursor.ident()
                    && ident_matches_with_aliases(&ident, self.callee, self.aliases)
                    && next.group(proc_macro2::Delimiter::Parenthesis).is_some()
                {
                    self.count += 1;
                }
                ControlFlow::<()>::Continue(())
            });
        }
    }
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
    let mut counter = ReachableCallCounter {
        parsed,
        callee,
        aliases: parsed.use_aliases(),
        macro_depth: 0,
        count: 0,
    };
    counter.walk_block(body.block(), ());
    counter.count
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

    fn handle_event(&mut self, ev: ReachableEvent<'_>) {
        match ev {
            ReachableEvent::Expr(expr) => match expr {
                Expr::Call(ec) => {
                    if let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func)
                        && let Some(seg) = ep.path.segments.last()
                    {
                        self.visit_ident_with_aliases(&seg.ident);
                    }
                    // Bound closures (`let f = || ...; f()`) and eager/consumed inline closures
                    // are traversed by `walk_reachable_block`; scan remaining inline closure args
                    // for unknown higher-order functions (e.g. `unknown_hof(|| helper())`).
                    for arg in &ec.args {
                        if let Some(closure) = unwrap_closure_expr(arg) {
                            self.visit_expr(&closure.body, ());
                        }
                    }
                }
                Expr::MethodCall(mc) => {
                    with_stripped_ident(&mc.method, |name| {
                        self.visit_callee(name);
                    });
                    for arg in &mc.args {
                        if let Some(closure) = unwrap_closure_expr(arg) {
                            self.visit_expr(&closure.body, ());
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
            ReachableEvent::Macro(mac) => self.visit_macro(mac, ()),
            ReachableEvent::Stmt(_) => {}
        }
    }
}

impl<'a> MacroExpandingWalker<'a> for ReachabilityState<'a> {
    type Ctx = ();

    fn macro_index(&self) -> Option<&'a MacroIndex> {
        Some(self.parsed.macro_index())
    }

    fn macro_expand_config(&self) -> MacroExpandConfig {
        MacroExpandConfig::new(MAX_MACRO_EXPANSION_DEPTH)
    }

    fn macro_depth_mut(&mut self) -> &mut usize {
        &mut self.macro_depth
    }

    fn visit_block(&mut self, block: &Block, (): ()) {
        walk_reachable_block(block, 0, |ev, _| {
            self.handle_event(ev);
            WalkAction::Continue
        });
    }

    fn visit_expr(&mut self, expr: &Expr, (): ()) {
        walk_reachable_expr(expr, 0, |ev, _| {
            self.handle_event(ev);
            WalkAction::Continue
        });
    }

    fn visit_macro(&mut self, mac: &syn::Macro, (): ()) {
        let _ = walk_macro_cursor_tokens(mac, |cursor| {
            if let Some((ident, _)) = cursor.ident() {
                self.visit_ident_with_aliases(&ident);
            }
            ControlFlow::<()>::Continue(())
        });
        let _ = self.walk_macro_default(mac, ());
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
        state.walk_block(cur.block(), ());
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
