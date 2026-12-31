//! مساعدات قابلية الوصول المشتركة: عدّ الاستدعاءات القابلة للوصول واجتياز الدوال المساعدة
//! والعناصر القابلة للاستدعاء عبر فهرس [`ex_ast_core::ast::CallableIndex`] الموحّد بزمن `O(1)`.

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

use ex_ast_core::ast::walker::WalkAction;
use ex_ast_core::ast::{
    CallableIndex, CallableRef, FnBody, MacroTokenItem, ParsedSource, ReachableEvent, ScopeStack,
    collect_alias_candidates, ident_eq, ident_matches_with_aliases, walk_macro_cursor_tokens,
    walk_reachable_block, walk_reachable_expr,
};
use ex_ast_core::shared::with_stripped_ident;
use syn::{BinOp, Block, Expr, Stmt};

fn unwrap_parens_groups(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(ep) => expr = &ep.expr,
            Expr::Group(eg) => expr = &eg.expr,
            _ => return expr,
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
    let aliases = parsed.use_aliases();
    let mut count = 0usize;
    walk_reachable_block(body.block(), 0, |ev, _| {
        if let ReachableEvent::Expr(expr) = ev {
            match expr {
                Expr::Call(ec) => {
                    if let Expr::Path(ep) = unwrap_parens_groups(&ec.func)
                        && ep.path.segments.last().is_some_and(|seg| {
                            ident_matches_with_aliases(&seg.ident, callee, aliases)
                        })
                    {
                        count += 1;
                    }
                }
                Expr::MethodCall(mc) if ident_eq(&mc.method, callee) => {
                    count += 1;
                }
                _ => {}
            }
        }
        WalkAction::Continue
    });
    count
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
        if self.macro_depth > 0 {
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
                        if let Expr::Closure(closure) = unwrap_parens_groups(arg) {
                            self.scan_expr(&closure.body);
                        }
                    }
                }
                Expr::MethodCall(mc) => {
                    with_stripped_ident(&mc.method, |name| {
                        self.visit_callee(name);
                    });
                    for arg in &mc.args {
                        if let Expr::Closure(closure) = unwrap_parens_groups(arg) {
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

#[derive(Clone, Copy, Default)]
struct MaskFlow {
    table: bool,
    index: bool,
    mask: bool,
    masked: bool,
}

impl MaskFlow {
    fn merge(self, other: Self) -> Self {
        Self {
            table: self.table || other.table,
            index: self.index || other.index,
            mask: self.mask || other.mask,
            masked: self.masked || other.masked,
        }
    }

    fn bitand(self, other: Self) -> Self {
        let mut out = self.merge(other);
        out.masked |= (self.mask && other.index) || (other.mask && self.index);
        out
    }
}

fn eval_mask_flow(
    expr: &Expr,
    scope: &ScopeStack<MaskFlow>,
    aliases: &HashMap<String, Vec<String>>,
) -> MaskFlow {
    match expr {
        Expr::Paren(p) => eval_mask_flow(&p.expr, scope, aliases),
        Expr::Group(g) => eval_mask_flow(&g.expr, scope, aliases),
        Expr::Reference(r) => eval_mask_flow(&r.expr, scope, aliases),
        Expr::Cast(c) => eval_mask_flow(&c.expr, scope, aliases),
        Expr::Unary(u) => eval_mask_flow(&u.expr, scope, aliases),
        Expr::Try(t) => eval_mask_flow(&t.expr, scope, aliases),
        Expr::Path(ep) if ep.qself.is_none() => ep
            .path
            .get_ident()
            .and_then(|id| scope.lookup(id))
            .unwrap_or_default(),
        Expr::Binary(eb) => {
            let lhs = eval_mask_flow(&eb.left, scope, aliases);
            let rhs = eval_mask_flow(&eb.right, scope, aliases);
            if matches!(eb.op, BinOp::BitAnd(_)) {
                lhs.bitand(rhs)
            } else {
                lhs.merge(rhs)
            }
        }
        Expr::Call(ec) => {
            let arg_flow = ec.args.iter().fold(MaskFlow::default(), |acc, a| {
                acc.merge(eval_mask_flow(a, scope, aliases))
            });
            let is_mask_call = matches!(
                unwrap_parens_groups(&ec.func),
                Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| {
                    ident_matches_with_aliases(&s.ident, "array_index_mask_nospec", aliases)
                })
            );
            if is_mask_call && arg_flow.index {
                MaskFlow {
                    mask: true,
                    ..MaskFlow::default()
                }
            } else {
                arg_flow
            }
        }
        Expr::MethodCall(mc) => mc
            .args
            .iter()
            .fold(eval_mask_flow(&mc.receiver, scope, aliases), |acc, a| {
                acc.merge(eval_mask_flow(a, scope, aliases))
            }),
        Expr::Block(eb) => match eb.block.stmts.last() {
            Some(Stmt::Expr(tail, None)) => eval_mask_flow(tail, scope, aliases),
            _ => MaskFlow::default(),
        },
        _ => MaskFlow::default(),
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct SpectreMaskFlow {
    pub(crate) masked_index: bool,
    pub(crate) unmasked_index: bool,
}

/// يتحقق عبر تتبّع التلوّث القابل للوصول من تدفّق ناتج `array_index_mask_nospec` (المستدعى
/// بالفهرس `index_param`) عبر `&` أو `&=` إلى تعبير فهرسة الجدول `table_param[...]`,
/// ويميز بين الفهرسة المقنّعة والفهرسة المباشرة غير المقنّعة.
pub(crate) fn spectre_mask_dataflow(
    parsed: &ParsedSource,
    body: &FnBody<'_>,
    table_param: &str,
    index_param: &str,
) -> SpectreMaskFlow {
    let aliases = parsed.use_aliases();
    let mut scope: ScopeStack<MaskFlow> = ScopeStack::new();
    scope.bind(
        table_param.to_owned(),
        MaskFlow {
            table: true,
            ..MaskFlow::default()
        },
    );
    scope.bind(
        index_param.to_owned(),
        MaskFlow {
            index: true,
            ..MaskFlow::default()
        },
    );
    let mut result = SpectreMaskFlow::default();
    walk_reachable_block(body.block(), 0, |ev, _| {
        match ev {
            ReachableEvent::Stmt(Stmt::Local(local)) => {
                let flow = local
                    .init
                    .as_ref()
                    .map(|i| eval_mask_flow(&i.expr, &scope, aliases))
                    .unwrap_or_default();
                scope.bind_pat(&local.pat, flow);
            }
            ReachableEvent::Expr(Expr::Assign(ea)) => {
                if let Expr::Path(ep) = unwrap_parens_groups(&ea.left)
                    && let Some(id) = ep.path.get_ident()
                {
                    let rhs = eval_mask_flow(&ea.right, &scope, aliases);
                    scope.update_existing_or_bind(&id.to_string(), rhs);
                }
            }
            ReachableEvent::Expr(Expr::Binary(eb)) if matches!(eb.op, BinOp::BitAndAssign(_)) => {
                if let Expr::Path(ep) = unwrap_parens_groups(&eb.left)
                    && let Some(id) = ep.path.get_ident()
                {
                    let lhs = eval_mask_flow(&eb.left, &scope, aliases);
                    let rhs = eval_mask_flow(&eb.right, &scope, aliases);
                    scope.update_existing_or_bind(&id.to_string(), lhs.bitand(rhs));
                }
            }
            ReachableEvent::Expr(Expr::Index(ix)) => {
                let base = eval_mask_flow(&ix.expr, &scope, aliases);
                let idx_flow = eval_mask_flow(&ix.index, &scope, aliases);
                if base.table {
                    if idx_flow.masked {
                        result.masked_index = true;
                    } else if idx_flow.index {
                        result.unmasked_index = true;
                    }
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
    result
}
