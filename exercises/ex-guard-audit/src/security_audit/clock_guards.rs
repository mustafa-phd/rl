//! AST-backed fail-closed clock and checked `Instant` arithmetic audit (`fail_closed_clock`).

use std::collections::HashMap;

use ex_ast_core::ast::item_walker::{NormalizedCall, normalize_method_or_ufcs_call};
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prod_prunable};
use ex_ast_core::ast::{
    ItemWalkOptions, MacroExpandConfig, MacroExpandingWalker, MacroIndex, collect_pat_idents,
    walk_expanded_items,
};
use ex_ast_core::shared::{
    attrs_is_skipped_in_prod, ident_eq_raw, ident_in_raw, ident_to_owned_stripped, item_attrs,
    line_of, path_last_ident_eq, unwrap_expr_parens_groups,
};
use syn::spanned::Spanned;
use syn::{
    BinOp, Block, Expr, ExprCall, ExprMethodCall, ImplItem, Item, Macro, Pat, Stmt, TraitItem,
};

use crate::security_audit::helpers::{expr_single_ident, is_instant_now_call, pat_is_ok_or_some};
use crate::security_audit::{FindingSink, SecurityAuditFinding};

const DURATION_IDENT_NAMES: &[&str] = &[
    "lease_duration",
    "backoff_delay",
    "duration",
    "delta",
    "timeout",
    "ttl",
];

const ZERO_DURATION_CTORS: &[&str] = &["from_secs", "from_millis", "from_micros", "from_nanos"];

const ZERO_DURATION_ACCESSORS: &[&str] = &[
    "as_secs",
    "as_millis",
    "as_micros",
    "as_nanos",
    "as_secs_f64",
    "as_secs_f32",
    "subsec_millis",
    "subsec_micros",
    "subsec_nanos",
];

const FAIL_OPEN_METHODS: &[&str] = &[
    "unwrap_or_default",
    "unwrap_or_else",
    "unwrap_or",
    "unwrap",
    "expect",
];

fn expr_is_zero_int(expr: &Expr) -> bool {
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(li), .. }) if li.base10_digits() == "0"
    )
}

pub(super) fn expr_is_zero_fallback(expr: &Expr) -> bool {
    let inner = match unwrap_expr_parens_groups(expr) {
        Expr::Closure(cl) => return expr_is_zero_fallback(&cl.body),
        Expr::Block(eb) if eb.block.stmts.len() == 1 => match eb.block.stmts.first() {
            Some(syn::Stmt::Expr(e, None)) => unwrap_expr_parens_groups(e),
            _ => return false,
        },
        other => other,
    };
    if expr_is_zero_int(inner) {
        return true;
    }
    match inner {
        Expr::Return(er) => er.expr.as_deref().is_some_and(expr_is_zero_fallback),
        Expr::Break(eb) => eb.expr.as_deref().is_some_and(expr_is_zero_fallback),
        Expr::Cast(ec) => expr_is_zero_fallback(&ec.expr),
        Expr::MethodCall(mc) => {
            mc.args.is_empty()
                && ident_in_raw(&mc.method, ZERO_DURATION_ACCESSORS)
                && expr_is_zero_fallback(&mc.receiver)
        }
        Expr::Path(ep) => {
            let segs = &ep.path.segments;
            segs.len() >= 2
                && ident_eq_raw(&segs[segs.len() - 2].ident, "Duration")
                && ident_eq_raw(&segs[segs.len() - 1].ident, "ZERO")
        }
        Expr::Call(ec) => {
            let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func) else {
                return false;
            };
            let segs = &ep.path.segments;
            if let Some(last) = segs.last()
                && ident_in_raw(&last.ident, &["Ok", "Some"])
                && ec.args.len() == 1
                && ec.args.first().is_some_and(expr_is_zero_fallback)
            {
                return true;
            }
            if segs.len() < 2 {
                return false;
            }
            let ty = &segs[segs.len() - 2].ident;
            let func = &segs[segs.len() - 1].ident;
            if ident_eq_raw(ty, "Default") && ident_eq_raw(func, "default") && ec.args.is_empty() {
                return true;
            }
            if ident_eq_raw(ty, "Duration") {
                if ident_eq_raw(func, "default") && ec.args.is_empty() {
                    return true;
                }
                if ident_in_raw(func, ZERO_DURATION_CTORS)
                    && ec.args.len() == 1
                    && ec.args.first().is_some_and(expr_is_zero_int)
                {
                    return true;
                }
                if ident_eq_raw(func, "new")
                    && ec.args.len() == 2
                    && ec.args.iter().all(expr_is_zero_int)
                {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn expr_is_unix_epoch(expr: &Expr) -> bool {
    let inner = match unwrap_expr_parens_groups(expr) {
        Expr::Reference(er) => unwrap_expr_parens_groups(&er.expr),
        other => other,
    };
    matches!(inner, Expr::Path(ep) if path_last_ident_eq(&ep.path, "UNIX_EPOCH"))
}

fn is_duration_since_unix_epoch_method(mc: &ExprMethodCall) -> bool {
    ident_eq_raw(&mc.method, "duration_since")
        && mc.args.len() == 1
        && mc.args.first().is_some_and(expr_is_unix_epoch)
}

fn is_unix_epoch_elapsed_method(mc: &ExprMethodCall) -> bool {
    ident_eq_raw(&mc.method, "elapsed") && mc.args.is_empty() && expr_is_unix_epoch(&mc.receiver)
}

fn ufcs_clock_unix_epoch_call_line(ec: &ExprCall) -> Option<usize> {
    let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func) else {
        return None;
    };
    let last = ep.path.segments.last()?;
    if ident_eq_raw(&last.ident, "duration_since")
        && ec.args.len() == 2
        && ec.args.get(1).is_some_and(expr_is_unix_epoch)
    {
        return Some(line_of(last.ident.span()));
    }
    if ident_eq_raw(&last.ident, "elapsed")
        && ec.args.len() == 1
        && ec.args.first().is_some_and(expr_is_unix_epoch)
    {
        return Some(line_of(last.ident.span()));
    }
    None
}

pub(super) fn clock_unix_epoch_call_line(expr: &Expr) -> Option<usize> {
    let mut cur = unwrap_expr_parens_groups(expr);
    loop {
        match cur {
            Expr::MethodCall(mc) => {
                if is_duration_since_unix_epoch_method(mc) || is_unix_epoch_elapsed_method(mc) {
                    return Some(line_of(mc.method.span()));
                }
                if ident_in_raw(&mc.method, &["ok", "map", "and_then"]) {
                    cur = unwrap_expr_parens_groups(&mc.receiver);
                    continue;
                }
                return None;
            }
            Expr::Call(ec) => {
                if let Some(line) = ufcs_clock_unix_epoch_call_line(ec) {
                    return Some(line);
                }
                if let Some(call) = normalize_method_or_ufcs_call(cur)
                    && call.method_in(&["ok", "map", "and_then"])
                {
                    cur = unwrap_expr_parens_groups(call.receiver);
                    continue;
                }
                return None;
            }
            _ => return None,
        }
    }
}

pub(super) fn is_zero_fallback_method_call(
    method: &str,
    args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
) -> bool {
    match method {
        "unwrap_or_default" => true,
        "map_or" | "map_or_else" | "unwrap_or" | "unwrap_or_else" => {
            args.first().is_some_and(expr_is_zero_fallback)
        }
        _ => false,
    }
}

fn is_zero_fallback_normalized_call(call: &NormalizedCall<'_>) -> bool {
    if call.method_eq("unwrap_or_default") {
        return true;
    }
    call.method_in(&["map_or", "map_or_else", "unwrap_or", "unwrap_or_else"])
        && call.arg(0).is_some_and(expr_is_zero_fallback)
}

fn pat_is_err_or_wildcard(pat: &Pat) -> bool {
    match pat {
        Pat::Wild(_) => true,
        Pat::TupleStruct(pts) => path_last_ident_eq(&pts.path, "Err"),
        Pat::Ident(pi) => ident_in_raw(&pi.ident, &["Err", "None"]),
        Pat::Path(pp) => path_last_ident_eq(&pp.path, "None"),
        Pat::Or(po) => po.cases.iter().any(pat_is_err_or_wildcard),
        Pat::Paren(pp) => pat_is_err_or_wildcard(&pp.pat),
        Pat::Reference(pr) => pat_is_err_or_wildcard(&pr.pat),
        _ => false,
    }
}

fn is_duration_ctor_call(expr: &Expr) -> bool {
    let Expr::Call(ec) = unwrap_expr_parens_groups(expr) else {
        return false;
    };
    let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func) else {
        return false;
    };
    let segs = &ep.path.segments;
    if segs.len() < 2 || !ident_eq_raw(&segs[segs.len() - 2].ident, "Duration") {
        return false;
    }
    ident_in_raw(
        &segs[segs.len() - 1].ident,
        &[
            "from_millis",
            "from_secs",
            "from_micros",
            "from_nanos",
            "new",
        ],
    )
}

fn block_has_checked_add(block: &syn::Block, skip_cfg_test: bool) -> bool {
    let mut found = false;
    let _ = walk_block_prod_prunable(block, skip_cfg_test, |ev, _| {
        if let AstEvent::Expr(expr) = ev
            && normalize_method_or_ufcs_call(expr).is_some_and(|call| call.method_eq("checked_add"))
        {
            found = true;
            return WalkAction::Break;
        }
        WalkAction::Continue
    });
    found
}

fn check_wal_fn(
    sig_ident: &syn::Ident,
    block: &syn::Block,
    skip_cfg_test: bool,
    sink: &mut FindingSink<'_>,
) {
    let name = ident_to_owned_stripped(sig_ident);
    let line = line_of(sig_ident.span());
    let (kind, item_name) = match name.as_str() {
        "now_epoch_ms" | "epoch_ms_to_instant" => ("wal_legacy_fn", name),
        "try_now_epoch_ms" => ("wal_has_try_now_epoch_ms", name),
        "try_epoch_ms_to_instant" => (
            "wal_has_try_epoch_ms_to_instant",
            if block_has_checked_add(block, skip_cfg_test) {
                "checked_add".to_owned()
            } else {
                "missing_checked_add".to_owned()
            },
        ),
        _ => return,
    };
    sink.push(kind, line, item_name, "");
}

fn block_is_zero_fallback(block: &Block) -> bool {
    matches!(
        block.stmts.as_slice(),
        [Stmt::Expr(e, None)] if expr_is_zero_fallback(e)
    ) || matches!(
        block.stmts.as_slice(),
        [Stmt::Expr(e @ (Expr::Return(_) | Expr::Break(_)), _)] if expr_is_zero_fallback(e)
    )
}

fn lookup_tracked_clock(tracked: &[HashMap<String, usize>], name: &str) -> Option<usize> {
    tracked
        .iter()
        .rev()
        .find_map(|frame| frame.get(name).copied())
}

fn clock_source_line(expr: &Expr, tracked: &[HashMap<String, usize>]) -> Option<usize> {
    if let Some(line) = clock_unix_epoch_call_line(expr) {
        return Some(line);
    }
    let mut cur = unwrap_expr_parens_groups(expr);
    loop {
        if let Some(call) = normalize_method_or_ufcs_call(cur)
            && call.method_in(&["ok", "map", "and_then"])
        {
            cur = unwrap_expr_parens_groups(call.receiver);
            continue;
        }
        match cur {
            Expr::Reference(er) => cur = unwrap_expr_parens_groups(&er.expr),
            Expr::Path(ep) if ep.qself.is_none() => {
                let id = ep.path.get_ident()?;
                return ex_ast_core::shared::with_stripped_ident(id, |name| {
                    lookup_tracked_clock(tracked, name)
                });
            }
            _ => return None,
        }
    }
}

struct ClockGuardWalker<'idx, 'a> {
    skip_cfg_test: bool,
    macro_index: &'idx MacroIndex,
    macro_depth: usize,
    tracked: Vec<HashMap<String, usize>>,
    sink: FindingSink<'a>,
}

impl ClockGuardWalker<'_, '_> {
    fn scan_item_entry(&mut self, item: &Item) {
        if self.skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(item)) {
            return;
        }
        match item {
            Item::Fn(f) => {
                check_wal_fn(&f.sig.ident, &f.block, self.skip_cfg_test, &mut self.sink);
                self.walk_block(&f.block, ());
            }
            Item::Impl(imp) => {
                for member in &imp.items {
                    match member {
                        ImplItem::Fn(f)
                            if !(self.skip_cfg_test && attrs_is_skipped_in_prod(&f.attrs)) =>
                        {
                            check_wal_fn(
                                &f.sig.ident,
                                &f.block,
                                self.skip_cfg_test,
                                &mut self.sink,
                            );
                            self.walk_block(&f.block, ());
                        }
                        ImplItem::Const(c)
                            if !(self.skip_cfg_test && attrs_is_skipped_in_prod(&c.attrs)) =>
                        {
                            self.walk_expr(&c.expr, ());
                        }
                        ImplItem::Macro(m)
                            if !(self.skip_cfg_test && attrs_is_skipped_in_prod(&m.attrs)) =>
                        {
                            self.visit_macro(&m.mac, ());
                        }
                        _ => {}
                    }
                }
            }
            Item::Trait(tr) => {
                for member in &tr.items {
                    match member {
                        TraitItem::Fn(f)
                            if !(self.skip_cfg_test && attrs_is_skipped_in_prod(&f.attrs)) =>
                        {
                            if let Some(blk) = &f.default {
                                self.walk_block(blk, ());
                            }
                        }
                        TraitItem::Const(c)
                            if !(self.skip_cfg_test && attrs_is_skipped_in_prod(&c.attrs)) =>
                        {
                            if let Some((_, expr)) = &c.default {
                                self.walk_expr(expr, ());
                            }
                        }
                        TraitItem::Macro(m)
                            if !(self.skip_cfg_test && attrs_is_skipped_in_prod(&m.attrs)) =>
                        {
                            self.visit_macro(&m.mac, ());
                        }
                        _ => {}
                    }
                }
            }
            Item::Const(c) => self.walk_expr(&c.expr, ()),
            Item::Static(s) => self.walk_expr(&s.expr, ()),
            Item::Macro(m) => self.visit_macro(&m.mac, ()),
            _ => {}
        }
    }

    fn check_expr_rules(&mut self, expr: &Expr) {
        if let Some(call) = normalize_method_or_ufcs_call(expr) {
            let is_fail_open =
                call.method_in(FAIL_OPEN_METHODS) || is_zero_fallback_normalized_call(&call);
            if is_fail_open && let Some(line) = clock_source_line(call.receiver, &self.tracked) {
                self.sink.push(
                    "fail_open_duration_since",
                    line,
                    ident_to_owned_stripped(call.method),
                    "",
                );
            }
        }
        match expr {
            Expr::Match(node) => {
                if let Some(line) = clock_source_line(&node.expr, &self.tracked) {
                    let has_zero_err_arm = node.arms.iter().any(|arm| {
                        pat_is_err_or_wildcard(&arm.pat) && expr_is_zero_fallback(&arm.body)
                    });
                    if has_zero_err_arm {
                        self.sink
                            .push("fail_open_duration_since", line, "match", "");
                    }
                }
            }
            Expr::If(node) => {
                if let Expr::Let(el) = unwrap_expr_parens_groups(&node.cond)
                    && let Some(line) = clock_source_line(&el.expr, &self.tracked)
                {
                    let ok_with_zero_else = pat_is_ok_or_some(&el.pat)
                        && node
                            .else_branch
                            .as_ref()
                            .is_some_and(|(_, eb)| expr_is_zero_fallback(eb));
                    let err_with_zero_then = pat_is_err_or_wildcard(&el.pat)
                        && block_is_zero_fallback(&node.then_branch);
                    if ok_with_zero_else || err_with_zero_then {
                        self.sink
                            .push("fail_open_duration_since", line, "if_let", "");
                    }
                }
            }
            Expr::Binary(node) if matches!(node.op, BinOp::Add(_) | BinOp::AddAssign(_)) => {
                let left_id = expr_single_ident(&node.left);
                let right_id = expr_single_ident(&node.right);
                let flagged = left_id.is_some_and(|id| ident_eq_raw(id, "now_instant"))
                    || is_instant_now_call(&node.left)
                    || is_duration_ctor_call(&node.right)
                    || (left_id.is_some_and(|id| ident_eq_raw(id, "now"))
                        && right_id.is_some_and(|id| ident_in_raw(id, DURATION_IDENT_NAMES)));
                if flagged {
                    self.sink
                        .push("unchecked_instant_add", line_of(node.left.span()), "", "");
                }
            }
            _ => {}
        }
    }
}

impl<'idx> MacroExpandingWalker<'idx> for ClockGuardWalker<'idx, '_> {
    type Ctx = ();

    fn macro_index(&self) -> Option<&'idx MacroIndex> {
        Some(self.macro_index)
    }

    fn macro_expand_config(&self) -> MacroExpandConfig {
        MacroExpandConfig::default()
    }

    fn macro_depth_mut(&mut self) -> &mut usize {
        &mut self.macro_depth
    }

    fn on_scope_enter(&mut self) {
        self.tracked.push(HashMap::new());
    }

    fn on_scope_exit(&mut self) {
        self.tracked.pop();
    }

    fn visit_stmt(&mut self, stmt: &Stmt, (): (), is_tail: bool) {
        match stmt {
            Stmt::Local(loc) => {
                if self.skip_cfg_test && attrs_is_skipped_in_prod(&loc.attrs) {
                    return;
                }
                if let Some(init) = &loc.init {
                    self.visit_expr(&init.expr, ());
                    if let Some((_, div)) = &init.diverge {
                        if pat_is_ok_or_some(&loc.pat)
                            && let Some(line) = clock_source_line(&init.expr, &self.tracked)
                            && matches!(
                                unwrap_expr_parens_groups(div),
                                Expr::Block(eb) if block_is_zero_fallback(&eb.block)
                            )
                        {
                            self.sink
                                .push("fail_open_duration_since", line, "let_else", "");
                        }
                        self.with_lexical_scope(|this| this.visit_expr(div, ()));
                    }
                    if let Some(line) = clock_source_line(&init.expr, &self.tracked) {
                        if let Some(frame) = self.tracked.last_mut() {
                            let mut idents = Vec::new();
                            collect_pat_idents(&loc.pat, &mut idents);
                            for id in idents {
                                frame.insert(id, line);
                            }
                        }
                    } else if let Some(frame) = self.tracked.last_mut()
                        && !frame.is_empty()
                    {
                        let mut idents = Vec::new();
                        collect_pat_idents(&loc.pat, &mut idents);
                        for id in idents {
                            frame.remove(&id);
                        }
                    }
                }
            }
            Stmt::Macro(sm) => {
                if !(self.skip_cfg_test && attrs_is_skipped_in_prod(&sm.attrs)) {
                    self.visit_macro(&sm.mac, ());
                }
            }
            _ => self.walk_stmt_default(stmt, (), is_tail),
        }
    }

    fn visit_expr(&mut self, expr: &Expr, (): ()) {
        self.check_expr_rules(expr);
        self.walk_expr_default(expr, ());
    }

    fn visit_item(&mut self, item: &Item, (): ()) {
        if self.skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(item)) {
            return;
        }
        self.with_lexical_scope(|this| this.scan_item_entry(item));
    }

    fn visit_macro(&mut self, mac: &Macro, (): ()) {
        let _ = self.walk_macro_tokens_default(mac, ());
    }
}

/// Audits fail-closed `duration_since(UNIX_EPOCH)`, unchecked `Instant + Duration`, and WAL helpers.
#[must_use]
pub fn audit_fail_closed_clock(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let skip_cfg_test = ctx.skip_cfg_test();
    let macro_index = ctx.parsed.macro_index();
    let mut findings = Vec::new();
    let opts = ItemWalkOptions::default()
        .with_skip_cfg_test(skip_cfg_test)
        .with_fn_blocks(false);
    let mut walker = ClockGuardWalker {
        skip_cfg_test,
        macro_index,
        macro_depth: 0,
        tracked: Vec::new(),
        sink: FindingSink::new("fail_closed_clock", &mut findings),
    };
    walk_expanded_items(ctx.parsed, opts, &mut |item, _| {
        walker.scan_item_entry(item);
    });
    super::counter_guards::collect_monotonic_counter_findings(
        ctx.parsed,
        skip_cfg_test,
        "fail_closed_clock",
        &mut findings,
    );
    findings
}
