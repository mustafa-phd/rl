//! فحص المقارنات قصيرة الدائرة على المعرّفات والمعاملات والأسرار بمحلّل تلوّث موحّد
//! مع تتبّع النطاقات المتداخلة عبر `ScopeStack` بصفر نسخ للـ `Vec` وتراجع تلقائي O(1).

use std::collections::HashSet;
use std::ops::ControlFlow;

use syn::visit::{self, Visit};
use syn::{BinOp, Block, Expr, ExprCall, ExprField, ExprMethodCall, ExprPath, Member, Pat, Stmt};

use super::macros::{MacroTokenItem, MacroWalkOptions, walk_macro_tokens};
use super::walker::{AstEvent, ScopeStack, any_in_expr, expr_contains_ident};
use super::{ParsedSource, collect_pat_idents, path_ends_with, unwrap_transparent_expr};

const MAX_HELPER_DEPTH: usize = 16;

const TRANSPARENT_SLICE_METHODS: &[&str] = &[
    "as_slice", "as_bytes", "as_ref", "to_vec", "to_owned", "clone",
];

const SHORT_CIRCUIT_METHODS: &[&str] = &[
    "eq",
    "ne",
    "lt",
    "le",
    "gt",
    "ge",
    "cmp",
    "partial_cmp",
    "all",
    "any",
    "try_for_each",
    "try_fold",
    "try_rfold",
    "try_reduce",
    "try_find",
    "find",
    "find_map",
    "filter_map",
    "position",
    "starts_with",
    "ends_with",
    "strip_prefix",
    "strip_suffix",
    "rfind",
    "rposition",
    "filter",
    "take_while",
    "skip_while",
    "eq_by",
    "cmp_by",
    "partial_cmp_by",
    "contains",
    "binary_search",
    "binary_search_by",
    "binary_search_by_key",
    "partition_point",
    "min",
    "max",
    "clamp",
];

const SHORT_CIRCUIT_QUALIFIED_CALLS: &[(&str, &str)] = &[
    ("PartialEq", "eq"),
    ("PartialEq", "ne"),
    ("Ord", "cmp"),
    ("Ord", "min"),
    ("Ord", "max"),
    ("Ord", "clamp"),
    ("cmp", "min"),
    ("cmp", "max"),
    ("PartialOrd", "partial_cmp"),
    ("PartialOrd", "lt"),
    ("PartialOrd", "le"),
    ("PartialOrd", "gt"),
    ("PartialOrd", "ge"),
    ("Iterator", "eq"),
    ("Iterator", "ne"),
    ("Iterator", "cmp"),
    ("Iterator", "partial_cmp"),
    ("Iterator", "lt"),
    ("Iterator", "le"),
    ("Iterator", "gt"),
    ("Iterator", "ge"),
    ("Iterator", "eq_by"),
    ("Iterator", "cmp_by"),
    ("Iterator", "partial_cmp_by"),
    ("Iterator", "all"),
    ("Iterator", "any"),
    ("Iterator", "try_for_each"),
    ("Iterator", "try_fold"),
    ("Iterator", "try_rfold"),
    ("Iterator", "try_reduce"),
    ("Iterator", "try_find"),
    ("Iterator", "find"),
    ("Iterator", "find_map"),
    ("Iterator", "filter_map"),
    ("Iterator", "position"),
    ("Iterator", "rfind"),
    ("Iterator", "rposition"),
    ("Iterator", "filter"),
    ("Iterator", "take_while"),
    ("Iterator", "skip_while"),
    ("Iterator", "min"),
    ("Iterator", "max"),
    ("Iterator", "min_by"),
    ("Iterator", "max_by"),
    ("Iterator", "min_by_key"),
    ("Iterator", "max_by_key"),
    ("DoubleEndedIterator", "rfind"),
    ("DoubleEndedIterator", "rposition"),
    ("DoubleEndedIterator", "try_rfold"),
    ("slice", "starts_with"),
    ("slice", "ends_with"),
    ("slice", "strip_prefix"),
    ("slice", "strip_suffix"),
    ("slice", "contains"),
    ("slice", "binary_search"),
    ("slice", "binary_search_by"),
    ("slice", "binary_search_by_key"),
    ("slice", "partition_point"),
];

/// تصنيف التلوّث المطبوع للتمييز بين الشرائح/البايتات السرّية وبين مراكمات الاختزال البتّي
/// (`BitwiseAccumulator`) التي يجوز فحص صفريّتها النهائي خارج الحلقات.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TaintKind {
    SecretSlice,
    BitwiseAccumulator,
}

type TaintScope = ScopeStack<Option<TaintKind>>;

fn expr_is_len_call(expr: &Expr) -> bool {
    matches!(
        unwrap_transparent_expr(expr),
        Expr::MethodCall(mc) if (mc.method == "len" || mc.method == "is_empty") && mc.args.is_empty()
    )
}

fn expr_is_black_box_arg(expr: &Expr) -> Option<&Expr> {
    let Expr::Call(ec) = unwrap_transparent_expr(expr) else {
        return None;
    };
    if ec.args.len() != 1 {
        return None;
    }
    let Expr::Path(ep) = unwrap_transparent_expr(&ec.func) else {
        return None;
    };
    ep.path
        .segments
        .last()
        .is_some_and(|seg| seg.ident == "black_box")
        .then(|| &ec.args[0])
}

fn expr_contains_bitwise_accum_op(expr: &Expr) -> bool {
    any_in_expr(expr, |ev| match ev {
        AstEvent::ExprBinary(bin) => matches!(
            bin.op,
            BinOp::BitXor(_) | BinOp::BitOr(_) | BinOp::BitXorAssign(_) | BinOp::BitOrAssign(_)
        ),
        AstEvent::Path(path) => path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "bitor" || seg.ident == "bitxor"),
        AstEvent::ExprMethodCall(mc) => mc.method == "bitor" || mc.method == "bitxor",
        _ => false,
    })
}

fn expr_call_last_ident_in(ec: &ExprCall, names: &[&str]) -> bool {
    matches!(
        unwrap_transparent_expr(&ec.func),
        Expr::Path(ep)
            if ep
                .path
                .segments
                .last()
                .is_some_and(|seg| names.iter().any(|&n| seg.ident == n))
    )
}

fn is_transparent_slice_method(ident: &proc_macro2::Ident) -> bool {
    TRANSPARENT_SLICE_METHODS.iter().any(|&m| ident == m)
}

fn is_short_circuit_method_ident(ident: &proc_macro2::Ident) -> bool {
    SHORT_CIRCUIT_METHODS.iter().any(|&m| ident == m)
}

fn is_short_circuit_qualified_path(ep: &ExprPath) -> bool {
    if SHORT_CIRCUIT_QUALIFIED_CALLS
        .iter()
        .any(|&(trait_name, method_name)| {
            path_ends_with(&ep.path, &[trait_name, method_name])
                || (ep.qself.is_some()
                    && ep
                        .path
                        .segments
                        .last()
                        .is_some_and(|s| s.ident == method_name)
                    && ep.path.segments.iter().any(|s| s.ident == trait_name))
        })
    {
        return true;
    }

    ep.qself.is_some()
        && ep
            .path
            .segments
            .last()
            .is_some_and(|s| is_short_circuit_method_ident(&s.ident))
}

pub(super) fn expr_targets_ident(expr: &Expr, ident: &str, allow_field_access: bool) -> bool {
    let expr = unwrap_transparent_expr(expr);
    match expr {
        Expr::Path(ep) => ep.path.is_ident(ident),
        Expr::Field(ExprField { member, .. }) => {
            allow_field_access && matches!(member, Member::Named(id) if id == ident)
        }
        Expr::MethodCall(mc) => {
            if (mc.method == "len" || mc.method == "is_empty") && mc.args.is_empty() {
                false
            } else if is_transparent_slice_method(&mc.method) {
                expr_targets_ident(&mc.receiver, ident, allow_field_access)
            } else {
                false
            }
        }
        Expr::Index(ix) => expr_targets_ident(&ix.expr, ident, allow_field_access),
        _ => false,
    }
}

fn expr_target_plain_ident(expr: &Expr) -> Option<&proc_macro2::Ident> {
    let expr = unwrap_transparent_expr(expr);
    match expr {
        Expr::Path(ep) => ep.path.get_ident(),
        Expr::MethodCall(mc) => {
            if (mc.method == "len" || mc.method == "is_empty") && mc.args.is_empty() {
                None
            } else if is_transparent_slice_method(&mc.method) {
                expr_target_plain_ident(&mc.receiver)
            } else {
                None
            }
        }
        Expr::Index(ix) => expr_target_plain_ident(&ix.expr),
        _ => None,
    }
}

pub(super) fn expr_targets_call(expr: &Expr, callee: &str) -> bool {
    let expr = unwrap_transparent_expr(expr);
    match expr {
        Expr::Call(ec) => {
            matches!(
                ec.func.as_ref(),
                Expr::Path(ep) if ep.path.segments.last().is_some_and(|seg| seg.ident == callee)
            )
        }
        Expr::MethodCall(mc) => {
            if (mc.method == "len" || mc.method == "is_empty") && mc.args.is_empty() {
                false
            } else if is_transparent_slice_method(&mc.method) {
                expr_targets_call(&mc.receiver, callee)
            } else {
                mc.method == callee
            }
        }
        Expr::Index(ix) => expr_targets_call(&ix.expr, callee),
        _ => false,
    }
}

/// يتحقق مما إذا كانت القيمة المُعادة مباشرةً من التعبير هي ناتج استدعاء إحدى دوال
/// `safe_ct_calls` (بعد فك الأقواس والتحويلات والمرجعيات والعمليات الأحادية وتعبير الذيل للكتل فقط)،
/// فلا ينخدع باستدعاء `ct_eq` تمويهي داخل كتلة `{ let _ = ct_eq(...); secret }`.
fn expr_is_direct_safe_ct_call(expr: &Expr, safe_ct_calls: &[&str]) -> bool {
    if safe_ct_calls.is_empty() {
        return false;
    }
    let mut cur = expr;
    loop {
        if let Some(inner) = expr_is_black_box_arg(cur) {
            cur = inner;
            continue;
        }
        match cur {
            Expr::Paren(p) => cur = &p.expr,
            Expr::Group(g) => cur = &g.expr,
            Expr::Cast(c) => cur = &c.expr,
            Expr::Reference(r) => cur = &r.expr,
            Expr::Unary(u) => cur = &u.expr,
            Expr::Block(b) => match b.block.stmts.last() {
                Some(Stmt::Expr(tail, None)) => cur = tail,
                _ => return false,
            },
            Expr::Call(ec) => return expr_call_last_ident_in(ec, safe_ct_calls),
            Expr::MethodCall(mc) => return safe_ct_calls.iter().any(|&c| mc.method == c),
            _ => return false,
        }
    }
}

#[derive(Clone, Copy)]
enum LocalSet<'a> {
    Stack(&'a TaintScope),
    Slice(&'a [&'a str]),
}

impl LocalSet<'_> {
    fn lookup_ident(&self, ident: &proc_macro2::Ident) -> Option<TaintKind> {
        match self {
            Self::Stack(stack) => stack.lookup(ident).flatten(),
            Self::Slice(slice) => slice
                .iter()
                .any(|&name| ident == name)
                .then_some(TaintKind::SecretSlice),
        }
    }
}

struct SecretRefFinder<'a> {
    locals: LocalSet<'a>,
    source_calls: &'a [&'a str],
    source_fields: &'a [&'a str],
    safe_ct_calls: &'a [&'a str],
    found: Option<TaintKind>,
}

impl SecretRefFinder<'_> {
    fn record(&mut self, kind: TaintKind) {
        self.found = match (self.found, kind) {
            (Some(TaintKind::SecretSlice), _) | (_, TaintKind::SecretSlice) => {
                Some(TaintKind::SecretSlice)
            }
            (_, TaintKind::BitwiseAccumulator) => Some(TaintKind::BitwiseAccumulator),
        };
    }

    fn is_saturated(&self) -> bool {
        self.found == Some(TaintKind::SecretSlice)
    }
}

impl<'ast> Visit<'ast> for SecretRefFinder<'_> {
    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        if self.is_saturated() {
            return;
        }
        if let Some(kind) = node
            .path
            .get_ident()
            .and_then(|id| self.locals.lookup_ident(id))
        {
            self.record(kind);
            return;
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_expr_field(&mut self, node: &'ast ExprField) {
        if self.is_saturated() {
            return;
        }
        if let Member::Named(id) = &node.member
            && self.source_fields.iter().any(|&f| id == f)
        {
            self.record(TaintKind::SecretSlice);
            return;
        }
        visit::visit_expr_field(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if self.is_saturated() {
            return;
        }
        if expr_call_last_ident_in(node, self.safe_ct_calls) {
            return;
        }
        if expr_call_last_ident_in(node, self.source_calls) {
            self.record(TaintKind::SecretSlice);
            return;
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if self.is_saturated() {
            return;
        }
        // يُسمح دائمًا بفحص الطول `.len()` و`.is_empty()` على المخازن السرّية ولا يُعدّ وصولًا إلى البايتات السرّية.
        if (node.method == "len" || node.method == "is_empty") && node.args.is_empty() {
            return;
        }
        if self.safe_ct_calls.iter().any(|&c| node.method == c) {
            return;
        }
        if self.source_calls.iter().any(|&c| node.method == c) {
            self.record(TaintKind::SecretSlice);
            return;
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn expr_referenced_taint(
    expr: &Expr,
    locals: LocalSet<'_>,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> Option<TaintKind> {
    let mut finder = SecretRefFinder {
        locals,
        source_calls,
        source_fields,
        safe_ct_calls,
        found: None,
    };
    finder.visit_expr(expr);
    finder.found
}

fn event_is_short_circuit_method_inner(
    ev: AstEvent<'_>,
    locals: LocalSet<'_>,
    allow_field_access: bool,
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    let expr_matches = |expr: &Expr| -> bool {
        if expr_referenced_taint(expr, locals, source_calls, source_fields, &[])
            == Some(TaintKind::SecretSlice)
        {
            return true;
        }
        if allow_field_access && let LocalSet::Slice(idents) = locals {
            for &ident in idents {
                if expr_targets_ident(expr, ident, true) {
                    return true;
                }
            }
        }
        false
    };

    match ev {
        AstEvent::ExprMethodCall(node) => {
            is_short_circuit_method_ident(&node.method)
                && (expr_matches(&node.receiver) || node.args.iter().any(expr_matches))
        }
        AstEvent::ExprCall(node) => {
            let is_qualified_short_circuit = match node.func.as_ref() {
                Expr::Path(ep) => is_short_circuit_qualified_path(ep),
                _ => false,
            };
            is_qualified_short_circuit && node.args.iter().any(expr_matches)
        }
        _ => false,
    }
}

pub(super) fn event_is_short_circuit_method(
    ev: AstEvent<'_>,
    idents: &[&str],
    allow_field_access: bool,
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    event_is_short_circuit_method_inner(
        ev,
        LocalSet::Slice(idents),
        allow_field_access,
        source_calls,
        source_fields,
    )
}

fn assign_taint(secret_locals: &mut TaintScope, name: &str, kind: Option<TaintKind>) {
    secret_locals.assign_with(name, kind, |old, new| match (old, new) {
        (_, None) => false,
        (Some(TaintKind::SecretSlice), Some(TaintKind::BitwiseAccumulator)) => false,
        (_, Some(_)) => true,
    });
}

fn pat_plain_ident_name(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) if pi.subpat.is_none() => Some(pi.ident.to_string()),
        Pat::Paren(pp) => pat_plain_ident_name(&pp.pat),
        Pat::Type(pt) => pat_plain_ident_name(&pt.pat),
        _ => None,
    }
}

fn bind_pat_taint(
    secret_locals: &mut TaintScope,
    pat: &Pat,
    kind: Option<TaintKind>,
    source_fields: &[&str],
) {
    if kind.is_none() && !source_fields.is_empty() {
        bind_pat_with_source_fields(secret_locals, pat, source_fields);
        return;
    }
    let mut names = Vec::new();
    collect_pat_idents(pat, &mut names);
    for name in names {
        secret_locals.bind(name, kind);
    }
}

fn bind_pat_with_source_fields(secret_locals: &mut TaintScope, pat: &Pat, source_fields: &[&str]) {
    match pat {
        Pat::Struct(ps) => {
            for field in &ps.fields {
                let is_secret_field = matches!(
                    &field.member,
                    Member::Named(id) if source_fields.iter().any(|&f| id == f)
                );
                if is_secret_field {
                    let mut names = Vec::new();
                    collect_pat_idents(&field.pat, &mut names);
                    for name in names {
                        secret_locals.bind(name, Some(TaintKind::SecretSlice));
                    }
                } else {
                    bind_pat_with_source_fields(secret_locals, &field.pat, source_fields);
                }
            }
        }
        Pat::Reference(pr) => {
            bind_pat_with_source_fields(secret_locals, &pr.pat, source_fields);
        }
        Pat::Type(pt) => {
            bind_pat_with_source_fields(secret_locals, &pt.pat, source_fields);
        }
        Pat::Paren(pp) => {
            bind_pat_with_source_fields(secret_locals, &pp.pat, source_fields);
        }
        Pat::Tuple(pt) => {
            for elem in &pt.elems {
                bind_pat_with_source_fields(secret_locals, elem, source_fields);
            }
        }
        Pat::TupleStruct(pts) => {
            for elem in &pts.elems {
                bind_pat_with_source_fields(secret_locals, elem, source_fields);
            }
        }
        Pat::Or(po) => {
            for case in &po.cases {
                bind_pat_with_source_fields(secret_locals, case, source_fields);
            }
        }
        _ => {
            let mut names = Vec::new();
            collect_pat_idents(pat, &mut names);
            for name in names {
                secret_locals.bind(name, None);
            }
        }
    }
}

/// يحدّث حالة التلوّث لهدف إسناد `Expr::Assign` (معرّف مباشر، تفكيك صف/مصفوفة/بنية، أو فهرسة).
fn apply_assign_lhs_taint(secret_locals: &mut TaintScope, lhs: &Expr, rhs_kind: Option<TaintKind>) {
    let lhs = unwrap_transparent_expr(lhs);
    match lhs {
        Expr::Path(ep) => {
            if let Some(id) = ep.path.get_ident() {
                assign_taint(secret_locals, &id.to_string(), rhs_kind);
            }
        }
        Expr::Tuple(et) => {
            for elem in &et.elems {
                apply_assign_lhs_taint(secret_locals, elem, rhs_kind);
            }
        }
        Expr::Array(ea) => {
            for elem in &ea.elems {
                apply_assign_lhs_taint(secret_locals, elem, rhs_kind);
            }
        }
        Expr::Struct(es) => {
            for field in &es.fields {
                apply_assign_lhs_taint(secret_locals, &field.expr, rhs_kind);
            }
        }
        Expr::Call(ec) => {
            // تفكيك بنية صفية في الإسناد مثل `Wrapper(x) = ...`
            for arg in &ec.args {
                apply_assign_lhs_taint(secret_locals, arg, rhs_kind);
            }
        }
        Expr::Index(ix) => {
            // كتابة عنصر سري في مصفوفة/شريحة (`buf[i] = secret`) تلوّث المخزن،
            // لكن كتابة قيمة غير سرية في عنصر واحد لا تطهّر بقية العناصر.
            if rhs_kind.is_some()
                && let Some(id) = expr_target_plain_ident(&ix.expr)
            {
                assign_taint(secret_locals, &id.to_string(), Some(TaintKind::SecretSlice));
            }
        }
        _ => {}
    }
}

/// محلّل تلوّث موحّد مقسّم النطاقات ومطبوع (`SecretSlice` مقابل `BitwiseAccumulator`)
/// يتتبّع المعاملات البذرية (`seed_idents`) ومصادر الأسرار (`source_calls`, `source_fields`)
/// ويستثني المصارف ثابتة الزمن (`safe_ct_calls`).
struct TaintAnalyzer<'a> {
    source_calls: &'a [&'a str],
    source_fields: &'a [&'a str],
    safe_ct_calls: &'a [&'a str],
    file_source: Option<&'a ParsedSource>,
}

impl<'a> TaintAnalyzer<'a> {
    fn new(
        source_calls: &'a [&'a str],
        source_fields: &'a [&'a str],
        safe_ct_calls: &'a [&'a str],
        file_source: Option<&'a ParsedSource>,
    ) -> Self {
        Self {
            source_calls,
            source_fields,
            safe_ct_calls,
            file_source,
        }
    }

    fn classify_expr(&self, expr: &Expr, secret_locals: &TaintScope) -> Option<TaintKind> {
        if expr_is_len_call(expr) || expr_is_direct_safe_ct_call(expr, self.safe_ct_calls) {
            return None;
        }
        let unwrapped = unwrap_transparent_expr(expr);
        if let Some(inner) = expr_is_black_box_arg(unwrapped) {
            return self.classify_expr(inner, secret_locals);
        }
        match unwrapped {
            Expr::Path(ep) => ep
                .path
                .get_ident()
                .and_then(|id| secret_locals.lookup(id).flatten()),
            Expr::Field(ef) => {
                if matches!(
                    &ef.member,
                    Member::Named(id) if self.source_fields.iter().any(|&f| id == f)
                ) {
                    Some(TaintKind::SecretSlice)
                } else {
                    self.classify_expr(&ef.base, secret_locals)
                }
            }
            Expr::Cast(ec) => self.classify_expr(&ec.expr, secret_locals),
            Expr::MethodCall(mc) => {
                if (mc.method == "len" || mc.method == "is_empty") && mc.args.is_empty() {
                    return None;
                }
                if is_transparent_slice_method(&mc.method) {
                    return self.classify_expr(&mc.receiver, secret_locals);
                }
                if (mc.method == "fold" || mc.method == "rfold") && mc.args.len() == 2 {
                    let touches_taint = self.expr_references_taint(&mc.receiver, secret_locals)
                        || self.expr_references_taint(&mc.args[0], secret_locals)
                        || self.expr_references_taint(&mc.args[1], secret_locals);
                    if touches_taint {
                        return if expr_contains_bitwise_accum_op(&mc.args[1]) {
                            Some(TaintKind::BitwiseAccumulator)
                        } else {
                            Some(TaintKind::SecretSlice)
                        };
                    }
                    return None;
                }
                if mc.method == "reduce" && mc.args.len() == 1 {
                    let touches_taint = self.expr_references_taint(&mc.receiver, secret_locals)
                        || self.expr_references_taint(&mc.args[0], secret_locals);
                    if touches_taint {
                        return if expr_contains_bitwise_accum_op(&mc.args[0]) {
                            Some(TaintKind::BitwiseAccumulator)
                        } else {
                            Some(TaintKind::SecretSlice)
                        };
                    }
                    return None;
                }
                if (mc.method == "unwrap_or" && mc.args.len() == 1)
                    || (mc.method == "unwrap_or_default" && mc.args.is_empty())
                    || (mc.method == "unwrap_or_else" && mc.args.len() == 1)
                {
                    let recv_kind = self.classify_expr(&mc.receiver, secret_locals);
                    let default_is_secret = mc.args.first().is_some_and(|arg| {
                        self.classify_expr(arg, secret_locals) == Some(TaintKind::SecretSlice)
                    });
                    if recv_kind == Some(TaintKind::BitwiseAccumulator) && !default_is_secret {
                        return Some(TaintKind::BitwiseAccumulator);
                    }
                }
                if self.source_calls.iter().any(|&c| mc.method == c) {
                    return Some(TaintKind::SecretSlice);
                }
                expr_referenced_taint(
                    unwrapped,
                    LocalSet::Stack(secret_locals),
                    self.source_calls,
                    self.source_fields,
                    self.safe_ct_calls,
                )
            }
            Expr::Call(ec) => {
                if expr_call_last_ident_in(ec, &["fold", "rfold"]) && ec.args.len() == 3 {
                    let touches_taint = self.expr_references_taint(&ec.args[0], secret_locals)
                        || self.expr_references_taint(&ec.args[1], secret_locals)
                        || self.expr_references_taint(&ec.args[2], secret_locals);
                    if touches_taint {
                        return if expr_contains_bitwise_accum_op(&ec.args[2]) {
                            Some(TaintKind::BitwiseAccumulator)
                        } else {
                            Some(TaintKind::SecretSlice)
                        };
                    }
                    return None;
                }
                if expr_call_last_ident_in(ec, &["reduce"]) && ec.args.len() == 2 {
                    let touches_taint = self.expr_references_taint(&ec.args[0], secret_locals)
                        || self.expr_references_taint(&ec.args[1], secret_locals);
                    if touches_taint {
                        return if expr_contains_bitwise_accum_op(&ec.args[1]) {
                            Some(TaintKind::BitwiseAccumulator)
                        } else {
                            Some(TaintKind::SecretSlice)
                        };
                    }
                    return None;
                }
                if expr_call_last_ident_in(ec, self.source_calls) {
                    return Some(TaintKind::SecretSlice);
                }
                expr_referenced_taint(
                    unwrapped,
                    LocalSet::Stack(secret_locals),
                    self.source_calls,
                    self.source_fields,
                    self.safe_ct_calls,
                )
            }
            Expr::Binary(bin)
                if matches!(
                    bin.op,
                    BinOp::BitOr(_)
                        | BinOp::BitXor(_)
                        | BinOp::BitAnd(_)
                        | BinOp::Shl(_)
                        | BinOp::Shr(_)
                ) =>
            {
                let lhs = self.classify_expr(&bin.left, secret_locals);
                let rhs = self.classify_expr(&bin.right, secret_locals);
                match (lhs, rhs) {
                    (Some(TaintKind::SecretSlice), _) | (_, Some(TaintKind::SecretSlice)) => {
                        Some(TaintKind::SecretSlice)
                    }
                    (Some(TaintKind::BitwiseAccumulator), _)
                    | (_, Some(TaintKind::BitwiseAccumulator)) => {
                        Some(TaintKind::BitwiseAccumulator)
                    }
                    (None, None) => None,
                }
            }
            _ => expr_referenced_taint(
                unwrapped,
                LocalSet::Stack(secret_locals),
                self.source_calls,
                self.source_fields,
                self.safe_ct_calls,
            ),
        }
    }

    fn expr_references_taint(&self, expr: &Expr, secret_locals: &TaintScope) -> bool {
        if let Expr::Let(el) = unwrap_transparent_expr(expr) {
            return self.expr_references_taint(&el.expr, secret_locals);
        }
        expr_referenced_taint(
            expr,
            LocalSet::Stack(secret_locals),
            self.source_calls,
            self.source_fields,
            self.safe_ct_calls,
        )
        .is_some()
    }

    fn is_disallowed_taint(kind: Option<TaintKind>, loop_depth: usize) -> bool {
        match kind {
            Some(TaintKind::SecretSlice) => true,
            Some(TaintKind::BitwiseAccumulator) => loop_depth > 0,
            None => false,
        }
    }

    fn binary_eq_hits_secret(
        &self,
        node: &syn::ExprBinary,
        secret_locals: &TaintScope,
        loop_depth: usize,
    ) -> bool {
        if !matches!(
            node.op,
            BinOp::Eq(_) | BinOp::Ne(_) | BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_)
        ) {
            return false;
        }
        let left_kind = self.classify_expr(&node.left, secret_locals);
        let right_kind = self.classify_expr(&node.right, secret_locals);
        Self::is_disallowed_taint(left_kind, loop_depth)
            || Self::is_disallowed_taint(right_kind, loop_depth)
    }

    fn method_call_hits_short_circuit(
        &self,
        mc: &ExprMethodCall,
        secret_locals: &TaintScope,
        loop_depth: usize,
    ) -> bool {
        if !is_short_circuit_method_ident(&mc.method) {
            return false;
        }
        Self::is_disallowed_taint(self.classify_expr(&mc.receiver, secret_locals), loop_depth)
            || mc.args.iter().any(|arg| {
                Self::is_disallowed_taint(self.classify_expr(arg, secret_locals), loop_depth)
            })
    }

    fn call_hits_short_circuit(
        &self,
        ec: &ExprCall,
        secret_locals: &TaintScope,
        loop_depth: usize,
    ) -> bool {
        let is_qualified_short_circuit = match ec.func.as_ref() {
            Expr::Path(ep) => is_short_circuit_qualified_path(ep),
            _ => false,
        };
        is_qualified_short_circuit
            && ec.args.iter().any(|arg| {
                Self::is_disallowed_taint(self.classify_expr(arg, secret_locals), loop_depth)
            })
    }

    fn expr_direct_short_circuit(
        &self,
        expr: &Expr,
        secret_locals: &TaintScope,
        loop_depth: usize,
    ) -> bool {
        any_in_expr(expr, |ev| match ev {
            AstEvent::ExprBinary(node) => {
                self.binary_eq_hits_secret(node, secret_locals, loop_depth)
            }
            AstEvent::ExprMethodCall(mc) => {
                self.method_call_hits_short_circuit(mc, secret_locals, loop_depth)
            }
            AstEvent::ExprCall(ec) => self.call_hits_short_circuit(ec, secret_locals, loop_depth),
            _ => false,
        })
    }

    fn macro_tokens_have_short_circuit(
        &self,
        tokens: &proc_macro2::TokenStream,
        secret_locals: &mut TaintScope,
        loop_depth: usize,
        visited: &mut HashSet<usize>,
        helper_depth: usize,
    ) -> bool {
        let mut macro_scope = secret_locals.push_scope();
        walk_macro_tokens(tokens, MacroWalkOptions::EXPRS_AND_STMTS, &mut |item| {
            let matched = match item {
                MacroTokenItem::Expr(expr) => self.expr_has_short_circuit(
                    expr,
                    &mut macro_scope,
                    loop_depth,
                    visited,
                    helper_depth,
                ),
                MacroTokenItem::Stmt(stmt) => self.stmt_has_short_circuit(
                    stmt,
                    &mut macro_scope,
                    loop_depth,
                    visited,
                    helper_depth,
                ),
                MacroTokenItem::Block(_)
                | MacroTokenItem::File(_)
                | MacroTokenItem::TokenTrees(_) => false,
            };
            if matched {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
        .is_break()
    }

    fn item_has_short_circuit(
        &self,
        item: &syn::Item,
        secret_locals: &mut TaintScope,
        loop_depth: usize,
        visited: &mut HashSet<usize>,
        helper_depth: usize,
    ) -> bool {
        match item {
            syn::Item::Fn(item_fn) => {
                let mut fn_scope = secret_locals.push_scope();
                for input in &item_fn.sig.inputs {
                    match input {
                        syn::FnArg::Receiver(_) => {
                            fn_scope.bind("self".to_string(), Some(TaintKind::SecretSlice));
                        }
                        syn::FnArg::Typed(pat_ty) => {
                            bind_pat_taint(
                                &mut fn_scope,
                                &pat_ty.pat,
                                Some(TaintKind::SecretSlice),
                                self.source_fields,
                            );
                        }
                    }
                }
                self.block_has_short_circuit(
                    &item_fn.block,
                    &mut fn_scope,
                    loop_depth,
                    visited,
                    helper_depth,
                )
            }
            syn::Item::Impl(item_impl) => {
                for impl_item in &item_impl.items {
                    match impl_item {
                        syn::ImplItem::Fn(method) => {
                            let mut fn_scope = secret_locals.push_scope();
                            for input in &method.sig.inputs {
                                match input {
                                    syn::FnArg::Receiver(_) => {
                                        fn_scope
                                            .bind("self".to_string(), Some(TaintKind::SecretSlice));
                                    }
                                    syn::FnArg::Typed(pat_ty) => {
                                        bind_pat_taint(
                                            &mut fn_scope,
                                            &pat_ty.pat,
                                            Some(TaintKind::SecretSlice),
                                            self.source_fields,
                                        );
                                    }
                                }
                            }
                            if self.block_has_short_circuit(
                                &method.block,
                                &mut fn_scope,
                                loop_depth,
                                visited,
                                helper_depth,
                            ) {
                                return true;
                            }
                        }
                        syn::ImplItem::Macro(m)
                            if self.macro_tokens_have_short_circuit(
                                &m.mac.tokens,
                                secret_locals,
                                loop_depth,
                                visited,
                                helper_depth,
                            ) =>
                        {
                            return true;
                        }
                        _ => {}
                    }
                }
                false
            }
            syn::Item::Mod(item_mod) => {
                if let Some((_, sub_items)) = &item_mod.content {
                    for sub_item in sub_items {
                        if self.item_has_short_circuit(
                            sub_item,
                            secret_locals,
                            loop_depth,
                            visited,
                            helper_depth,
                        ) {
                            return true;
                        }
                    }
                }
                false
            }
            syn::Item::Trait(item_trait) => {
                for trait_item in &item_trait.items {
                    match trait_item {
                        syn::TraitItem::Fn(method) => {
                            if let Some(default_block) = &method.default {
                                let mut fn_scope = secret_locals.push_scope();
                                for input in &method.sig.inputs {
                                    match input {
                                        syn::FnArg::Receiver(_) => {
                                            fn_scope.bind(
                                                "self".to_string(),
                                                Some(TaintKind::SecretSlice),
                                            );
                                        }
                                        syn::FnArg::Typed(pat_ty) => {
                                            bind_pat_taint(
                                                &mut fn_scope,
                                                &pat_ty.pat,
                                                Some(TaintKind::SecretSlice),
                                                self.source_fields,
                                            );
                                        }
                                    }
                                }
                                if self.block_has_short_circuit(
                                    default_block,
                                    &mut fn_scope,
                                    loop_depth,
                                    visited,
                                    helper_depth,
                                ) {
                                    return true;
                                }
                            }
                        }
                        syn::TraitItem::Macro(m)
                            if self.macro_tokens_have_short_circuit(
                                &m.mac.tokens,
                                secret_locals,
                                loop_depth,
                                visited,
                                helper_depth,
                            ) =>
                        {
                            return true;
                        }
                        _ => {}
                    }
                }
                false
            }
            syn::Item::Macro(item_macro) => self.macro_tokens_have_short_circuit(
                &item_macro.mac.tokens,
                secret_locals,
                loop_depth,
                visited,
                helper_depth,
            ),
            _ => false,
        }
    }

    fn expr_has_tainted_range(&self, expr: &Expr, secret_locals: &TaintScope) -> bool {
        any_in_expr(expr, |ev| {
            let AstEvent::ExprRange(range) = ev else {
                return false;
            };
            range
                .start
                .as_deref()
                .is_some_and(|s| self.expr_references_taint(s, secret_locals))
                || range
                    .end
                    .as_deref()
                    .is_some_and(|e| self.expr_references_taint(e, secret_locals))
        })
    }

    fn same_file_helper_has_short_circuit(
        &self,
        callee_name: &str,
        receiver_tainted: bool,
        arg_taints: &[bool],
        visited: &mut HashSet<usize>,
        helper_depth: usize,
    ) -> bool {
        let Some(parsed) = self.file_source else {
            return false;
        };
        if helper_depth >= MAX_HELPER_DEPTH {
            return false;
        }
        if self.safe_ct_calls.contains(&callee_name) || self.source_calls.contains(&callee_name) {
            return false;
        }
        if !receiver_tainted && !arg_taints.iter().any(|&t| t) {
            return false;
        }

        for helper_body in parsed.fn_bodies(callee_name) {
            let block_id = std::ptr::from_ref(helper_body.block) as usize;
            if !visited.insert(block_id) {
                continue;
            }
            let mut helper_scope: TaintScope = ScopeStack::new();
            if let Some(sig) = helper_body.sig {
                let mut arg_idx = 0usize;
                for input in &sig.inputs {
                    match input {
                        syn::FnArg::Receiver(_) => {
                            let tainted = if receiver_tainted {
                                true
                            } else {
                                let t = arg_taints.get(arg_idx).copied().unwrap_or(false);
                                arg_idx += 1;
                                t
                            };
                            if tainted {
                                helper_scope
                                    .bind("self".to_string(), Some(TaintKind::SecretSlice));
                            }
                        }
                        syn::FnArg::Typed(pat_ty) => {
                            let tainted = arg_taints.get(arg_idx).copied().unwrap_or(false);
                            arg_idx += 1;
                            bind_pat_taint(
                                &mut helper_scope,
                                &pat_ty.pat,
                                tainted.then_some(TaintKind::SecretSlice),
                                self.source_fields,
                            );
                        }
                    }
                }
            }
            let hit = self.block_has_short_circuit(
                helper_body.block,
                &mut helper_scope,
                0,
                visited,
                helper_depth + 1,
            );
            visited.remove(&block_id);
            if hit {
                return true;
            }
        }
        false
    }

    fn stmt_has_short_circuit(
        &self,
        stmt: &Stmt,
        secret_locals: &mut TaintScope,
        loop_depth: usize,
        visited: &mut HashSet<usize>,
        helper_depth: usize,
    ) -> bool {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if self.expr_has_short_circuit(
                        &init.expr,
                        secret_locals,
                        loop_depth,
                        visited,
                        helper_depth,
                    ) {
                        return true;
                    }
                    if let Some((_, diverge)) = &init.diverge {
                        if self.expr_references_taint(&init.expr, secret_locals) {
                            return true;
                        }
                        let mut diverge_scope = secret_locals.push_scope();
                        if self.expr_has_short_circuit(
                            diverge,
                            &mut diverge_scope,
                            loop_depth,
                            visited,
                            helper_depth,
                        ) {
                            return true;
                        }
                    }
                }
                let kind = local
                    .init
                    .as_ref()
                    .and_then(|init| self.classify_expr(&init.expr, secret_locals));
                bind_pat_taint(secret_locals, &local.pat, kind, self.source_fields);
                false
            }
            Stmt::Expr(expr, _) => {
                self.expr_has_short_circuit(expr, secret_locals, loop_depth, visited, helper_depth)
            }
            Stmt::Macro(m) => self.macro_tokens_have_short_circuit(
                &m.mac.tokens,
                secret_locals,
                loop_depth,
                visited,
                helper_depth,
            ),
            Stmt::Item(item) => {
                self.item_has_short_circuit(item, secret_locals, loop_depth, visited, helper_depth)
            }
        }
    }

    fn block_has_short_circuit(
        &self,
        block: &Block,
        secret_locals: &mut TaintScope,
        loop_depth: usize,
        visited: &mut HashSet<usize>,
        helper_depth: usize,
    ) -> bool {
        let mut local_closures: Vec<(String, &syn::ExprClosure)> = Vec::new();
        for stmt in &block.stmts {
            if self.stmt_has_short_circuit(stmt, secret_locals, loop_depth, visited, helper_depth) {
                return true;
            }
            if !local_closures.is_empty()
                && self.stmt_invokes_local_closure_with_taint(
                    stmt,
                    &local_closures,
                    secret_locals,
                    loop_depth,
                    visited,
                    helper_depth,
                )
            {
                return true;
            }
            if let Stmt::Local(local) = stmt
                && let Some(init) = &local.init
                && let Expr::Closure(ec) = unwrap_transparent_expr(&init.expr)
                && let Some(name) = pat_plain_ident_name(&local.pat)
            {
                local_closures.push((name, ec));
            }
        }
        false
    }

    fn stmt_invokes_local_closure_with_taint(
        &self,
        stmt: &Stmt,
        local_closures: &[(String, &syn::ExprClosure)],
        secret_locals: &mut TaintScope,
        loop_depth: usize,
        visited: &mut HashSet<usize>,
        helper_depth: usize,
    ) -> bool {
        let mut scan_expr = |expr: &Expr| -> bool {
            let mut hit = false;
            let _ = any_in_expr(expr, |ev| {
                if !hit
                    && let AstEvent::ExprCall(ec) = ev
                    && let Some(callee_ident) = expr_target_plain_ident(&ec.func)
                {
                    let callee_name = callee_ident.to_string();
                    if let Some((_, closure)) = local_closures
                        .iter()
                        .rev()
                        .find(|(name, _)| *name == callee_name)
                    {
                        let arg_kinds: Vec<Option<TaintKind>> = ec
                            .args
                            .iter()
                            .map(|arg| self.classify_expr(arg, secret_locals))
                            .collect();
                        if arg_kinds.iter().any(Option::is_some) {
                            let mut closure_scope = secret_locals.push_scope();
                            for (idx, pat) in closure.inputs.iter().enumerate() {
                                let kind = arg_kinds.get(idx).copied().flatten();
                                bind_pat_taint(&mut closure_scope, pat, kind, self.source_fields);
                            }
                            if self.expr_has_short_circuit(
                                &closure.body,
                                &mut closure_scope,
                                loop_depth,
                                visited,
                                helper_depth,
                            ) {
                                hit = true;
                            }
                        }
                    }
                }
                hit
            });
            hit
        };
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if scan_expr(&init.expr) {
                        return true;
                    }
                    if let Some((_, diverge)) = &init.diverge
                        && scan_expr(diverge)
                    {
                        return true;
                    }
                }
                false
            }
            Stmt::Expr(expr, _) => scan_expr(expr),
            _ => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_iter_closure_body(
        &self,
        closure_expr: &Expr,
        iter_kind: Option<TaintKind>,
        has_acc_param: bool,
        secret_locals: &mut TaintScope,
        loop_depth: usize,
        visited: &mut HashSet<usize>,
        helper_depth: usize,
    ) -> bool {
        if let Expr::Closure(ec) = unwrap_transparent_expr(closure_expr) {
            let mut closure_scope = secret_locals.push_scope();
            for (idx, pat) in ec.inputs.iter().enumerate() {
                let param_kind = if has_acc_param && idx == 0 {
                    iter_kind.map(|_| TaintKind::BitwiseAccumulator)
                } else {
                    iter_kind
                };
                bind_pat_taint(&mut closure_scope, pat, param_kind, self.source_fields);
            }
            let inner_depth = if iter_kind.is_some() {
                loop_depth + 1
            } else {
                loop_depth
            };
            self.expr_has_short_circuit(
                &ec.body,
                &mut closure_scope,
                inner_depth,
                visited,
                helper_depth,
            )
        } else {
            self.expr_has_short_circuit(
                closure_expr,
                secret_locals,
                loop_depth,
                visited,
                helper_depth,
            )
        }
    }

    fn expr_has_short_circuit(
        &self,
        expr: &Expr,
        secret_locals: &mut TaintScope,
        loop_depth: usize,
        visited: &mut HashSet<usize>,
        helper_depth: usize,
    ) -> bool {
        match expr {
            Expr::Block(eb) => {
                let mut inner_scope = secret_locals.push_scope();
                self.block_has_short_circuit(
                    &eb.block,
                    &mut inner_scope,
                    loop_depth,
                    visited,
                    helper_depth,
                )
            }
            Expr::Unsafe(eu) => {
                let mut inner_scope = secret_locals.push_scope();
                self.block_has_short_circuit(
                    &eu.block,
                    &mut inner_scope,
                    loop_depth,
                    visited,
                    helper_depth,
                )
            }
            Expr::If(eif) => {
                {
                    let mut cond_scope = secret_locals.push_scope();
                    if self.expr_references_taint(&eif.cond, &cond_scope) {
                        return true;
                    }
                    if self.expr_has_short_circuit(
                        &eif.cond,
                        &mut cond_scope,
                        loop_depth,
                        visited,
                        helper_depth,
                    ) {
                        return true;
                    }
                    if self.block_has_short_circuit(
                        &eif.then_branch,
                        &mut cond_scope,
                        loop_depth,
                        visited,
                        helper_depth,
                    ) {
                        return true;
                    }
                }
                if let Some((_, else_branch)) = &eif.else_branch {
                    let mut else_scope = secret_locals.push_scope();
                    if self.expr_has_short_circuit(
                        else_branch,
                        &mut else_scope,
                        loop_depth,
                        visited,
                        helper_depth,
                    ) {
                        return true;
                    }
                }
                false
            }
            Expr::Let(el) => {
                if self.expr_has_short_circuit(
                    &el.expr,
                    secret_locals,
                    loop_depth,
                    visited,
                    helper_depth,
                ) {
                    return true;
                }
                let kind = self.classify_expr(&el.expr, secret_locals);
                bind_pat_taint(secret_locals, &el.pat, kind, self.source_fields);
                false
            }
            Expr::Match(em) => {
                if self.expr_references_taint(&em.expr, secret_locals) {
                    return true;
                }
                if self.expr_has_short_circuit(
                    &em.expr,
                    secret_locals,
                    loop_depth,
                    visited,
                    helper_depth,
                ) {
                    return true;
                }
                let scrutinee_kind = self.classify_expr(&em.expr, secret_locals);
                for arm in &em.arms {
                    let mut arm_scope = secret_locals.push_scope();
                    bind_pat_taint(&mut arm_scope, &arm.pat, scrutinee_kind, self.source_fields);
                    if let Some((_, guard)) = &arm.guard {
                        if self.expr_references_taint(guard, &arm_scope) {
                            return true;
                        }
                        if self.expr_has_short_circuit(
                            guard,
                            &mut arm_scope,
                            loop_depth,
                            visited,
                            helper_depth,
                        ) {
                            return true;
                        }
                    }
                    if self.expr_has_short_circuit(
                        &arm.body,
                        &mut arm_scope,
                        loop_depth,
                        visited,
                        helper_depth,
                    ) {
                        return true;
                    }
                }
                false
            }
            Expr::Loop(el) => {
                let mut loop_scope = secret_locals.push_scope();
                self.block_has_short_circuit(
                    &el.body,
                    &mut loop_scope,
                    loop_depth + 1,
                    visited,
                    helper_depth,
                )
            }
            Expr::While(ew) => {
                let mut cond_scope = secret_locals.push_scope();
                if self.expr_references_taint(&ew.cond, &cond_scope) {
                    return true;
                }
                if self.expr_has_short_circuit(
                    &ew.cond,
                    &mut cond_scope,
                    loop_depth + 1,
                    visited,
                    helper_depth,
                ) {
                    return true;
                }
                self.block_has_short_circuit(
                    &ew.body,
                    &mut cond_scope,
                    loop_depth + 1,
                    visited,
                    helper_depth,
                )
            }
            Expr::ForLoop(ef) => {
                if self.expr_has_tainted_range(&ef.expr, secret_locals) {
                    return true;
                }
                if self.expr_has_short_circuit(
                    &ef.expr,
                    secret_locals,
                    loop_depth,
                    visited,
                    helper_depth,
                ) {
                    return true;
                }
                let iter_kind = self.classify_expr(&ef.expr, secret_locals);
                let mut body_scope = secret_locals.push_scope();
                bind_pat_taint(&mut body_scope, &ef.pat, iter_kind, self.source_fields);
                self.block_has_short_circuit(
                    &ef.body,
                    &mut body_scope,
                    loop_depth + 1,
                    visited,
                    helper_depth,
                )
            }
            Expr::Closure(ec) => {
                let mut closure_scope = secret_locals.push_scope();
                for pat in &ec.inputs {
                    bind_pat_taint(&mut closure_scope, pat, None, self.source_fields);
                }
                self.expr_has_short_circuit(
                    &ec.body,
                    &mut closure_scope,
                    loop_depth,
                    visited,
                    helper_depth,
                )
            }
            Expr::Assign(assign) => {
                if self.expr_has_short_circuit(
                    &assign.left,
                    secret_locals,
                    loop_depth,
                    visited,
                    helper_depth,
                ) || self.expr_has_short_circuit(
                    &assign.right,
                    secret_locals,
                    loop_depth,
                    visited,
                    helper_depth,
                ) {
                    return true;
                }
                let rhs_kind = if loop_depth > 0
                    && let Some(lhs_id) = expr_target_plain_ident(&assign.left)
                    && expr_contains_bitwise_accum_op(&assign.right)
                    && expr_contains_ident(&assign.right, &lhs_id.to_string())
                    && self.expr_references_taint(&assign.right, secret_locals)
                {
                    Some(TaintKind::BitwiseAccumulator)
                } else {
                    self.classify_expr(&assign.right, secret_locals)
                };
                apply_assign_lhs_taint(secret_locals, &assign.left, rhs_kind);
                false
            }
            Expr::Binary(bin) => {
                if self.binary_eq_hits_secret(bin, secret_locals, loop_depth) {
                    return true;
                }
                if self.expr_has_short_circuit(
                    &bin.left,
                    secret_locals,
                    loop_depth,
                    visited,
                    helper_depth,
                ) || self.expr_has_short_circuit(
                    &bin.right,
                    secret_locals,
                    loop_depth,
                    visited,
                    helper_depth,
                ) {
                    return true;
                }
                if matches!(bin.op, BinOp::BitOrAssign(_) | BinOp::BitXorAssign(_))
                    && self.classify_expr(&bin.right, secret_locals).is_some()
                {
                    let kind = if loop_depth > 0 {
                        TaintKind::BitwiseAccumulator
                    } else {
                        TaintKind::SecretSlice
                    };
                    apply_assign_lhs_taint(secret_locals, &bin.left, Some(kind));
                } else if matches!(bin.op, BinOp::BitAndAssign(_))
                    && self.classify_expr(&bin.right, secret_locals).is_some()
                {
                    apply_assign_lhs_taint(
                        secret_locals,
                        &bin.left,
                        Some(TaintKind::SecretSlice),
                    );
                }
                false
            }
            Expr::Call(ec) => {
                if self.call_hits_short_circuit(ec, secret_locals, loop_depth) {
                    return true;
                }
                if expr_call_last_ident_in(ec, &["fold", "rfold"]) && ec.args.len() == 3 {
                    if self.expr_has_short_circuit(
                        &ec.args[0],
                        secret_locals,
                        loop_depth,
                        visited,
                        helper_depth,
                    ) || self.expr_has_short_circuit(
                        &ec.args[1],
                        secret_locals,
                        loop_depth,
                        visited,
                        helper_depth,
                    ) {
                        return true;
                    }
                    let iter_kind = self.classify_expr(&ec.args[0], secret_locals);
                    return self.check_iter_closure_body(
                        &ec.args[2],
                        iter_kind,
                        true,
                        secret_locals,
                        loop_depth,
                        visited,
                        helper_depth,
                    );
                }
                if expr_call_last_ident_in(ec, &["reduce"]) && ec.args.len() == 2 {
                    if self.expr_has_short_circuit(
                        &ec.args[0],
                        secret_locals,
                        loop_depth,
                        visited,
                        helper_depth,
                    ) {
                        return true;
                    }
                    let iter_kind = self.classify_expr(&ec.args[0], secret_locals);
                    return self.check_iter_closure_body(
                        &ec.args[1],
                        iter_kind,
                        true,
                        secret_locals,
                        loop_depth,
                        visited,
                        helper_depth,
                    );
                }
                if expr_call_last_ident_in(ec, &["for_each"]) && ec.args.len() == 2 {
                    if self.expr_has_short_circuit(
                        &ec.args[0],
                        secret_locals,
                        loop_depth,
                        visited,
                        helper_depth,
                    ) {
                        return true;
                    }
                    let iter_kind = self.classify_expr(&ec.args[0], secret_locals);
                    return self.check_iter_closure_body(
                        &ec.args[1],
                        iter_kind,
                        false,
                        secret_locals,
                        loop_depth,
                        visited,
                        helper_depth,
                    );
                }
                if let Expr::Closure(closure) = unwrap_transparent_expr(&ec.func) {
                    for arg in &ec.args {
                        if self.expr_has_short_circuit(
                            arg,
                            secret_locals,
                            loop_depth,
                            visited,
                            helper_depth,
                        ) {
                            return true;
                        }
                    }
                    let arg_kinds: Vec<Option<TaintKind>> = ec
                        .args
                        .iter()
                        .map(|arg| self.classify_expr(arg, secret_locals))
                        .collect();
                    let mut closure_scope = secret_locals.push_scope();
                    for (idx, pat) in closure.inputs.iter().enumerate() {
                        let kind = arg_kinds.get(idx).copied().flatten();
                        bind_pat_taint(&mut closure_scope, pat, kind, self.source_fields);
                    }
                    return self.expr_has_short_circuit(
                        &closure.body,
                        &mut closure_scope,
                        loop_depth,
                        visited,
                        helper_depth,
                    );
                }
                if self.expr_has_short_circuit(
                    &ec.func,
                    secret_locals,
                    loop_depth,
                    visited,
                    helper_depth,
                ) {
                    return true;
                }
                let any_tainted_arg_kind = ec
                    .args
                    .iter()
                    .filter(|arg| !matches!(unwrap_transparent_expr(arg), Expr::Closure(_)))
                    .find_map(|arg| self.classify_expr(arg, secret_locals));
                for arg in &ec.args {
                    let hit = if matches!(unwrap_transparent_expr(arg), Expr::Closure(_)) {
                        self.check_iter_closure_body(
                            arg,
                            any_tainted_arg_kind,
                            false,
                            secret_locals,
                            loop_depth,
                            visited,
                            helper_depth,
                        )
                    } else {
                        self.expr_has_short_circuit(
                            arg,
                            secret_locals,
                            loop_depth,
                            visited,
                            helper_depth,
                        )
                    };
                    if hit {
                        return true;
                    }
                }
                if let Expr::Path(ep) = unwrap_transparent_expr(&ec.func)
                    && let Some(callee_seg) = ep.path.segments.last()
                {
                    let arg_taints: Vec<bool> = ec
                        .args
                        .iter()
                        .map(|arg| self.expr_references_taint(arg, secret_locals))
                        .collect();
                    if self.same_file_helper_has_short_circuit(
                        &callee_seg.ident.to_string(),
                        false,
                        &arg_taints,
                        visited,
                        helper_depth,
                    ) {
                        return true;
                    }
                }
                false
            }
            Expr::MethodCall(mc) => {
                if self.method_call_hits_short_circuit(mc, secret_locals, loop_depth) {
                    return true;
                }
                if (mc.method == "fold" || mc.method == "rfold") && mc.args.len() == 2 {
                    if self.expr_has_short_circuit(
                        &mc.receiver,
                        secret_locals,
                        loop_depth,
                        visited,
                        helper_depth,
                    ) || self.expr_has_short_circuit(
                        &mc.args[0],
                        secret_locals,
                        loop_depth,
                        visited,
                        helper_depth,
                    ) {
                        return true;
                    }
                    let iter_kind = self.classify_expr(&mc.receiver, secret_locals);
                    return self.check_iter_closure_body(
                        &mc.args[1],
                        iter_kind,
                        true,
                        secret_locals,
                        loop_depth,
                        visited,
                        helper_depth,
                    );
                }
                if mc.method == "reduce" && mc.args.len() == 1 {
                    if self.expr_has_short_circuit(
                        &mc.receiver,
                        secret_locals,
                        loop_depth,
                        visited,
                        helper_depth,
                    ) {
                        return true;
                    }
                    let iter_kind = self.classify_expr(&mc.receiver, secret_locals);
                    return self.check_iter_closure_body(
                        &mc.args[0],
                        iter_kind,
                        true,
                        secret_locals,
                        loop_depth,
                        visited,
                        helper_depth,
                    );
                }
                if mc.method == "for_each" && mc.args.len() == 1 {
                    if self.expr_has_short_circuit(
                        &mc.receiver,
                        secret_locals,
                        loop_depth,
                        visited,
                        helper_depth,
                    ) {
                        return true;
                    }
                    let iter_kind = self.classify_expr(&mc.receiver, secret_locals);
                    return self.check_iter_closure_body(
                        &mc.args[0],
                        iter_kind,
                        false,
                        secret_locals,
                        loop_depth,
                        visited,
                        helper_depth,
                    );
                }
                if self.expr_has_short_circuit(
                    &mc.receiver,
                    secret_locals,
                    loop_depth,
                    visited,
                    helper_depth,
                ) {
                    return true;
                }
                let receiver_kind = self.classify_expr(&mc.receiver, secret_locals);
                for arg in &mc.args {
                    let hit = if matches!(unwrap_transparent_expr(arg), Expr::Closure(_)) {
                        self.check_iter_closure_body(
                            arg,
                            receiver_kind,
                            false,
                            secret_locals,
                            loop_depth,
                            visited,
                            helper_depth,
                        )
                    } else {
                        self.expr_has_short_circuit(
                            arg,
                            secret_locals,
                            loop_depth,
                            visited,
                            helper_depth,
                        )
                    };
                    if hit {
                        return true;
                    }
                }
                let receiver_tainted = self.expr_references_taint(&mc.receiver, secret_locals);
                let arg_taints: Vec<bool> = mc
                    .args
                    .iter()
                    .map(|arg| self.expr_references_taint(arg, secret_locals))
                    .collect();
                self.same_file_helper_has_short_circuit(
                    &mc.method.to_string(),
                    receiver_tainted,
                    &arg_taints,
                    visited,
                    helper_depth,
                )
            }
            Expr::Paren(ep) => self.expr_has_short_circuit(
                &ep.expr,
                secret_locals,
                loop_depth,
                visited,
                helper_depth,
            ),
            Expr::Group(eg) => self.expr_has_short_circuit(
                &eg.expr,
                secret_locals,
                loop_depth,
                visited,
                helper_depth,
            ),
            Expr::Unary(eu) => self.expr_has_short_circuit(
                &eu.expr,
                secret_locals,
                loop_depth,
                visited,
                helper_depth,
            ),
            Expr::Reference(er) => self.expr_has_short_circuit(
                &er.expr,
                secret_locals,
                loop_depth,
                visited,
                helper_depth,
            ),
            Expr::Try(et) => {
                if loop_depth > 0 && self.expr_references_taint(&et.expr, secret_locals) {
                    return true;
                }
                self.expr_has_short_circuit(
                    &et.expr,
                    secret_locals,
                    loop_depth,
                    visited,
                    helper_depth,
                )
            }
            Expr::Cast(ec) => self.expr_has_short_circuit(
                &ec.expr,
                secret_locals,
                loop_depth,
                visited,
                helper_depth,
            ),
            Expr::Return(er) => er.expr.as_deref().is_some_and(|e| {
                self.expr_has_short_circuit(e, secret_locals, loop_depth, visited, helper_depth)
            }),
            Expr::Break(eb) => eb.expr.as_deref().is_some_and(|e| {
                self.expr_has_short_circuit(e, secret_locals, loop_depth, visited, helper_depth)
            }),
            Expr::Field(ef) => self.expr_has_short_circuit(
                &ef.base,
                secret_locals,
                loop_depth,
                visited,
                helper_depth,
            ),
            Expr::Index(ei) => {
                if self.expr_references_taint(&ei.index, secret_locals) {
                    return true;
                }
                self.expr_has_short_circuit(
                    &ei.expr,
                    secret_locals,
                    loop_depth,
                    visited,
                    helper_depth,
                ) || self.expr_has_short_circuit(
                    &ei.index,
                    secret_locals,
                    loop_depth,
                    visited,
                    helper_depth,
                )
            }
            Expr::Tuple(et) => et.elems.iter().any(|e| {
                self.expr_has_short_circuit(e, secret_locals, loop_depth, visited, helper_depth)
            }),
            Expr::Array(ea) => ea.elems.iter().any(|e| {
                self.expr_has_short_circuit(e, secret_locals, loop_depth, visited, helper_depth)
            }),
            Expr::Macro(em) => self.macro_tokens_have_short_circuit(
                &em.mac.tokens,
                secret_locals,
                loop_depth,
                visited,
                helper_depth,
            ),
            _ => self.expr_direct_short_circuit(expr, secret_locals, loop_depth),
        }
    }
}

pub(super) fn has_short_circuit_on_tainted_bindings_with_source(
    block: &Block,
    file_source: Option<&ParsedSource>,
    seed_idents: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    let mut secret_locals: TaintScope = ScopeStack::new();
    for &ident in seed_idents {
        secret_locals.bind(ident.to_string(), Some(TaintKind::SecretSlice));
    }
    let mut visited = HashSet::new();
    visited.insert(std::ptr::from_ref(block) as usize);
    let analyzer = TaintAnalyzer::new(source_calls, source_fields, safe_ct_calls, file_source);
    analyzer.block_has_short_circuit(block, &mut secret_locals, 0, &mut visited, 0)
}

pub(super) fn has_short_circuit_on_tainted_bindings(
    block: &Block,
    seed_idents: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    has_short_circuit_on_tainted_bindings_with_source(
        block,
        None,
        seed_idents,
        source_calls,
        source_fields,
        safe_ct_calls,
    )
}

pub(super) fn has_short_circuit_on_secret_bindings(
    block: &Block,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    has_short_circuit_on_tainted_bindings(block, &[], source_calls, source_fields, safe_ct_calls)
}

/// يتتبّع تدفّق الأسرار (`source_calls`, `source_fields`) عبر النطاقات المتداخلة للتحقق من
/// تمريرها فعليًا كوسيط أو مُستقبِل لأحد الاستدعاءات المستهدفة (`target_calls`).
struct SecretArgFlowAnalyzer<'a> {
    target_calls: &'a [&'a str],
    source_calls: &'a [&'a str],
    source_fields: &'a [&'a str],
}

impl<'a> SecretArgFlowAnalyzer<'a> {
    fn expr_is_secret(&self, expr: &Expr, secret_locals: &TaintScope) -> bool {
        if expr_is_len_call(expr) {
            return false;
        }
        expr_referenced_taint(
            expr,
            LocalSet::Stack(secret_locals),
            self.source_calls,
            self.source_fields,
            &[],
        ) == Some(TaintKind::SecretSlice)
    }

    fn macro_tokens_have_flow(
        &self,
        tokens: &proc_macro2::TokenStream,
        secret_locals: &mut TaintScope,
    ) -> bool {
        let mut macro_scope = secret_locals.push_scope();
        walk_macro_tokens(tokens, MacroWalkOptions::EXPRS_AND_STMTS, &mut |item| {
            let matched = match item {
                MacroTokenItem::Expr(expr) => self.expr_has_flow(expr, &mut macro_scope),
                MacroTokenItem::Stmt(stmt) => self.stmt_has_flow(stmt, &mut macro_scope),
                MacroTokenItem::Block(_)
                | MacroTokenItem::File(_)
                | MacroTokenItem::TokenTrees(_) => false,
            };
            if matched {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
        .is_break()
    }

    fn stmt_has_flow(&self, stmt: &Stmt, secret_locals: &mut TaintScope) -> bool {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if self.expr_has_flow(&init.expr, secret_locals) {
                        return true;
                    }
                    if let Some((_, diverge)) = &init.diverge {
                        let mut diverge_scope = secret_locals.push_scope();
                        if self.expr_has_flow(diverge, &mut diverge_scope) {
                            return true;
                        }
                    }
                }
                let kind = local.init.as_ref().and_then(|init| {
                    self.expr_is_secret(&init.expr, secret_locals)
                        .then_some(TaintKind::SecretSlice)
                });
                bind_pat_taint(secret_locals, &local.pat, kind, self.source_fields);
                false
            }
            Stmt::Expr(expr, _) => self.expr_has_flow(expr, secret_locals),
            Stmt::Macro(m) => self.macro_tokens_have_flow(&m.mac.tokens, secret_locals),
            Stmt::Item(_) => false,
        }
    }

    fn block_has_flow(&self, block: &Block, secret_locals: &mut TaintScope) -> bool {
        for stmt in &block.stmts {
            if self.stmt_has_flow(stmt, secret_locals) {
                return true;
            }
        }
        false
    }

    fn expr_has_flow(&self, expr: &Expr, secret_locals: &mut TaintScope) -> bool {
        match expr {
            Expr::Block(eb) => {
                let mut inner_scope = secret_locals.push_scope();
                self.block_has_flow(&eb.block, &mut inner_scope)
            }
            Expr::Unsafe(eu) => {
                let mut inner_scope = secret_locals.push_scope();
                self.block_has_flow(&eu.block, &mut inner_scope)
            }
            Expr::If(eif) => {
                {
                    let mut cond_scope = secret_locals.push_scope();
                    if self.expr_has_flow(&eif.cond, &mut cond_scope) {
                        return true;
                    }
                    if self.block_has_flow(&eif.then_branch, &mut cond_scope) {
                        return true;
                    }
                }
                if let Some((_, else_branch)) = &eif.else_branch {
                    let mut else_scope = secret_locals.push_scope();
                    if self.expr_has_flow(else_branch, &mut else_scope) {
                        return true;
                    }
                }
                false
            }
            Expr::Let(el) => {
                if self.expr_has_flow(&el.expr, secret_locals) {
                    return true;
                }
                let kind = self
                    .expr_is_secret(&el.expr, secret_locals)
                    .then_some(TaintKind::SecretSlice);
                bind_pat_taint(secret_locals, &el.pat, kind, self.source_fields);
                false
            }
            Expr::Match(em) => {
                if self.expr_has_flow(&em.expr, secret_locals) {
                    return true;
                }
                let scrutinee_kind = self
                    .expr_is_secret(&em.expr, secret_locals)
                    .then_some(TaintKind::SecretSlice);
                for arm in &em.arms {
                    let mut arm_scope = secret_locals.push_scope();
                    bind_pat_taint(&mut arm_scope, &arm.pat, scrutinee_kind, self.source_fields);
                    if let Some((_, guard)) = &arm.guard
                        && self.expr_has_flow(guard, &mut arm_scope)
                    {
                        return true;
                    }
                    if self.expr_has_flow(&arm.body, &mut arm_scope) {
                        return true;
                    }
                }
                false
            }
            Expr::Loop(el) => {
                let mut loop_scope = secret_locals.push_scope();
                self.block_has_flow(&el.body, &mut loop_scope)
            }
            Expr::While(ew) => {
                let mut cond_scope = secret_locals.push_scope();
                if self.expr_has_flow(&ew.cond, &mut cond_scope) {
                    return true;
                }
                self.block_has_flow(&ew.body, &mut cond_scope)
            }
            Expr::ForLoop(ef) => {
                if self.expr_has_flow(&ef.expr, secret_locals) {
                    return true;
                }
                let iter_kind = self
                    .expr_is_secret(&ef.expr, secret_locals)
                    .then_some(TaintKind::SecretSlice);
                let mut body_scope = secret_locals.push_scope();
                bind_pat_taint(&mut body_scope, &ef.pat, iter_kind, self.source_fields);
                self.block_has_flow(&ef.body, &mut body_scope)
            }
            Expr::Closure(ec) => {
                let mut closure_scope = secret_locals.push_scope();
                for pat in &ec.inputs {
                    bind_pat_taint(&mut closure_scope, pat, None, &[]);
                }
                self.expr_has_flow(&ec.body, &mut closure_scope)
            }
            Expr::Assign(assign) => {
                if self.expr_has_flow(&assign.left, secret_locals)
                    || self.expr_has_flow(&assign.right, secret_locals)
                {
                    return true;
                }
                let rhs_kind = self
                    .expr_is_secret(&assign.right, secret_locals)
                    .then_some(TaintKind::SecretSlice);
                apply_assign_lhs_taint(secret_locals, &assign.left, rhs_kind);
                false
            }
            Expr::Call(ec) => {
                if expr_call_last_ident_in(ec, self.target_calls)
                    && ec
                        .args
                        .iter()
                        .any(|arg| self.expr_is_secret(arg, secret_locals))
                {
                    return true;
                }
                self.expr_has_flow(&ec.func, secret_locals)
                    || ec
                        .args
                        .iter()
                        .any(|arg| self.expr_has_flow(arg, secret_locals))
            }
            Expr::MethodCall(mc) => {
                if self.target_calls.iter().any(|&c| mc.method == c)
                    && (self.expr_is_secret(&mc.receiver, secret_locals)
                        || mc
                            .args
                            .iter()
                            .any(|arg| self.expr_is_secret(arg, secret_locals)))
                {
                    return true;
                }
                self.expr_has_flow(&mc.receiver, secret_locals)
                    || mc
                        .args
                        .iter()
                        .any(|arg| self.expr_has_flow(arg, secret_locals))
            }
            Expr::Binary(bin) => {
                if self.expr_has_flow(&bin.left, secret_locals)
                    || self.expr_has_flow(&bin.right, secret_locals)
                {
                    return true;
                }
                if matches!(
                    bin.op,
                    BinOp::BitOrAssign(_)
                        | BinOp::BitXorAssign(_)
                        | BinOp::BitAndAssign(_)
                        | BinOp::AddAssign(_)
                        | BinOp::SubAssign(_)
                ) && self.expr_is_secret(&bin.right, secret_locals)
                {
                    apply_assign_lhs_taint(
                        secret_locals,
                        &bin.left,
                        Some(TaintKind::SecretSlice),
                    );
                }
                false
            }
            Expr::Paren(ep) => self.expr_has_flow(&ep.expr, secret_locals),
            Expr::Group(eg) => self.expr_has_flow(&eg.expr, secret_locals),
            Expr::Unary(eu) => self.expr_has_flow(&eu.expr, secret_locals),
            Expr::Reference(er) => self.expr_has_flow(&er.expr, secret_locals),
            Expr::Try(et) => self.expr_has_flow(&et.expr, secret_locals),
            Expr::Cast(ec) => self.expr_has_flow(&ec.expr, secret_locals),
            Expr::Return(er) => er
                .expr
                .as_deref()
                .is_some_and(|e| self.expr_has_flow(e, secret_locals)),
            Expr::Break(eb) => eb
                .expr
                .as_deref()
                .is_some_and(|e| self.expr_has_flow(e, secret_locals)),
            Expr::Field(ef) => self.expr_has_flow(&ef.base, secret_locals),
            Expr::Index(ei) => {
                self.expr_has_flow(&ei.expr, secret_locals)
                    || self.expr_has_flow(&ei.index, secret_locals)
            }
            Expr::Tuple(et) => et
                .elems
                .iter()
                .any(|e| self.expr_has_flow(e, secret_locals)),
            Expr::Array(ea) => ea
                .elems
                .iter()
                .any(|e| self.expr_has_flow(e, secret_locals)),
            Expr::Macro(em) => self.macro_tokens_have_flow(&em.mac.tokens, secret_locals),
            _ => false,
        }
    }
}

pub(super) fn block_has_call_with_tainted_arg(
    block: &Block,
    target_calls: &[&str],
    seed_idents: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    let mut secret_locals: TaintScope = ScopeStack::new();
    for &ident in seed_idents {
        secret_locals.bind(ident.to_string(), Some(TaintKind::SecretSlice));
    }
    let analyzer = SecretArgFlowAnalyzer {
        target_calls,
        source_calls,
        source_fields,
    };
    analyzer.block_has_flow(block, &mut secret_locals)
}

pub(super) fn block_has_call_with_secret_arg(
    block: &Block,
    target_calls: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    block_has_call_with_tainted_arg(block, target_calls, &[], source_calls, source_fields)
}
