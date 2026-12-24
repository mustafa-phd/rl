//! فحص المقارنات قصيرة الدائرة على المعرّفات والمعاملات والأسرار بمحلّل تلوّث موحّد
//! مع تتبّع النطاقات المتداخلة عبر `ScopeStack` بصفر نسخ للـ `Vec` وتراجع تلقائي O(1).

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

use syn::visit::{self, Visit};
use syn::{BinOp, Block, Expr, ExprCall, ExprField, ExprMethodCall, ExprPath, Member, Pat, Stmt};

use super::macros::{MacroTokenItem, MacroWalkOptions, walk_macro_tokens};
use super::walker::{AstEvent, ScopeStack, any_in_expr, expr_contains_ident};
use super::{
    ParsedSource, collect_pat_idents, ident_matches_with_aliases, path_ends_with,
    unwrap_transparent_expr,
};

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

fn expr_call_is_ufcs_slice_len(ec: &ExprCall) -> bool {
    if ec.args.len() != 1 {
        return false;
    }
    let Expr::Path(ep) = unwrap_transparent_expr(&ec.func) else {
        return false;
    };
    let Some(qself) = &ep.qself else {
        return false;
    };
    if qself.position != 0 || ep.path.segments.len() != 1 {
        return false;
    }
    let mut ty = qself.ty.as_ref();
    loop {
        match ty {
            syn::Type::Paren(p) => ty = &p.elem,
            syn::Type::Group(g) => ty = &g.elem,
            _ => break,
        }
    }
    if !matches!(ty, syn::Type::Slice(_)) {
        return false;
    }
    let seg = &ep.path.segments[0];
    seg.ident == "len" || seg.ident == "is_empty"
}

fn expr_is_len_call(expr: &Expr) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::MethodCall(mc) => {
            (mc.method == "len" || mc.method == "is_empty") && mc.args.is_empty()
        }
        Expr::Call(ec) => expr_call_is_ufcs_slice_len(ec),
        _ => false,
    }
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

fn unwrap_expr_and_single_tail_block(mut expr: &Expr) -> &Expr {
    loop {
        let next = unwrap_transparent_expr(expr);
        if let Expr::Block(eb) = next
            && eb.block.stmts.len() == 1
            && let Some(Stmt::Expr(tail, None)) = eb.block.stmts.first()
        {
            expr = tail;
            continue;
        }
        return next;
    }
}

fn ident_matches_opt_aliases(
    ident: &proc_macro2::Ident,
    target: &str,
    aliases: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    match aliases {
        Some(map) => ident_matches_with_aliases(ident, target, map),
        None => ident == target,
    }
}

fn is_short_circuit_qualified_path_with_aliases(
    ep: &ExprPath,
    aliases: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    if SHORT_CIRCUIT_QUALIFIED_CALLS
        .iter()
        .any(|&(trait_name, method_name)| {
            let two_seg_match = ep.path.segments.len() >= 2 && {
                let len = ep.path.segments.len();
                ident_matches_opt_aliases(&ep.path.segments[len - 2].ident, trait_name, aliases)
                    && ident_matches_opt_aliases(
                        &ep.path.segments[len - 1].ident,
                        method_name,
                        aliases,
                    )
            };
            two_seg_match
                || path_ends_with(&ep.path, &[trait_name, method_name])
                || (ep.qself.is_some()
                    && ep
                        .path
                        .segments
                        .last()
                        .is_some_and(|s| ident_matches_opt_aliases(&s.ident, method_name, aliases))
                    && ep
                        .path
                        .segments
                        .iter()
                        .any(|s| ident_matches_opt_aliases(&s.ident, trait_name, aliases)))
        })
    {
        return true;
    }

    if ep.qself.is_some()
        && ep.path.segments.last().is_some_and(|s| {
            SHORT_CIRCUIT_METHODS
                .iter()
                .any(|&m| ident_matches_opt_aliases(&s.ident, m, aliases))
        })
    {
        return true;
    }

    if ep.qself.is_none()
        && let Some(id) = ep.path.get_ident()
        && let Some(map) = aliases
        && map.contains_key(&id.to_string())
        && SHORT_CIRCUIT_METHODS
            .iter()
            .any(|&m| ident_matches_with_aliases(id, m, map))
    {
        return true;
    }

    false
}

fn is_short_circuit_qualified_path(ep: &ExprPath) -> bool {
    is_short_circuit_qualified_path_with_aliases(ep, None)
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
        if expr_call_is_ufcs_slice_len(node) {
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

    fn expr_referenced_taint_kind(
        &self,
        expr: &Expr,
        secret_locals: &TaintScope,
    ) -> Option<TaintKind> {
        if let Expr::Let(el) = unwrap_transparent_expr(expr) {
            return self.expr_referenced_taint_kind(&el.expr, secret_locals);
        }
        expr_referenced_taint(
            expr,
            LocalSet::Stack(secret_locals),
            self.source_calls,
            self.source_fields,
            self.safe_ct_calls,
        )
    }

    fn expr_references_taint(&self, expr: &Expr, secret_locals: &TaintScope) -> bool {
        self.expr_referenced_taint_kind(expr, secret_locals)
            .is_some()
    }

    fn use_aliases(&self) -> Option<&HashMap<String, Vec<String>>> {
        self.file_source.map(ParsedSource::use_aliases)
    }

    fn expr_is_short_circuit_fn_target(
        &self,
        expr: &Expr,
        short_circuit_fns: &ScopeStack<bool>,
    ) -> bool {
        let unwrapped = unwrap_expr_and_single_tail_block(expr);
        if matches!(unwrapped, Expr::Closure(_)) {
            return false;
        }
        let Expr::Path(ep) = unwrapped else {
            // فشل مغلق على المستدعَيات غير المسارية أو غير المباشرة (مثل `(f.0)(a, b)` أو `[<[u8]>::eq][0](a, b)`).
            return true;
        };
        if is_short_circuit_qualified_path_with_aliases(ep, self.use_aliases()) {
            return true;
        }
        ep.qself.is_none()
            && ep
                .path
                .get_ident()
                .is_some_and(|id| short_circuit_fns.is_ident_active(id))
    }

    fn expr_contains_short_circuit_fn_target(
        &self,
        expr: &Expr,
        short_circuit_fns: &ScopeStack<bool>,
    ) -> bool {
        let unwrapped = unwrap_expr_and_single_tail_block(expr);
        match unwrapped {
            Expr::Path(ep) => {
                if is_short_circuit_qualified_path_with_aliases(ep, self.use_aliases()) {
                    return true;
                }
                ep.qself.is_none()
                    && ep
                        .path
                        .get_ident()
                        .is_some_and(|id| short_circuit_fns.is_ident_active(id))
            }
            Expr::Tuple(et) => et
                .elems
                .iter()
                .any(|e| self.expr_contains_short_circuit_fn_target(e, short_circuit_fns)),
            Expr::Array(ea) => ea
                .elems
                .iter()
                .any(|e| self.expr_contains_short_circuit_fn_target(e, short_circuit_fns)),
            Expr::Repeat(er) => {
                self.expr_contains_short_circuit_fn_target(&er.expr, short_circuit_fns)
            }
            Expr::Struct(es) => {
                es.fields
                    .iter()
                    .any(|f| self.expr_contains_short_circuit_fn_target(&f.expr, short_circuit_fns))
                    || es.rest.as_deref().is_some_and(|r| {
                        self.expr_contains_short_circuit_fn_target(r, short_circuit_fns)
                    })
            }
            Expr::Field(ef) => {
                self.expr_contains_short_circuit_fn_target(&ef.base, short_circuit_fns)
            }
            Expr::Index(ei) => {
                self.expr_contains_short_circuit_fn_target(&ei.expr, short_circuit_fns)
            }
            Expr::Cast(ec) => {
                self.expr_contains_short_circuit_fn_target(&ec.expr, short_circuit_fns)
            }
            Expr::Unary(eu) => {
                self.expr_contains_short_circuit_fn_target(&eu.expr, short_circuit_fns)
            }
            Expr::Call(ec) => ec
                .args
                .iter()
                .any(|a| self.expr_contains_short_circuit_fn_target(a, short_circuit_fns)),
            Expr::Block(eb) => eb.block.stmts.last().is_some_and(|stmt| {
                matches!(
                    stmt,
                    Stmt::Expr(tail, None)
                        if self.expr_contains_short_circuit_fn_target(tail, short_circuit_fns)
                )
            }),
            Expr::If(eif) => {
                eif.then_branch.stmts.last().is_some_and(|stmt| {
                    matches!(
                        stmt,
                        Stmt::Expr(tail, None)
                            if self.expr_contains_short_circuit_fn_target(tail, short_circuit_fns)
                    )
                }) || eif.else_branch.as_ref().is_some_and(|(_, eb)| {
                    self.expr_contains_short_circuit_fn_target(eb, short_circuit_fns)
                })
            }
            Expr::Match(em) => em.arms.iter().any(|arm| {
                self.expr_contains_short_circuit_fn_target(&arm.body, short_circuit_fns)
            }),
            _ => false,
        }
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
        short_circuit_fns: &ScopeStack<bool>,
        loop_depth: usize,
    ) -> bool {
        self.expr_is_short_circuit_fn_target(&ec.func, short_circuit_fns)
            && ec.args.iter().any(|arg| {
                Self::is_disallowed_taint(self.classify_expr(arg, secret_locals), loop_depth)
            })
    }

    fn macro_tokens_have_short_circuit(
        &self,
        tokens: &proc_macro2::TokenStream,
        secret_locals: &mut TaintScope,
        short_circuit_fns: &mut ScopeStack<bool>,
        loop_depth: usize,
        visited: &mut HashSet<usize>,
        helper_depth: usize,
    ) -> bool {
        let mut macro_scope = secret_locals.push_scope();
        let mut macro_fns = short_circuit_fns.push_scope();
        walk_macro_tokens(tokens, MacroWalkOptions::EXPRS_AND_STMTS, &mut |item| {
            let matched = match item {
                MacroTokenItem::Expr(expr) => self.expr_has_short_circuit(
                    expr,
                    &mut macro_scope,
                    &mut macro_fns,
                    loop_depth,
                    visited,
                    helper_depth,
                ),
                MacroTokenItem::Stmt(stmt) => self.stmt_has_short_circuit(
                    stmt,
                    &mut macro_scope,
                    &mut macro_fns,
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
        short_circuit_fns: &mut ScopeStack<bool>,
        loop_depth: usize,
        visited: &mut HashSet<usize>,
        helper_depth: usize,
    ) -> bool {
        match item {
            syn::Item::Fn(item_fn) => {
                let mut fn_scope = secret_locals.push_scope();
                let mut fn_ptrs = short_circuit_fns.push_scope();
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
                    &mut fn_ptrs,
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
                            let mut fn_ptrs = short_circuit_fns.push_scope();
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
                                &mut fn_ptrs,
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
                                short_circuit_fns,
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
                            short_circuit_fns,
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
                                let mut fn_ptrs = short_circuit_fns.push_scope();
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
                                    &mut fn_ptrs,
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
                                short_circuit_fns,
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
                short_circuit_fns,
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
        if !receiver_tainted && !arg_taints.iter().any(|&t| t) {
            return false;
        }

        let mut candidate_names = vec![callee_name.to_owned()];
        let mut alias_stack = vec![callee_name.to_owned()];
        let mut seen_aliases = HashSet::new();
        while let Some(cur) = alias_stack.pop() {
            if !seen_aliases.insert(cur.clone()) || seen_aliases.len() > 32 {
                continue;
            }
            if let Some(targets) = parsed.use_aliases().get(&cur) {
                for next in targets {
                    if !candidate_names.contains(next) {
                        candidate_names.push(next.clone());
                    }
                    alias_stack.push(next.clone());
                }
            }
        }

        for candidate in &candidate_names {
            for helper_body in parsed.fn_bodies(candidate) {
                let block_id = std::ptr::from_ref(helper_body.block) as usize;
                if !visited.insert(block_id) {
                    continue;
                }
                let mut helper_scope: TaintScope = ScopeStack::new();
                let mut helper_fns: ScopeStack<bool> = ScopeStack::new();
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
                    &mut helper_fns,
                    0,
                    visited,
                    helper_depth + 1,
                );
                visited.remove(&block_id);
                if hit {
                    return true;
                }
            }
        }
        false
    }

    fn stmt_has_short_circuit(
        &self,
        stmt: &Stmt,
        secret_locals: &mut TaintScope,
        short_circuit_fns: &mut ScopeStack<bool>,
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
                        short_circuit_fns,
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
                        let mut diverge_fns = short_circuit_fns.push_scope();
                        if self.expr_has_short_circuit(
                            diverge,
                            &mut diverge_scope,
                            &mut diverge_fns,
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
                let is_sc_fn = local.init.as_ref().is_some_and(|init| {
                    self.expr_contains_short_circuit_fn_target(&init.expr, short_circuit_fns)
                });
                let mut bound_names = Vec::new();
                collect_pat_idents(&local.pat, &mut bound_names);
                for name in bound_names {
                    short_circuit_fns.bind(name, is_sc_fn);
                }
                false
            }
            Stmt::Expr(expr, _) => self.expr_has_short_circuit(
                expr,
                secret_locals,
                short_circuit_fns,
                loop_depth,
                visited,
                helper_depth,
            ),
            Stmt::Macro(m) => self.macro_tokens_have_short_circuit(
                &m.mac.tokens,
                secret_locals,
                short_circuit_fns,
                loop_depth,
                visited,
                helper_depth,
            ),
            Stmt::Item(item) => self.item_has_short_circuit(
                item,
                secret_locals,
                short_circuit_fns,
                loop_depth,
                visited,
                helper_depth,
            ),
        }
    }

    fn block_has_short_circuit(
        &self,
        block: &Block,
        secret_locals: &mut TaintScope,
        short_circuit_fns: &mut ScopeStack<bool>,
        loop_depth: usize,
        visited: &mut HashSet<usize>,
        helper_depth: usize,
    ) -> bool {
        let mut local_closures: Vec<(String, Vec<&syn::ExprClosure>)> = Vec::new();
        for stmt in &block.stmts {
            if self.stmt_has_short_circuit(
                stmt,
                secret_locals,
                short_circuit_fns,
                loop_depth,
                visited,
                helper_depth,
            ) {
                return true;
            }
            if !local_closures.is_empty()
                && self.stmt_invokes_local_closure_with_taint(
                    stmt,
                    &local_closures,
                    secret_locals,
                    short_circuit_fns,
                    loop_depth,
                    visited,
                    helper_depth,
                )
            {
                return true;
            }
            match stmt {
                Stmt::Local(local) => {
                    let mut extracted = Vec::new();
                    if let Some(init) = &local.init {
                        collect_expr_closures(&init.expr, &local_closures, &mut extracted);
                    }
                    let mut bound_names = Vec::new();
                    collect_pat_idents(&local.pat, &mut bound_names);
                    for name in bound_names {
                        local_closures.push((name, extracted.clone()));
                    }
                }
                Stmt::Expr(expr, _) => {
                    if let Expr::Assign(assign) = unwrap_transparent_expr(expr) {
                        let mut extracted = Vec::new();
                        collect_expr_closures(&assign.right, &local_closures, &mut extracted);
                        let mut lhs_names = Vec::new();
                        collect_assign_lhs_idents(&assign.left, &mut lhs_names);
                        for name in lhs_names {
                            local_closures.push((name, extracted.clone()));
                        }
                    }
                }
                _ => {}
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn stmt_invokes_local_closure_with_taint(
        &self,
        stmt: &Stmt,
        local_closures: &[(String, Vec<&syn::ExprClosure>)],
        secret_locals: &mut TaintScope,
        short_circuit_fns: &mut ScopeStack<bool>,
        loop_depth: usize,
        visited: &mut HashSet<usize>,
        helper_depth: usize,
    ) -> bool {
        struct ClosureCallScanner<'a, 'b, 'ast> {
            analyzer: &'a TaintAnalyzer<'a>,
            closures: Vec<(String, Vec<&'ast syn::ExprClosure>)>,
            secret_locals: &'b mut TaintScope,
            short_circuit_fns: &'b mut ScopeStack<bool>,
            loop_depth: usize,
            visited: &'b mut HashSet<usize>,
            helper_depth: usize,
            hit: bool,
        }

        impl<'ast> Visit<'ast> for ClosureCallScanner<'_, '_, 'ast> {
            fn visit_block(&mut self, node: &'ast Block) {
                if self.hit {
                    return;
                }
                let checkpoint = self.closures.len();
                visit::visit_block(self, node);
                self.closures.truncate(checkpoint);
            }

            fn visit_local(&mut self, node: &'ast syn::Local) {
                if self.hit {
                    return;
                }
                visit::visit_local(self, node);
                if self.hit {
                    return;
                }
                let mut extracted = Vec::new();
                if let Some(init) = &node.init {
                    collect_expr_closures(&init.expr, &self.closures, &mut extracted);
                }
                let mut bound_names = Vec::new();
                collect_pat_idents(&node.pat, &mut bound_names);
                for name in bound_names {
                    self.closures.push((name, extracted.clone()));
                }
            }

            fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
                if self.hit {
                    return;
                }
                visit::visit_expr_assign(self, node);
                if self.hit {
                    return;
                }
                let mut extracted = Vec::new();
                collect_expr_closures(&node.right, &self.closures, &mut extracted);
                let mut lhs_names = Vec::new();
                collect_assign_lhs_idents(&node.left, &mut lhs_names);
                for name in lhs_names {
                    self.closures.push((name, extracted.clone()));
                }
            }

            fn visit_expr_call(&mut self, ec: &'ast ExprCall) {
                if self.hit {
                    return;
                }
                let mut candidate_closures = Vec::new();
                collect_expr_closures(&ec.func, &self.closures, &mut candidate_closures);
                if !candidate_closures.is_empty() {
                    let arg_kinds: Vec<Option<TaintKind>> = ec
                        .args
                        .iter()
                        .map(|arg| self.analyzer.classify_expr(arg, self.secret_locals))
                        .collect();
                    if arg_kinds.iter().any(Option::is_some) {
                        let mut seen_ptrs = HashSet::new();
                        for closure in candidate_closures {
                            let ptr = std::ptr::from_ref(closure) as usize;
                            if !seen_ptrs.insert(ptr) {
                                continue;
                            }
                            let mut closure_scope = self.secret_locals.push_scope();
                            let mut closure_fns = self.short_circuit_fns.push_scope();
                            for (idx, pat) in closure.inputs.iter().enumerate() {
                                let kind = arg_kinds.get(idx).copied().flatten();
                                bind_pat_taint(
                                    &mut closure_scope,
                                    pat,
                                    kind,
                                    self.analyzer.source_fields,
                                );
                            }
                            if self.analyzer.expr_has_short_circuit(
                                &closure.body,
                                &mut closure_scope,
                                &mut closure_fns,
                                self.loop_depth,
                                self.visited,
                                self.helper_depth,
                            ) {
                                self.hit = true;
                                return;
                            }
                        }
                    }
                }
                visit::visit_expr_call(self, ec);
            }
        }

        let mut scanner = ClosureCallScanner {
            analyzer: self,
            closures: local_closures.to_vec(),
            secret_locals,
            short_circuit_fns,
            loop_depth,
            visited,
            helper_depth,
            hit: false,
        };
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    scanner.visit_expr(&init.expr);
                    if !scanner.hit
                        && let Some((_, diverge)) = &init.diverge
                    {
                        scanner.visit_expr(diverge);
                    }
                }
            }
            Stmt::Expr(expr, _) => scanner.visit_expr(expr),
            _ => {}
        }
        scanner.hit
    }

    #[allow(clippy::too_many_arguments)]
    fn check_iter_closure_body(
        &self,
        closure_expr: &Expr,
        iter_kind: Option<TaintKind>,
        has_acc_param: bool,
        secret_locals: &mut TaintScope,
        short_circuit_fns: &mut ScopeStack<bool>,
        loop_depth: usize,
        visited: &mut HashSet<usize>,
        helper_depth: usize,
    ) -> bool {
        if let Expr::Closure(ec) = unwrap_expr_and_single_tail_block(closure_expr) {
            let mut closure_scope = secret_locals.push_scope();
            let mut closure_fns = short_circuit_fns.push_scope();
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
                &mut closure_fns,
                inner_depth,
                visited,
                helper_depth,
            )
        } else {
            self.expr_has_short_circuit(
                closure_expr,
                secret_locals,
                short_circuit_fns,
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
        short_circuit_fns: &mut ScopeStack<bool>,
        loop_depth: usize,
        visited: &mut HashSet<usize>,
        helper_depth: usize,
    ) -> bool {
        match expr {
            Expr::Block(eb) => {
                let mut inner_scope = secret_locals.push_scope();
                let mut inner_fns = short_circuit_fns.push_scope();
                self.block_has_short_circuit(
                    &eb.block,
                    &mut inner_scope,
                    &mut inner_fns,
                    loop_depth,
                    visited,
                    helper_depth,
                )
            }
            Expr::Unsafe(eu) => {
                let mut inner_scope = secret_locals.push_scope();
                let mut inner_fns = short_circuit_fns.push_scope();
                self.block_has_short_circuit(
                    &eu.block,
                    &mut inner_scope,
                    &mut inner_fns,
                    loop_depth,
                    visited,
                    helper_depth,
                )
            }
            Expr::If(eif) => {
                {
                    let mut cond_scope = secret_locals.push_scope();
                    let mut cond_fns = short_circuit_fns.push_scope();
                    if Self::is_disallowed_taint(
                        self.expr_referenced_taint_kind(&eif.cond, &cond_scope),
                        loop_depth,
                    ) {
                        return true;
                    }
                    if self.expr_has_short_circuit(
                        &eif.cond,
                        &mut cond_scope,
                        &mut cond_fns,
                        loop_depth,
                        visited,
                        helper_depth,
                    ) {
                        return true;
                    }
                    if self.block_has_short_circuit(
                        &eif.then_branch,
                        &mut cond_scope,
                        &mut cond_fns,
                        loop_depth,
                        visited,
                        helper_depth,
                    ) {
                        return true;
                    }
                }
                if let Some((_, else_branch)) = &eif.else_branch {
                    let mut else_scope = secret_locals.push_scope();
                    let mut else_fns = short_circuit_fns.push_scope();
                    if self.expr_has_short_circuit(
                        else_branch,
                        &mut else_scope,
                        &mut else_fns,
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
                    short_circuit_fns,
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
                if Self::is_disallowed_taint(
                    self.expr_referenced_taint_kind(&em.expr, secret_locals),
                    loop_depth,
                ) {
                    return true;
                }
                if self.expr_has_short_circuit(
                    &em.expr,
                    secret_locals,
                    short_circuit_fns,
                    loop_depth,
                    visited,
                    helper_depth,
                ) {
                    return true;
                }
                let scrutinee_kind = self.classify_expr(&em.expr, secret_locals);
                for arm in &em.arms {
                    let mut arm_scope = secret_locals.push_scope();
                    let mut arm_fns = short_circuit_fns.push_scope();
                    bind_pat_taint(&mut arm_scope, &arm.pat, scrutinee_kind, self.source_fields);
                    if let Some((_, guard)) = &arm.guard {
                        if Self::is_disallowed_taint(
                            self.expr_referenced_taint_kind(guard, &arm_scope),
                            loop_depth,
                        ) {
                            return true;
                        }
                        if self.expr_has_short_circuit(
                            guard,
                            &mut arm_scope,
                            &mut arm_fns,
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
                        &mut arm_fns,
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
                let mut loop_fns = short_circuit_fns.push_scope();
                self.block_has_short_circuit(
                    &el.body,
                    &mut loop_scope,
                    &mut loop_fns,
                    loop_depth + 1,
                    visited,
                    helper_depth,
                )
            }
            Expr::While(ew) => {
                let mut cond_scope = secret_locals.push_scope();
                let mut cond_fns = short_circuit_fns.push_scope();
                if self.expr_references_taint(&ew.cond, &cond_scope) {
                    return true;
                }
                if self.expr_has_short_circuit(
                    &ew.cond,
                    &mut cond_scope,
                    &mut cond_fns,
                    loop_depth + 1,
                    visited,
                    helper_depth,
                ) {
                    return true;
                }
                self.block_has_short_circuit(
                    &ew.body,
                    &mut cond_scope,
                    &mut cond_fns,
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
                    short_circuit_fns,
                    loop_depth,
                    visited,
                    helper_depth,
                ) {
                    return true;
                }
                let iter_kind = self.classify_expr(&ef.expr, secret_locals);
                let mut body_scope = secret_locals.push_scope();
                let mut body_fns = short_circuit_fns.push_scope();
                bind_pat_taint(&mut body_scope, &ef.pat, iter_kind, self.source_fields);
                self.block_has_short_circuit(
                    &ef.body,
                    &mut body_scope,
                    &mut body_fns,
                    loop_depth + 1,
                    visited,
                    helper_depth,
                )
            }
            Expr::Closure(ec) => {
                let mut closure_scope = secret_locals.push_scope();
                let mut closure_fns = short_circuit_fns.push_scope();
                for pat in &ec.inputs {
                    bind_pat_taint(&mut closure_scope, pat, None, self.source_fields);
                }
                self.expr_has_short_circuit(
                    &ec.body,
                    &mut closure_scope,
                    &mut closure_fns,
                    loop_depth,
                    visited,
                    helper_depth,
                )
            }
            Expr::Assign(assign) => {
                if self.expr_has_short_circuit(
                    &assign.left,
                    secret_locals,
                    short_circuit_fns,
                    loop_depth,
                    visited,
                    helper_depth,
                ) || self.expr_has_short_circuit(
                    &assign.right,
                    secret_locals,
                    short_circuit_fns,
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
                let is_sc_fn =
                    self.expr_contains_short_circuit_fn_target(&assign.right, short_circuit_fns);
                let mut lhs_names = Vec::new();
                collect_assign_lhs_idents(&assign.left, &mut lhs_names);
                for name in lhs_names {
                    short_circuit_fns.assign(&name, is_sc_fn);
                }
                false
            }
            Expr::Binary(bin) => {
                if self.binary_eq_hits_secret(bin, secret_locals, loop_depth) {
                    return true;
                }
                if self.expr_has_short_circuit(
                    &bin.left,
                    secret_locals,
                    short_circuit_fns,
                    loop_depth,
                    visited,
                    helper_depth,
                ) || self.expr_has_short_circuit(
                    &bin.right,
                    secret_locals,
                    short_circuit_fns,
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
                    apply_assign_lhs_taint(secret_locals, &bin.left, Some(TaintKind::SecretSlice));
                }
                false
            }
            Expr::Call(ec) => {
                if self.call_hits_short_circuit(ec, secret_locals, short_circuit_fns, loop_depth) {
                    return true;
                }
                if expr_call_last_ident_in(ec, &["fold", "rfold"]) && ec.args.len() == 3 {
                    if self.expr_has_short_circuit(
                        &ec.args[0],
                        secret_locals,
                        short_circuit_fns,
                        loop_depth,
                        visited,
                        helper_depth,
                    ) || self.expr_has_short_circuit(
                        &ec.args[1],
                        secret_locals,
                        short_circuit_fns,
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
                        short_circuit_fns,
                        loop_depth,
                        visited,
                        helper_depth,
                    );
                }
                if expr_call_last_ident_in(ec, &["reduce"]) && ec.args.len() == 2 {
                    if self.expr_has_short_circuit(
                        &ec.args[0],
                        secret_locals,
                        short_circuit_fns,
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
                        short_circuit_fns,
                        loop_depth,
                        visited,
                        helper_depth,
                    );
                }
                if expr_call_last_ident_in(ec, &["for_each"]) && ec.args.len() == 2 {
                    if self.expr_has_short_circuit(
                        &ec.args[0],
                        secret_locals,
                        short_circuit_fns,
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
                        short_circuit_fns,
                        loop_depth,
                        visited,
                        helper_depth,
                    );
                }
                if let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&ec.func) {
                    for arg in &ec.args {
                        if self.expr_has_short_circuit(
                            arg,
                            secret_locals,
                            short_circuit_fns,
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
                    let mut closure_fns = short_circuit_fns.push_scope();
                    for (idx, pat) in closure.inputs.iter().enumerate() {
                        let kind = arg_kinds.get(idx).copied().flatten();
                        bind_pat_taint(&mut closure_scope, pat, kind, self.source_fields);
                    }
                    return self.expr_has_short_circuit(
                        &closure.body,
                        &mut closure_scope,
                        &mut closure_fns,
                        loop_depth,
                        visited,
                        helper_depth,
                    );
                }
                if self.expr_has_short_circuit(
                    &ec.func,
                    secret_locals,
                    short_circuit_fns,
                    loop_depth,
                    visited,
                    helper_depth,
                ) {
                    return true;
                }
                let any_tainted_arg_kind = ec
                    .args
                    .iter()
                    .filter(|arg| {
                        !matches!(unwrap_expr_and_single_tail_block(arg), Expr::Closure(_))
                    })
                    .find_map(|arg| self.classify_expr(arg, secret_locals));
                for arg in &ec.args {
                    let hit = if matches!(unwrap_expr_and_single_tail_block(arg), Expr::Closure(_))
                    {
                        self.check_iter_closure_body(
                            arg,
                            any_tainted_arg_kind,
                            false,
                            secret_locals,
                            short_circuit_fns,
                            loop_depth,
                            visited,
                            helper_depth,
                        )
                    } else {
                        self.expr_has_short_circuit(
                            arg,
                            secret_locals,
                            short_circuit_fns,
                            loop_depth,
                            visited,
                            helper_depth,
                        )
                    };
                    if hit {
                        return true;
                    }
                }
                if let Expr::Path(ep) = unwrap_expr_and_single_tail_block(&ec.func)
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
                        short_circuit_fns,
                        loop_depth,
                        visited,
                        helper_depth,
                    ) || self.expr_has_short_circuit(
                        &mc.args[0],
                        secret_locals,
                        short_circuit_fns,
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
                        short_circuit_fns,
                        loop_depth,
                        visited,
                        helper_depth,
                    );
                }
                if mc.method == "reduce" && mc.args.len() == 1 {
                    if self.expr_has_short_circuit(
                        &mc.receiver,
                        secret_locals,
                        short_circuit_fns,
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
                        short_circuit_fns,
                        loop_depth,
                        visited,
                        helper_depth,
                    );
                }
                if mc.method == "for_each" && mc.args.len() == 1 {
                    if self.expr_has_short_circuit(
                        &mc.receiver,
                        secret_locals,
                        short_circuit_fns,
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
                        short_circuit_fns,
                        loop_depth,
                        visited,
                        helper_depth,
                    );
                }
                if self.expr_has_short_circuit(
                    &mc.receiver,
                    secret_locals,
                    short_circuit_fns,
                    loop_depth,
                    visited,
                    helper_depth,
                ) {
                    return true;
                }
                let receiver_kind = self.classify_expr(&mc.receiver, secret_locals);
                for arg in &mc.args {
                    let hit = if matches!(unwrap_expr_and_single_tail_block(arg), Expr::Closure(_))
                    {
                        self.check_iter_closure_body(
                            arg,
                            receiver_kind,
                            false,
                            secret_locals,
                            short_circuit_fns,
                            loop_depth,
                            visited,
                            helper_depth,
                        )
                    } else {
                        self.expr_has_short_circuit(
                            arg,
                            secret_locals,
                            short_circuit_fns,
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
            Expr::Try(et) => {
                if loop_depth > 0 && self.expr_references_taint(&et.expr, secret_locals) {
                    return true;
                }
                self.expr_has_short_circuit(
                    &et.expr,
                    secret_locals,
                    short_circuit_fns,
                    loop_depth,
                    visited,
                    helper_depth,
                )
            }
            Expr::Index(ei) => {
                if self.expr_references_taint(&ei.index, secret_locals) {
                    return true;
                }
                self.expr_has_short_circuit(
                    &ei.expr,
                    secret_locals,
                    short_circuit_fns,
                    loop_depth,
                    visited,
                    helper_depth,
                ) || self.expr_has_short_circuit(
                    &ei.index,
                    secret_locals,
                    short_circuit_fns,
                    loop_depth,
                    visited,
                    helper_depth,
                )
            }
            Expr::Macro(em) => self.macro_tokens_have_short_circuit(
                &em.mac.tokens,
                secret_locals,
                short_circuit_fns,
                loop_depth,
                visited,
                helper_depth,
            ),
            _ => {
                struct TaintExprDescender<'a, 'b> {
                    analyzer: &'a TaintAnalyzer<'a>,
                    secret_locals: &'b mut TaintScope,
                    short_circuit_fns: &'b mut ScopeStack<bool>,
                    loop_depth: usize,
                    visited: &'b mut HashSet<usize>,
                    helper_depth: usize,
                    entered_root: bool,
                    hit: bool,
                }

                impl<'ast> Visit<'ast> for TaintExprDescender<'_, '_> {
                    fn visit_expr(&mut self, node: &'ast Expr) {
                        if self.hit {
                            return;
                        }
                        if !self.entered_root {
                            self.entered_root = true;
                            visit::visit_expr(self, node);
                            return;
                        }
                        if self.analyzer.expr_has_short_circuit(
                            node,
                            self.secret_locals,
                            self.short_circuit_fns,
                            self.loop_depth,
                            self.visited,
                            self.helper_depth,
                        ) {
                            self.hit = true;
                        }
                    }

                    fn visit_block(&mut self, node: &'ast Block) {
                        if self.hit {
                            return;
                        }
                        let mut inner_scope = self.secret_locals.push_scope();
                        let mut inner_fns = self.short_circuit_fns.push_scope();
                        if self.analyzer.block_has_short_circuit(
                            node,
                            &mut inner_scope,
                            &mut inner_fns,
                            self.loop_depth,
                            self.visited,
                            self.helper_depth,
                        ) {
                            self.hit = true;
                        }
                    }

                    fn visit_stmt(&mut self, node: &'ast Stmt) {
                        if self.hit {
                            return;
                        }
                        if self.analyzer.stmt_has_short_circuit(
                            node,
                            self.secret_locals,
                            self.short_circuit_fns,
                            self.loop_depth,
                            self.visited,
                            self.helper_depth,
                        ) {
                            self.hit = true;
                        }
                    }

                    fn visit_item(&mut self, node: &'ast syn::Item) {
                        if self.hit {
                            return;
                        }
                        if self.analyzer.item_has_short_circuit(
                            node,
                            self.secret_locals,
                            self.short_circuit_fns,
                            self.loop_depth,
                            self.visited,
                            self.helper_depth,
                        ) {
                            self.hit = true;
                        }
                    }

                    fn visit_macro(&mut self, node: &'ast syn::Macro) {
                        if self.hit {
                            return;
                        }
                        if self.analyzer.macro_tokens_have_short_circuit(
                            &node.tokens,
                            self.secret_locals,
                            self.short_circuit_fns,
                            self.loop_depth,
                            self.visited,
                            self.helper_depth,
                        ) {
                            self.hit = true;
                        }
                    }
                }

                let mut descender = TaintExprDescender {
                    analyzer: self,
                    secret_locals,
                    short_circuit_fns,
                    loop_depth,
                    visited,
                    helper_depth,
                    entered_root: false,
                    hit: false,
                };
                descender.visit_expr(expr);
                descender.hit
            }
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
    let mut short_circuit_fns: ScopeStack<bool> = ScopeStack::new();
    let mut visited = HashSet::new();
    visited.insert(std::ptr::from_ref(block) as usize);
    let analyzer = TaintAnalyzer::new(source_calls, source_fields, safe_ct_calls, file_source);
    analyzer.block_has_short_circuit(
        block,
        &mut secret_locals,
        &mut short_circuit_fns,
        0,
        &mut visited,
        0,
    )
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
    require_loop: bool,
    require_buf_bound_loop: bool,
    first_arg_or_receiver_only: bool,
}

fn expr_int_lit_u128(expr: &Expr) -> Option<u128> {
    let Expr::Lit(el) = unwrap_transparent_expr(expr) else {
        return None;
    };
    let syn::Lit::Int(li) = &el.lit else {
        return None;
    };
    li.base10_parse::<u128>().ok()
}

fn expr_is_statically_empty_range(expr: &Expr) -> bool {
    let unwrapped = unwrap_transparent_expr(expr);
    match unwrapped {
        Expr::Range(range) => {
            if let (Some(start), Some(end)) = (
                range.start.as_deref().and_then(expr_int_lit_u128),
                range.end.as_deref().and_then(expr_int_lit_u128),
            ) {
                match range.limits {
                    syn::RangeLimits::HalfOpen(_) => start >= end,
                    syn::RangeLimits::Closed(_) => start > end,
                }
            } else {
                false
            }
        }
        Expr::MethodCall(mc) => expr_is_statically_empty_range(&mc.receiver),
        _ => false,
    }
}

fn expr_references_buf_or_len(
    expr: &Expr,
    secret_locals: &TaintScope,
    len_locals: &ScopeStack<bool>,
) -> bool {
    any_in_expr(expr, |ev| match ev {
        AstEvent::Path(path) => path.get_ident().is_some_and(|id| {
            secret_locals.lookup(id).flatten().is_some() || len_locals.is_ident_active(id)
        }),
        _ => false,
    })
}

fn loop_body_has_buf_bound_exit(
    block: &Block,
    secret_locals: &TaintScope,
    len_locals: &ScopeStack<bool>,
) -> bool {
    struct ExitFinder<'a> {
        secret_locals: &'a TaintScope,
        len_locals: &'a ScopeStack<bool>,
        found: bool,
    }

    impl<'ast> Visit<'ast> for ExitFinder<'_> {
        fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
            if self.found {
                return;
            }
            if expr_references_buf_or_len(&node.cond, self.secret_locals, self.len_locals) {
                self.found = true;
                return;
            }
            visit::visit_expr_if(self, node);
        }

        fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
            if self.found {
                return;
            }
            if expr_references_buf_or_len(&node.expr, self.secret_locals, self.len_locals) {
                self.found = true;
                return;
            }
            visit::visit_expr_match(self, node);
        }

        fn visit_local(&mut self, node: &'ast syn::Local) {
            if self.found {
                return;
            }
            if let Some(init) = &node.init
                && init.diverge.is_some()
                && expr_references_buf_or_len(&init.expr, self.secret_locals, self.len_locals)
            {
                self.found = true;
                return;
            }
            visit::visit_local(self, node);
        }
    }

    let mut finder = ExitFinder {
        secret_locals,
        len_locals,
        found: false,
    };
    finder.visit_block(block);
    finder.found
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
        len_locals: &mut ScopeStack<bool>,
        loop_depth: usize,
    ) -> bool {
        let mut macro_scope = secret_locals.push_scope();
        let mut macro_len = len_locals.push_scope();
        walk_macro_tokens(tokens, MacroWalkOptions::EXPRS_AND_STMTS, &mut |item| {
            let matched = match item {
                MacroTokenItem::Expr(expr) => {
                    self.expr_has_flow(expr, &mut macro_scope, &mut macro_len, loop_depth)
                }
                MacroTokenItem::Stmt(stmt) => {
                    self.stmt_has_flow(stmt, &mut macro_scope, &mut macro_len, loop_depth)
                }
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

    fn stmt_has_flow(
        &self,
        stmt: &Stmt,
        secret_locals: &mut TaintScope,
        len_locals: &mut ScopeStack<bool>,
        loop_depth: usize,
    ) -> bool {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if self.expr_has_flow(&init.expr, secret_locals, len_locals, loop_depth) {
                        return true;
                    }
                    if let Some((_, diverge)) = &init.diverge {
                        let mut diverge_scope = secret_locals.push_scope();
                        let mut diverge_len = len_locals.push_scope();
                        if self.expr_has_flow(
                            diverge,
                            &mut diverge_scope,
                            &mut diverge_len,
                            loop_depth,
                        ) {
                            return true;
                        }
                    }
                }
                let kind = local.init.as_ref().and_then(|init| {
                    self.expr_is_secret(&init.expr, secret_locals)
                        .then_some(TaintKind::SecretSlice)
                });
                let is_len_bound = local.init.as_ref().is_some_and(|init| {
                    expr_references_buf_or_len(&init.expr, secret_locals, len_locals)
                });
                bind_pat_taint(secret_locals, &local.pat, kind, self.source_fields);
                let mut bound_names = Vec::new();
                collect_pat_idents(&local.pat, &mut bound_names);
                for name in bound_names {
                    len_locals.bind(name, is_len_bound);
                }
                false
            }
            Stmt::Expr(expr, _) => self.expr_has_flow(expr, secret_locals, len_locals, loop_depth),
            Stmt::Macro(m) => {
                self.macro_tokens_have_flow(&m.mac.tokens, secret_locals, len_locals, loop_depth)
            }
            Stmt::Item(_) => false,
        }
    }

    fn block_has_flow(
        &self,
        block: &Block,
        secret_locals: &mut TaintScope,
        len_locals: &mut ScopeStack<bool>,
        loop_depth: usize,
    ) -> bool {
        for stmt in &block.stmts {
            if self.stmt_has_flow(stmt, secret_locals, len_locals, loop_depth) {
                return true;
            }
        }
        false
    }

    fn expr_has_flow(
        &self,
        expr: &Expr,
        secret_locals: &mut TaintScope,
        len_locals: &mut ScopeStack<bool>,
        loop_depth: usize,
    ) -> bool {
        match expr {
            Expr::Block(eb) => {
                let mut inner_scope = secret_locals.push_scope();
                let mut inner_len = len_locals.push_scope();
                self.block_has_flow(&eb.block, &mut inner_scope, &mut inner_len, loop_depth)
            }
            Expr::Unsafe(eu) => {
                let mut inner_scope = secret_locals.push_scope();
                let mut inner_len = len_locals.push_scope();
                self.block_has_flow(&eu.block, &mut inner_scope, &mut inner_len, loop_depth)
            }
            Expr::If(eif) => {
                {
                    let mut cond_scope = secret_locals.push_scope();
                    let mut cond_len = len_locals.push_scope();
                    if self.expr_has_flow(&eif.cond, &mut cond_scope, &mut cond_len, loop_depth) {
                        return true;
                    }
                    if self.block_has_flow(
                        &eif.then_branch,
                        &mut cond_scope,
                        &mut cond_len,
                        loop_depth,
                    ) {
                        return true;
                    }
                }
                if let Some((_, else_branch)) = &eif.else_branch {
                    let mut else_scope = secret_locals.push_scope();
                    let mut else_len = len_locals.push_scope();
                    if self.expr_has_flow(else_branch, &mut else_scope, &mut else_len, loop_depth) {
                        return true;
                    }
                }
                false
            }
            Expr::Let(el) => {
                if self.expr_has_flow(&el.expr, secret_locals, len_locals, loop_depth) {
                    return true;
                }
                let kind = self
                    .expr_is_secret(&el.expr, secret_locals)
                    .then_some(TaintKind::SecretSlice);
                let is_len_bound = expr_references_buf_or_len(&el.expr, secret_locals, len_locals);
                bind_pat_taint(secret_locals, &el.pat, kind, self.source_fields);
                let mut bound_names = Vec::new();
                collect_pat_idents(&el.pat, &mut bound_names);
                for name in bound_names {
                    len_locals.bind(name, is_len_bound);
                }
                false
            }
            Expr::Match(em) => {
                if self.expr_has_flow(&em.expr, secret_locals, len_locals, loop_depth) {
                    return true;
                }
                let scrutinee_kind = self
                    .expr_is_secret(&em.expr, secret_locals)
                    .then_some(TaintKind::SecretSlice);
                let is_len_bound = expr_references_buf_or_len(&em.expr, secret_locals, len_locals);
                for arm in &em.arms {
                    let mut arm_scope = secret_locals.push_scope();
                    let mut arm_len = len_locals.push_scope();
                    bind_pat_taint(&mut arm_scope, &arm.pat, scrutinee_kind, self.source_fields);
                    let mut bound_names = Vec::new();
                    collect_pat_idents(&arm.pat, &mut bound_names);
                    for name in bound_names {
                        arm_len.bind(name, is_len_bound);
                    }
                    if let Some((_, guard)) = &arm.guard
                        && self.expr_has_flow(guard, &mut arm_scope, &mut arm_len, loop_depth)
                    {
                        return true;
                    }
                    if self.expr_has_flow(&arm.body, &mut arm_scope, &mut arm_len, loop_depth) {
                        return true;
                    }
                }
                false
            }
            Expr::Loop(el) => {
                let mut loop_scope = secret_locals.push_scope();
                let mut loop_len = len_locals.push_scope();
                let next_depth = if !self.require_buf_bound_loop
                    || loop_body_has_buf_bound_exit(&el.body, &loop_scope, &loop_len)
                {
                    loop_depth + 1
                } else {
                    loop_depth
                };
                self.block_has_flow(&el.body, &mut loop_scope, &mut loop_len, next_depth)
            }
            Expr::While(ew) => {
                let mut cond_scope = secret_locals.push_scope();
                let mut cond_len = len_locals.push_scope();
                let next_depth = if !self.require_buf_bound_loop
                    || expr_references_buf_or_len(&ew.cond, &cond_scope, &cond_len)
                {
                    loop_depth + 1
                } else {
                    loop_depth
                };
                if self.expr_has_flow(&ew.cond, &mut cond_scope, &mut cond_len, next_depth) {
                    return true;
                }
                self.block_has_flow(&ew.body, &mut cond_scope, &mut cond_len, next_depth)
            }
            Expr::ForLoop(ef) => {
                if self.expr_has_flow(&ef.expr, secret_locals, len_locals, loop_depth) {
                    return true;
                }
                let iter_kind = self
                    .expr_is_secret(&ef.expr, secret_locals)
                    .then_some(TaintKind::SecretSlice);
                let loop_bound_ok = !self.require_buf_bound_loop
                    || (!expr_is_statically_empty_range(&ef.expr)
                        && expr_references_buf_or_len(&ef.expr, secret_locals, len_locals));
                let next_depth = if loop_bound_ok {
                    loop_depth + 1
                } else {
                    loop_depth
                };
                let mut body_scope = secret_locals.push_scope();
                let mut body_len = len_locals.push_scope();
                bind_pat_taint(&mut body_scope, &ef.pat, iter_kind, self.source_fields);
                self.block_has_flow(&ef.body, &mut body_scope, &mut body_len, next_depth)
            }
            Expr::Closure(ec) => {
                let mut closure_scope = secret_locals.push_scope();
                let mut closure_len = len_locals.push_scope();
                for pat in &ec.inputs {
                    bind_pat_taint(&mut closure_scope, pat, None, &[]);
                }
                self.expr_has_flow(&ec.body, &mut closure_scope, &mut closure_len, loop_depth)
            }
            Expr::Assign(assign) => {
                if self.expr_has_flow(&assign.left, secret_locals, len_locals, loop_depth)
                    || self.expr_has_flow(&assign.right, secret_locals, len_locals, loop_depth)
                {
                    return true;
                }
                let rhs_kind = self
                    .expr_is_secret(&assign.right, secret_locals)
                    .then_some(TaintKind::SecretSlice);
                let is_len_bound =
                    expr_references_buf_or_len(&assign.right, secret_locals, len_locals);
                apply_assign_lhs_taint(secret_locals, &assign.left, rhs_kind);
                let mut lhs_names = Vec::new();
                collect_assign_lhs_idents(&assign.left, &mut lhs_names);
                for name in lhs_names {
                    len_locals.assign(&name, is_len_bound);
                }
                false
            }
            Expr::Call(ec) => {
                let loop_ok = !self.require_loop || loop_depth > 0;
                if loop_ok && expr_call_last_ident_in(ec, self.target_calls) {
                    let arg_hit = if self.first_arg_or_receiver_only {
                        ec.args
                            .first()
                            .is_some_and(|arg| self.expr_is_secret(arg, secret_locals))
                    } else {
                        ec.args
                            .iter()
                            .any(|arg| self.expr_is_secret(arg, secret_locals))
                    };
                    if arg_hit {
                        return true;
                    }
                }
                self.expr_has_flow(&ec.func, secret_locals, len_locals, loop_depth)
                    || ec
                        .args
                        .iter()
                        .any(|arg| self.expr_has_flow(arg, secret_locals, len_locals, loop_depth))
            }
            Expr::MethodCall(mc) => {
                let loop_ok = !self.require_loop || loop_depth > 0;
                if loop_ok && self.target_calls.iter().any(|&c| mc.method == c) {
                    let hit = if self.first_arg_or_receiver_only {
                        self.expr_is_secret(&mc.receiver, secret_locals)
                    } else {
                        self.expr_is_secret(&mc.receiver, secret_locals)
                            || mc
                                .args
                                .iter()
                                .any(|arg| self.expr_is_secret(arg, secret_locals))
                    };
                    if hit {
                        return true;
                    }
                }
                if mc.method == "for_each"
                    && mc.args.len() == 1
                    && !expr_is_statically_empty_range(&mc.receiver)
                    && (self.expr_is_secret(&mc.receiver, secret_locals)
                        || (self.require_buf_bound_loop
                            && expr_references_buf_or_len(&mc.receiver, secret_locals, len_locals)))
                    && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&mc.args[0])
                {
                    if self.expr_has_flow(&mc.receiver, secret_locals, len_locals, loop_depth) {
                        return true;
                    }
                    let param_taint = self
                        .expr_is_secret(&mc.receiver, secret_locals)
                        .then_some(TaintKind::SecretSlice);
                    let mut closure_scope = secret_locals.push_scope();
                    let mut closure_len = len_locals.push_scope();
                    for pat in &closure.inputs {
                        bind_pat_taint(&mut closure_scope, pat, param_taint, self.source_fields);
                    }
                    return self.expr_has_flow(
                        &closure.body,
                        &mut closure_scope,
                        &mut closure_len,
                        loop_depth + 1,
                    );
                }
                self.expr_has_flow(&mc.receiver, secret_locals, len_locals, loop_depth)
                    || mc
                        .args
                        .iter()
                        .any(|arg| self.expr_has_flow(arg, secret_locals, len_locals, loop_depth))
            }
            Expr::Binary(bin) => {
                if self.expr_has_flow(&bin.left, secret_locals, len_locals, loop_depth)
                    || self.expr_has_flow(&bin.right, secret_locals, len_locals, loop_depth)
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
                    apply_assign_lhs_taint(secret_locals, &bin.left, Some(TaintKind::SecretSlice));
                }
                false
            }
            Expr::Macro(em) => {
                self.macro_tokens_have_flow(&em.mac.tokens, secret_locals, len_locals, loop_depth)
            }
            _ => {
                struct FlowExprDescender<'a, 'b> {
                    analyzer: &'a SecretArgFlowAnalyzer<'a>,
                    secret_locals: &'b mut TaintScope,
                    len_locals: &'b mut ScopeStack<bool>,
                    loop_depth: usize,
                    entered_root: bool,
                    hit: bool,
                }

                impl<'ast> Visit<'ast> for FlowExprDescender<'_, '_> {
                    fn visit_expr(&mut self, node: &'ast Expr) {
                        if self.hit {
                            return;
                        }
                        if !self.entered_root {
                            self.entered_root = true;
                            visit::visit_expr(self, node);
                            return;
                        }
                        if self.analyzer.expr_has_flow(
                            node,
                            self.secret_locals,
                            self.len_locals,
                            self.loop_depth,
                        ) {
                            self.hit = true;
                        }
                    }

                    fn visit_block(&mut self, node: &'ast Block) {
                        if self.hit {
                            return;
                        }
                        let mut inner_scope = self.secret_locals.push_scope();
                        let mut inner_len = self.len_locals.push_scope();
                        if self.analyzer.block_has_flow(
                            node,
                            &mut inner_scope,
                            &mut inner_len,
                            self.loop_depth,
                        ) {
                            self.hit = true;
                        }
                    }

                    fn visit_stmt(&mut self, node: &'ast Stmt) {
                        if self.hit {
                            return;
                        }
                        if self.analyzer.stmt_has_flow(
                            node,
                            self.secret_locals,
                            self.len_locals,
                            self.loop_depth,
                        ) {
                            self.hit = true;
                        }
                    }

                    fn visit_macro(&mut self, node: &'ast syn::Macro) {
                        if self.hit {
                            return;
                        }
                        if self.analyzer.macro_tokens_have_flow(
                            &node.tokens,
                            self.secret_locals,
                            self.len_locals,
                            self.loop_depth,
                        ) {
                            self.hit = true;
                        }
                    }
                }

                let mut descender = FlowExprDescender {
                    analyzer: self,
                    secret_locals,
                    len_locals,
                    loop_depth,
                    entered_root: false,
                    hit: false,
                };
                descender.visit_expr(expr);
                descender.hit
            }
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
    let mut len_locals: ScopeStack<bool> = ScopeStack::new();
    for &ident in seed_idents {
        secret_locals.bind(ident.to_string(), Some(TaintKind::SecretSlice));
    }
    let analyzer = SecretArgFlowAnalyzer {
        target_calls,
        source_calls,
        source_fields,
        require_loop: false,
        require_buf_bound_loop: false,
        first_arg_or_receiver_only: false,
    };
    analyzer.block_has_flow(block, &mut secret_locals, &mut len_locals, 0)
}

pub(super) fn block_has_loop_ptr_call_with_tainted_arg(
    block: &Block,
    target_calls: &[&str],
    seed_idents: &[&str],
) -> bool {
    let mut secret_locals: TaintScope = ScopeStack::new();
    let mut len_locals: ScopeStack<bool> = ScopeStack::new();
    for &ident in seed_idents {
        secret_locals.bind(ident.to_string(), Some(TaintKind::SecretSlice));
    }
    let analyzer = SecretArgFlowAnalyzer {
        target_calls,
        source_calls: &[],
        source_fields: &[],
        require_loop: true,
        require_buf_bound_loop: true,
        first_arg_or_receiver_only: true,
    };
    analyzer.block_has_flow(block, &mut secret_locals, &mut len_locals, 0)
}

pub(super) fn block_has_call_with_secret_arg(
    block: &Block,
    target_calls: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    block_has_call_with_tainted_arg(block, target_calls, &[], source_calls, source_fields)
}

const NON_VOLATILE_WRITE_CALLS: &[&str] = &[
    "fill",
    "fill_with",
    "copy_from_slice",
    "clone_from_slice",
    "swap_with_slice",
    "write",
    "write_bytes",
    "write_unaligned",
    "copy",
    "copy_nonoverlapping",
    "replace",
    "swap",
    "take",
];

fn expr_is_non_volatile_write_lhs(lhs: &Expr, buf_locals: &TaintScope) -> bool {
    let mut cur = lhs;
    loop {
        match cur {
            Expr::Paren(p) => cur = &p.expr,
            Expr::Group(g) => cur = &g.expr,
            Expr::Unary(syn::ExprUnary {
                op: syn::UnOp::Deref(_),
                expr,
                ..
            }) => {
                return expr_referenced_taint(expr, LocalSet::Stack(buf_locals), &[], &[], &[])
                    == Some(TaintKind::SecretSlice);
            }
            Expr::Index(ix) => {
                return expr_referenced_taint(&ix.expr, LocalSet::Stack(buf_locals), &[], &[], &[])
                    == Some(TaintKind::SecretSlice);
            }
            Expr::Field(ef) => {
                return expr_referenced_taint(&ef.base, LocalSet::Stack(buf_locals), &[], &[], &[])
                    == Some(TaintKind::SecretSlice);
            }
            _ => return false,
        }
    }
}

fn block_has_non_volatile_write_inner(block: &Block, buf_locals: &mut TaintScope) -> bool {
    for stmt in &block.stmts {
        if stmt_has_non_volatile_write(stmt, buf_locals) {
            return true;
        }
    }
    false
}

fn stmt_has_non_volatile_write(stmt: &Stmt, buf_locals: &mut TaintScope) -> bool {
    match stmt {
        Stmt::Local(local) => {
            if let Some(init) = &local.init {
                if expr_has_non_volatile_write(&init.expr, buf_locals) {
                    return true;
                }
                if let Some((_, diverge)) = &init.diverge {
                    let mut diverge_scope = buf_locals.push_scope();
                    if expr_has_non_volatile_write(diverge, &mut diverge_scope) {
                        return true;
                    }
                }
            }
            let kind = local.init.as_ref().and_then(|init| {
                if expr_is_len_call(&init.expr) {
                    return None;
                }
                expr_referenced_taint(&init.expr, LocalSet::Stack(buf_locals), &[], &[], &[])
            });
            bind_pat_taint(buf_locals, &local.pat, kind, &[]);
            false
        }
        Stmt::Expr(expr, _) => expr_has_non_volatile_write(expr, buf_locals),
        Stmt::Macro(m) => {
            let mut macro_scope = buf_locals.push_scope();
            walk_macro_tokens(
                &m.mac.tokens,
                MacroWalkOptions::EXPRS_AND_STMTS,
                &mut |item| {
                    let matched = match item {
                        MacroTokenItem::Expr(expr) => {
                            expr_has_non_volatile_write(expr, &mut macro_scope)
                        }
                        MacroTokenItem::Stmt(stmt) => {
                            stmt_has_non_volatile_write(stmt, &mut macro_scope)
                        }
                        MacroTokenItem::Block(_)
                        | MacroTokenItem::File(_)
                        | MacroTokenItem::TokenTrees(_) => false,
                    };
                    if matched {
                        ControlFlow::Break(())
                    } else {
                        ControlFlow::Continue(())
                    }
                },
            )
            .is_break()
        }
        Stmt::Item(_) => false,
    }
}

fn expr_has_non_volatile_write(expr: &Expr, buf_locals: &mut TaintScope) -> bool {
    match expr {
        Expr::Block(eb) => {
            let mut inner = buf_locals.push_scope();
            block_has_non_volatile_write_inner(&eb.block, &mut inner)
        }
        Expr::Unsafe(eu) => {
            let mut inner = buf_locals.push_scope();
            block_has_non_volatile_write_inner(&eu.block, &mut inner)
        }
        Expr::If(eif) => {
            {
                let mut cond_scope = buf_locals.push_scope();
                if expr_has_non_volatile_write(&eif.cond, &mut cond_scope)
                    || block_has_non_volatile_write_inner(&eif.then_branch, &mut cond_scope)
                {
                    return true;
                }
            }
            if let Some((_, else_branch)) = &eif.else_branch {
                let mut else_scope = buf_locals.push_scope();
                if expr_has_non_volatile_write(else_branch, &mut else_scope) {
                    return true;
                }
            }
            false
        }
        Expr::Let(el) => {
            if expr_has_non_volatile_write(&el.expr, buf_locals) {
                return true;
            }
            let kind = (!expr_is_len_call(&el.expr)).then(|| {
                expr_referenced_taint(&el.expr, LocalSet::Stack(buf_locals), &[], &[], &[])
            });
            bind_pat_taint(buf_locals, &el.pat, kind.flatten(), &[]);
            false
        }
        Expr::Match(em) => {
            if expr_has_non_volatile_write(&em.expr, buf_locals) {
                return true;
            }
            let kind = (!expr_is_len_call(&em.expr))
                .then(|| {
                    expr_referenced_taint(&em.expr, LocalSet::Stack(buf_locals), &[], &[], &[])
                })
                .flatten();
            for arm in &em.arms {
                let mut arm_scope = buf_locals.push_scope();
                bind_pat_taint(&mut arm_scope, &arm.pat, kind, &[]);
                if let Some((_, guard)) = &arm.guard
                    && expr_has_non_volatile_write(guard, &mut arm_scope)
                {
                    return true;
                }
                if expr_has_non_volatile_write(&arm.body, &mut arm_scope) {
                    return true;
                }
            }
            false
        }
        Expr::Loop(el) => {
            let mut loop_scope = buf_locals.push_scope();
            block_has_non_volatile_write_inner(&el.body, &mut loop_scope)
        }
        Expr::While(ew) => {
            let mut cond_scope = buf_locals.push_scope();
            expr_has_non_volatile_write(&ew.cond, &mut cond_scope)
                || block_has_non_volatile_write_inner(&ew.body, &mut cond_scope)
        }
        Expr::ForLoop(ef) => {
            if expr_has_non_volatile_write(&ef.expr, buf_locals) {
                return true;
            }
            let iter_kind = (!expr_is_len_call(&ef.expr))
                .then(|| {
                    expr_referenced_taint(&ef.expr, LocalSet::Stack(buf_locals), &[], &[], &[])
                })
                .flatten();
            let mut body_scope = buf_locals.push_scope();
            bind_pat_taint(&mut body_scope, &ef.pat, iter_kind, &[]);
            block_has_non_volatile_write_inner(&ef.body, &mut body_scope)
        }
        Expr::Closure(ec) => {
            let mut closure_scope = buf_locals.push_scope();
            for pat in &ec.inputs {
                bind_pat_taint(&mut closure_scope, pat, None, &[]);
            }
            expr_has_non_volatile_write(&ec.body, &mut closure_scope)
        }
        Expr::Assign(assign) => {
            if expr_is_non_volatile_write_lhs(&assign.left, buf_locals) {
                return true;
            }
            if expr_has_non_volatile_write(&assign.left, buf_locals)
                || expr_has_non_volatile_write(&assign.right, buf_locals)
            {
                return true;
            }
            let rhs_kind = (!expr_is_len_call(&assign.right))
                .then(|| {
                    expr_referenced_taint(&assign.right, LocalSet::Stack(buf_locals), &[], &[], &[])
                })
                .flatten();
            apply_assign_lhs_taint(buf_locals, &assign.left, rhs_kind);
            false
        }
        Expr::Binary(bin) => {
            if matches!(
                bin.op,
                BinOp::AddAssign(_)
                    | BinOp::SubAssign(_)
                    | BinOp::MulAssign(_)
                    | BinOp::DivAssign(_)
                    | BinOp::RemAssign(_)
                    | BinOp::BitXorAssign(_)
                    | BinOp::BitAndAssign(_)
                    | BinOp::BitOrAssign(_)
                    | BinOp::ShlAssign(_)
                    | BinOp::ShrAssign(_)
            ) && expr_is_non_volatile_write_lhs(&bin.left, buf_locals)
            {
                return true;
            }
            expr_has_non_volatile_write(&bin.left, buf_locals)
                || expr_has_non_volatile_write(&bin.right, buf_locals)
        }
        Expr::Call(ec) => {
            if expr_call_last_ident_in(ec, NON_VOLATILE_WRITE_CALLS)
                && ec.args.iter().any(|arg| {
                    !expr_is_len_call(arg)
                        && expr_referenced_taint(arg, LocalSet::Stack(buf_locals), &[], &[], &[])
                            == Some(TaintKind::SecretSlice)
                })
            {
                return true;
            }
            expr_has_non_volatile_write(&ec.func, buf_locals)
                || ec
                    .args
                    .iter()
                    .any(|arg| expr_has_non_volatile_write(arg, buf_locals))
        }
        Expr::MethodCall(mc) => {
            if NON_VOLATILE_WRITE_CALLS.iter().any(|&c| mc.method == c)
                && (!expr_is_len_call(&mc.receiver)
                    && expr_referenced_taint(
                        &mc.receiver,
                        LocalSet::Stack(buf_locals),
                        &[],
                        &[],
                        &[],
                    ) == Some(TaintKind::SecretSlice))
            {
                return true;
            }
            if mc.method == "for_each"
                && mc.args.len() == 1
                && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&mc.args[0])
            {
                if expr_has_non_volatile_write(&mc.receiver, buf_locals) {
                    return true;
                }
                let param_kind = (!expr_is_len_call(&mc.receiver))
                    .then(|| {
                        expr_referenced_taint(
                            &mc.receiver,
                            LocalSet::Stack(buf_locals),
                            &[],
                            &[],
                            &[],
                        )
                    })
                    .flatten();
                let mut closure_scope = buf_locals.push_scope();
                for pat in &closure.inputs {
                    bind_pat_taint(&mut closure_scope, pat, param_kind, &[]);
                }
                return expr_has_non_volatile_write(&closure.body, &mut closure_scope);
            }
            expr_has_non_volatile_write(&mc.receiver, buf_locals)
                || mc
                    .args
                    .iter()
                    .any(|arg| expr_has_non_volatile_write(arg, buf_locals))
        }
        Expr::Macro(em) => {
            let mut macro_scope = buf_locals.push_scope();
            walk_macro_tokens(
                &em.mac.tokens,
                MacroWalkOptions::EXPRS_AND_STMTS,
                &mut |item| {
                    let matched = match item {
                        MacroTokenItem::Expr(expr) => {
                            expr_has_non_volatile_write(expr, &mut macro_scope)
                        }
                        MacroTokenItem::Stmt(stmt) => {
                            stmt_has_non_volatile_write(stmt, &mut macro_scope)
                        }
                        MacroTokenItem::Block(_)
                        | MacroTokenItem::File(_)
                        | MacroTokenItem::TokenTrees(_) => false,
                    };
                    if matched {
                        ControlFlow::Break(())
                    } else {
                        ControlFlow::Continue(())
                    }
                },
            )
            .is_break()
        }
        _ => {
            struct NonVolatileWriteDescender<'a> {
                buf_locals: &'a mut TaintScope,
                entered_root: bool,
                hit: bool,
            }

            impl<'ast> Visit<'ast> for NonVolatileWriteDescender<'_> {
                fn visit_expr(&mut self, node: &'ast Expr) {
                    if self.hit {
                        return;
                    }
                    if !self.entered_root {
                        self.entered_root = true;
                        visit::visit_expr(self, node);
                        return;
                    }
                    if expr_has_non_volatile_write(node, self.buf_locals) {
                        self.hit = true;
                    }
                }

                fn visit_block(&mut self, node: &'ast Block) {
                    if self.hit {
                        return;
                    }
                    let mut inner = self.buf_locals.push_scope();
                    if block_has_non_volatile_write_inner(node, &mut inner) {
                        self.hit = true;
                    }
                }

                fn visit_stmt(&mut self, node: &'ast Stmt) {
                    if self.hit {
                        return;
                    }
                    if stmt_has_non_volatile_write(node, self.buf_locals) {
                        self.hit = true;
                    }
                }
            }

            let mut descender = NonVolatileWriteDescender {
                buf_locals,
                entered_root: false,
                hit: false,
            };
            descender.visit_expr(expr);
            descender.hit
        }
    }
}

pub(super) fn block_has_non_volatile_write_to_buf(block: &Block, buf_param: &str) -> bool {
    let mut buf_locals: TaintScope = ScopeStack::new();
    buf_locals.bind(buf_param.to_string(), Some(TaintKind::SecretSlice));
    block_has_non_volatile_write_inner(block, &mut buf_locals)
}

fn collect_expr_closures<'ast>(
    expr: &'ast Expr,
    local_closures: &[(String, Vec<&'ast syn::ExprClosure>)],
    out: &mut Vec<&'ast syn::ExprClosure>,
) {
    let unwrapped = unwrap_expr_and_single_tail_block(expr);
    match unwrapped {
        Expr::Closure(ec) => out.push(ec),
        Expr::Path(ep) => {
            if ep.qself.is_none()
                && let Some(id) = ep.path.get_ident()
            {
                let name = id.to_string();
                if let Some((_, list)) = local_closures.iter().rev().find(|(n, _)| *n == name) {
                    out.extend(list.iter().copied());
                }
            }
        }
        Expr::Tuple(et) => {
            for elem in &et.elems {
                collect_expr_closures(elem, local_closures, out);
            }
        }
        Expr::Array(ea) => {
            for elem in &ea.elems {
                collect_expr_closures(elem, local_closures, out);
            }
        }
        Expr::Repeat(er) => collect_expr_closures(&er.expr, local_closures, out),
        Expr::Struct(es) => {
            for field in &es.fields {
                collect_expr_closures(&field.expr, local_closures, out);
            }
            if let Some(rest) = &es.rest {
                collect_expr_closures(rest, local_closures, out);
            }
        }
        Expr::Field(ef) => collect_expr_closures(&ef.base, local_closures, out),
        Expr::Index(ei) => collect_expr_closures(&ei.expr, local_closures, out),
        Expr::Cast(ec) => collect_expr_closures(&ec.expr, local_closures, out),
        Expr::Unary(eu) => collect_expr_closures(&eu.expr, local_closures, out),
        Expr::Call(ec) => {
            for arg in &ec.args {
                collect_expr_closures(arg, local_closures, out);
            }
        }
        Expr::Block(eb) => {
            if let Some(Stmt::Expr(tail, None)) = eb.block.stmts.last() {
                collect_expr_closures(tail, local_closures, out);
            }
        }
        Expr::If(eif) => {
            if let Some(Stmt::Expr(tail, None)) = eif.then_branch.stmts.last() {
                collect_expr_closures(tail, local_closures, out);
            }
            if let Some((_, eb)) = &eif.else_branch {
                collect_expr_closures(eb, local_closures, out);
            }
        }
        Expr::Match(em) => {
            for arm in &em.arms {
                collect_expr_closures(&arm.body, local_closures, out);
            }
        }
        _ => {}
    }
}

fn collect_assign_lhs_idents(lhs: &Expr, out: &mut Vec<String>) {
    let lhs = unwrap_transparent_expr(lhs);
    match lhs {
        Expr::Path(ep) => {
            if let Some(id) = ep.path.get_ident() {
                out.push(id.to_string());
            }
        }
        Expr::Tuple(et) => {
            for elem in &et.elems {
                collect_assign_lhs_idents(elem, out);
            }
        }
        Expr::Array(ea) => {
            for elem in &ea.elems {
                collect_assign_lhs_idents(elem, out);
            }
        }
        Expr::Struct(es) => {
            for field in &es.fields {
                collect_assign_lhs_idents(&field.expr, out);
            }
        }
        Expr::Call(ec) => {
            for arg in &ec.args {
                collect_assign_lhs_idents(arg, out);
            }
        }
        _ => {}
    }
}
