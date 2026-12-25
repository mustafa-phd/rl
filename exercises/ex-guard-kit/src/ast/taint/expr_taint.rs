//! تصنيف التلوّث المطبوع (`TaintKind`)، فاحص مراجع الأسرار (`SecretRefFinder`)،
//! وربط الأنماط وأهداف الإسناد واستخراج الإغلاقات المحلية.

use std::collections::HashMap;

use syn::{BinOp, Expr, ExprCall, ExprPath, Member, Pat, Stmt};

use super::super::walker::{AstEvent, ScopeStack, WalkAction, any_in_expr, walk_expr_prunable};
use super::super::{
    collect_pat_idents, ident_matches_with_aliases, path_ends_with, unwrap_transparent_expr,
};

pub(super) const MAX_HELPER_DEPTH: usize = 16;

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

pub(super) const NON_VOLATILE_WRITE_CALLS: &[&str] = &[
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

/// تصنيف التلوّث المطبوع للتمييز بين الشرائح/البايتات السرّية وبين مراكمات الاختزال البتّي
/// (`BitwiseAccumulator`) التي يجوز فحص صفريّتها النهائي خارج الحلقات.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TaintKind {
    SecretSlice,
    BitwiseAccumulator,
}

pub(super) type TaintScope = ScopeStack<Option<TaintKind>>;

pub(super) fn expr_call_is_ufcs_slice_len(ec: &ExprCall) -> bool {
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

pub(super) fn expr_is_len_call(expr: &Expr) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::MethodCall(mc) => {
            (mc.method == "len" || mc.method == "is_empty") && mc.args.is_empty()
        }
        Expr::Call(ec) => expr_call_is_ufcs_slice_len(ec),
        _ => false,
    }
}

pub(super) fn expr_is_black_box_arg(expr: &Expr) -> Option<&Expr> {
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

pub(super) fn expr_contains_bitwise_accum_op(expr: &Expr) -> bool {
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

pub(super) fn expr_call_last_ident_in(ec: &ExprCall, names: &[&str]) -> bool {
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

pub(super) fn is_transparent_slice_method(ident: &proc_macro2::Ident) -> bool {
    TRANSPARENT_SLICE_METHODS.iter().any(|&m| ident == m)
}

pub(super) fn is_short_circuit_method_ident(ident: &proc_macro2::Ident) -> bool {
    SHORT_CIRCUIT_METHODS.iter().any(|&m| ident == m)
}

pub(super) fn unwrap_expr_and_single_tail_block(mut expr: &Expr) -> &Expr {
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

pub(super) fn is_short_circuit_qualified_path_with_aliases(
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

pub(super) fn expr_target_plain_ident(expr: &Expr) -> Option<&proc_macro2::Ident> {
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

/// يتحقق مما إذا كانت القيمة المُعادة مباشرةً من التعبير هي ناتج استدعاء إحدى دوال
/// `safe_ct_calls` (بعد فك الأقواس والتحويلات والمرجعيات والعمليات الأحادية وتعبير الذيل للكتل فقط)،
/// فلا ينخدع باستدعاء `ct_eq` تمويهي داخل كتلة `{ let _ = ct_eq(...); secret }`.
pub(super) fn expr_is_direct_safe_ct_call(expr: &Expr, safe_ct_calls: &[&str]) -> bool {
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

fn expr_root_is_seed_ident(mut expr: &Expr, seed_idents: &[&str]) -> bool {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Field(f) => expr = &f.base,
            Expr::Path(ep) => {
                return ep
                    .path
                    .get_ident()
                    .is_some_and(|id| seed_idents.iter().any(|&s| id == s));
            }
            _ => return false,
        }
    }
}

fn record_taint_kind(slot: &mut Option<TaintKind>, kind: TaintKind) {
    *slot = match (*slot, kind) {
        (Some(TaintKind::SecretSlice), _) | (_, TaintKind::SecretSlice) => {
            Some(TaintKind::SecretSlice)
        }
        (_, TaintKind::BitwiseAccumulator) => Some(TaintKind::BitwiseAccumulator),
    };
}

fn find_expr_referenced_taint(
    expr: &Expr,
    locals: &TaintScope,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
    seed_idents: &[&str],
    strict_pointer_provenance: bool,
) -> Option<TaintKind> {
    let mut found: Option<TaintKind> = None;
    walk_expr_prunable(expr, true, |ev, _ctx| {
        if found == Some(TaintKind::SecretSlice) {
            return WalkAction::Break;
        }
        match ev {
            AstEvent::ExprUnary(node) => {
                // في وضع تتبّع أصل المؤشّر الصارم، لا ينتقل تلوّث المؤشّر عبر فك المرجعية الخام `*ptr`.
                if strict_pointer_provenance && matches!(node.op, syn::UnOp::Deref(_)) {
                    return WalkAction::SkipChildren;
                }
            }
            AstEvent::ExprReference(node) => {
                // لا ينتقل تلوّث المؤشّر عبر أخذ عنوان متغيّر محلي على المكدس `&local` أو `&mut local`.
                if strict_pointer_provenance && !expr_root_is_seed_ident(&node.expr, seed_idents) {
                    return WalkAction::SkipChildren;
                }
            }
            AstEvent::ExprRawAddr(node) => {
                // لا ينتقل تلوّث المؤشّر عبر `&raw const local` أو `&raw mut local` لمتغيّر مكدس محلي.
                if strict_pointer_provenance && !expr_root_is_seed_ident(&node.expr, seed_idents) {
                    return WalkAction::SkipChildren;
                }
            }
            AstEvent::ExprPath(node) => {
                if let Some(kind) = node
                    .path
                    .get_ident()
                    .and_then(|id| locals.lookup(id).flatten())
                {
                    record_taint_kind(&mut found, kind);
                    return if found == Some(TaintKind::SecretSlice) {
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    };
                }
            }
            AstEvent::ExprField(node) => {
                if let Member::Named(id) = &node.member
                    && source_fields.iter().any(|&f| id == f)
                {
                    record_taint_kind(&mut found, TaintKind::SecretSlice);
                    return WalkAction::Break;
                }
            }
            AstEvent::ExprCall(node) => {
                if strict_pointer_provenance && expr_call_last_ident_in(node, &["with_addr"]) {
                    if node.args.len() == 2
                        && let Some(ptr_kind) = find_expr_referenced_taint(
                            &node.args[0],
                            locals,
                            source_calls,
                            source_fields,
                            safe_ct_calls,
                            seed_idents,
                            true,
                        )
                        && let Some(addr_kind) = find_expr_referenced_taint(
                            &node.args[1],
                            locals,
                            source_calls,
                            source_fields,
                            safe_ct_calls,
                            seed_idents,
                            true,
                        )
                    {
                        record_taint_kind(&mut found, ptr_kind);
                        record_taint_kind(&mut found, addr_kind);
                        return if found == Some(TaintKind::SecretSlice) {
                            WalkAction::Break
                        } else {
                            WalkAction::SkipChildren
                        };
                    }
                    return WalkAction::SkipChildren;
                }
                if expr_call_is_ufcs_slice_len(node) || expr_call_last_ident_in(node, safe_ct_calls)
                {
                    return WalkAction::SkipChildren;
                }
                if expr_call_last_ident_in(node, source_calls) {
                    record_taint_kind(&mut found, TaintKind::SecretSlice);
                    return WalkAction::Break;
                }
            }
            AstEvent::ExprMethodCall(node) => {
                // في وضع تتبّع أصل المؤشّر الصارم، لا ينتقل تلوّث المؤشّر عبر `.with_addr(...)`
                // إلا إذا كان كلّ من المؤشّر المُستقبِل وعنوان الهدف ملوّثين من البذرة المطلوبة،
                // لمنع تهريب مؤشّر وهمي إلى متغيّر محلي عبر `addr.with_addr(&raw const decoy as usize)`.
                if strict_pointer_provenance && node.method == "with_addr" {
                    if node.args.len() == 1
                        && let Some(recv_kind) = find_expr_referenced_taint(
                            &node.receiver,
                            locals,
                            source_calls,
                            source_fields,
                            safe_ct_calls,
                            seed_idents,
                            true,
                        )
                        && let Some(addr_kind) = find_expr_referenced_taint(
                            &node.args[0],
                            locals,
                            source_calls,
                            source_fields,
                            safe_ct_calls,
                            seed_idents,
                            true,
                        )
                    {
                        record_taint_kind(&mut found, recv_kind);
                        record_taint_kind(&mut found, addr_kind);
                        return if found == Some(TaintKind::SecretSlice) {
                            WalkAction::Break
                        } else {
                            WalkAction::SkipChildren
                        };
                    }
                    return WalkAction::SkipChildren;
                }
                // يُسمح دائمًا بفحص الطول `.len()` و`.is_empty()` على المخازن السرّية ولا يُعدّ وصولًا إلى البايتات السرّية.
                if (node.method == "len" || node.method == "is_empty") && node.args.is_empty() {
                    return WalkAction::SkipChildren;
                }
                if safe_ct_calls.iter().any(|&c| node.method == c) {
                    return WalkAction::SkipChildren;
                }
                if source_calls.iter().any(|&c| node.method == c) {
                    record_taint_kind(&mut found, TaintKind::SecretSlice);
                    return WalkAction::Break;
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
    found
}

pub(super) fn expr_referenced_taint(
    expr: &Expr,
    locals: &TaintScope,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> Option<TaintKind> {
    find_expr_referenced_taint(
        expr,
        locals,
        source_calls,
        source_fields,
        safe_ct_calls,
        &[],
        false,
    )
}

pub(super) fn expr_referenced_taint_strict_ptr(
    expr: &Expr,
    locals: &TaintScope,
    seed_idents: &[&str],
) -> Option<TaintKind> {
    find_expr_referenced_taint(expr, locals, &[], &[], &[], seed_idents, true)
}

fn assign_taint(secret_locals: &mut TaintScope, name: &str, kind: Option<TaintKind>) {
    secret_locals.assign_with(name, kind, |old, new| match (old, new) {
        (_, None) => false,
        (Some(TaintKind::SecretSlice), Some(TaintKind::BitwiseAccumulator)) => false,
        (_, Some(_)) => true,
    });
}

pub(super) fn bind_pat_taint(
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
pub(super) fn apply_assign_lhs_taint(
    secret_locals: &mut TaintScope,
    lhs: &Expr,
    rhs_kind: Option<TaintKind>,
) {
    walk_expr_prunable(lhs, true, |ev, _ctx| {
        let AstEvent::Expr(expr) = ev else {
            return WalkAction::Continue;
        };
        match expr {
            Expr::Paren(_)
            | Expr::Group(_)
            | Expr::Reference(_)
            | Expr::RawAddr(_)
            | Expr::Try(_)
            | Expr::Await(_)
            | Expr::Tuple(_)
            | Expr::Array(_) => WalkAction::Continue,
            Expr::Path(ep) => {
                if let Some(id) = ep.path.get_ident() {
                    assign_taint(secret_locals, &id.to_string(), rhs_kind);
                }
                WalkAction::SkipChildren
            }
            Expr::Struct(es) => {
                for field in &es.fields {
                    apply_assign_lhs_taint(secret_locals, &field.expr, rhs_kind);
                }
                WalkAction::SkipChildren
            }
            Expr::Call(ec) => {
                for arg in &ec.args {
                    apply_assign_lhs_taint(secret_locals, arg, rhs_kind);
                }
                WalkAction::SkipChildren
            }
            Expr::Index(ix) => {
                if rhs_kind.is_some()
                    && let Some(id) = expr_target_plain_ident(&ix.expr)
                {
                    assign_taint(secret_locals, &id.to_string(), Some(TaintKind::SecretSlice));
                }
                WalkAction::SkipChildren
            }
            _ => WalkAction::SkipChildren,
        }
    });
}

pub(super) fn collect_expr_closures<'ast>(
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

pub(super) fn collect_assign_lhs_idents(lhs: &Expr, out: &mut Vec<String>) {
    walk_expr_prunable(lhs, true, |ev, _ctx| {
        let AstEvent::Expr(expr) = ev else {
            return WalkAction::Continue;
        };
        match expr {
            Expr::Paren(_)
            | Expr::Group(_)
            | Expr::Reference(_)
            | Expr::RawAddr(_)
            | Expr::Try(_)
            | Expr::Await(_)
            | Expr::Tuple(_)
            | Expr::Array(_) => WalkAction::Continue,
            Expr::Path(ep) => {
                if let Some(id) = ep.path.get_ident() {
                    out.push(id.to_string());
                }
                WalkAction::SkipChildren
            }
            Expr::Struct(es) => {
                for field in &es.fields {
                    collect_assign_lhs_idents(&field.expr, out);
                }
                WalkAction::SkipChildren
            }
            Expr::Call(ec) => {
                for arg in &ec.args {
                    collect_assign_lhs_idents(arg, out);
                }
                WalkAction::SkipChildren
            }
            _ => WalkAction::SkipChildren,
        }
    });
}
