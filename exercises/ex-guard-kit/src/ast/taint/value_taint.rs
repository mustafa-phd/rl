//! تقييم تدفّق القيمة للتلوّث داخل التعبيرات (`find_expr_referenced_taint`):
//! - نطاقات فرعية للكتل `Expr::Block` و`Expr::Unsafe` (التلوّث من تعبير الذيل فقط لا من الجمل المُهمَلة).
//! - تقليم الفروع الميتة ساكنًا في `Expr::If` و`Expr::Match` عبر `expr_const_bool`/`expr_const_int` واشتراط تلوّث الفروع الحية.
//! - تقييم `Expr::Loop` من قيم `break <expr>` المستهدفة للحلقة فقط (مع تجاهل الجمل المُهمَلة).
//! - إسقاط حقول الصفوف المجهولة (`Member::Unnamed` على `Expr::Tuple`).
//! - في وضع تتبّع أصل المؤشّر الصارم: رفض إزاحات المؤشرات والعمليات الثنائية وحصر `with_addr`/`map_addr` في الأصل غير المُعدَّل.

use syn::{BinOp, Block, Expr, ExprIf, Member, Stmt};

use super::super::unwrap_transparent_expr;
use super::super::walker::{AstEvent, ScopeStack, WalkAction, walk_expr_prunable};
use super::expr_taint::{
    TaintKind, TaintScope, apply_assign_lhs_taint, bind_pat_taint, expr_call_is_ufcs_slice_len,
    expr_call_last_ident_in, unwrap_expr_and_single_tail_block,
};
use super::reachability_loops::expr_const_bool;
use super::value_taint_control::{
    eval_loop_taint, eval_map_addr_taint, eval_match_taint, expr_is_unmodified_provenance_addr,
};

const POINTER_OFFSET_OPS: &[&str] = &[
    "add",
    "sub",
    "offset",
    "wrapping_add",
    "wrapping_sub",
    "wrapping_offset",
    "byte_add",
    "byte_sub",
    "byte_offset",
    "wrapping_byte_add",
    "wrapping_byte_sub",
    "wrapping_byte_offset",
];

pub(super) const IDENTITY_ADDR_OPS: &[&str] = &["addr", "expose_addr", "expose_provenance"];

/// عرض قرائي متسلسل لنطاق التلوّث دون استنساخ `TaintScope` عند دخول الكتل أو إغلاقات `map_addr`.
pub(super) enum TaintLookup<'a> {
    Root(&'a TaintScope),
    Child {
        parent: &'a TaintLookup<'a>,
        locals: &'a TaintScope,
    },
}

impl TaintLookup<'_> {
    pub(super) fn lookup(&self, ident: &proc_macro2::Ident) -> Option<Option<TaintKind>> {
        match self {
            Self::Root(scope) => scope.lookup(ident),
            Self::Child { parent, locals } => locals.lookup(ident).or_else(|| parent.lookup(ident)),
        }
    }
}

pub(super) struct TaintQueryConfig<'a> {
    pub(super) source_calls: &'a [&'a str],
    pub(super) source_fields: &'a [&'a str],
    pub(super) safe_ct_calls: &'a [&'a str],
    pub(super) seed_idents: &'a [&'a str],
    pub(super) strict_pointer_provenance: bool,
    pub(super) require_all_live_branches: bool,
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

pub(super) fn record_taint_kind(slot: &mut Option<TaintKind>, kind: TaintKind) {
    *slot = match (*slot, kind) {
        (Some(TaintKind::SecretSlice), _) | (_, TaintKind::SecretSlice) => {
            Some(TaintKind::SecretSlice)
        }
        (_, TaintKind::BitwiseAccumulator) => Some(TaintKind::BitwiseAccumulator),
    };
}

pub(super) fn combine_taint_kinds(a: TaintKind, b: TaintKind) -> TaintKind {
    match (a, b) {
        (TaintKind::SecretSlice, _) | (_, TaintKind::SecretSlice) => TaintKind::SecretSlice,
        (TaintKind::BitwiseAccumulator, TaintKind::BitwiseAccumulator) => {
            TaintKind::BitwiseAccumulator
        }
    }
}

fn eval_block_tail_taint(
    block: &Block,
    parent: &TaintLookup<'_>,
    initial_locals: Option<TaintScope>,
    cfg: &TaintQueryConfig<'_>,
) -> Option<TaintKind> {
    let mut local_scope = initial_locals.unwrap_or_default();
    let len = block.stmts.len();
    for (idx, stmt) in block.stmts.iter().enumerate() {
        let is_last = idx + 1 == len;
        match stmt {
            Stmt::Local(local) => {
                let kind = local.init.as_ref().and_then(|init| {
                    let view = TaintLookup::Child {
                        parent,
                        locals: &local_scope,
                    };
                    find_expr_referenced_taint_in(&init.expr, &view, cfg)
                });
                bind_pat_taint(&mut local_scope, &local.pat, kind, cfg.source_fields);
            }
            Stmt::Expr(expr, None) if is_last => {
                let view = TaintLookup::Child {
                    parent,
                    locals: &local_scope,
                };
                return find_expr_referenced_taint_in(expr, &view, cfg);
            }
            Stmt::Expr(expr, _) => {
                if let Expr::Assign(assign) = unwrap_transparent_expr(expr) {
                    let rhs_kind = {
                        let view = TaintLookup::Child {
                            parent,
                            locals: &local_scope,
                        };
                        find_expr_referenced_taint_in(&assign.right, &view, cfg)
                    };
                    apply_assign_lhs_taint(&mut local_scope, &assign.left, rhs_kind);
                } else if let Expr::Binary(bin) = unwrap_transparent_expr(expr)
                    && matches!(
                        bin.op,
                        BinOp::BitOrAssign(_)
                            | BinOp::BitXorAssign(_)
                            | BinOp::BitAndAssign(_)
                            | BinOp::AddAssign(_)
                            | BinOp::SubAssign(_)
                    )
                {
                    let rhs_kind = {
                        let view = TaintLookup::Child {
                            parent,
                            locals: &local_scope,
                        };
                        find_expr_referenced_taint_in(&bin.right, &view, cfg)
                    };
                    if rhs_kind.is_some() {
                        apply_assign_lhs_taint(&mut local_scope, &bin.left, rhs_kind);
                    }
                }
            }
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
    None
}

fn eval_if_taint(
    eif: &ExprIf,
    locals: &TaintLookup<'_>,
    cfg: &TaintQueryConfig<'_>,
) -> Option<TaintKind> {
    match expr_const_bool(&eif.cond) {
        Some(true) => eval_block_tail_taint(&eif.then_branch, locals, None, cfg),
        Some(false) => eif
            .else_branch
            .as_ref()
            .and_then(|(_, eb)| find_expr_referenced_taint_in(eb, locals, cfg)),
        None => {
            let then_initial = if let Expr::Let(el) = unwrap_transparent_expr(&eif.cond) {
                let mut scope: TaintScope = ScopeStack::new();
                let kind = find_expr_referenced_taint_in(&el.expr, locals, cfg);
                bind_pat_taint(&mut scope, &el.pat, kind, cfg.source_fields);
                Some(scope)
            } else {
                None
            };
            let then_kind = eval_block_tail_taint(&eif.then_branch, locals, then_initial, cfg);
            let else_kind = eif
                .else_branch
                .as_ref()
                .and_then(|(_, eb)| find_expr_referenced_taint_in(eb, locals, cfg));

            if cfg.require_all_live_branches {
                // عند غياب فرع `else` يُنتج التعبير `()` وليس قيمة ملوّثة؛
                // وعند وجود فرعين حيّين يجب أن يحمل كلاهما التلوّث.
                eif.else_branch.as_ref()?;
                match (then_kind, else_kind) {
                    (Some(a), Some(b)) => Some(combine_taint_kinds(a, b)),
                    _ => None,
                }
            } else {
                match (then_kind, else_kind) {
                    (Some(a), Some(b)) => Some(combine_taint_kinds(a, b)),
                    (Some(k), None) | (None, Some(k)) => Some(k),
                    (None, None) => None,
                }
            }
        }
    }
}

pub(super) fn find_expr_referenced_taint_in(
    expr: &Expr,
    locals: &TaintLookup<'_>,
    cfg: &TaintQueryConfig<'_>,
) -> Option<TaintKind> {
    let mut found: Option<TaintKind> = None;
    walk_expr_prunable(expr, true, |ev, _ctx| {
        if found == Some(TaintKind::SecretSlice) {
            return WalkAction::Break;
        }
        match ev {
            AstEvent::ExprBlock(eb) => {
                if let Some(kind) = eval_block_tail_taint(&eb.block, locals, None, cfg) {
                    record_taint_kind(&mut found, kind);
                    if found == Some(TaintKind::SecretSlice) {
                        return WalkAction::Break;
                    }
                }
                return WalkAction::SkipChildren;
            }
            AstEvent::Expr(Expr::Unsafe(eu)) => {
                if let Some(kind) = eval_block_tail_taint(&eu.block, locals, None, cfg) {
                    record_taint_kind(&mut found, kind);
                    if found == Some(TaintKind::SecretSlice) {
                        return WalkAction::Break;
                    }
                }
                return WalkAction::SkipChildren;
            }
            AstEvent::ExprIf(eif) => {
                if let Some(kind) = eval_if_taint(eif, locals, cfg) {
                    record_taint_kind(&mut found, kind);
                    if found == Some(TaintKind::SecretSlice) {
                        return WalkAction::Break;
                    }
                }
                return WalkAction::SkipChildren;
            }
            AstEvent::ExprMatch(em) => {
                if let Some(kind) = eval_match_taint(em, locals, cfg) {
                    record_taint_kind(&mut found, kind);
                    if found == Some(TaintKind::SecretSlice) {
                        return WalkAction::Break;
                    }
                }
                return WalkAction::SkipChildren;
            }
            AstEvent::Expr(Expr::Loop(el)) => {
                if let Some(kind) = eval_loop_taint(el, locals, cfg) {
                    record_taint_kind(&mut found, kind);
                    if found == Some(TaintKind::SecretSlice) {
                        return WalkAction::Break;
                    }
                }
                return WalkAction::SkipChildren;
            }
            AstEvent::ExprBinary(_) => {
                // في وضع تتبّع أصل المؤشّر الصارم، لا ينتقل أصل المؤشّر عبر العمليات الحسابية/البتّية.
                if cfg.strict_pointer_provenance {
                    return WalkAction::SkipChildren;
                }
            }
            AstEvent::ExprUnary(node) => {
                // في وضع تتبّع أصل المؤشّر الصارم، لا ينتقل تلوّث المؤشّر عبر فك المرجعية الخام `*ptr`.
                if cfg.strict_pointer_provenance && matches!(node.op, syn::UnOp::Deref(_)) {
                    return WalkAction::SkipChildren;
                }
            }
            AstEvent::ExprReference(node) => {
                // لا ينتقل تلوّث المؤشّر عبر أخذ عنوان متغيّر محلي على المكدس `&local` أو `&mut local`.
                if cfg.strict_pointer_provenance
                    && !expr_root_is_seed_ident(&node.expr, cfg.seed_idents)
                {
                    return WalkAction::SkipChildren;
                }
            }
            AstEvent::ExprRawAddr(node) => {
                // لا ينتقل تلوّث المؤشّر عبر `&raw const local` أو `&raw mut local` لمتغيّر مكدس محلي.
                if cfg.strict_pointer_provenance
                    && !expr_root_is_seed_ident(&node.expr, cfg.seed_idents)
                {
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
                    && cfg.source_fields.iter().any(|&f| id == f)
                {
                    record_taint_kind(&mut found, TaintKind::SecretSlice);
                    return WalkAction::Break;
                }
                if let Member::Unnamed(idx) = &node.member
                    && let Expr::Tuple(tuple) = unwrap_expr_and_single_tail_block(&node.base)
                {
                    if let Some(elem) = tuple.elems.iter().nth(idx.index as usize)
                        && let Some(kind) = find_expr_referenced_taint_in(elem, locals, cfg)
                    {
                        record_taint_kind(&mut found, kind);
                        if found == Some(TaintKind::SecretSlice) {
                            return WalkAction::Break;
                        }
                    }
                    return WalkAction::SkipChildren;
                }
            }
            AstEvent::ExprCall(node) => {
                if cfg.strict_pointer_provenance
                    && expr_call_last_ident_in(node, POINTER_OFFSET_OPS)
                {
                    return WalkAction::SkipChildren;
                }
                if cfg.strict_pointer_provenance && expr_call_last_ident_in(node, &["with_addr"]) {
                    if node.args.len() == 2
                        && let Some(ptr_kind) =
                            find_expr_referenced_taint_in(&node.args[0], locals, cfg)
                        && let Some(addr_kind) =
                            expr_is_unmodified_provenance_addr(&node.args[1], locals, cfg)
                    {
                        record_taint_kind(&mut found, combine_taint_kinds(ptr_kind, addr_kind));
                        return if found == Some(TaintKind::SecretSlice) {
                            WalkAction::Break
                        } else {
                            WalkAction::SkipChildren
                        };
                    }
                    return WalkAction::SkipChildren;
                }
                if cfg.strict_pointer_provenance && expr_call_last_ident_in(node, &["map_addr"]) {
                    if node.args.len() == 2
                        && let Some(kind) =
                            eval_map_addr_taint(&node.args[0], &node.args[1], locals, cfg)
                    {
                        record_taint_kind(&mut found, kind);
                        return if found == Some(TaintKind::SecretSlice) {
                            WalkAction::Break
                        } else {
                            WalkAction::SkipChildren
                        };
                    }
                    return WalkAction::SkipChildren;
                }
                if expr_call_is_ufcs_slice_len(node)
                    || expr_call_last_ident_in(node, cfg.safe_ct_calls)
                {
                    return WalkAction::SkipChildren;
                }
                if expr_call_last_ident_in(node, cfg.source_calls) {
                    record_taint_kind(&mut found, TaintKind::SecretSlice);
                    return WalkAction::Break;
                }
            }
            AstEvent::ExprMethodCall(node) => {
                if cfg.strict_pointer_provenance
                    && POINTER_OFFSET_OPS.iter().any(|&op| node.method == op)
                {
                    return WalkAction::SkipChildren;
                }
                // في وضع تتبّع أصل المؤشّر الصارم، لا ينتقل تلوّث المؤشّر عبر `.with_addr(...)`
                // إلا إذا كان كلّ من المؤشّر المُستقبِل وعنوان الهدف ملوّثين من البذرة المطلوبة
                // وبعنوان هوية غير مُعدَّل (مثل `p.with_addr(p.addr())`).
                if cfg.strict_pointer_provenance && node.method == "with_addr" {
                    if node.args.len() == 1
                        && let Some(recv_kind) =
                            find_expr_referenced_taint_in(&node.receiver, locals, cfg)
                        && let Some(addr_kind) =
                            expr_is_unmodified_provenance_addr(&node.args[0], locals, cfg)
                    {
                        record_taint_kind(&mut found, combine_taint_kinds(recv_kind, addr_kind));
                        return if found == Some(TaintKind::SecretSlice) {
                            WalkAction::Break
                        } else {
                            WalkAction::SkipChildren
                        };
                    }
                    return WalkAction::SkipChildren;
                }
                // وبالمثل في `.map_addr(f)` يُشترط تلوّث المؤشّر المُستقبِل وتعبير هوية غير مُعدَّل في الإغلاق.
                if cfg.strict_pointer_provenance && node.method == "map_addr" {
                    if node.args.len() == 1
                        && let Some(kind) =
                            eval_map_addr_taint(&node.receiver, &node.args[0], locals, cfg)
                    {
                        record_taint_kind(&mut found, kind);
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
                if cfg.safe_ct_calls.iter().any(|&c| node.method == c) {
                    return WalkAction::SkipChildren;
                }
                if cfg.source_calls.iter().any(|&c| node.method == c) {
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
    let cfg = TaintQueryConfig {
        source_calls,
        source_fields,
        safe_ct_calls,
        seed_idents: &[],
        strict_pointer_provenance: false,
        require_all_live_branches: false,
    };
    find_expr_referenced_taint_in(expr, &TaintLookup::Root(locals), &cfg)
}

pub(super) fn expr_referenced_taint_must(
    expr: &Expr,
    locals: &TaintScope,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> Option<TaintKind> {
    let cfg = TaintQueryConfig {
        source_calls,
        source_fields,
        safe_ct_calls,
        seed_idents: &[],
        strict_pointer_provenance: false,
        require_all_live_branches: true,
    };
    find_expr_referenced_taint_in(expr, &TaintLookup::Root(locals), &cfg)
}

pub(super) fn expr_referenced_taint_strict_ptr(
    expr: &Expr,
    locals: &TaintScope,
    seed_idents: &[&str],
) -> Option<TaintKind> {
    let cfg = TaintQueryConfig {
        source_calls: &[],
        source_fields: &[],
        safe_ct_calls: &[],
        seed_idents,
        strict_pointer_provenance: true,
        require_all_live_branches: true,
    };
    find_expr_referenced_taint_in(expr, &TaintLookup::Root(locals), &cfg)
}
