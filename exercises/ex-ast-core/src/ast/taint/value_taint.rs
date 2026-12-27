//! تقييم تدفّق القيمة للتلوّث داخل التعبيرات (`find_expr_referenced_taint`):
//! - نطاقات فرعية للكتل `Expr::Block` و`Expr::Unsafe` (التلوّث من تعبير الذيل فقط لا من الجمل المُهمَلة).
//! - تقليم الفروع الميتة ساكنًا في `Expr::If` و`Expr::Match` عبر `expr_const_bool`/`expr_const_int` واشتراط تلوّث الفروع الحية.
//! - تقييم `Expr::Loop` من قيم `break <expr>` المستهدفة للحلقة فقط (مع تجاهل الجمل المُهمَلة).
//! - إسقاط حقول الصفوف المجهولة (`Member::Unnamed` على `Expr::Tuple`).
//! - في وضع تتبّع أصل المؤشّر الصارم: رفض إزاحات المؤشرات والعمليات الثنائية وحصر `with_addr`/`map_addr` في الأصل غير المُعدَّل.

use syn::{BinOp, Block, Expr, ExprIf, Member, Stmt};

use super::super::walker::{AstEvent, ScopeStack, WalkAction, walk_expr_prunable};
use super::super::{ParsedSource, unwrap_transparent_expr};
use super::const_eval::{
    ConstBoolLookup, ConstBoolScope, bind_const_item_bool_in_lookup,
    bind_local_const_bool_in_lookup, expr_const_bool_in_lookup,
};
use super::expr_taint::{
    TaintKind, TaintScope, apply_assign_lhs_taint, bind_pat_taint, expr_call_is_ufcs_slice_len,
    expr_call_last_ident_in, expr_is_black_box_bitwise_zero_cmp, expr_is_direct_slice_len_receiver,
    unwrap_expr_and_single_tail_block,
};
use super::provenance::eval_strict_pointer_provenance;
use super::value_taint_control::{eval_loop_taint, eval_match_taint};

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

pub(super) struct TaintQuerySpec<'a> {
    pub(super) source_calls: &'a [&'a str],
    pub(super) source_fields: &'a [&'a str],
    pub(super) safe_ct_calls: &'a [&'a str],
    pub(super) seed_idents: &'a [&'a str],
    pub(super) direct_len_idents: Option<&'a [String]>,
    pub(super) strict_pointer_provenance: bool,
    pub(super) require_all_live_branches: bool,
    pub(super) preserve_len_taint: bool,
    pub(super) const_bools: ConstBoolLookup<'a>,
    pub(super) file_source: Option<&'a ParsedSource>,
}

pub(super) fn expr_root_is_seed_ident(mut expr: &Expr, seed_idents: &[&str]) -> bool {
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

pub(super) fn eval_block_tail_taint(
    block: &Block,
    parent: &TaintLookup<'_>,
    initial_locals: Option<TaintScope>,
    cfg: &TaintQuerySpec<'_>,
) -> Option<TaintKind> {
    let mut local_scope = initial_locals.unwrap_or_default();
    let block_const_bools = ConstBoolScope::for_block(block);
    let child_const_bools = ConstBoolLookup::Child {
        parent: &cfg.const_bools,
        locals: &block_const_bools,
    };
    let eff_cfg = TaintQuerySpec {
        const_bools: child_const_bools,
        ..*cfg
    };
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
                    find_expr_referenced_taint_in(&init.expr, &view, &eff_cfg)
                });
                bind_pat_taint(&mut local_scope, &local.pat, kind, cfg.source_fields);
                bind_local_const_bool_in_lookup(
                    &child_const_bools,
                    &local.pat,
                    local.init.as_ref().map(|i| i.expr.as_ref()),
                );
            }
            Stmt::Expr(expr, None) if is_last => {
                let view = TaintLookup::Child {
                    parent,
                    locals: &local_scope,
                };
                return find_expr_referenced_taint_in(expr, &view, &eff_cfg);
            }
            Stmt::Expr(expr, _) => {
                if let Expr::Assign(assign) = unwrap_transparent_expr(expr) {
                    let rhs_kind = {
                        let view = TaintLookup::Child {
                            parent,
                            locals: &local_scope,
                        };
                        find_expr_referenced_taint_in(&assign.right, &view, &eff_cfg)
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
                        find_expr_referenced_taint_in(&bin.right, &view, &eff_cfg)
                    };
                    if rhs_kind.is_some() {
                        apply_assign_lhs_taint(&mut local_scope, &bin.left, rhs_kind);
                    }
                }
            }
            Stmt::Item(syn::Item::Const(ic)) => {
                bind_const_item_bool_in_lookup(&child_const_bools, ic);
            }
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
    None
}

pub(super) fn eval_if_taint(
    eif: &ExprIf,
    locals: &TaintLookup<'_>,
    cfg: &TaintQuerySpec<'_>,
) -> Option<TaintKind> {
    match expr_const_bool_in_lookup(&eif.cond, &cfg.const_bools) {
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
    cfg: &TaintQuerySpec<'_>,
) -> Option<TaintKind> {
    if cfg.strict_pointer_provenance {
        return eval_strict_pointer_provenance(expr, locals, cfg);
    }
    let mut found: Option<TaintKind> = None;
    walk_expr_prunable(expr, true, |ev, _ctx| {
        if found == Some(TaintKind::SecretSlice) {
            return WalkAction::Break;
        }
        match ev {
            AstEvent::ExprBinary(bin) => {
                if let Some(inner) = expr_is_black_box_bitwise_zero_cmp(bin) {
                    if find_expr_referenced_taint_in(inner, locals, cfg).is_some() {
                        record_taint_kind(&mut found, TaintKind::BitwiseAccumulator);
                    }
                    return WalkAction::SkipChildren;
                }
            }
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
                if !cfg.preserve_len_taint
                    && expr_call_is_ufcs_slice_len(node)
                    && cfg.direct_len_idents.is_none_or(|ids| {
                        expr_is_direct_slice_len_receiver(&node.args[0], ids, cfg.source_fields)
                    })
                {
                    return WalkAction::SkipChildren;
                }
                if expr_call_last_ident_in(node, cfg.safe_ct_calls) {
                    return WalkAction::SkipChildren;
                }
                if expr_call_last_ident_in(node, cfg.source_calls) {
                    record_taint_kind(&mut found, TaintKind::SecretSlice);
                    return WalkAction::Break;
                }
            }
            AstEvent::ExprMethodCall(node) => {
                // يُسمح بفحص الطول `.len()` و`.is_empty()` على الشرائح/المعاملات المباشرة فقط عندما تكون `direct_len_idents` مفعّلة.
                if !cfg.preserve_len_taint
                    && (node.method == "len" || node.method == "is_empty")
                    && node.args.is_empty()
                    && cfg.direct_len_idents.is_none_or(|ids| {
                        expr_is_direct_slice_len_receiver(&node.receiver, ids, cfg.source_fields)
                    })
                {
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

pub(super) fn expr_referenced_taint_in_with_direct_len(
    expr: &Expr,
    locals: &TaintScope,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
    const_bools: &ConstBoolScope,
    direct_len_idents: Option<&[String]>,
) -> Option<TaintKind> {
    let cfg = TaintQuerySpec {
        source_calls,
        source_fields,
        safe_ct_calls,
        seed_idents: &[],
        direct_len_idents,
        strict_pointer_provenance: false,
        require_all_live_branches: false,
        preserve_len_taint: false,
        const_bools: ConstBoolLookup::Root(const_bools),
        file_source: None,
    };
    find_expr_referenced_taint_in(expr, &TaintLookup::Root(locals), &cfg)
}

pub(super) fn expr_referenced_taint_in(
    expr: &Expr,
    locals: &TaintScope,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
    const_bools: &ConstBoolScope,
) -> Option<TaintKind> {
    expr_referenced_taint_in_with_direct_len(
        expr,
        locals,
        source_calls,
        source_fields,
        safe_ct_calls,
        const_bools,
        None,
    )
}

pub(super) fn expr_referenced_taint(
    expr: &Expr,
    locals: &TaintScope,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> Option<TaintKind> {
    expr_referenced_taint_in(
        expr,
        locals,
        source_calls,
        source_fields,
        safe_ct_calls,
        &ConstBoolScope::default(),
    )
}

pub(super) fn expr_referenced_taint_must_with_len(
    expr: &Expr,
    locals: &TaintScope,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
    const_bools: &ConstBoolScope,
    preserve_len_taint: bool,
) -> Option<TaintKind> {
    let cfg = TaintQuerySpec {
        source_calls,
        source_fields,
        safe_ct_calls,
        seed_idents: &[],
        direct_len_idents: None,
        strict_pointer_provenance: false,
        require_all_live_branches: true,
        preserve_len_taint,
        const_bools: ConstBoolLookup::Root(const_bools),
        file_source: None,
    };
    find_expr_referenced_taint_in(expr, &TaintLookup::Root(locals), &cfg)
}

pub(super) fn expr_referenced_taint_must(
    expr: &Expr,
    locals: &TaintScope,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
    const_bools: &ConstBoolScope,
) -> Option<TaintKind> {
    expr_referenced_taint_must_with_len(
        expr,
        locals,
        source_calls,
        source_fields,
        safe_ct_calls,
        const_bools,
        false,
    )
}

pub(super) fn expr_referenced_taint_strict_ptr(
    expr: &Expr,
    locals: &TaintScope,
    seed_idents: &[&str],
    const_bools: &ConstBoolScope,
    file_source: Option<&ParsedSource>,
) -> Option<TaintKind> {
    let cfg = TaintQuerySpec {
        source_calls: &[],
        source_fields: &[],
        safe_ct_calls: &[],
        seed_idents,
        direct_len_idents: None,
        strict_pointer_provenance: true,
        require_all_live_branches: true,
        preserve_len_taint: false,
        const_bools: ConstBoolLookup::Root(const_bools),
        file_source,
    };
    find_expr_referenced_taint_in(expr, &TaintLookup::Root(locals), &cfg)
}
