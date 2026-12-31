//! تتبّع تلوّث `ctx.data()` في شيفرة eBPF عبر `LexicalScopeStack` مع دعم
//! UFCS (`XdpContext::data`), `Add::add`, الكتل، حقول الصفوف، سلاسل الإشارة وفك الإشارة، `if`/`match`، والماكروهات.

use std::ops::ControlFlow;

use ex_ast_core::ast::{LexicalScopeStack, MacroIndex, MacroTokenItem};
use ex_ast_core::shared::{
    ident_eq_raw, ident_to_owned_stripped, unwrap_expr, unwrap_expr_parens_groups,
    with_stripped_ident,
};
use syn::{BinOp, Block, Expr, Member, Pat, Stmt};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum EbpfTaint {
    Clean,
    Tainted,
    Tuple(Vec<EbpfTaint>),
}

impl EbpfTaint {
    pub(super) fn is_tainted(&self) -> bool {
        matches!(self, Self::Tainted)
    }

    fn is_clean(&self) -> bool {
        matches!(self, Self::Clean)
    }

    fn merge(mut self, other: Self) -> Self {
        self.merge_in_place(other);
        self
    }

    fn merge_in_place(&mut self, other: Self) {
        match (&mut *self, other) {
            (Self::Tainted, _) | (_, Self::Clean) => {}
            (_, Self::Tainted) => *self = Self::Tainted,
            (Self::Clean, Self::Tuple(b)) => *self = Self::Tuple(b),
            (Self::Tuple(a), Self::Tuple(b)) => {
                if b.len() > a.len() {
                    a.resize(b.len(), Self::Clean);
                }
                for (slot, val) in a.iter_mut().zip(b) {
                    slot.merge_in_place(val);
                }
            }
        }
    }
}

pub(super) fn call_is_ufcs_data(func: &Expr) -> bool {
    let Expr::Path(ep) = unwrap_expr_parens_groups(func) else {
        return false;
    };
    let Some(last) = ep.path.segments.last() else {
        return false;
    };
    ident_eq_raw(&last.ident, "data") && (ep.qself.is_some() || ep.path.segments.len() >= 2)
}

pub(super) fn call_is_add_trait_method(func: &Expr) -> bool {
    let Expr::Path(ep) = unwrap_expr_parens_groups(func) else {
        return false;
    };
    let Some(last) = ep.path.segments.last() else {
        return false;
    };
    if !ident_eq_raw(&last.ident, "add") {
        return false;
    }
    ep.qself.is_some()
        || ep
            .path
            .segments
            .iter()
            .rev()
            .skip(1)
            .any(|seg| ident_eq_raw(&seg.ident, "Add"))
}

pub(super) fn call_is_add_assign_trait_method(func: &Expr) -> bool {
    let Expr::Path(ep) = unwrap_expr_parens_groups(func) else {
        return false;
    };
    let Some(last) = ep.path.segments.last() else {
        return false;
    };
    if !ident_eq_raw(&last.ident, "add_assign") {
        return false;
    }
    ep.qself.is_some()
        || ep
            .path
            .segments
            .iter()
            .rev()
            .skip(1)
            .any(|seg| ident_eq_raw(&seg.ident, "AddAssign"))
}

pub(super) fn expr_is_data_tainted(
    expr: &Expr,
    tainted: &mut LexicalScopeStack<EbpfTaint>,
    macro_index: &MacroIndex,
) -> bool {
    expr_taint_opt(expr, tainted, Some(macro_index), false).is_tainted()
}

pub(super) fn apply_ebpf_assign(
    lhs: &Expr,
    rhs: &Expr,
    tainted: &mut LexicalScopeStack<EbpfTaint>,
    macro_index: &MacroIndex,
    monotonic: bool,
) {
    apply_ebpf_assign_opt(lhs, rhs, tainted, Some(macro_index), monotonic);
}

fn expr_is_data_tainted_opt(
    expr: &Expr,
    tainted: &mut LexicalScopeStack<EbpfTaint>,
    macro_index: Option<&MacroIndex>,
    monotonic: bool,
) -> bool {
    expr_taint_opt(expr, tainted, macro_index, monotonic).is_tainted()
}

fn collect_tuple_field_chain(mut expr: &Expr) -> Option<(&syn::Ident, Vec<usize>)> {
    let mut indices = Vec::new();
    loop {
        match unwrap_expr_parens_groups(expr) {
            Expr::Field(ef) => {
                let Member::Unnamed(idx) = &ef.member else {
                    return None;
                };
                indices.push(idx.index as usize);
                expr = &ef.base;
            }
            Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => {
                if indices.is_empty() {
                    return None;
                }
                indices.reverse();
                return Some((&ep.path.segments[0].ident, indices));
            }
            _ => return None,
        }
    }
}

fn assign_tuple_slot(slot: &mut EbpfTaint, path: &[usize], rhs: EbpfTaint, monotonic: bool) {
    let Some((&idx, rest)) = path.split_first() else {
        if monotonic {
            slot.merge_in_place(rhs);
        } else {
            *slot = rhs;
        }
        return;
    };
    if matches!(slot, EbpfTaint::Tainted) {
        return;
    }
    if matches!(slot, EbpfTaint::Clean) {
        if rhs.is_clean() {
            return;
        }
        *slot = EbpfTaint::Tuple(Vec::new());
    }
    if let EbpfTaint::Tuple(elems) = slot {
        if idx >= elems.len() {
            if rhs.is_clean() {
                return;
            }
            elems.resize(idx + 1, EbpfTaint::Clean);
        }
        assign_tuple_slot(&mut elems[idx], rest, rhs, monotonic);
    }
}

fn apply_ebpf_assign_value(
    lhs: &Expr,
    rhs_taint: EbpfTaint,
    tainted: &mut LexicalScopeStack<EbpfTaint>,
    monotonic: bool,
) {
    match unwrap_expr_parens_groups(lhs) {
        Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => {
            with_stripped_ident(&ep.path.segments[0].ident, |name| {
                if monotonic {
                    if let Some(slot) = tainted.lookup_str_mut(name) {
                        slot.merge_in_place(rhs_taint);
                    } else if !rhs_taint.is_clean() {
                        tainted.bind(name.to_owned(), rhs_taint);
                    }
                } else {
                    tainted.update_existing_or_bind(name, rhs_taint);
                }
            });
        }
        Expr::Field(_) => {
            if let Some((root_ident, indices)) = collect_tuple_field_chain(lhs) {
                with_stripped_ident(root_ident, |name| {
                    if let Some(slot) = tainted.lookup_str_mut(name) {
                        assign_tuple_slot(slot, &indices, rhs_taint, monotonic);
                    } else if !rhs_taint.is_clean() {
                        let mut root = EbpfTaint::Clean;
                        assign_tuple_slot(&mut root, &indices, rhs_taint, monotonic);
                        tainted.bind(name.to_owned(), root);
                    }
                });
            }
        }
        Expr::Tuple(et) => match rhs_taint {
            EbpfTaint::Tuple(elems) => {
                for (idx, lhs_elem) in et.elems.iter().enumerate() {
                    let slot = elems.get(idx).cloned().unwrap_or(EbpfTaint::Clean);
                    apply_ebpf_assign_value(lhs_elem, slot, tainted, monotonic);
                }
            }
            EbpfTaint::Tainted => {
                for lhs_elem in &et.elems {
                    apply_ebpf_assign_value(lhs_elem, EbpfTaint::Tainted, tainted, monotonic);
                }
            }
            EbpfTaint::Clean => {
                for lhs_elem in &et.elems {
                    apply_ebpf_assign_value(lhs_elem, EbpfTaint::Clean, tainted, monotonic);
                }
            }
        },
        _ => {}
    }
}

fn apply_ebpf_assign_opt(
    lhs: &Expr,
    rhs: &Expr,
    tainted: &mut LexicalScopeStack<EbpfTaint>,
    macro_index: Option<&MacroIndex>,
    monotonic: bool,
) {
    if let (Expr::Tuple(lt), Expr::Tuple(rt)) = (
        unwrap_expr_parens_groups(lhs),
        unwrap_expr_parens_groups(rhs),
    ) {
        let rhs_vals: Vec<EbpfTaint> = rt
            .elems
            .iter()
            .map(|e| expr_taint_opt(e, tainted, macro_index, monotonic))
            .collect();
        for (idx, lhs_elem) in lt.elems.iter().enumerate() {
            let val = rhs_vals.get(idx).cloned().unwrap_or(EbpfTaint::Clean);
            apply_ebpf_assign_value(lhs_elem, val, tainted, monotonic);
        }
        return;
    }
    let rhs_taint = expr_taint_opt(rhs, tainted, macro_index, monotonic);
    apply_ebpf_assign_value(lhs, rhs_taint, tainted, monotonic);
}

fn expr_taint_opt(
    expr: &Expr,
    tainted: &mut LexicalScopeStack<EbpfTaint>,
    macro_index: Option<&MacroIndex>,
    monotonic: bool,
) -> EbpfTaint {
    match unwrap_expr(expr) {
        Expr::MethodCall(mc) => {
            let is_data = mc.args.is_empty() && ident_eq_raw(&mc.method, "data");
            let is_tainted_add = mc.args.len() == 1
                && ident_eq_raw(&mc.method, "add")
                && (expr_is_data_tainted_opt(&mc.receiver, tainted, macro_index, monotonic)
                    || expr_is_data_tainted_opt(&mc.args[0], tainted, macro_index, monotonic));
            if is_data || is_tainted_add {
                EbpfTaint::Tainted
            } else {
                EbpfTaint::Clean
            }
        }
        Expr::Call(ec) => {
            let is_ufcs_data = call_is_ufcs_data(&ec.func) && ec.args.len() == 1;
            let is_tainted_add = call_is_add_trait_method(&ec.func)
                && ec.args.len() == 2
                && (expr_is_data_tainted_opt(&ec.args[0], tainted, macro_index, monotonic)
                    || expr_is_data_tainted_opt(&ec.args[1], tainted, macro_index, monotonic));
            if is_ufcs_data || is_tainted_add {
                EbpfTaint::Tainted
            } else {
                EbpfTaint::Clean
            }
        }
        Expr::Cast(ec) => expr_taint_opt(&ec.expr, tainted, macro_index, monotonic),
        Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => tainted
            .lookup_ref(&ep.path.segments[0].ident)
            .cloned()
            .unwrap_or(EbpfTaint::Clean),
        Expr::Binary(eb) if matches!(eb.op, BinOp::Add(_)) => {
            if expr_is_data_tainted_opt(&eb.left, tainted, macro_index, monotonic)
                || expr_is_data_tainted_opt(&eb.right, tainted, macro_index, monotonic)
            {
                EbpfTaint::Tainted
            } else {
                EbpfTaint::Clean
            }
        }
        Expr::Assign(ea) => {
            apply_ebpf_assign_opt(&ea.left, &ea.right, tainted, macro_index, monotonic);
            EbpfTaint::Clean
        }
        Expr::Tuple(et) => EbpfTaint::Tuple(
            et.elems
                .iter()
                .map(|e| expr_taint_opt(e, tainted, macro_index, monotonic))
                .collect(),
        ),
        Expr::Field(ef) => {
            let Member::Unnamed(idx) = &ef.member else {
                return EbpfTaint::Clean;
            };
            match expr_taint_opt(&ef.base, tainted, macro_index, monotonic) {
                EbpfTaint::Tuple(mut elems) => {
                    let i = idx.index as usize;
                    if i < elems.len() {
                        elems.swap_remove(i)
                    } else {
                        EbpfTaint::Clean
                    }
                }
                EbpfTaint::Tainted => EbpfTaint::Tainted,
                EbpfTaint::Clean => EbpfTaint::Clean,
            }
        }
        Expr::Block(eb) => block_taint_opt(&eb.block, tainted, macro_index, monotonic),
        Expr::Unsafe(eu) => block_taint_opt(&eu.block, tainted, macro_index, monotonic),
        Expr::Async(ea) => block_taint_opt(&ea.block, tainted, macro_index, monotonic),
        Expr::If(ei) => {
            let then_taint = tainted.in_scope(|sub| {
                bind_cond_let_ebpf_opt(&ei.cond, sub, macro_index);
                block_taint_opt(&ei.then_branch, sub, macro_index, true)
            });
            let else_taint = if let Some((_, else_expr)) = &ei.else_branch {
                tainted.in_scope(|sub| expr_taint_opt(else_expr, sub, macro_index, true))
            } else {
                EbpfTaint::Clean
            };
            then_taint.merge(else_taint)
        }
        Expr::Match(em) => {
            let mut acc = EbpfTaint::Clean;
            for arm in &em.arms {
                let arm_taint = tainted.in_scope(|sub| {
                    bind_ebpf_pat_opt(&arm.pat, &em.expr, sub, macro_index);
                    expr_taint_opt(&arm.body, sub, macro_index, true)
                });
                acc.merge_in_place(arm_taint);
            }
            acc
        }
        Expr::While(ew) => {
            tainted.in_scope(|sub| {
                bind_cond_let_ebpf_opt(&ew.cond, sub, macro_index);
                let _ = block_taint_opt(&ew.body, sub, macro_index, true);
            });
            EbpfTaint::Clean
        }
        Expr::Loop(el) => {
            let _ = block_taint_opt(&el.body, tainted, macro_index, true);
            EbpfTaint::Clean
        }
        Expr::ForLoop(ef) => {
            tainted.in_scope(|sub| {
                bind_pat_clean(&ef.pat, sub);
                let _ = block_taint_opt(&ef.body, sub, macro_index, true);
            });
            EbpfTaint::Clean
        }
        Expr::Macro(em) => {
            let Some(idx) = macro_index else {
                return EbpfTaint::Clean;
            };
            let mut acc = EbpfTaint::Clean;
            let _ = idx.walk_expanded_expr_or_stmt_macro(&em.mac, &mut |tok| {
                let t = match tok {
                    MacroTokenItem::Expr(e) => expr_taint_opt(e, tainted, None, monotonic),
                    MacroTokenItem::Block(b) => block_taint_opt(&b, tainted, None, monotonic),
                    MacroTokenItem::Stmt(s) => match *s {
                        Stmt::Expr(e, None) => expr_taint_opt(&e, tainted, None, monotonic),
                        Stmt::Expr(e, Some(_)) => {
                            let _ = expr_taint_opt(&e, tainted, None, monotonic);
                            EbpfTaint::Clean
                        }
                        _ => EbpfTaint::Clean,
                    },
                    _ => EbpfTaint::Clean,
                };
                acc.merge_in_place(t);
                ControlFlow::Continue(())
            });
            acc
        }
        _ => EbpfTaint::Clean,
    }
}

fn block_taint_opt(
    block: &Block,
    tainted: &mut LexicalScopeStack<EbpfTaint>,
    macro_index: Option<&MacroIndex>,
    monotonic: bool,
) -> EbpfTaint {
    tainted.in_scope(|sub| {
        let mut last_tail = EbpfTaint::Clean;
        for stmt in &block.stmts {
            last_tail = EbpfTaint::Clean;
            match stmt {
                Stmt::Local(local) => {
                    if let Some(init) = &local.init {
                        bind_ebpf_pat_opt(&local.pat, &init.expr, sub, macro_index);
                    } else {
                        bind_pat_clean(&local.pat, sub);
                    }
                }
                Stmt::Expr(expr, None) => {
                    last_tail = expr_taint_opt(expr, sub, macro_index, monotonic);
                }
                Stmt::Expr(expr, Some(_)) => {
                    let _ = expr_taint_opt(expr, sub, macro_index, monotonic);
                }
                Stmt::Macro(sm) => {
                    if let Some(idx) = macro_index {
                        let _ = idx.walk_expanded_expr_or_stmt_macro(&sm.mac, &mut |tok| {
                            match tok {
                                MacroTokenItem::Stmt(s) => match *s {
                                    Stmt::Local(loc) => {
                                        if let Some(init) = &loc.init {
                                            bind_ebpf_pat_opt(&loc.pat, &init.expr, sub, None);
                                        } else {
                                            bind_pat_clean(&loc.pat, sub);
                                        }
                                    }
                                    Stmt::Expr(e, None) => {
                                        last_tail.merge_in_place(expr_taint_opt(
                                            &e, sub, None, monotonic,
                                        ));
                                    }
                                    Stmt::Expr(e, Some(_)) => {
                                        let _ = expr_taint_opt(&e, sub, None, monotonic);
                                    }
                                    _ => {}
                                },
                                MacroTokenItem::Expr(e) => {
                                    last_tail
                                        .merge_in_place(expr_taint_opt(e, sub, None, monotonic));
                                }
                                MacroTokenItem::Block(b) => {
                                    last_tail
                                        .merge_in_place(block_taint_opt(&b, sub, None, monotonic));
                                }
                                _ => {}
                            }
                            ControlFlow::Continue(())
                        });
                    }
                }
                _ => {}
            }
        }
        last_tail
    })
}

pub(super) fn bind_pat_clean(pat: &Pat, tainted: &mut LexicalScopeStack<EbpfTaint>) {
    tainted.bind_pat_with(pat, |_| EbpfTaint::Clean);
}

pub(super) fn bind_ebpf_pat(
    pat: &Pat,
    init_expr: &Expr,
    tainted: &mut LexicalScopeStack<EbpfTaint>,
    macro_index: &MacroIndex,
) {
    bind_ebpf_pat_opt(pat, init_expr, tainted, Some(macro_index));
}

fn bind_ebpf_taint_pat(pat: &Pat, taint: EbpfTaint, tainted: &mut LexicalScopeStack<EbpfTaint>) {
    match pat {
        Pat::Type(pt) => bind_ebpf_taint_pat(&pt.pat, taint, tainted),
        Pat::Paren(pp) => bind_ebpf_taint_pat(&pp.pat, taint, tainted),
        Pat::Reference(pr) => bind_ebpf_taint_pat(&pr.pat, taint, tainted),
        Pat::Ident(pi) => {
            if let Some((_, sub)) = &pi.subpat {
                tainted.bind(ident_to_owned_stripped(&pi.ident), taint.clone());
                bind_ebpf_taint_pat(sub, taint, tainted);
            } else {
                tainted.bind(ident_to_owned_stripped(&pi.ident), taint);
            }
        }
        Pat::Tuple(pt) => match taint {
            EbpfTaint::Tuple(elems) => {
                if let Some(rest_pos) = pt.elems.iter().position(|p| matches!(p, Pat::Rest(_))) {
                    for (p, val) in pt.elems.iter().take(rest_pos).zip(elems.iter()) {
                        bind_ebpf_taint_pat(p, val.clone(), tainted);
                    }
                    for (p, val) in pt
                        .elems
                        .iter()
                        .skip(rest_pos + 1)
                        .rev()
                        .zip(elems.iter().rev())
                    {
                        bind_ebpf_taint_pat(p, val.clone(), tainted);
                    }
                } else {
                    for (idx, p) in pt.elems.iter().enumerate() {
                        let slot = elems.get(idx).cloned().unwrap_or(EbpfTaint::Clean);
                        bind_ebpf_taint_pat(p, slot, tainted);
                    }
                }
            }
            EbpfTaint::Tainted => tainted.bind_pat_with(pat, |_| EbpfTaint::Tainted),
            EbpfTaint::Clean => bind_pat_clean(pat, tainted),
        },
        _ => match taint {
            EbpfTaint::Clean => bind_pat_clean(pat, tainted),
            EbpfTaint::Tainted => tainted.bind_pat_with(pat, |_| EbpfTaint::Tainted),
            val @ EbpfTaint::Tuple(_) => tainted.bind_pat_with(pat, |_| val.clone()),
        },
    }
}

fn bind_ebpf_pat_opt(
    pat: &Pat,
    init_expr: &Expr,
    tainted: &mut LexicalScopeStack<EbpfTaint>,
    macro_index: Option<&MacroIndex>,
) {
    match pat {
        Pat::Type(pt) => bind_ebpf_pat_opt(&pt.pat, init_expr, tainted, macro_index),
        Pat::Paren(pp) => bind_ebpf_pat_opt(&pp.pat, init_expr, tainted, macro_index),
        Pat::Reference(pr) => bind_ebpf_pat_opt(&pr.pat, init_expr, tainted, macro_index),
        Pat::Tuple(pt) => {
            if let Expr::Tuple(et) = unwrap_expr_parens_groups(init_expr) {
                if let Some(rest_pos) = pt.elems.iter().position(|p| matches!(p, Pat::Rest(_))) {
                    for (p, e) in pt.elems.iter().take(rest_pos).zip(et.elems.iter()) {
                        bind_ebpf_pat_opt(p, e, tainted, macro_index);
                    }
                    for (p, e) in pt
                        .elems
                        .iter()
                        .skip(rest_pos + 1)
                        .rev()
                        .zip(et.elems.iter().rev())
                    {
                        bind_ebpf_pat_opt(p, e, tainted, macro_index);
                    }
                } else {
                    for (idx, p) in pt.elems.iter().enumerate() {
                        if let Some(e) = et.elems.get(idx) {
                            bind_ebpf_pat_opt(p, e, tainted, macro_index);
                        } else {
                            bind_pat_clean(p, tainted);
                        }
                    }
                }
            } else {
                let taint = expr_taint_opt(init_expr, tainted, macro_index, false);
                bind_ebpf_taint_pat(pat, taint, tainted);
            }
        }
        _ => {
            let taint = expr_taint_opt(init_expr, tainted, macro_index, false);
            bind_ebpf_taint_pat(pat, taint, tainted);
        }
    }
}

pub(super) fn bind_cond_let_ebpf(
    cond: &Expr,
    tainted: &mut LexicalScopeStack<EbpfTaint>,
    macro_index: &MacroIndex,
) {
    bind_cond_let_ebpf_opt(cond, tainted, Some(macro_index));
}

fn bind_cond_let_ebpf_opt(
    cond: &Expr,
    tainted: &mut LexicalScopeStack<EbpfTaint>,
    macro_index: Option<&MacroIndex>,
) {
    match unwrap_expr_parens_groups(cond) {
        Expr::Let(el) => bind_ebpf_pat_opt(&el.pat, &el.expr, tainted, macro_index),
        Expr::Binary(eb) if matches!(eb.op, BinOp::And(_)) => {
            bind_cond_let_ebpf_opt(&eb.left, tainted, macro_index);
            bind_cond_let_ebpf_opt(&eb.right, tainted, macro_index);
        }
        _ => {}
    }
}
