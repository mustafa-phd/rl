//! تتبّع تلوّث `ctx.data()` في شيفرة eBPF عبر `LexicalScopeStack` مع دعم
//! UFCS (`XdpContext::data`), `Add::add`, الكتل، حقول الصفوف، سلاسل الإشارة وفك الإشارة، `if`/`match`، والماكروهات.

use std::ops::ControlFlow;

use ex_ast_core::ast::{LexicalScopeStack, MacroIndex, MacroTokenItem};
use ex_ast_core::shared::{ident_eq_raw, strip_raw_ident, unwrap_expr, unwrap_expr_parens_groups};
use syn::{BinOp, Block, Expr, Member, Pat, Stmt};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum EbpfTaint {
    Clean,
    Tainted,
    Tuple(Vec<bool>),
}

impl EbpfTaint {
    pub(super) fn is_tainted(&self) -> bool {
        matches!(self, Self::Tainted)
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
                    a.resize(b.len(), false);
                }
                for (slot, val) in a.iter_mut().zip(b) {
                    *slot |= val;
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
    expr_taint_opt(expr, tainted, Some(macro_index)).is_tainted()
}

pub(super) fn expr_taint(
    expr: &Expr,
    tainted: &mut LexicalScopeStack<EbpfTaint>,
    macro_index: &MacroIndex,
) -> EbpfTaint {
    expr_taint_opt(expr, tainted, Some(macro_index))
}

fn expr_is_data_tainted_opt(
    expr: &Expr,
    tainted: &mut LexicalScopeStack<EbpfTaint>,
    macro_index: Option<&MacroIndex>,
) -> bool {
    expr_taint_opt(expr, tainted, macro_index).is_tainted()
}

fn expr_taint_opt(
    expr: &Expr,
    tainted: &mut LexicalScopeStack<EbpfTaint>,
    macro_index: Option<&MacroIndex>,
) -> EbpfTaint {
    match unwrap_expr(expr) {
        Expr::MethodCall(mc) => {
            let is_data = mc.args.is_empty() && ident_eq_raw(&mc.method, "data");
            let is_tainted_add = mc.args.len() == 1
                && ident_eq_raw(&mc.method, "add")
                && (expr_is_data_tainted_opt(&mc.receiver, tainted, macro_index)
                    || expr_is_data_tainted_opt(&mc.args[0], tainted, macro_index));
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
                && (expr_is_data_tainted_opt(&ec.args[0], tainted, macro_index)
                    || expr_is_data_tainted_opt(&ec.args[1], tainted, macro_index));
            if is_ufcs_data || is_tainted_add {
                EbpfTaint::Tainted
            } else {
                EbpfTaint::Clean
            }
        }
        Expr::Cast(ec) => expr_taint_opt(&ec.expr, tainted, macro_index),
        Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => tainted
            .lookup_ref(&ep.path.segments[0].ident)
            .cloned()
            .unwrap_or(EbpfTaint::Clean),
        Expr::Binary(eb) if matches!(eb.op, BinOp::Add(_)) => {
            if expr_is_data_tainted_opt(&eb.left, tainted, macro_index)
                || expr_is_data_tainted_opt(&eb.right, tainted, macro_index)
            {
                EbpfTaint::Tainted
            } else {
                EbpfTaint::Clean
            }
        }
        Expr::Tuple(et) => EbpfTaint::Tuple(
            et.elems
                .iter()
                .map(|e| expr_is_data_tainted_opt(e, tainted, macro_index))
                .collect(),
        ),
        Expr::Field(ef) => {
            let Member::Unnamed(idx) = &ef.member else {
                return EbpfTaint::Clean;
            };
            match expr_taint_opt(&ef.base, tainted, macro_index) {
                EbpfTaint::Tuple(elems) => {
                    if elems.get(idx.index as usize).copied().unwrap_or(false) {
                        EbpfTaint::Tainted
                    } else {
                        EbpfTaint::Clean
                    }
                }
                EbpfTaint::Tainted => EbpfTaint::Tainted,
                EbpfTaint::Clean => EbpfTaint::Clean,
            }
        }
        Expr::Block(eb) => block_taint_opt(&eb.block, tainted, macro_index),
        Expr::Unsafe(eu) => block_taint_opt(&eu.block, tainted, macro_index),
        Expr::Async(ea) => block_taint_opt(&ea.block, tainted, macro_index),
        Expr::If(ei) => {
            let then_taint = tainted.in_scope(|sub| {
                bind_cond_let_ebpf_opt(&ei.cond, sub, macro_index);
                block_taint_opt(&ei.then_branch, sub, macro_index)
            });
            let else_taint = if let Some((_, else_expr)) = &ei.else_branch {
                tainted.in_scope(|sub| expr_taint_opt(else_expr, sub, macro_index))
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
                    expr_taint_opt(&arm.body, sub, macro_index)
                });
                acc.merge_in_place(arm_taint);
            }
            acc
        }
        Expr::Macro(em) => {
            let Some(idx) = macro_index else {
                return EbpfTaint::Clean;
            };
            let mut acc = EbpfTaint::Clean;
            let _ = idx.walk_expanded_expr_or_stmt_macro(&em.mac, &mut |tok| {
                let t = match tok {
                    MacroTokenItem::Expr(e) => expr_taint_opt(e, tainted, None),
                    MacroTokenItem::Block(b) => block_taint_opt(&b, tainted, None),
                    MacroTokenItem::Stmt(s) => match *s {
                        Stmt::Expr(e, None) => expr_taint_opt(&e, tainted, None),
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
                    last_tail = expr_taint_opt(expr, sub, macro_index);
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
                                        last_tail.merge_in_place(expr_taint_opt(&e, sub, None));
                                    }
                                    _ => {}
                                },
                                MacroTokenItem::Expr(e) => {
                                    last_tail.merge_in_place(expr_taint_opt(e, sub, None));
                                }
                                MacroTokenItem::Block(b) => {
                                    last_tail.merge_in_place(block_taint_opt(&b, sub, None));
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
        Pat::Ident(pi) => {
            let val = expr_taint_opt(init_expr, tainted, macro_index);
            tainted.bind(strip_raw_ident(&pi.ident), val);
            if let Some((_, sub)) = &pi.subpat {
                bind_ebpf_pat_opt(sub, init_expr, tainted, macro_index);
            }
        }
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
                match expr_taint_opt(init_expr, tainted, macro_index) {
                    EbpfTaint::Tuple(elems) => {
                        for (idx, p) in pt.elems.iter().enumerate() {
                            let is_tainted = elems.get(idx).copied().unwrap_or(false);
                            tainted.bind_pat_with(p, |_| {
                                if is_tainted {
                                    EbpfTaint::Tainted
                                } else {
                                    EbpfTaint::Clean
                                }
                            });
                        }
                    }
                    EbpfTaint::Tainted => {
                        tainted.bind_pat_with(pat, |_| EbpfTaint::Tainted);
                    }
                    EbpfTaint::Clean => {
                        bind_pat_clean(pat, tainted);
                    }
                }
            }
        }
        _ => match expr_taint_opt(init_expr, tainted, macro_index) {
            EbpfTaint::Clean => bind_pat_clean(pat, tainted),
            EbpfTaint::Tainted => tainted.bind_pat_with(pat, |_| EbpfTaint::Tainted),
            val @ EbpfTaint::Tuple(_) => tainted.bind_pat_with(pat, |_| val.clone()),
        },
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
