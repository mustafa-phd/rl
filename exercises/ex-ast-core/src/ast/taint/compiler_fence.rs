//! تحليل نتائج التصفير (`ZeroizeOutcome`) وحاجز المترجم غير المشروط
//! (`compiler_fence(Ordering::SeqCst)`) عبر مسارات التنفيذ في الكتل والتعبيرات.

use syn::{Block, Expr, Stmt};

use super::super::aliases::{ident_eq, ident_matches_with_aliases, ident_name};
use super::super::pat_expr::unwrap_transparent_expr;
use super::super::source::ParsedSource;
use super::const_eval::{ConstBoolScope, expr_const_bool_in};

#[derive(Clone, Copy, Default)]
pub(super) struct ZeroizeOutcome {
    pub(super) fallthrough_no_hit: bool,
    pub(super) fallthrough_with_hit: bool,
    pub(super) continue_no_hit: bool,
    pub(super) continue_with_hit: bool,
    pub(super) block_break_no_hit: u32,
    pub(super) block_break_with_hit: u32,
}

impl ZeroizeOutcome {
    pub(super) const fn exits() -> Self {
        Self {
            fallthrough_no_hit: false,
            fallthrough_with_hit: false,
            continue_no_hit: false,
            continue_with_hit: false,
            block_break_no_hit: 0,
            block_break_with_hit: 0,
        }
    }
    pub(super) const fn no_hit() -> Self {
        Self {
            fallthrough_no_hit: true,
            ..Self::exits()
        }
    }
    pub(super) const fn hit() -> Self {
        Self {
            fallthrough_with_hit: true,
            ..Self::exits()
        }
    }
    pub(super) const fn continues_no_hit() -> Self {
        Self {
            continue_no_hit: true,
            ..Self::exits()
        }
    }
    pub(super) const fn seq(self, next: Self) -> Self {
        let mut out = Self {
            fallthrough_no_hit: false,
            fallthrough_with_hit: false,
            continue_no_hit: self.continue_no_hit,
            continue_with_hit: self.continue_with_hit,
            block_break_no_hit: self.block_break_no_hit,
            block_break_with_hit: self.block_break_with_hit,
        };
        if self.fallthrough_no_hit {
            out.fallthrough_no_hit |= next.fallthrough_no_hit;
            out.fallthrough_with_hit |= next.fallthrough_with_hit;
            out.continue_no_hit |= next.continue_no_hit;
            out.continue_with_hit |= next.continue_with_hit;
            out.block_break_no_hit |= next.block_break_no_hit;
            out.block_break_with_hit |= next.block_break_with_hit;
        }
        if self.fallthrough_with_hit {
            out.fallthrough_with_hit |= next.fallthrough_no_hit || next.fallthrough_with_hit;
            out.continue_with_hit |= next.continue_no_hit || next.continue_with_hit;
            out.block_break_with_hit |= next.block_break_no_hit | next.block_break_with_hit;
        }
        out
    }
    pub(super) const fn union(self, other: Self) -> Self {
        Self {
            fallthrough_no_hit: self.fallthrough_no_hit || other.fallthrough_no_hit,
            fallthrough_with_hit: self.fallthrough_with_hit || other.fallthrough_with_hit,
            continue_no_hit: self.continue_no_hit || other.continue_no_hit,
            continue_with_hit: self.continue_with_hit || other.continue_with_hit,
            block_break_no_hit: self.block_break_no_hit | other.block_break_no_hit,
            block_break_with_hit: self.block_break_with_hit | other.block_break_with_hit,
        }
    }
    pub(super) const fn is_unconditional_on_continue(self) -> bool {
        (self.fallthrough_with_hit || self.continue_with_hit)
            && !self.fallthrough_no_hit
            && !self.continue_no_hit
            && self.block_break_no_hit == 0
    }
}

#[derive(Clone, Copy, Default)]
struct FenceOutcome {
    // bit0: no_hit, bit1: dirty, bit2: hit, bit3: ret_hit, bit4: dirty_ret, bit5: ret_no_hit
    ft: u8,
    brk_no: u32,
    brk_dirty: u32,
    brk_hit: u32,
}

impl FenceOutcome {
    const fn ft(ft: u8) -> Self {
        Self {
            ft,
            brk_no: 0,
            brk_dirty: 0,
            brk_hit: 0,
        }
    }
    const fn exits() -> Self {
        Self::ft(0)
    }
    const fn no_hit() -> Self {
        Self::ft(1)
    }
    const fn dirty() -> Self {
        Self::ft(2)
    }
    const fn hit() -> Self {
        Self::ft(4)
    }
    const fn ret_no_hit() -> Self {
        Self::ft(32)
    }
    const fn seq(self, n: Self) -> Self {
        let mut o = Self {
            ft: self.ft & 0b111000,
            brk_no: self.brk_no,
            brk_dirty: self.brk_dirty,
            brk_hit: self.brk_hit,
        };
        let n_pure_exit =
            (n.ft & 0b111111) == 0 && n.brk_no == 0 && n.brk_dirty == 0 && n.brk_hit == 0;
        if (self.ft & 1) != 0 {
            o.ft |= n.ft;
            o.brk_no |= n.brk_no;
            o.brk_dirty |= n.brk_dirty;
            o.brk_hit |= n.brk_hit;
        }
        if (self.ft & 2) != 0 {
            if (n.ft & 3) != 0 {
                o.ft |= 2;
            }
            o.ft |= n.ft & 0b011100;
            if (n.ft & 32) != 0 || n_pure_exit {
                o.ft |= 16;
            }
            o.brk_dirty |= n.brk_no | n.brk_dirty;
            o.brk_hit |= n.brk_hit;
        }
        if (self.ft & 4) != 0 {
            if (n.ft & 5) != 0 {
                o.ft |= 4;
            }
            o.ft |= n.ft & 0b011010;
            if (n.ft & 32) != 0 || n_pure_exit {
                o.ft |= 8;
            }
            o.brk_hit |= n.brk_no | n.brk_hit;
            o.brk_dirty |= n.brk_dirty;
        }
        o
    }
    const fn union(self, b: Self) -> Self {
        Self {
            ft: self.ft | b.ft,
            brk_no: self.brk_no | b.brk_no,
            brk_dirty: self.brk_dirty | b.brk_dirty,
            brk_hit: self.brk_hit | b.brk_hit,
        }
    }
}

fn ident_matches_opt(ident: &syn::Ident, target: &str, source: Option<&ParsedSource>) -> bool {
    ident_eq(ident, target)
        || source.is_some_and(|s| ident_matches_with_aliases(ident, target, s.use_aliases()))
}

fn call_is_compiler_fence_seq_cst(call: &syn::ExprCall, source: Option<&ParsedSource>) -> bool {
    let Expr::Path(ep) = unwrap_transparent_expr(&call.func) else {
        return false;
    };
    if call.args.len() != 1
        || !ep
            .path
            .segments
            .last()
            .is_some_and(|s| ident_matches_opt(&s.ident, "compiler_fence", source))
    {
        return false;
    }
    let Expr::Path(arg_ep) = unwrap_transparent_expr(&call.args[0]) else {
        return false;
    };
    if arg_ep.qself.is_some() {
        return false;
    }
    let segs: Vec<_> = arg_ep.path.segments.iter().collect();
    match segs.as_slice() {
        [only] => ident_matches_opt(&only.ident, "SeqCst", source),
        [.., p, l] => {
            ident_matches_opt(&p.ident, "Ordering", source) && ident_eq(&l.ident, "SeqCst")
        }
        _ => false,
    }
}

fn analyze_fence_block(
    block: &Block,
    source: Option<&ParsedSource>,
    labels: &mut Vec<String>,
) -> FenceOutcome {
    let mut acc = FenceOutcome::no_hit();
    for stmt in &block.stmts {
        let so = match stmt {
            Stmt::Local(l) => l.init.as_ref().map_or(FenceOutcome::no_hit(), |i| {
                let eo = analyze_fence_expr(&i.expr, source, labels);
                i.diverge.as_ref().map_or(eo, |(_, div)| {
                    let d = analyze_fence_expr(div, source, labels);
                    eo.seq(FenceOutcome::no_hit().union(d))
                })
            }),
            Stmt::Expr(e, _) => analyze_fence_expr(e, source, labels),
            _ => FenceOutcome::no_hit(),
        };
        acc = acc.seq(so);
        if (acc.ft & 0b111) == 0 {
            break;
        }
    }
    acc
}

fn analyze_fence_expr(
    expr: &Expr,
    source: Option<&ParsedSource>,
    labels: &mut Vec<String>,
) -> FenceOutcome {
    match unwrap_transparent_expr(expr) {
        Expr::Call(c) => {
            if call_is_compiler_fence_seq_cst(c, source) {
                return FenceOutcome::hit();
            }
            c.args
                .iter()
                .fold(analyze_fence_expr(&c.func, source, labels), |a, arg| {
                    a.seq(analyze_fence_expr(arg, source, labels))
                })
        }
        Expr::MethodCall(mc) => {
            let base = mc.args.iter().fold(
                analyze_fence_expr(&mc.receiver, source, labels),
                |a, arg| a.seq(analyze_fence_expr(arg, source, labels)),
            );
            if ident_eq(&mc.method, "for_each") {
                base.seq(FenceOutcome::dirty())
            } else {
                base
            }
        }
        Expr::ForLoop(_) | Expr::While(_) | Expr::Loop(_) => FenceOutcome::dirty(),
        Expr::Return(er) => er.expr.as_deref().map_or(FenceOutcome::ret_no_hit(), |e| {
            analyze_fence_expr(e, source, labels).seq(FenceOutcome::ret_no_hit())
        }),
        Expr::Break(eb) => {
            if let Some(lbl) = &eb.label
                && let Some(idx) = labels.iter().rposition(|l| l == &ident_name(&lbl.ident))
                && idx < 32
            {
                let mut o = eb.expr.as_ref().map_or(FenceOutcome::no_hit(), |e| {
                    analyze_fence_expr(e, source, labels)
                });
                let bit = 1u32 << idx;
                o.brk_no |= if (o.ft & 1) != 0 { bit } else { 0 };
                o.brk_dirty |= if (o.ft & 2) != 0 { bit } else { 0 };
                o.brk_hit |= if (o.ft & 4) != 0 { bit } else { 0 };
                o.ft &= !0b111;
                return o;
            }
            FenceOutcome::exits()
        }
        Expr::Block(eb) => {
            let Some(lbl) = &eb.label else {
                return analyze_fence_block(&eb.block, source, labels);
            };
            let idx = labels.len();
            labels.push(ident_name(&lbl.name.ident));
            let mut o = analyze_fence_block(&eb.block, source, labels);
            labels.pop();
            if idx < 32 {
                let bit = 1u32 << idx;
                for (brk, flag) in [
                    (&mut o.brk_no, 1),
                    (&mut o.brk_dirty, 2),
                    (&mut o.brk_hit, 4),
                ] {
                    if (*brk & bit) != 0 {
                        o.ft |= flag;
                        *brk &= !bit;
                    }
                }
            }
            o
        }
        Expr::Unsafe(eu) => analyze_fence_block(&eu.block, source, labels),
        Expr::If(eif) => {
            let co = analyze_fence_expr(&eif.cond, source, labels);
            let else_f = |lbls: &mut Vec<String>| {
                eif.else_branch
                    .as_ref()
                    .map_or(FenceOutcome::no_hit(), |(_, eb)| {
                        analyze_fence_expr(eb, source, lbls)
                    })
            };
            let bo = match expr_const_bool_in(&eif.cond, &ConstBoolScope::new()) {
                Some(true) => analyze_fence_block(&eif.then_branch, source, labels),
                Some(false) => else_f(labels),
                None => {
                    let t = analyze_fence_block(&eif.then_branch, source, labels);
                    t.union(else_f(labels))
                }
            };
            co.seq(bo)
        }
        Expr::Match(em) => analyze_fence_expr(&em.expr, source, labels).seq(
            em.arms.iter().fold(FenceOutcome::exits(), |a, arm| {
                a.union(analyze_fence_expr(&arm.body, source, labels))
            }),
        ),
        _ => FenceOutcome::no_hit(),
    }
}

pub(in crate::ast) fn block_has_unconditional_compiler_fence_seq_cst(
    block: &Block,
    source: Option<&ParsedSource>,
) -> bool {
    let o = analyze_fence_block(block, source, &mut Vec::new());
    (o.ft & 0b001100) != 0 && (o.ft & 0b110011) == 0
}
