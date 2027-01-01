//! تتبّع تدفّق القناع ضد ثغرة Spectre v1 (`array_index_mask_nospec`).

use std::collections::HashMap;

use ex_ast_core::ast::walker::WalkAction;
use ex_ast_core::ast::{
    FnBody, ParsedSource, ReachableEvent, ScopeStack, ident_matches_with_aliases,
    walk_reachable_block,
};
use syn::{BinOp, Expr, Stmt};

use ex_ast_core::shared::unwrap_expr_parens_groups as unwrap_parens_groups;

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
