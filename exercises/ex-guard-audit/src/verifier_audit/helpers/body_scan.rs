//! فحص أجسام تطبيقات `Debug` و`PartialEq` بحثًا عن قراءة حقول سرّية أو مقارنة قصيرة الدائرة.

use std::collections::HashSet;

use syn::{BinOp, Expr, ImplItem, ItemImpl, Member, Pat};

use super::super::GuardedStructInfo;
use super::super::guarded::with_tuple_index_key;
use super::{expr_root_ident, extend_pat_idents, field_access_is_secret, unwrap_expr};
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable, walk_expr_prunable};
use ex_ast_core::shared::{ident_in_raw, ident_in_stripped_string_set, with_stripped_ident};

enum ScanMode<'a> {
    DebugRead(HashSet<String>),
    SecretRef(&'a HashSet<String>, &'a HashSet<String>),
    ShortCircuitCmp(HashSet<String>, HashSet<String>),
}

struct SecretBodyScan<'a> {
    info: &'a GuardedStructInfo,
    mode: ScanMode<'a>,
    found: bool,
}

impl SecretBodyScan<'_> {
    fn handle_event(&mut self, ev: AstEvent<'_>) -> WalkAction {
        match ev {
            AstEvent::Local(local) => {
                match &mut self.mode {
                    ScanMode::DebugRead(aliases) => {
                        if local.init.as_ref().is_some_and(|i| {
                            expr_root_ident(&i.expr).is_some_and(|id| aliases.contains(&id))
                        }) {
                            extend_pat_idents(&local.pat, aliases);
                        }
                    }
                    ScanMode::ShortCircuitCmp(params, tainted) => {
                        collect_destructured_secret_idents(&local.pat, self.info, tainted);
                        if local.init.as_ref().is_some_and(|i| {
                            expr_references_secret(&i.expr, self.info, params, tainted)
                        }) {
                            extend_pat_idents(&local.pat, tainted);
                        }
                    }
                    ScanMode::SecretRef(_, _) => {}
                }
                WalkAction::Continue
            }
            AstEvent::Arm(arm) => {
                if let ScanMode::ShortCircuitCmp(_, tainted) = &mut self.mode {
                    collect_destructured_secret_idents(&arm.pat, self.info, tainted);
                }
                WalkAction::Continue
            }
            AstEvent::ExprMethodCall(mc) => {
                if matches!(self.mode, ScanMode::DebugRead(_))
                    && ident_in_raw(&mc.method, &["len", "is_empty", "capacity"])
                    && mc.args.is_empty()
                {
                    return WalkAction::SkipChildren;
                }
                WalkAction::Continue
            }
            AstEvent::ExprField(ef) => {
                let hit = match &self.mode {
                    ScanMode::DebugRead(a) => field_access_is_secret(ef, self.info, Some(a)),
                    ScanMode::SecretRef(p, _) => field_access_is_secret(
                        ef,
                        self.info,
                        matches!(ef.member, Member::Unnamed(_)).then_some(*p),
                    ),
                    ScanMode::ShortCircuitCmp(_, _) => false,
                };
                if hit {
                    self.found = true;
                    WalkAction::Break
                } else {
                    WalkAction::Continue
                }
            }
            AstEvent::ExprPath(ep) => {
                if let ScanMode::SecretRef(_, tainted) = &self.mode
                    && ep.qself.is_none()
                    && ep
                        .path
                        .get_ident()
                        .is_some_and(|id| ident_in_stripped_string_set(id, tainted))
                {
                    self.found = true;
                    return WalkAction::Break;
                }
                WalkAction::Continue
            }
            AstEvent::Pat(pat) => {
                let hit = matches!(self.mode, ScanMode::DebugRead(_))
                    && match pat {
                        Pat::Struct(ps) => ps.fields.iter().any(|fp| {
                            matches!(&fp.member, Member::Named(id) if with_stripped_ident(id, |name| self.info.has_secret_pat_field(&ps.path, name)))
                                && !matches!(fp.pat.as_ref(), Pat::Wild(_))
                        }),
                        Pat::TupleStruct(pts) => pts.elems.iter().enumerate().any(|(i, e)| {
                            with_tuple_index_key(i, |key| {
                                self.info.has_secret_pat_field(&pts.path, key)
                            }) && !matches!(e, Pat::Wild(_) | Pat::Rest(_))
                        }),
                        _ => false,
                    };
                if hit {
                    self.found = true;
                    WalkAction::Break
                } else {
                    WalkAction::Continue
                }
            }
            AstEvent::Macro(_) => {
                if matches!(self.mode, ScanMode::DebugRead(_)) {
                    WalkAction::Continue
                } else {
                    WalkAction::SkipChildren
                }
            }
            AstEvent::Expr(expr) => {
                if let ScanMode::ShortCircuitCmp(params, tainted) = &self.mode {
                    let has = |e: &Expr| expr_references_secret(e, self.info, params, tainted);
                    let is_unsafe = match expr {
                        Expr::Binary(eb) if matches!(eb.op, BinOp::Eq(_) | BinOp::Ne(_)) => {
                            has(&eb.left) || has(&eb.right)
                        }
                        Expr::MethodCall(mc) if mc.method == "eq" || mc.method == "ne" => {
                            has(&mc.receiver) || mc.args.iter().any(has)
                        }
                        Expr::Call(ec) => {
                            matches!(unwrap_expr(&ec.func), Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "eq" || s.ident == "ne"))
                                && ec.args.iter().any(has)
                        }
                        _ => false,
                    };
                    if is_unsafe {
                        self.found = true;
                        return WalkAction::Break;
                    }
                }
                WalkAction::Continue
            }
            _ => WalkAction::Continue,
        }
    }

    fn new<'a>(info: &'a GuardedStructInfo, mode: ScanMode<'a>) -> SecretBodyScan<'a> {
        SecretBodyScan {
            info,
            mode,
            found: false,
        }
    }

    fn run_block(info: &GuardedStructInfo, mode: ScanMode<'_>, block: &syn::Block) -> bool {
        let mut s = SecretBodyScan::new(info, mode);
        let _ = walk_block_prunable(block, false, |ev, _| s.handle_event(ev));
        s.found
    }

    fn run_expr(info: &GuardedStructInfo, mode: ScanMode<'_>, expr: &Expr) -> bool {
        let mut s = SecretBodyScan::new(info, mode);
        let _ = walk_expr_prunable(expr, false, |ev, _| s.handle_event(ev));
        s.found
    }
}

pub(in super::super) fn debug_impl_reads_secret_field(
    node: &ItemImpl,
    info: &GuardedStructInfo,
) -> bool {
    node.items.iter().any(|item| {
        matches!(item, ImplItem::Fn(m) if SecretBodyScan::run_block(info, ScanMode::DebugRead(HashSet::from(["self".to_owned()])), &m.block))
    })
}

fn expr_references_secret(
    expr: &Expr,
    info: &GuardedStructInfo,
    params: &HashSet<String>,
    tainted: &HashSet<String>,
) -> bool {
    SecretBodyScan::run_expr(info, ScanMode::SecretRef(params, tainted), expr)
}

fn collect_destructured_secret_idents(
    pat: &Pat,
    info: &GuardedStructInfo,
    out: &mut HashSet<String>,
) {
    match pat {
        Pat::Reference(p) => collect_destructured_secret_idents(&p.pat, info, out),
        Pat::Paren(p) => collect_destructured_secret_idents(&p.pat, info, out),
        Pat::Type(p) => collect_destructured_secret_idents(&p.pat, info, out),
        Pat::Tuple(p) => p
            .elems
            .iter()
            .for_each(|e| collect_destructured_secret_idents(e, info, out)),
        Pat::Struct(ps) => ps.fields.iter().for_each(|fp| {
            if matches!(&fp.member, Member::Named(id) if with_stripped_ident(id, |name| info.has_secret_pat_field(&ps.path, name)))
            {
                extend_pat_idents(&fp.pat, out);
            }
        }),
        Pat::TupleStruct(pts) => pts.elems.iter().enumerate().for_each(|(i, e)| {
            if with_tuple_index_key(i, |key| info.has_secret_pat_field(&pts.path, key)) {
                extend_pat_idents(e, out);
            }
        }),
        _ => {}
    }
}

pub(in super::super) fn partial_eq_impl_has_short_circuit_secret_cmp(
    node: &ItemImpl,
    info: &GuardedStructInfo,
) -> bool {
    node.items.iter().any(|item| {
        let ImplItem::Fn(m) = item else { return false };
        let mut params = HashSet::from(["self".to_owned()]);
        m.sig.inputs.iter().for_each(|i| {
            if let syn::FnArg::Typed(pt) = i {
                extend_pat_idents(&pt.pat, &mut params);
            }
        });
        SecretBodyScan::run_block(
            info,
            ScanMode::ShortCircuitCmp(params, HashSet::new()),
            &m.block,
        )
    })
}
