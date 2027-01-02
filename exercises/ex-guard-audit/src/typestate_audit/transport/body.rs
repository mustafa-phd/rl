//! تحليل جسم دوال وأساليب `QuicConnection` عبر `LexicalScopeStack` لتتبّع:
//! - الأسماء المستعارة المحلية لـ `self` ومعاملات `QuicConnection`
//! - تفكيك البنية لحقل `peer_addr` (`let QuicConnection { peer_addr, .. } = self`)
//! - استدعاءات المساعدين الخاصين عبر الأسماء المستعارة (`this.helper(...)` أو `let f = Self::helper; f(self, ...)`)

use std::collections::HashSet;
use std::ops::ControlFlow;

use ex_ast_core::ast::{LexicalScopeStack, ScopedAstWalker, walk_macro_cursor_tokens};
use ex_ast_core::shared::{
    ident_eq_raw, ident_in_raw, ident_to_owned, ident_to_owned_stripped, is_compound_assign_op,
    pat_single_ident, unwrap_expr, unwrap_expr_parens_groups, with_stripped_ident,
};
use syn::{Block, Expr, Member, Pat, PointerMutability, Stmt};

const SOCKET_ADDR_MUTATORS: &[&str] = &["set_ip", "set_port", "set_flowinfo", "set_scope_id"];
const MEM_OR_PTR_MUTATORS: &[&str] = &["replace", "swap", "write", "write_unaligned"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum QuicAliasKind {
    Conn,
    PeerAddr,
    Other,
}

struct BodyAnalyzer<'a> {
    aliases: LexicalScopeStack<QuicAliasKind>,
    fn_aliases: LexicalScopeStack<&'a syn::Ident>,
    direct_mutates: bool,
    callees: HashSet<String>,
}

pub(super) fn analyze_quic_body(
    block: &Block,
    initial_conns: &[&str],
    initial_pats: &[(&Pat, QuicAliasKind)],
) -> (bool, HashSet<String>) {
    let mut analyzer = BodyAnalyzer {
        aliases: LexicalScopeStack::new(),
        fn_aliases: LexicalScopeStack::new(),
        direct_mutates: false,
        callees: HashSet::new(),
    };
    for &name in initial_conns {
        analyzer.aliases.bind(name.to_owned(), QuicAliasKind::Conn);
    }
    for &(pat, kind) in initial_pats {
        bind_quic_pat(pat, kind, &mut analyzer.aliases);
    }
    analyzer.walk_block(block, ());
    (analyzer.direct_mutates, analyzer.callees)
}

impl<'a> BodyAnalyzer<'a> {
    fn in_scope(&mut self, f: impl FnOnce(&mut Self)) {
        ex_ast_core::ast::with_dual_owner_scope(self, |s| &mut s.aliases, |s| &mut s.fn_aliases, f);
    }
}

impl<'a> ScopedAstWalker<'a> for BodyAnalyzer<'a> {
    type Ctx = ();

    fn visit_block(&mut self, block: &'a Block, (): ()) {
        self.in_scope(|this| this.walk_block_default(block, ()));
    }

    fn visit_stmt(&mut self, stmt: &'a Stmt, (): (), is_tail: bool) {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    self.visit_expr(&init.expr, ());
                    if let Some((_, div)) = &init.diverge {
                        self.in_scope(|sub| sub.visit_expr(div, ()));
                    }
                    if let Some(callee) = quic_associated_callee(&init.expr)
                        && let Some((id, _)) = pat_single_ident(&local.pat)
                    {
                        self.fn_aliases.bind(ident_to_owned_stripped(id), callee);
                        self.aliases
                            .bind(ident_to_owned_stripped(id), QuicAliasKind::Other);
                    } else {
                        let kind = expr_alias_kind(&init.expr, &self.aliases);
                        bind_quic_pat(&local.pat, kind, &mut self.aliases);
                    }
                } else {
                    self.aliases.bind_pat(&local.pat, QuicAliasKind::Other);
                }
            }
            _ => self.walk_stmt_default(stmt, (), is_tail),
        }
    }

    fn visit_macro(&mut self, mac: &'a syn::Macro, (): ()) {
        if mac
            .path
            .segments
            .last()
            .is_some_and(|s| ident_eq_raw(&s.ident, "addr_of_mut"))
            && macro_tokens_mention_peer_addr(mac, &self.aliases)
        {
            self.direct_mutates = true;
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr, (): ()) {
        match expr {
            Expr::Assign(ea) => {
                if is_peer_addr_target(&ea.left, &self.aliases) {
                    self.direct_mutates = true;
                }
                self.visit_expr(&ea.right, ());
                self.visit_expr(&ea.left, ());
                if let Expr::Path(ep) = unwrap_expr_parens_groups(&ea.left)
                    && ep.qself.is_none()
                    && ep.path.segments.len() == 1
                    && let Some(first) = ep.path.segments.first()
                {
                    let kind = expr_alias_kind(&ea.right, &self.aliases);
                    with_stripped_ident(&first.ident, |name| {
                        self.aliases
                            .assign_with(name, kind, |_, new_k| new_k != QuicAliasKind::Other);
                    });
                }
            }
            Expr::Binary(eb) => {
                if is_compound_assign_op(&eb.op) && is_peer_addr_target(&eb.left, &self.aliases) {
                    self.direct_mutates = true;
                }
                self.walk_expr_default(expr, ());
            }
            Expr::Reference(er) => {
                if er.mutability.is_some() && is_peer_addr_target(&er.expr, &self.aliases) {
                    self.direct_mutates = true;
                }
                self.walk_expr_default(expr, ());
            }
            Expr::RawAddr(er) => {
                if matches!(er.mutability, PointerMutability::Mut(_))
                    && is_peer_addr_target(&er.expr, &self.aliases)
                {
                    self.direct_mutates = true;
                }
                self.walk_expr_default(expr, ());
            }
            Expr::MethodCall(mc) => {
                if is_peer_addr_target(&mc.receiver, &self.aliases)
                    && ident_in_raw(&mc.method, SOCKET_ADDR_MUTATORS)
                {
                    self.direct_mutates = true;
                }
                if is_conn_receiver(&mc.receiver, &self.aliases) {
                    self.callees.insert(ident_to_owned(&mc.method));
                }
                self.walk_expr_default(expr, ());
            }
            Expr::Call(ec) => {
                if let Some(callee) = quic_associated_callee(&ec.func) {
                    self.callees.insert(ident_to_owned(callee));
                } else if let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func)
                    && ep.qself.is_none()
                    && let Some(last) = ep.path.segments.last()
                {
                    with_stripped_ident(&last.ident, |fname| {
                        if ep.path.segments.len() == 1
                            && let Some(target) = self.fn_aliases.lookup_str(fname)
                        {
                            self.callees.insert(ident_to_owned(target));
                        } else if ec
                            .args
                            .iter()
                            .any(|arg| is_conn_receiver(arg, &self.aliases))
                        {
                            self.callees.insert(fname.to_owned());
                        }
                    });
                }
                if call_is_mem_or_ptr_mutator(&ec.func)
                    && ec
                        .args
                        .iter()
                        .any(|arg| expr_references_peer_addr(arg, &self.aliases))
                {
                    self.direct_mutates = true;
                }
                self.walk_expr_default(expr, ());
            }
            Expr::If(ei) => {
                self.visit_expr(&ei.cond, ());
                self.in_scope(|sub| {
                    bind_cond_let_quic(&ei.cond, &mut sub.aliases);
                    sub.visit_block(&ei.then_branch, ());
                });
                if let Some((_, else_expr)) = &ei.else_branch {
                    self.in_scope(|sub| sub.visit_expr(else_expr, ()));
                }
            }
            Expr::While(ew) => {
                self.visit_expr(&ew.cond, ());
                self.in_scope(|sub| {
                    bind_cond_let_quic(&ew.cond, &mut sub.aliases);
                    sub.visit_block(&ew.body, ());
                });
            }
            Expr::ForLoop(ef) => {
                self.visit_expr(&ef.expr, ());
                self.in_scope(|sub| {
                    sub.aliases.bind_pat(&ef.pat, QuicAliasKind::Other);
                    sub.visit_block(&ef.body, ());
                });
            }
            Expr::Match(em) => {
                self.visit_expr(&em.expr, ());
                let scrutinee_kind = expr_alias_kind(&em.expr, &self.aliases);
                for arm in &em.arms {
                    self.in_scope(|sub| {
                        bind_quic_pat(&arm.pat, scrutinee_kind, &mut sub.aliases);
                        if let Some((_, g)) = &arm.guard {
                            sub.visit_expr(g, ());
                        }
                        sub.visit_expr(&arm.body, ());
                    });
                }
            }
            Expr::Closure(ec) => {
                self.in_scope(|sub| {
                    for pat in &ec.inputs {
                        sub.aliases.bind_pat(pat, QuicAliasKind::Other);
                    }
                    sub.visit_expr(&ec.body, ());
                });
            }
            _ => self.walk_expr_default(expr, ()),
        }
    }
}

fn bind_cond_let_quic(cond: &Expr, aliases: &mut LexicalScopeStack<QuicAliasKind>) {
    match unwrap_expr_parens_groups(cond) {
        Expr::Let(el) => {
            let kind = expr_alias_kind(&el.expr, aliases);
            bind_quic_pat(&el.pat, kind, aliases);
        }
        Expr::Binary(eb) if matches!(eb.op, syn::BinOp::And(_)) => {
            bind_cond_let_quic(&eb.left, aliases);
            bind_cond_let_quic(&eb.right, aliases);
        }
        _ => {}
    }
}

fn bind_quic_pat(pat: &Pat, kind: QuicAliasKind, aliases: &mut LexicalScopeStack<QuicAliasKind>) {
    match pat {
        Pat::Type(pt) => bind_quic_pat(&pt.pat, kind, aliases),
        Pat::Paren(pp) => bind_quic_pat(&pp.pat, kind, aliases),
        Pat::Reference(pr) => bind_quic_pat(&pr.pat, kind, aliases),
        Pat::Ident(pi) => {
            aliases.bind(ident_to_owned_stripped(&pi.ident), kind);
            if let Some((_, sub)) = &pi.subpat {
                bind_quic_pat(sub, kind, aliases);
            }
        }
        Pat::Struct(ps) if kind == QuicAliasKind::Conn => {
            for fp in &ps.fields {
                if let Member::Named(id) = &fp.member
                    && ident_eq_raw(id, "peer_addr")
                {
                    bind_quic_pat(&fp.pat, QuicAliasKind::PeerAddr, aliases);
                } else {
                    aliases.bind_pat(&fp.pat, QuicAliasKind::Other);
                }
            }
        }
        _ => aliases.bind_pat(pat, kind),
    }
}

fn expr_alias_kind(expr: &Expr, aliases: &LexicalScopeStack<QuicAliasKind>) -> QuicAliasKind {
    if is_conn_peer_addr(expr, aliases) {
        return QuicAliasKind::PeerAddr;
    }
    match unwrap_expr(expr) {
        Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => ep
            .path
            .segments
            .first()
            .and_then(|s| aliases.lookup(&s.ident))
            .unwrap_or(QuicAliasKind::Other),
        Expr::Cast(ec) => expr_alias_kind(&ec.expr, aliases),
        Expr::RawAddr(er) => expr_alias_kind(&er.expr, aliases),
        _ => QuicAliasKind::Other,
    }
}

fn is_conn_receiver(expr: &Expr, aliases: &LexicalScopeStack<QuicAliasKind>) -> bool {
    match unwrap_expr(expr) {
        Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => ep
            .path
            .segments
            .first()
            .is_some_and(|s| aliases.lookup(&s.ident) == Some(QuicAliasKind::Conn)),
        _ => false,
    }
}

fn is_conn_peer_addr(expr: &Expr, aliases: &LexicalScopeStack<QuicAliasKind>) -> bool {
    let Expr::Field(ef) = unwrap_expr(expr) else {
        return false;
    };
    let Member::Named(ident) = &ef.member else {
        return false;
    };
    ident_eq_raw(ident, "peer_addr") && is_conn_receiver(&ef.base, aliases)
}

fn is_peer_addr_target(expr: &Expr, aliases: &LexicalScopeStack<QuicAliasKind>) -> bool {
    if is_conn_peer_addr(expr, aliases) {
        return true;
    }
    matches!(
        unwrap_expr(expr),
        Expr::Path(ep)
            if ep.qself.is_none()
                && ep.path.segments.len() == 1
                && ep.path.segments.first().is_some_and(|s| aliases.lookup(&s.ident) == Some(QuicAliasKind::PeerAddr))
    )
}

fn quic_associated_callee(func: &Expr) -> Option<&syn::Ident> {
    let Expr::Path(ep) = unwrap_expr_parens_groups(func) else {
        return None;
    };
    if ep.qself.is_some() {
        return None;
    }
    let mut rev = ep.path.segments.iter().rev();
    let (Some(last), Some(owner)) = (rev.next(), rev.next()) else {
        return None;
    };
    if owner.ident == "Self" || owner.ident == "QuicConnection" {
        Some(&last.ident)
    } else {
        None
    }
}

fn call_is_mem_or_ptr_mutator(func: &Expr) -> bool {
    let Expr::Path(ep) = unwrap_expr_parens_groups(func) else {
        return false;
    };
    let Some(last) = ep.path.segments.last() else {
        return false;
    };
    let name = ident_to_owned(&last.ident);
    MEM_OR_PTR_MUTATORS.contains(&name.as_str())
}

fn expr_references_peer_addr(expr: &Expr, aliases: &LexicalScopeStack<QuicAliasKind>) -> bool {
    if is_peer_addr_target(expr, aliases) {
        return true;
    }
    match unwrap_expr_parens_groups(expr) {
        Expr::Reference(r) => expr_references_peer_addr(&r.expr, aliases),
        Expr::RawAddr(r) => expr_references_peer_addr(&r.expr, aliases),
        Expr::Unary(u) => expr_references_peer_addr(&u.expr, aliases),
        Expr::Cast(c) => expr_references_peer_addr(&c.expr, aliases),
        Expr::Macro(m) => macro_tokens_mention_peer_addr(&m.mac, aliases),
        _ => false,
    }
}

fn macro_tokens_mention_peer_addr(
    mac: &syn::Macro,
    aliases: &LexicalScopeStack<QuicAliasKind>,
) -> bool {
    walk_macro_cursor_tokens(mac, |cursor| {
        if let Some((ident, rest)) = cursor.ident() {
            if aliases.lookup(&ident) == Some(QuicAliasKind::PeerAddr) {
                return ControlFlow::Break(());
            }
            if aliases.lookup(&ident) == Some(QuicAliasKind::Conn)
                && let Some((dot, after_dot)) = rest.punct()
                && dot.as_char() == '.'
                && let Some((field, _)) = after_dot.ident()
                && ident_eq_raw(&field, "peer_addr")
            {
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    })
    .is_break()
}
