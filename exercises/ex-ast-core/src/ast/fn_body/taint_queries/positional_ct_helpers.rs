//! مساعدات تحليل التراكم البتّي الموضعي وفحص معاملات `ct_eq` الملوّثة.

use std::collections::{HashMap, HashSet};

use syn::{BinOp, Block, Expr, Pat, ReturnType, Signature, Stmt, Type};

use super::unwrap_transparent_expr;
use crate::ast::{
    ConstBoolScope, ConstVal, ParsedSource, collect_alias_candidates, collect_pat_idents,
    expr_const_val_in, expr_is_statically_empty_range, expr_is_unconditional_terminator_in,
    ident_name,
};

pub(super) const MAX_HELPER_DEPTH: usize = 16;
pub(super) const BITWISE_VALUE_METHODS: &[&str] = &["bitor", "bitxor"];
pub(super) const BITWISE_ASSIGN_METHODS: &[&str] = &["bitor_assign", "bitxor_assign"];
pub(super) const FOLD_ITER_METHODS: &[&str] = &["fold", "try_fold", "rfold", "try_rfold"];
pub(super) const ELEM_ITER_METHODS: &[&str] = &["reduce", "for_each", "try_for_each"];

pub(super) struct AccumContext<'a> {
    pub(super) source: Option<&'a ParsedSource>,
    pub(super) visited: HashSet<usize>,
    pub(super) helper_depth: usize,
    pub(super) loop_depth: usize,
    pub(super) live_binding: bool,
}

impl<'a> AccumContext<'a> {
    pub(super) fn new(source: Option<&'a ParsedSource>, root_block: &Block) -> Self {
        let mut visited = HashSet::new();
        visited.insert(std::ptr::from_ref(root_block) as usize);
        Self {
            source,
            visited,
            helper_depth: 0,
            loop_depth: 0,
            live_binding: false,
        }
    }
}

pub(super) struct TaintScopes {
    frames: Vec<HashMap<String, bool>>,
}

impl TaintScopes {
    pub(super) fn new(seed: &str) -> Self {
        Self::new_many(&[seed])
    }

    pub(super) fn new_many(seeds: &[&str]) -> Self {
        let mut root = HashMap::new();
        for &seed in seeds {
            let normalized = seed.strip_prefix("r#").unwrap_or(seed);
            root.insert(normalized.to_string(), true);
        }
        Self { frames: vec![root] }
    }

    pub(super) fn push(&mut self) {
        self.frames.push(HashMap::new());
    }

    pub(super) fn pop(&mut self) {
        if self.frames.len() > 1 {
            self.frames.pop();
        }
    }

    pub(super) fn set(&mut self, name: String, tainted: bool) {
        if let Some(top) = self.frames.last_mut() {
            top.insert(name, tainted);
        }
    }

    pub(super) fn update_existing(&mut self, name: &str, tainted: bool) {
        for frame in self.frames.iter_mut().rev() {
            if let Some(slot) = frame.get_mut(name) {
                *slot = tainted;
                return;
            }
        }
        self.set(name.to_string(), tainted);
    }

    pub(super) fn is_tainted(&self, name: &str) -> bool {
        for frame in self.frames.iter().rev() {
            if let Some(&val) = frame.get(name) {
                return val;
            }
        }
        false
    }

    pub(super) fn bind_pat(&mut self, pat: &Pat, tainted: bool) {
        let mut idents = Vec::new();
        collect_pat_idents(pat, &mut idents);
        for id in idents {
            self.set(id, tainted);
        }
    }
}

pub(super) fn unwrap_pat_parens(mut pat: &Pat) -> &Pat {
    loop {
        match pat {
            Pat::Paren(p) => pat = &p.pat,
            Pat::Type(t) => pat = &t.pat,
            _ => return pat,
        }
    }
}

pub(super) fn pat_has_live_binding(pat: &Pat) -> bool {
    match pat {
        Pat::Wild(_) => false,
        Pat::Paren(p) => pat_has_live_binding(&p.pat),
        Pat::Type(t) => pat_has_live_binding(&t.pat),
        Pat::Reference(r) => pat_has_live_binding(&r.pat),
        Pat::Ident(pi) => {
            ident_name(&pi.ident) != "_"
                || pi
                    .subpat
                    .as_ref()
                    .is_some_and(|(_, sub)| pat_has_live_binding(sub))
        }
        Pat::Tuple(pt) => pt.elems.iter().any(pat_has_live_binding),
        Pat::Slice(ps) => ps.elems.iter().any(pat_has_live_binding),
        Pat::TupleStruct(pts) => pts.elems.iter().any(pat_has_live_binding),
        Pat::Struct(ps) => ps.fields.iter().any(|f| pat_has_live_binding(&f.pat)),
        Pat::Or(po) => po.cases.iter().any(pat_has_live_binding),
        _ => false,
    }
}

pub(super) fn expr_is_live_target(expr: &Expr) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Infer(_) => false,
        Expr::Path(ep) => ep.path.get_ident().is_none_or(|id| ident_name(id) != "_"),
        Expr::Field(ef) => expr_is_live_target(&ef.base),
        Expr::Index(ei) => expr_is_live_target(&ei.expr),
        Expr::Tuple(et) => et.elems.iter().any(expr_is_live_target),
        Expr::Array(ea) => ea.elems.iter().any(expr_is_live_target),
        _ => false,
    }
}

pub(super) fn expr_is_tainted(expr: &Expr, scopes: &TaintScopes) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Path(ep) => {
            ep.qself.is_none()
                && ep
                    .path
                    .get_ident()
                    .is_some_and(|id| scopes.is_tainted(&ident_name(id)))
        }
        Expr::MethodCall(mc) => {
            if (mc.method == "len" || mc.method == "is_empty") && mc.args.is_empty() {
                return false;
            }
            expr_is_tainted(&mc.receiver, scopes)
                || mc.args.iter().any(|a| expr_is_tainted(a, scopes))
        }
        Expr::Reference(er) => expr_is_tainted(&er.expr, scopes),
        Expr::Unary(eu) => expr_is_tainted(&eu.expr, scopes),
        Expr::Cast(ec) => expr_is_tainted(&ec.expr, scopes),
        Expr::Try(et) => expr_is_tainted(&et.expr, scopes),
        Expr::Index(ei) => expr_is_tainted(&ei.expr, scopes),
        Expr::Field(ef) => expr_is_tainted(&ef.base, scopes),
        Expr::Call(ec) => {
            if ec.args.len() == 1
                && let Expr::Path(ep) = unwrap_transparent_expr(&ec.func)
                && (ep.qself.is_some() || ep.path.segments.len() >= 2)
                && ep
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| matches!(ident_name(&s.ident).as_str(), "len" | "is_empty"))
            {
                return false;
            }
            ec.args.iter().any(|a| expr_is_tainted(a, scopes))
        }
        Expr::Binary(eb) => expr_is_tainted(&eb.left, scopes) || expr_is_tainted(&eb.right, scopes),
        Expr::Tuple(et) => et.elems.iter().any(|e| expr_is_tainted(e, scopes)),
        Expr::Array(ea) => ea.elems.iter().any(|e| expr_is_tainted(e, scopes)),
        Expr::Repeat(er) => expr_is_tainted(&er.expr, scopes),
        Expr::Range(er) => {
            er.start
                .as_deref()
                .is_some_and(|e| expr_is_tainted(e, scopes))
                || er
                    .end
                    .as_deref()
                    .is_some_and(|e| expr_is_tainted(e, scopes))
        }
        Expr::Block(eb) if eb.block.stmts.len() == 1 => {
            matches!(&eb.block.stmts[0], Stmt::Expr(tail, None) if expr_is_tainted(tail, scopes))
        }
        _ => false,
    }
}

pub(super) fn is_bitwise_value_binop(op: &BinOp) -> bool {
    matches!(op, BinOp::BitOr(_) | BinOp::BitXor(_))
}

pub(super) fn is_bitwise_assign_binop(op: &BinOp) -> bool {
    matches!(op, BinOp::BitOrAssign(_) | BinOp::BitXorAssign(_))
}

pub(super) fn expr_is_terminator(expr: &Expr, const_bools: &mut ConstBoolScope) -> bool {
    expr_is_unconditional_terminator_in(expr, const_bools)
}

pub(super) fn macro_is_terminator(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|s| {
        matches!(
            s.ident.to_string().as_str(),
            "panic" | "unreachable" | "todo" | "unimplemented"
        )
    })
}

pub(super) fn expr_is_statically_empty_iterable(expr: &Expr, const_bools: &ConstBoolScope) -> bool {
    if expr_is_statically_empty_range(expr) {
        return true;
    }
    match unwrap_transparent_expr(expr) {
        Expr::Array(arr) => arr.elems.is_empty(),
        Expr::Repeat(rep) => expr_const_val_in(&rep.len, const_bools) == Some(ConstVal::Int(0)),
        Expr::Reference(er) => expr_is_statically_empty_iterable(&er.expr, const_bools),
        Expr::Cast(ec) => expr_is_statically_empty_iterable(&ec.expr, const_bools),
        Expr::Macro(em) => {
            em.mac
                .path
                .segments
                .last()
                .is_some_and(|s| ident_name(&s.ident) == "vec")
                && em.mac.tokens.is_empty()
        }
        Expr::Call(ec) if ec.args.is_empty() => {
            let Expr::Path(ep) = unwrap_transparent_expr(&ec.func) else {
                return false;
            };
            let last = ep.path.segments.last().map(|s| ident_name(&s.ident));
            if last.as_deref() == Some("empty") {
                return true;
            }
            last.as_deref() == Some("new")
                && ep
                    .path
                    .segments
                    .iter()
                    .rev()
                    .nth(1)
                    .is_some_and(|s| ident_name(&s.ident) == "Vec")
        }
        Expr::MethodCall(mc) => {
            (mc.method == "take"
                && mc.args.len() == 1
                && expr_const_val_in(&mc.args[0], const_bools) == Some(ConstVal::Int(0)))
                || expr_is_statically_empty_iterable(&mc.receiver, const_bools)
        }
        _ => false,
    }
}

pub(super) fn bind_local_pat_taint(pat: &Pat, init_expr: &Expr, scopes: &mut TaintScopes) {
    if let (Pat::Tuple(pt), Expr::Tuple(et)) =
        (unwrap_pat_parens(pat), unwrap_transparent_expr(init_expr))
        && pt.elems.len() == et.elems.len()
    {
        for (p, e) in pt.elems.iter().zip(et.elems.iter()) {
            scopes.bind_pat(p, expr_is_tainted(e, scopes));
        }
        return;
    }
    let tainted = expr_is_tainted(init_expr, scopes);
    scopes.bind_pat(pat, tainted);
}

pub(super) fn bind_for_loop_pat_taint(pat: &Pat, iter_expr: &Expr, scopes: &mut TaintScopes) {
    if let (Pat::Tuple(pt), Expr::MethodCall(mc)) =
        (unwrap_pat_parens(pat), unwrap_transparent_expr(iter_expr))
        && mc.method == "zip"
        && pt.elems.len() == 2
        && mc.args.len() == 1
    {
        scopes.bind_pat(&pt.elems[0], expr_is_tainted(&mc.receiver, scopes));
        scopes.bind_pat(&pt.elems[1], expr_is_tainted(&mc.args[0], scopes));
        return;
    }
    scopes.bind_pat(pat, expr_is_tainted(iter_expr, scopes));
}

pub(super) fn path_resolves_to_ct_cmp(ep: &syn::ExprPath, source: Option<&ParsedSource>) -> bool {
    let Some(last) = ep.path.segments.last() else {
        return false;
    };
    let name = ident_name(&last.ident);
    if name == "ct_eq" || name == "constant_time_eq" {
        return true;
    }
    let Some(parsed) = source else {
        return false;
    };
    collect_alias_candidates(&name, parsed.use_aliases())
        .into_iter()
        .any(|cand| cand == "ct_eq" || cand == "constant_time_eq")
}

pub(super) fn fn_sig_returns_scalar_or_bool(sig: &Signature) -> bool {
    let ReturnType::Type(_, ty) = &sig.output else {
        return false;
    };
    let mut cur = ty.as_ref();
    loop {
        match cur {
            Type::Paren(p) => cur = &p.elem,
            Type::Group(g) => cur = &g.elem,
            _ => break,
        }
    }
    let Type::Path(tp) = cur else {
        return false;
    };
    tp.qself.is_none()
        && tp.path.get_ident().is_some_and(|id| {
            matches!(
                ident_name(id).as_str(),
                "bool"
                    | "u8"
                    | "u16"
                    | "u32"
                    | "u64"
                    | "u128"
                    | "usize"
                    | "i8"
                    | "i16"
                    | "i32"
                    | "i64"
                    | "i128"
                    | "isize"
            )
        })
}
