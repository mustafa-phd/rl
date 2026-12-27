//! استخراج المعاملات السرية بالموضع والتحقق من تدفّقها إلى تراكم بتّي قابل للوصول (`|`/`|=`/`^`/`^=`).

use std::collections::HashMap;

use syn::{BinOp, Block, Expr, FnArg, Item, Pat, Stmt};

use super::{FnBody, unwrap_transparent_expr};
use crate::ast::{
    ConstBoolScope, binary_rhs_is_dead, bind_const_item_bool, bind_local_const_bool,
    collect_pat_idents, expr_const_bool_in, expr_is_statically_empty_range, ident_name,
};

const BITWISE_ACCUM_METHODS: &[&str] = &["bitor", "bitor_assign", "bitxor", "bitxor_assign"];
const FOLD_ITER_METHODS: &[&str] = &["fold", "try_fold", "rfold", "try_rfold"];
const ELEM_ITER_METHODS: &[&str] = &["reduce", "for_each", "try_for_each"];

fn unwrap_pat_parens(mut pat: &Pat) -> &Pat {
    loop {
        match pat {
            Pat::Paren(p) => pat = &p.pat,
            Pat::Type(t) => pat = &t.pat,
            _ => return pat,
        }
    }
}

impl<'a> FnBody<'a> {
    /// يستخرج أسماء المعاملات السرية حسب مواضعها الصريحة في توقيع الدالة (`FnBody::sig()`).
    /// يرفض أي موضع مفقود أو `self` أو نمط `_` أو نمط مفكَّك/فرعي على مواضع الأسرار المطلوبة.
    pub fn resolve_positional_param_idents(
        &self,
        indices: &[usize],
    ) -> Result<Vec<String>, String> {
        let Some(sig) = self.sig else {
            return Err("تعذّر قراءة توقيع الدالة لاستخراج المعاملات السرية بالموضع".to_string());
        };
        let mut resolved = Vec::with_capacity(indices.len());
        for &idx in indices {
            let Some(arg) = sig.inputs.iter().nth(idx) else {
                return Err(format!(
                    "المعامل السري المطلوب عند الموضع {idx} غير موجود في توقيع الدالة"
                ));
            };
            let FnArg::Typed(pat_ty) = arg else {
                return Err(format!(
                    "لا يمكن أن يكون المعامل السري عند الموضع {idx} هو `self`"
                ));
            };
            match unwrap_pat_parens(&pat_ty.pat) {
                Pat::Ident(pi) if pi.subpat.is_none() => {
                    let name = ident_name(&pi.ident);
                    if name == "_" {
                        return Err(format!(
                            "يُمنع استخدام النمط الشامل `_` للمعامل السري عند الموضع {idx}"
                        ));
                    }
                    resolved.push(name);
                }
                Pat::Wild(_) => {
                    return Err(format!(
                        "يُمنع استخدام النمط الشامل `_` للمعامل السري عند الموضع {idx}"
                    ));
                }
                _ => {
                    return Err(format!(
                        "يُمنع تفكيك أو إعادة ربط نمط المعامل السري عند الموضع {idx}؛ يجب استخدام معرّف بسيط"
                    ));
                }
            }
        }
        Ok(resolved)
    }

    /// يتحقق من تدفّق المعرّف السري `seed_ident` عبر مسار قابل للوصول إلى عملية تراكم بتّي
    /// (`|`، `|=`، `^`، `^=`، `bitor`، `bitor_assign`، `bitxor`، `bitxor_assign`).
    pub fn has_reachable_bitwise_accum_from(&self, seed_ident: &str) -> bool {
        let mut scopes = TaintScopes::new(seed_ident);
        let mut const_bools = ConstBoolScope::for_block(self.block);
        walk_block_for_accum(self.block, &mut scopes, &mut const_bools)
    }
}

struct TaintScopes {
    frames: Vec<HashMap<String, bool>>,
}

impl TaintScopes {
    fn new(seed: &str) -> Self {
        let mut root = HashMap::new();
        let normalized = seed.strip_prefix("r#").unwrap_or(seed);
        root.insert(normalized.to_string(), true);
        Self { frames: vec![root] }
    }

    fn push(&mut self) {
        self.frames.push(HashMap::new());
    }

    fn pop(&mut self) {
        if self.frames.len() > 1 {
            self.frames.pop();
        }
    }

    fn set(&mut self, name: String, tainted: bool) {
        if let Some(top) = self.frames.last_mut() {
            top.insert(name, tainted);
        }
    }

    fn update_existing(&mut self, name: &str, tainted: bool) {
        for frame in self.frames.iter_mut().rev() {
            if let Some(slot) = frame.get_mut(name) {
                *slot = tainted;
                return;
            }
        }
        self.set(name.to_string(), tainted);
    }

    fn is_tainted(&self, name: &str) -> bool {
        for frame in self.frames.iter().rev() {
            if let Some(&val) = frame.get(name) {
                return val;
            }
        }
        false
    }

    fn bind_pat(&mut self, pat: &Pat, tainted: bool) {
        let mut idents = Vec::new();
        collect_pat_idents(pat, &mut idents);
        for id in idents {
            self.set(id, tainted);
        }
    }
}

fn expr_is_tainted(expr: &Expr, scopes: &TaintScopes) -> bool {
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
        Expr::Call(ec) => ec.args.iter().any(|a| expr_is_tainted(a, scopes)),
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

fn is_bitwise_accum_binop(op: &BinOp) -> bool {
    matches!(
        op,
        BinOp::BitOr(_) | BinOp::BitOrAssign(_) | BinOp::BitXor(_) | BinOp::BitXorAssign(_)
    )
}

fn expr_is_terminator(expr: &Expr) -> bool {
    matches!(
        unwrap_transparent_expr(expr),
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_)
    )
}

fn macro_is_terminator(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|s| {
        matches!(
            s.ident.to_string().as_str(),
            "panic" | "unreachable" | "todo" | "unimplemented"
        )
    })
}

fn walk_block_for_accum(
    block: &Block,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
) -> bool {
    scopes.push();
    let cp = const_bools.enter_scope();
    let mut found = false;

    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    if walk_expr_for_accum(&init.expr, scopes, const_bools) {
                        found = true;
                        break;
                    }
                    if let Some((_, diverge)) = &init.diverge
                        && walk_expr_for_accum(diverge, scopes, const_bools)
                    {
                        found = true;
                        break;
                    }
                    bind_local_pat_taint(&local.pat, &init.expr, scopes);
                } else {
                    scopes.bind_pat(&local.pat, false);
                }
                bind_local_const_bool(
                    const_bools,
                    &local.pat,
                    local.init.as_ref().map(|i| i.expr.as_ref()),
                );
            }
            Stmt::Expr(expr, _) => {
                if walk_expr_for_accum(expr, scopes, const_bools) {
                    found = true;
                    break;
                }
                if expr_is_terminator(expr) {
                    break;
                }
            }
            Stmt::Macro(sm) => {
                if macro_is_terminator(&sm.mac) {
                    break;
                }
            }
            Stmt::Item(Item::Const(ic)) => {
                bind_const_item_bool(const_bools, ic);
            }
            Stmt::Item(_) => {}
        }
    }

    const_bools.leave_scope(cp);
    scopes.pop();
    found
}

fn bind_local_pat_taint(pat: &Pat, init_expr: &Expr, scopes: &mut TaintScopes) {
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

fn bind_for_loop_pat_taint(pat: &Pat, iter_expr: &Expr, scopes: &mut TaintScopes) {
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

fn walk_method_call_for_accum(
    mc: &syn::ExprMethodCall,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
) -> bool {
    let method = ident_name(&mc.method);
    if BITWISE_ACCUM_METHODS.contains(&method.as_str())
        && (expr_is_tainted(&mc.receiver, scopes)
            || mc.args.iter().any(|a| expr_is_tainted(a, scopes)))
    {
        return true;
    }
    if walk_expr_for_accum(&mc.receiver, scopes, const_bools) {
        return true;
    }
    let recv_tainted = expr_is_tainted(&mc.receiver, scopes);
    let is_fold = FOLD_ITER_METHODS.contains(&method.as_str());
    let is_elem = ELEM_ITER_METHODS.contains(&method.as_str());

    for (idx, arg) in mc.args.iter().enumerate() {
        if let Expr::Closure(cl) = unwrap_transparent_expr(arg)
            && (is_fold || is_elem)
        {
            scopes.push();
            if is_fold && idx == 1 {
                let init_tainted = mc
                    .args
                    .first()
                    .is_some_and(|init| expr_is_tainted(init, scopes));
                for (p_idx, p) in cl.inputs.iter().enumerate() {
                    scopes.bind_pat(
                        p,
                        if p_idx == 0 {
                            init_tainted
                        } else {
                            recv_tainted
                        },
                    );
                }
            } else {
                for p in &cl.inputs {
                    scopes.bind_pat(p, recv_tainted);
                }
            }
            let hit = walk_expr_for_accum(&cl.body, scopes, const_bools);
            scopes.pop();
            if hit {
                return true;
            }
        } else if walk_expr_for_accum(arg, scopes, const_bools) {
            return true;
        }
    }
    false
}

fn walk_call_for_accum(
    ec: &syn::ExprCall,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
) -> bool {
    if let Expr::Path(ep) = unwrap_transparent_expr(&ec.func)
        && ep
            .path
            .segments
            .last()
            .is_some_and(|seg| BITWISE_ACCUM_METHODS.contains(&ident_name(&seg.ident).as_str()))
        && ec.args.iter().any(|a| expr_is_tainted(a, scopes))
    {
        return true;
    }
    if let Expr::Closure(cl) = unwrap_transparent_expr(&ec.func) {
        let arg_taints: Vec<bool> = ec.args.iter().map(|a| expr_is_tainted(a, scopes)).collect();
        if ec
            .args
            .iter()
            .any(|a| walk_expr_for_accum(a, scopes, const_bools))
        {
            return true;
        }
        scopes.push();
        for (p, &t) in cl.inputs.iter().zip(arg_taints.iter()) {
            scopes.bind_pat(p, t);
        }
        let hit = walk_expr_for_accum(&cl.body, scopes, const_bools);
        scopes.pop();
        return hit;
    }
    walk_expr_for_accum(&ec.func, scopes, const_bools)
        || ec
            .args
            .iter()
            .any(|a| walk_expr_for_accum(a, scopes, const_bools))
}

fn walk_while_for_accum(
    ew: &syn::ExprWhile,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
) -> bool {
    if let Expr::Let(el) = unwrap_transparent_expr(&ew.cond) {
        if walk_expr_for_accum(&el.expr, scopes, const_bools) {
            return true;
        }
        scopes.push();
        scopes.bind_pat(&el.pat, expr_is_tainted(&el.expr, scopes));
        let hit = walk_block_for_accum(&ew.body, scopes, const_bools);
        scopes.pop();
        return hit;
    }
    if walk_expr_for_accum(&ew.cond, scopes, const_bools) {
        return true;
    }
    if expr_const_bool_in(&ew.cond, const_bools) == Some(false) {
        return false;
    }
    walk_block_for_accum(&ew.body, scopes, const_bools)
}

fn walk_match_for_accum(
    em: &syn::ExprMatch,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
) -> bool {
    if walk_expr_for_accum(&em.expr, scopes, const_bools) {
        return true;
    }
    let scrut_tainted = expr_is_tainted(&em.expr, scopes);
    for arm in &em.arms {
        scopes.push();
        scopes.bind_pat(&arm.pat, scrut_tainted);
        let hit = arm
            .guard
            .as_ref()
            .is_some_and(|(_, g)| walk_expr_for_accum(g, scopes, const_bools))
            || walk_expr_for_accum(&arm.body, scopes, const_bools);
        scopes.pop();
        if hit {
            return true;
        }
    }
    false
}

fn walk_expr_for_accum(
    expr: &Expr,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
) -> bool {
    match expr {
        Expr::Binary(bin) => {
            if is_bitwise_accum_binop(&bin.op)
                && (expr_is_tainted(&bin.left, scopes) || expr_is_tainted(&bin.right, scopes))
            {
                return true;
            }
            if walk_expr_for_accum(&bin.left, scopes, const_bools) {
                return true;
            }
            !binary_rhs_is_dead(const_bools, bin)
                && walk_expr_for_accum(&bin.right, scopes, const_bools)
        }
        Expr::MethodCall(mc) => walk_method_call_for_accum(mc, scopes, const_bools),
        Expr::Call(ec) => walk_call_for_accum(ec, scopes, const_bools),
        Expr::ForLoop(fl) => {
            if expr_is_statically_empty_range(&fl.expr) {
                return false;
            }
            if walk_expr_for_accum(&fl.expr, scopes, const_bools) {
                return true;
            }
            scopes.push();
            bind_for_loop_pat_taint(&fl.pat, &fl.expr, scopes);
            let hit = walk_block_for_accum(&fl.body, scopes, const_bools);
            scopes.pop();
            hit
        }
        Expr::If(ei) => walk_if_for_accum(ei, scopes, const_bools),
        Expr::While(ew) => walk_while_for_accum(ew, scopes, const_bools),
        Expr::Loop(el) => walk_block_for_accum(&el.body, scopes, const_bools),
        Expr::Match(em) => walk_match_for_accum(em, scopes, const_bools),
        Expr::Assign(assign) => {
            if walk_expr_for_accum(&assign.right, scopes, const_bools) {
                return true;
            }
            let rhs_tainted = expr_is_tainted(&assign.right, scopes);
            if let Expr::Path(ep) = unwrap_transparent_expr(&assign.left)
                && ep.qself.is_none()
                && let Some(id) = ep.path.get_ident()
            {
                scopes.update_existing(&ident_name(id), rhs_tainted);
            }
            walk_expr_for_accum(&assign.left, scopes, const_bools)
        }
        Expr::Block(eb) => walk_block_for_accum(&eb.block, scopes, const_bools),
        Expr::Unsafe(eu) => walk_block_for_accum(&eu.block, scopes, const_bools),
        Expr::Closure(_) => false,
        Expr::Paren(ep) => walk_expr_for_accum(&ep.expr, scopes, const_bools),
        Expr::Group(eg) => walk_expr_for_accum(&eg.expr, scopes, const_bools),
        Expr::Reference(er) => walk_expr_for_accum(&er.expr, scopes, const_bools),
        Expr::Unary(eu) => walk_expr_for_accum(&eu.expr, scopes, const_bools),
        Expr::Cast(ec) => walk_expr_for_accum(&ec.expr, scopes, const_bools),
        Expr::Try(et) => walk_expr_for_accum(&et.expr, scopes, const_bools),
        Expr::Index(ei) => {
            walk_expr_for_accum(&ei.expr, scopes, const_bools)
                || walk_expr_for_accum(&ei.index, scopes, const_bools)
        }
        Expr::Field(ef) => walk_expr_for_accum(&ef.base, scopes, const_bools),
        Expr::Tuple(et) => et
            .elems
            .iter()
            .any(|e| walk_expr_for_accum(e, scopes, const_bools)),
        Expr::Array(ea) => ea
            .elems
            .iter()
            .any(|e| walk_expr_for_accum(e, scopes, const_bools)),
        Expr::Return(er) => er
            .expr
            .as_deref()
            .is_some_and(|e| walk_expr_for_accum(e, scopes, const_bools)),
        Expr::Break(eb) => eb
            .expr
            .as_deref()
            .is_some_and(|e| walk_expr_for_accum(e, scopes, const_bools)),
        _ => false,
    }
}

fn walk_if_for_accum(
    ei: &syn::ExprIf,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
) -> bool {
    if let Expr::Let(el) = unwrap_transparent_expr(&ei.cond) {
        if walk_expr_for_accum(&el.expr, scopes, const_bools) {
            return true;
        }
        scopes.push();
        scopes.bind_pat(&el.pat, expr_is_tainted(&el.expr, scopes));
        let then_hit = walk_block_for_accum(&ei.then_branch, scopes, const_bools);
        scopes.pop();
        if then_hit {
            return true;
        }
        return ei
            .else_branch
            .as_ref()
            .is_some_and(|(_, e)| walk_expr_for_accum(e, scopes, const_bools));
    }
    if walk_expr_for_accum(&ei.cond, scopes, const_bools) {
        return true;
    }
    match expr_const_bool_in(&ei.cond, const_bools) {
        Some(true) => walk_block_for_accum(&ei.then_branch, scopes, const_bools),
        Some(false) => ei
            .else_branch
            .as_ref()
            .is_some_and(|(_, e)| walk_expr_for_accum(e, scopes, const_bools)),
        None => {
            walk_block_for_accum(&ei.then_branch, scopes, const_bools)
                || ei
                    .else_branch
                    .as_ref()
                    .is_some_and(|(_, e)| walk_expr_for_accum(e, scopes, const_bools))
        }
    }
}
