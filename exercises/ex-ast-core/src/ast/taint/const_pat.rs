//! تقييم القيم الثابتة ومطابقة الأنماط (`Pat`) لتشذيب أذرع `match` و`if let` الميتة ساكنًا.

use syn::{Expr, Lit, Pat, UnOp};

use super::const_eval::{ConstBoolLookup, ConstBoolScope, expr_const_bool_in_lookup};

/// قيمة ثابتة قابلة للتقييم الساكن لمطابقة الأنماط في `match` و`if let` و`while let`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstVal {
    Bool(bool),
    Int(i128),
    None,
    Some(Box<ConstVal>),
    Ok(Box<ConstVal>),
    Err(Box<ConstVal>),
    Tuple(Vec<ConstVal>),
}

fn path_last_ident(path: &syn::Path) -> Option<&syn::Ident> {
    path.segments.last().map(|s| &s.ident)
}

fn eval_int_lit(lit: &syn::LitInt) -> Option<i128> {
    lit.base10_parse::<i128>().ok()
}

#[must_use]
pub fn expr_const_val_in(expr: &Expr, env: &ConstBoolScope) -> Option<ConstVal> {
    expr_const_val_in_lookup(expr, &ConstBoolLookup::Root(env))
}

#[must_use]
pub fn expr_const_val_in_lookup(expr: &Expr, env: &ConstBoolLookup<'_>) -> Option<ConstVal> {
    match expr {
        Expr::Paren(p) => expr_const_val_in_lookup(&p.expr, env),
        Expr::Group(g) => expr_const_val_in_lookup(&g.expr, env),
        Expr::Lit(el) => match &el.lit {
            Lit::Bool(b) => Some(ConstVal::Bool(b.value)),
            Lit::Int(li) => eval_int_lit(li).map(ConstVal::Int),
            _ => None,
        },
        Expr::Unary(u) => match u.op {
            UnOp::Not(_) => expr_const_bool_in_lookup(expr, env).map(ConstVal::Bool),
            UnOp::Neg(_) => match expr_const_val_in_lookup(&u.expr, env) {
                Some(ConstVal::Int(v)) => v.checked_neg().map(ConstVal::Int),
                _ => None,
            },
            _ => None,
        },
        Expr::Path(ep) => {
            if let Some(b) = expr_const_bool_in_lookup(expr, env) {
                return Some(ConstVal::Bool(b));
            }
            if ep.qself.is_none()
                && path_last_ident(&ep.path).is_some_and(|id| id == "None")
                && (ep.path.segments.len() == 1
                    || ep
                        .path
                        .segments
                        .iter()
                        .rev()
                        .nth(1)
                        .is_some_and(|s| s.ident == "Option"))
            {
                return Some(ConstVal::None);
            }
            None
        }
        Expr::Call(ec) => {
            let Expr::Path(ep) = ec.func.as_ref() else {
                return None;
            };
            if ep.qself.is_some() || ec.args.len() != 1 {
                return None;
            }
            let inner = expr_const_val_in_lookup(ec.args.first()?, env)?;
            path_last_ident(&ep.path).and_then(|id| {
                crate::shared::with_raw_ident(id, |name| match name {
                    "Some" => Some(ConstVal::Some(Box::new(inner))),
                    "Ok" => Some(ConstVal::Ok(Box::new(inner))),
                    "Err" => Some(ConstVal::Err(Box::new(inner))),
                    _ => None,
                })
            })
        }
        Expr::Tuple(et) => {
            let mut elems = Vec::with_capacity(et.elems.len());
            for elem in &et.elems {
                elems.push(expr_const_val_in_lookup(elem, env)?);
            }
            Some(ConstVal::Tuple(elems))
        }
        _ => expr_const_bool_in_lookup(expr, env)
            .map(ConstVal::Bool)
            .or_else(|| super::const_eval::expr_const_int(expr).map(ConstVal::Int)),
    }
}

#[must_use]
pub fn pat_matches_const_val(pat: &Pat, val: &ConstVal) -> Option<bool> {
    match pat {
        Pat::Wild(_) => Some(true),
        Pat::Paren(p) => pat_matches_const_val(&p.pat, val),
        Pat::Reference(r) => pat_matches_const_val(&r.pat, val),
        Pat::Ident(pi) => {
            if pi.ident == "None" && pi.by_ref.is_none() && pi.mutability.is_none() {
                return Some(matches!(val, ConstVal::None));
            }
            if let Some((_, subpat)) = &pi.subpat {
                pat_matches_const_val(subpat, val)
            } else {
                Some(true)
            }
        }
        Pat::Path(pp) => {
            if pp.qself.is_none() && path_last_ident(&pp.path).is_some_and(|id| id == "None") {
                Some(matches!(val, ConstVal::None))
            } else {
                None
            }
        }
        Pat::Lit(pl) => match (&pl.lit, val) {
            (Lit::Bool(b), ConstVal::Bool(v)) => Some(b.value == *v),
            (Lit::Int(li), ConstVal::Int(v)) => eval_int_lit(li).map(|n| n == *v),
            _ => None,
        },
        Pat::Range(pr) => {
            let ConstVal::Int(v) = val else {
                return None;
            };
            let start_ok = match pr.start.as_deref() {
                None => Some(true),
                Some(s) => super::const_eval::expr_const_int(s).map(|lo| *v >= lo),
            };
            let end_ok = match pr.end.as_deref() {
                None => Some(true),
                Some(e) => super::const_eval::expr_const_int(e).map(|hi| match pr.limits {
                    syn::RangeLimits::Closed(_) => *v <= hi,
                    syn::RangeLimits::HalfOpen(_) => *v < hi,
                }),
            };
            match (start_ok, end_ok) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            }
        }
        Pat::Or(po) => {
            let mut any_unknown = false;
            for case in &po.cases {
                match pat_matches_const_val(case, val) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => any_unknown = true,
                }
            }
            if any_unknown { None } else { Some(false) }
        }
        Pat::TupleStruct(ts) => {
            if ts.elems.len() != 1 {
                return None;
            }
            let elem = ts.elems.first()?;
            path_last_ident(&ts.path).and_then(|id| {
                crate::shared::with_raw_ident(id, |name| match (name, val) {
                    ("Some", ConstVal::Some(inner)) => pat_matches_const_val(elem, inner),
                    ("Some", ConstVal::None) => Some(false),
                    ("Ok", ConstVal::Ok(inner)) => pat_matches_const_val(elem, inner),
                    ("Ok", ConstVal::Err(_)) => Some(false),
                    ("Err", ConstVal::Err(inner)) => pat_matches_const_val(elem, inner),
                    ("Err", ConstVal::Ok(_)) => Some(false),
                    _ => None,
                })
            })
        }
        Pat::Tuple(pt) => {
            let ConstVal::Tuple(vals) = val else {
                return None;
            };
            if pt.elems.len() != vals.len() {
                return Some(false);
            }
            let mut any_unknown = false;
            for (p, v) in pt.elems.iter().zip(vals.iter()) {
                match pat_matches_const_val(p, v) {
                    Some(false) => return Some(false),
                    Some(true) => {}
                    None => any_unknown = true,
                }
            }
            if any_unknown { None } else { Some(true) }
        }
        _ => None,
    }
}

/// يربط المعرّفات داخل نمط (`Pat`) بقيمها المنطقية الثابتة المعروفة في `ConstBoolScope`
/// (أو `None` لتظليل المعرّفات الخارجية) حتى تُقيَّم حرّاس `match` بدقة.
pub fn bind_pat_const_val_in(env: &mut ConstBoolScope, pat: &Pat, val: &ConstVal) {
    bind_pat_const_val_shared(env, pat, val);
}

pub(super) fn bind_pat_const_val_shared(env: &ConstBoolScope, pat: &Pat, val: &ConstVal) {
    match pat {
        Pat::Paren(p) => bind_pat_const_val_shared(env, &p.pat, val),
        Pat::Reference(r) => bind_pat_const_val_shared(env, &r.pat, val),
        Pat::Type(pt) => bind_pat_const_val_shared(env, &pt.pat, val),
        Pat::Ident(pi) => {
            if !(pi.ident == "None" && pi.by_ref.is_none() && pi.mutability.is_none()) {
                let name = crate::shared::ident_to_owned(&pi.ident);
                let is_mut = pi.mutability.is_some();
                let bool_val = if is_mut && !env.is_unmutated_binding(&name) {
                    None
                } else if let ConstVal::Bool(b) = val {
                    Some(*b)
                } else {
                    None
                };
                env.bind_shared(name, bool_val);
            }
            if let Some((_, subpat)) = &pi.subpat {
                bind_pat_const_val_shared(env, subpat, val);
            }
        }
        Pat::TupleStruct(ts) if ts.elems.len() == 1 => {
            let Some(elem) = ts.elems.first() else {
                return;
            };
            let matched = path_last_ident(&ts.path).is_some_and(|id| {
                crate::shared::with_raw_ident(id, |name| match (name, val) {
                    ("Some", ConstVal::Some(inner))
                    | ("Ok", ConstVal::Ok(inner))
                    | ("Err", ConstVal::Err(inner)) => {
                        bind_pat_const_val_shared(env, elem, inner);
                        true
                    }
                    _ => false,
                })
            });
            if !matched {
                let mut names = Vec::new();
                super::super::collect_pat_idents(elem, &mut names);
                for name in names {
                    env.bind_shared(name, None);
                }
            }
        }
        Pat::Tuple(pt) => {
            if let ConstVal::Tuple(vals) = val
                && pt.elems.len() == vals.len()
            {
                for (p, v) in pt.elems.iter().zip(vals.iter()) {
                    bind_pat_const_val_shared(env, p, v);
                }
            } else {
                let mut names = Vec::new();
                super::super::collect_pat_idents(pat, &mut names);
                for name in names {
                    env.bind_shared(name, None);
                }
            }
        }
        _ => {
            let mut names = Vec::new();
            super::super::collect_pat_idents(pat, &mut names);
            for name in names {
                env.bind_shared(name, None);
            }
        }
    }
}
