//! بيئة أنواع محلية خفيفة (`LocalTypeEnv`) ومحلّل آثار لتحديد إثبات نوع المستقبِل والمعاملات.

use std::collections::HashSet;

use ex_ast_core::ast::ScopeStack;
use ex_ast_core::shared::{
    ident_to_owned_stripped, unwrap_type_parens_groups, with_stripped_ident,
};
use syn::{BinOp, Expr, FnArg, Lit, Pat, Stmt, Type, UnOp};

use super::FileFfiContext;
use super::resolver::is_allowlisted_std_type_path;
use super::unwind::unwrap_pg;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProvenType {
    PrimitiveInt,
    PrimitiveFloat,
    Bool,
    RawPtr,
    OptionPrimitive,
    Unknown,
}

#[rustfmt::skip]
const PRIMITIVE_INT_NAMES: &[&str] = &[
    "i8", "i16", "i32", "i64", "i128", "isize",
    "u8", "u16", "u32", "u64", "u128", "usize",
    "c_char", "c_schar", "c_uchar", "c_short", "c_ushort",
    "c_int", "c_uint", "c_long", "c_ulong", "c_longlong", "c_ulonglong",
    "size_t", "ssize_t", "ptrdiff_t", "intptr_t", "uintptr_t",
    "c_size_t", "c_ssize_t", "c_ptrdiff_t", "off_t", "pid_t", "uid_t", "gid_t",
    "mode_t", "time_t", "socklen_t",
];

const PRIMITIVE_FLOAT_NAMES: &[&str] = &["f32", "f64", "c_float", "c_double"];

pub(super) struct LocalTypeEnv {
    scopes: ScopeStack<ProvenType>,
}

impl LocalTypeEnv {
    pub(super) fn new() -> Self {
        Self {
            scopes: ScopeStack::new(),
        }
    }

    pub(super) fn from_sig(
        sig: &syn::Signature,
        ctx: &FileFfiContext<'_>,
        mod_path: &[String],
    ) -> Self {
        let mut env = Self::new();
        for arg in &sig.inputs {
            match arg {
                FnArg::Typed(pt) => {
                    let ty = classify_syn_type(&pt.ty, ctx, mod_path);
                    env.bind_pat_with_type(&pt.pat, ty);
                }
                FnArg::Receiver(_) => {
                    env.scopes.bind("self".to_owned(), ProvenType::Unknown);
                }
            }
        }
        env
    }

    pub(super) fn in_scope<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        ex_ast_core::ast::with_owner_scope(self, |s| &mut s.scopes, f)
    }

    pub(super) fn lookup(&self, ident: &syn::Ident) -> ProvenType {
        with_stripped_ident(ident, |name| {
            self.scopes.lookup_str(name).unwrap_or(ProvenType::Unknown)
        })
    }

    pub(super) fn bind_pat_unknown(&mut self, pat: &Pat) {
        self.scopes.bind_pat(pat, ProvenType::Unknown);
    }

    pub(super) fn bind_local(
        &mut self,
        local: &syn::Local,
        ctx: &FileFfiContext<'_>,
        mod_path: &[String],
    ) {
        let inferred = match &local.pat {
            Pat::Type(pt) => classify_syn_type(&pt.ty, ctx, mod_path),
            _ => local.init.as_ref().map_or(ProvenType::Unknown, |init| {
                infer_expr_type(&init.expr, self, ctx, mod_path)
            }),
        };
        self.bind_pat_with_type(&local.pat, inferred);
    }

    pub(super) fn bind_pat_with_type(&mut self, pat: &Pat, ty: ProvenType) {
        match pat {
            Pat::Ident(pi) => {
                self.scopes.bind(ident_to_owned_stripped(&pi.ident), ty);
            }
            Pat::Type(pt) => self.bind_pat_with_type(&pt.pat, ty),
            Pat::Paren(pp) => self.bind_pat_with_type(&pp.pat, ty),
            _ => self.bind_pat_unknown(pat),
        }
    }
}

pub(super) fn classify_syn_type(
    ty: &Type,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
) -> ProvenType {
    let mut visiting = HashSet::new();
    classify_syn_type_inner(ty, ctx, mod_path, &mut visiting, 0)
}

fn classify_syn_type_inner(
    ty: &Type,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
    visiting: &mut HashSet<usize>,
    depth: usize,
) -> ProvenType {
    if depth > 12 {
        return ProvenType::Unknown;
    }
    let inner = unwrap_type_parens_groups(ty);
    if let Some(res) = ctx.parsed.map(|p| p.local_type_resolver())
        && let Some((id, def_mod, expanded)) =
            res.resolve_alias_type_in_scope_with_mod(inner, mod_path, visiting)
    {
        let out = classify_syn_type_inner(expanded.as_ref(), ctx, def_mod, visiting, depth + 1);
        visiting.remove(&id);
        return out;
    }
    match inner {
        Type::Ptr(_) => ProvenType::RawPtr,
        Type::Path(tp) => {
            if tp.qself.is_some() || ctx.get_local_type(&tp.path, mod_path).is_some() {
                return ProvenType::Unknown;
            }
            if !is_allowlisted_std_type_path(&tp.path) {
                return ProvenType::Unknown;
            }
            let Some(last) = tp.path.segments.last() else {
                return ProvenType::Unknown;
            };
            with_stripped_ident(&last.ident, |name| {
                if PRIMITIVE_INT_NAMES.contains(&name) {
                    return ProvenType::PrimitiveInt;
                }
                if PRIMITIVE_FLOAT_NAMES.contains(&name) {
                    return ProvenType::PrimitiveFloat;
                }
                if name == "bool" {
                    return ProvenType::Bool;
                }
                if name == "Option"
                    && let syn::PathArguments::AngleBracketed(ab) = &last.arguments
                    && ab.args.len() == 1
                    && let Some(syn::GenericArgument::Type(arg_ty)) = ab.args.first()
                {
                    let inner_pt =
                        classify_syn_type_inner(arg_ty, ctx, mod_path, visiting, depth + 1);
                    if matches!(
                        inner_pt,
                        ProvenType::PrimitiveInt
                            | ProvenType::PrimitiveFloat
                            | ProvenType::Bool
                            | ProvenType::RawPtr
                    ) {
                        return ProvenType::OptionPrimitive;
                    }
                }
                ProvenType::Unknown
            })
        }
        _ => ProvenType::Unknown,
    }
}

pub(super) fn infer_expr_type(
    expr: &Expr,
    env: &LocalTypeEnv,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
) -> ProvenType {
    match unwrap_pg(expr) {
        Expr::Lit(el) => match &el.lit {
            Lit::Int(_) => ProvenType::PrimitiveInt,
            Lit::Float(_) => ProvenType::PrimitiveFloat,
            Lit::Bool(_) => ProvenType::Bool,
            _ => ProvenType::Unknown,
        },
        Expr::Path(ep) if ep.qself.is_none() => ep
            .path
            .get_ident()
            .map_or(ProvenType::Unknown, |id| env.lookup(id)),
        Expr::Cast(ec) => classify_syn_type(&ec.ty, ctx, mod_path),
        Expr::Unary(eu) => match eu.op {
            UnOp::Not(_) => match infer_expr_type(&eu.expr, env, ctx, mod_path) {
                ProvenType::Bool => ProvenType::Bool,
                ProvenType::PrimitiveInt => ProvenType::PrimitiveInt,
                _ => ProvenType::Unknown,
            },
            UnOp::Neg(_) => match infer_expr_type(&eu.expr, env, ctx, mod_path) {
                ProvenType::PrimitiveInt => ProvenType::PrimitiveInt,
                ProvenType::PrimitiveFloat => ProvenType::PrimitiveFloat,
                _ => ProvenType::Unknown,
            },
            _ => ProvenType::Unknown,
        },
        Expr::Binary(eb) => infer_binary_type(eb, env, ctx, mod_path),
        Expr::MethodCall(mc) => infer_method_type(mc, env, ctx, mod_path),
        Expr::Call(ec) => infer_call_type(ec, env, ctx, mod_path),
        Expr::Block(eb) => match eb.block.stmts.last() {
            Some(Stmt::Expr(e, None)) => infer_expr_type(e, env, ctx, mod_path),
            _ => ProvenType::Unknown,
        },
        _ => ProvenType::Unknown,
    }
}

fn infer_binary_type(
    eb: &syn::ExprBinary,
    env: &LocalTypeEnv,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
) -> ProvenType {
    match eb.op {
        BinOp::And(_) | BinOp::Or(_) => ProvenType::Bool,
        BinOp::Eq(_) | BinOp::Ne(_) | BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_) => {
            let l = infer_expr_type(&eb.left, env, ctx, mod_path);
            let r = infer_expr_type(&eb.right, env, ctx, mod_path);
            if operands_have_matching_primitive_or_ptr(l, r) {
                ProvenType::Bool
            } else {
                ProvenType::Unknown
            }
        }
        BinOp::BitAnd(_) | BinOp::BitOr(_) | BinOp::BitXor(_) => {
            let l = infer_expr_type(&eb.left, env, ctx, mod_path);
            let r = infer_expr_type(&eb.right, env, ctx, mod_path);
            match (l, r) {
                (ProvenType::PrimitiveInt, ProvenType::PrimitiveInt) => ProvenType::PrimitiveInt,
                (ProvenType::Bool, ProvenType::Bool) => ProvenType::Bool,
                _ => ProvenType::Unknown,
            }
        }
        _ => ProvenType::Unknown,
    }
}

fn infer_method_type(
    mc: &syn::ExprMethodCall,
    env: &LocalTypeEnv,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
) -> ProvenType {
    let recv = infer_expr_type(&mc.receiver, env, ctx, mod_path);
    with_stripped_ident(&mc.method, |m| match recv {
        ProvenType::RawPtr => match m {
            "is_null" | "is_aligned" => ProvenType::Bool,
            "cast"
            | "wrapping_offset"
            | "wrapping_byte_add"
            | "wrapping_byte_sub"
            | "wrapping_byte_offset" => ProvenType::RawPtr,
            _ => ProvenType::Unknown,
        },
        ProvenType::PrimitiveInt => {
            if m.starts_with("checked_") {
                ProvenType::OptionPrimitive
            } else if m.starts_with("wrapping_")
                || m.starts_with("saturating_")
                || matches!(
                    m,
                    "swap_bytes"
                        | "rotate_left"
                        | "rotate_right"
                        | "to_be"
                        | "to_le"
                        | "from_be"
                        | "from_le"
                        | "count_ones"
                        | "count_zeros"
                        | "leading_zeros"
                        | "trailing_zeros"
                        | "cast_unsigned"
                        | "cast_signed"
                        | "clamp"
                )
            {
                ProvenType::PrimitiveInt
            } else {
                ProvenType::Unknown
            }
        }
        ProvenType::PrimitiveFloat if m == "clamp" => ProvenType::PrimitiveFloat,
        ProvenType::OptionPrimitive if m == "unwrap_or" => {
            mc.args.first().map_or(ProvenType::Unknown, |a| {
                infer_expr_type(a, env, ctx, mod_path)
            })
        }
        _ => ProvenType::Unknown,
    })
}

fn infer_call_type(
    ec: &syn::ExprCall,
    env: &LocalTypeEnv,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
) -> ProvenType {
    let Expr::Path(ep) = unwrap_pg(&ec.func) else {
        return ProvenType::Unknown;
    };
    if ep.qself.is_some() {
        return ProvenType::Unknown;
    }
    let Some(last) = ep.path.segments.last() else {
        return ProvenType::Unknown;
    };
    with_stripped_ident(&last.ident, |name| match name {
        "null" | "null_mut" => ProvenType::RawPtr,
        "size_of" | "align_of" => ProvenType::PrimitiveInt,
        "Some" if ec.args.len() == 1 => {
            let Some(arg0) = ec.args.first() else {
                return ProvenType::Unknown;
            };
            let inner = infer_expr_type(arg0, env, ctx, mod_path);
            if matches!(
                inner,
                ProvenType::PrimitiveInt
                    | ProvenType::PrimitiveFloat
                    | ProvenType::Bool
                    | ProvenType::RawPtr
            ) {
                ProvenType::OptionPrimitive
            } else {
                ProvenType::Unknown
            }
        }
        _ => ProvenType::Unknown,
    })
}

pub(super) const fn operands_have_matching_primitive_or_ptr(l: ProvenType, r: ProvenType) -> bool {
    matches!(
        (l, r),
        (ProvenType::PrimitiveInt, ProvenType::PrimitiveInt)
            | (ProvenType::PrimitiveFloat, ProvenType::PrimitiveFloat)
            | (ProvenType::Bool, ProvenType::Bool)
            | (ProvenType::RawPtr, ProvenType::RawPtr)
    )
}
