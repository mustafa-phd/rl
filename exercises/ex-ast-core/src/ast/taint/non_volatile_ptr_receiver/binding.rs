//! تصنيف مستقبل التعبيرات وربط المتغيرات المحلية المستخرج من `non_volatile_ptr_receiver.rs`.

use syn::{Expr, FnArg, Local, Member, Pat, Signature, Stmt};

use super::super::super::walker::ScopeStack;
use super::super::super::{ParsedSource, unwrap_transparent_expr};
use super::super::non_volatile_ptr::{NON_VOLATILE_PTR_FREE_CALLS, NON_VOLATILE_PTR_METHOD_CALLS};
use super::{
    LocalBinding, PTR_RETURNING_METHODS, ReceiverKind, SAFE_OPTION_RESULT_COMBINATORS,
    TypeAliasEnv, classify_type, expr_is_safe_ref, field_receiver_kind,
    helper_return_receiver_kind, pat_explicit_receiver_kind, pat_explicit_safe_ref,
    type_is_safe_ref,
};

pub(in crate::ast::taint) fn expr_receiver_kind(
    expr: &Expr,
    locals: &ScopeStack<LocalBinding>,
    file_source: Option<&ParsedSource>,
    aliases: &TypeAliasEnv<'_>,
) -> ReceiverKind {
    match unwrap_transparent_expr(expr) {
        Expr::Cast(c) => classify_type(&c.ty, aliases),
        Expr::RawAddr(_) => ReceiverKind::PtrLike,
        Expr::Reference(r) => expr_receiver_kind(&r.expr, locals, file_source, aliases),
        Expr::Lit(_) | Expr::Array(_) | Expr::Repeat(_) | Expr::Tuple(_) => {
            ReceiverKind::SafeNonPtr
        }
        Expr::Path(ep) if ep.qself.is_none() => {
            if let Some(id) = ep.path.get_ident() {
                if let Some(binding) = locals.lookup(id) {
                    return binding.receiver_kind;
                }
                if id == "None" {
                    return ReceiverKind::SafeNonPtr;
                }
            } else if ep
                .path
                .segments
                .iter()
                .rev()
                .nth(1)
                .is_some_and(|prev| prev.ident == "Option")
                && ep.path.segments.last().is_some_and(|s| s.ident == "None")
            {
                return ReceiverKind::SafeNonPtr;
            }
            ReceiverKind::Unknown
        }
        Expr::Field(ef) => match &ef.member {
            Member::Named(id) => field_receiver_kind(&id.to_string(), file_source, aliases),
            Member::Unnamed(_) => ReceiverKind::Unknown,
        },
        Expr::Call(ec) => {
            let Expr::Path(ep) = unwrap_transparent_expr(&ec.func) else {
                return ReceiverKind::Unknown;
            };
            if ep.qself.is_some() {
                return ReceiverKind::Unknown;
            }
            if let Some(id) = ep.path.get_ident() {
                if let Some(binding) = locals.lookup(id) {
                    return binding.fn_return_receiver_kind;
                }
                if matches!(id.to_string().as_str(), "Some" | "Ok" | "Err") {
                    return ReceiverKind::SafeNonPtr;
                }
            }
            let Some(last) = ep.path.segments.last() else {
                return ReceiverKind::Unknown;
            };
            crate::shared::with_raw_ident(&last.ident, |last_name| {
                if matches!(last_name, "Some" | "Ok" | "Err") {
                    return ReceiverKind::SafeNonPtr;
                }
                if let Some(prev_seg) = ep.path.segments.iter().rev().nth(1) {
                    let resolved = crate::shared::with_stripped_ident(&prev_seg.ident, |prev| {
                        if prev == "NonNull" {
                            return Some(if last_name == "new" {
                                ReceiverKind::SafeNonPtr
                            } else {
                                ReceiverKind::PtrLike
                            });
                        }
                        if prev == "UnsafeCell" {
                            return Some(ReceiverKind::PtrLike);
                        }
                        let prev_shadowed =
                            aliases.local_aliases.lookup_ref(&prev_seg.ident).is_some()
                                || aliases.file_resolver.is_some_and(|r| {
                                    r.resolve_alias(prev).is_some()
                                        || r.local_item_fields(prev).is_some()
                                });
                        if !prev_shadowed
                            && matches!(
                                prev,
                                "Option" | "Result" | "Box" | "Vec" | "String" | "Arc" | "Rc"
                            )
                            && matches!(
                                last_name,
                                "new" | "from" | "with_capacity" | "as_ref" | "as_mut"
                            )
                        {
                            return Some(ReceiverKind::SafeNonPtr);
                        }
                        None
                    });
                    if let Some(kind) = resolved {
                        return kind;
                    }
                }
                if NON_VOLATILE_PTR_FREE_CALLS.contains(&last_name) {
                    return ReceiverKind::Unknown;
                }
                helper_return_receiver_kind(last_name, file_source, aliases)
            })
        }
        Expr::MethodCall(mc) => {
            let name = mc.method.to_string();
            if PTR_RETURNING_METHODS.iter().any(|&m| m == name) {
                return ReceiverKind::PtrLike;
            }
            if name == "get" {
                return if expr_receiver_kind(&mc.receiver, locals, file_source, aliases)
                    == ReceiverKind::SafeNonPtr
                {
                    ReceiverKind::SafeNonPtr
                } else {
                    ReceiverKind::PtrLike
                };
            }
            if SAFE_OPTION_RESULT_COMBINATORS.iter().any(|&m| m == name) {
                return if expr_receiver_kind(&mc.receiver, locals, file_source, aliases)
                    == ReceiverKind::SafeNonPtr
                {
                    ReceiverKind::SafeNonPtr
                } else {
                    ReceiverKind::Unknown
                };
            }
            if NON_VOLATILE_PTR_METHOD_CALLS.iter().any(|&m| m == name) {
                return ReceiverKind::Unknown;
            }
            helper_return_receiver_kind(&name, file_source, aliases)
        }
        Expr::Block(eb) => match eb.block.stmts.last() {
            Some(Stmt::Expr(tail, None)) => expr_receiver_kind(tail, locals, file_source, aliases),
            _ => ReceiverKind::Unknown,
        },
        Expr::Unsafe(eu) => match eu.block.stmts.last() {
            Some(Stmt::Expr(tail, None)) => expr_receiver_kind(tail, locals, file_source, aliases),
            _ => ReceiverKind::Unknown,
        },
        _ => ReceiverKind::Unknown,
    }
}

pub(in crate::ast::taint) fn bind_pat(
    pat: &Pat,
    is_safe_ref: bool,
    receiver_kind: ReceiverKind,
    locals: &mut ScopeStack<LocalBinding>,
) {
    let binding = LocalBinding {
        is_safe_ref,
        is_safe_ref_fn: false,
        receiver_kind,
        fn_return_receiver_kind: ReceiverKind::Unknown,
    };
    locals.bind_pat(pat, binding);
}

pub(in crate::ast::taint) fn seed_sig_locals(
    sig: &Signature,
    locals: &mut ScopeStack<LocalBinding>,
    aliases: &TypeAliasEnv<'_>,
) {
    for arg in &sig.inputs {
        match arg {
            FnArg::Receiver(r) => {
                let binding = LocalBinding {
                    is_safe_ref: r.reference.is_some(),
                    is_safe_ref_fn: false,
                    receiver_kind: ReceiverKind::Unknown,
                    fn_return_receiver_kind: ReceiverKind::Unknown,
                };
                locals.bind("self".to_string(), binding);
            }
            FnArg::Typed(pt) => bind_pat(
                &pt.pat,
                type_is_safe_ref(&pt.ty),
                classify_type(&pt.ty, aliases),
                locals,
            ),
        }
    }
}

pub(in crate::ast::taint) fn bind_local(
    local: &Local,
    locals: &mut ScopeStack<LocalBinding>,
    file_source: Option<&ParsedSource>,
    aliases: &TypeAliasEnv<'_>,
) {
    locals.bind_local_with(local, |locals, local| {
        let is_safe_ref = pat_explicit_safe_ref(&local.pat)
            || local
                .init
                .as_ref()
                .is_some_and(|init| expr_is_safe_ref(&init.expr, locals, file_source));
        let explicit_kind = pat_explicit_receiver_kind(&local.pat, aliases);
        let receiver_kind = if explicit_kind != ReceiverKind::Unknown {
            explicit_kind
        } else {
            local.init.as_ref().map_or(ReceiverKind::Unknown, |init| {
                expr_receiver_kind(&init.expr, locals, file_source, aliases)
            })
        };
        LocalBinding {
            is_safe_ref,
            is_safe_ref_fn: false,
            receiver_kind,
            fn_return_receiver_kind: ReceiverKind::Unknown,
        }
    });
}
