//! استعلامات التعبيرات والاستدعاءات والمصفوفات على `FnBody<'a>` المستخرجة من `ast/fn_body.rs`.

use std::collections::HashSet;

use syn::{BinOp, Expr, ExprLit, GenericArgument, Lit, Type};

use super::FnBody;
use crate::ast::aliases::{alias_resolves_to, ident_eq};
use crate::ast::pat_expr::{
    expr_int_literal, pat_binds_ident, path_args_have_const_int, type_root_ident,
    unwrap_parens_and_groups,
};
use crate::ast::source::ParsedSource;
use crate::ast::walker::{AstEvent, any_in_block, count_calls_in_block};
use crate::shared::{unwrap_type_parens_groups, with_stripped_ident};

pub(crate) fn type_matches_cast_target(ty: &Type, target: &str) -> bool {
    match (target, unwrap_type_parens_groups(ty)) {
        ("*const", Type::Ptr(p)) => p.const_token.is_some(),
        ("*mut", Type::Ptr(p)) => p.mutability.is_some(),
        (name, Type::Path(tp)) if tp.qself.is_none() => {
            let segs = &tp.path.segments;
            (segs.len() == 1 && ident_eq(&segs[0].ident, name))
                || (segs.len() == 3
                    && (ident_eq(&segs[0].ident, "core") || ident_eq(&segs[0].ident, "std"))
                    && ident_eq(&segs[1].ident, "primitive")
                    && ident_eq(&segs[2].ident, name))
        }
        _ => false,
    }
}

pub(crate) fn type_matches_cast_target_in_source(
    ty: &Type,
    parsed: &ParsedSource,
    target: &str,
) -> bool {
    if type_matches_cast_target(ty, target) {
        return true;
    }
    let resolver = parsed.local_type_resolver();
    let use_aliases = parsed.use_aliases();
    let mut visiting = HashSet::new();
    resolver.type_matches_resolved(ty, &mut visiting, &mut |resolved, _| {
        if type_matches_cast_target(resolved, target) {
            return true;
        }
        if matches!(target, "*const" | "*mut") {
            return false;
        }
        matches!(
            resolved,
            Type::Path(tp)
                if tp.qself.is_none()
                    && tp.path.segments.len() == 1
                    && !use_aliases.is_empty()
                    && with_stripped_ident(&tp.path.segments[0].ident, |name| {
                        alias_resolves_to(name, target, use_aliases)
                    })
        )
    })
}

impl<'a> FnBody<'a> {
    /// يتحقق من وجود تحويل `as <target>` (`usize`, `isize`, `*const`, `*mut`، بما في ذلك
    /// المسارات البدائية المؤهَّلة مثل `core::primitive::usize` و`std::primitive::usize`) داخل جسم الدالة.
    pub fn has_as_cast_to(&self, target: &str) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprCast(node) = ev else {
                return false;
            };
            type_matches_cast_target(&node.ty, target)
        })
    }

    /// نسخة واعية بالمصدر من [`Self::has_as_cast_to`] تفكّ أسماء `use ... as` و`type ... = ...` المحلية
    /// عبر [`ParsedSource::local_type_resolver`] و[`ParsedSource::use_aliases`].
    pub fn has_as_cast_to_in_source(&self, parsed: &ParsedSource, target: &str) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprCast(node) = ev else {
                return false;
            };
            type_matches_cast_target_in_source(&node.ty, parsed, target)
        })
    }

    /// يتحقق من وجود تعبير استدعاء دالة أو أسلوب حقيقي داخل جسم الدالة.
    pub fn contains_call(&self, callee: &str) -> bool {
        self.count_calls(callee) > 0
    }

    /// يتحقق من وجود استدعاء حقيقي لدالة بمسار (`callee(...)` أو `Mod::callee(...)`)
    /// أو أسلوب (`.callee(...)`) داخل جسم الدالة، متجاهلًا جميع السلاسل النصية والتعليقات.
    pub fn contains_method_or_path_call(&self, callee: &str) -> bool {
        self.count_calls(callee) > 0
    }

    /// يتحقق من وجود استدعاء أسلوب حقيقي (`.method_name(...)`) داخل جسم الدالة.
    pub fn contains_method_call(&self, method_name: &str) -> bool {
        any_in_block(
            self.block,
            |ev| matches!(ev, AstEvent::ExprMethodCall(mc) if ident_eq(&mc.method, method_name)),
        )
    }

    /// يتحقق من وجود ربط متغير أو معامل محلي بالاسم `name` داخل الدالة.
    pub fn has_local_binding(&self, name: &str) -> bool {
        let normalized = name.strip_prefix("r#").unwrap_or(name);
        if self.param_names().iter().any(|p| p == normalized) {
            return true;
        }
        any_in_block(
            self.block,
            |ev| matches!(ev, AstEvent::Local(local) if pat_binds_ident(&local.pat, normalized)),
        )
    }

    /// يحسب عدد استدعاءات دالة أو أسلوب داخل جسم الدالة.
    pub fn count_calls(&self, callee: &str) -> usize {
        count_calls_in_block(self.block, callee)
    }

    /// يتحقق من وجود عامل التفريغ `?` (`Expr::Try`) حقيقي داخل جسم الدالة.
    pub fn has_try_operator(&self) -> bool {
        any_in_block(self.block, |ev| matches!(ev, AstEvent::ExprTry))
    }

    /// يتحقق من وجود قيمة عددية صحيحة حرفية تساوي `value` داخل جسم الدالة.
    pub fn has_int_literal(&self, value: u128) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprLit(ExprLit { lit: Lit::Int(li), .. })
                    if li.base10_parse::<u128>().ok() == Some(value)
            )
        })
    }

    /// يتحقق من وجود عملية إزاحة بتّية (`<<`, `>>`, `<<=`, `>>=`) بمقدار ثابت حرفي `amount` داخل جسم الدالة.
    pub fn has_shift_by_const(&self, op: &str, amount: u128) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprBinary(node) = ev else {
                return false;
            };
            let op_matches = matches!(
                (op, &node.op),
                ("<<", BinOp::Shl(_))
                    | (">>", BinOp::Shr(_))
                    | ("<<=", BinOp::ShlAssign(_))
                    | (">>=", BinOp::ShrAssign(_))
            );
            op_matches && expr_int_literal(&node.right) == Some(amount)
        })
    }

    /// يتحقق من وجود استدعاء للدالة أو الأسلوب `callee` يمرّر عددًا صحيحًا حرفيًا يساوي `value`.
    pub fn has_call_with_int_arg(&self, callee: &str, value: u128) -> bool {
        any_in_block(self.block, |ev| match ev {
            AstEvent::ExprCall(call) => {
                let Expr::Path(ep) = unwrap_parens_and_groups(&call.func) else {
                    return false;
                };
                ep.path
                    .segments
                    .last()
                    .is_some_and(|seg| ident_eq(&seg.ident, callee))
                    && call
                        .args
                        .iter()
                        .any(|arg| expr_int_literal(arg) == Some(value))
            }
            AstEvent::ExprMethodCall(call) => {
                ident_eq(&call.method, callee)
                    && call
                        .args
                        .iter()
                        .any(|arg| expr_int_literal(arg) == Some(value))
            }
            _ => false,
        })
    }

    /// يتحقق من وجود استدعاء للدالة أو الأسلوب `callee` مع معامل `const` عددي يساوي `value`
    /// عبر turbofish (مثل `.as_chunks::<8>()`).
    pub fn has_call_with_const_int_generic(&self, callee: &str, value: u128) -> bool {
        any_in_block(self.block, |ev| match ev {
            AstEvent::ExprCall(call) => {
                let Expr::Path(ep) = unwrap_parens_and_groups(&call.func) else {
                    return false;
                };
                ep.path.segments.last().is_some_and(|seg| {
                    ident_eq(&seg.ident, callee) && path_args_have_const_int(&seg.arguments, value)
                })
            }
            AstEvent::ExprMethodCall(call) => {
                call.method == callee
                    && call.turbofish.as_ref().is_some_and(|tf| {
                        tf.args.iter().any(|arg| {
                        matches!(
                            arg,
                            GenericArgument::Const(expr) if expr_int_literal(expr) == Some(value)
                        )
                    })
                    })
            }
            _ => false,
        })
    }

    /// يتحقق من وجود نوع مصفوفة ثابت الطول `[elem_ty; len]` (مثل `[u8; 8]` أو `[f32; 8]`) داخل جسم الدالة.
    pub fn has_array_type_len(&self, elem_ty: &str, len: u128) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::TypeArray(arr) = ev else {
                return false;
            };
            type_root_ident(&arr.elem).is_some_and(|id| ident_eq(id, elem_ty))
                && expr_int_literal(&arr.len) == Some(len)
        })
    }

    /// يتحقق من وجود مصفوفة ثابتة الطول `len` سواء في نوع `[T; len]` أو تعبير تكرار `[v; len]` داخل جسم الدالة.
    pub fn has_array_len_const(&self, len: u128) -> bool {
        any_in_block(self.block, |ev| match ev {
            AstEvent::TypeArray(arr) => expr_int_literal(&arr.len) == Some(len),
            AstEvent::ExprRepeat(rep) => expr_int_literal(&rep.len) == Some(len),
            _ => false,
        })
    }

    /// يتحقق من وجود تعبير فهرسة `[...]` (`Expr::Index`) حقيقي داخل جسم الدالة.
    pub fn has_index_expr(&self) -> bool {
        any_in_block(self.block, |ev| matches!(ev, AstEvent::ExprIndex(_)))
    }

    /// يتحقق في تمريرة AST واحدة من وجود أي استدعاء ماكرو يطابق أحد الأسماء في `macro_names`.
    pub fn contains_any_macro_call(&self, macro_names: &[&str]) -> bool {
        if macro_names.is_empty() {
            return false;
        }
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::Macro(node)
                    if node.path.segments.last().is_some_and(|seg| {
                        macro_names.iter().any(|&name| ident_eq(&seg.ident, name))
                    })
            )
        })
    }

    /// يتحقق من وجود استدعاء ماكرو باسم `macro_name` (مثل `format` أو `println`) داخل جسم الدالة.
    pub fn contains_macro_call(&self, macro_name: &str) -> bool {
        self.contains_any_macro_call(&[macro_name])
    }

    /// يتحقق من وجود عملية حسابية أو إزاحة بتّية غير مفحوصة (`+`, `-`, `*`, `/`, `%`, `<<`, `>>`, `+=`, `-=`, `*=`, `/=`, `%=`, `<<=`, `>>=`) داخل جسم الدالة.
    pub fn has_unchecked_arith_op(&self) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprBinary(node)
                    if matches!(
                        node.op,
                        BinOp::Add(_)
                            | BinOp::Sub(_)
                            | BinOp::Mul(_)
                            | BinOp::Div(_)
                            | BinOp::Rem(_)
                            | BinOp::Shl(_)
                            | BinOp::Shr(_)
                            | BinOp::AddAssign(_)
                            | BinOp::SubAssign(_)
                            | BinOp::MulAssign(_)
                            | BinOp::DivAssign(_)
                            | BinOp::RemAssign(_)
                            | BinOp::ShlAssign(_)
                            | BinOp::ShrAssign(_)
                    )
            )
        })
    }
}
