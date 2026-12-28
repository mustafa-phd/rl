//! استعلامات العمليات البتّية والفهرسة والمؤشرات الخام على `FnBody<'a>` المستخرجة من `taint_queries.rs`.

use syn::{BinOp, Expr};

use super::super::*;

impl<'a> FnBody<'a> {
    /// يتحقق من وجود معامل بتّي ثنائي أو استدعاء دالة السمة المكافئة.
    pub fn has_bitwise_op_or_trait_fn(&self, op: &str) -> bool {
        if self.has_bitwise_op(op) {
            return true;
        }
        let trait_methods: &[&str] = match op {
            "|" | "|=" => &["bitor", "bitor_assign"],
            "^" | "^=" => &["bitxor", "bitxor_assign"],
            "&" | "&=" => &["bitand", "bitand_assign"],
            "<<" | "<<=" => &["shl", "shl_assign"],
            ">>" | ">>=" => &["shr", "shr_assign"],
            _ => return false,
        };
        any_in_block(self.block, |ev| match ev {
            AstEvent::ExprMethodCall(mc) => trait_methods.iter().any(|&m| mc.method == m),
            AstEvent::Path(path) => path
                .segments
                .last()
                .is_some_and(|seg| trait_methods.iter().any(|&m| seg.ident == m)),
            _ => false,
        })
    }

    /// يتحقق من وجود معامل بتّي ثنائي (`^`, `|`, `&`, `<<`, `>>`, `^=`, `|=`, `&=`).
    pub fn has_bitwise_op(&self, op: &str) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprBinary(node) = ev else {
                return false;
            };
            matches!(
                (op, &node.op),
                ("^", BinOp::BitXor(_))
                    | ("|", BinOp::BitOr(_))
                    | ("&", BinOp::BitAnd(_))
                    | ("<<", BinOp::Shl(_))
                    | (">>", BinOp::Shr(_))
                    | ("^=", BinOp::BitXorAssign(_))
                    | ("|=", BinOp::BitOrAssign(_))
                    | ("&=", BinOp::BitAndAssign(_))
            )
        })
    }

    /// يتحقق من وجود فهرسة مباشرة غير مقنَّعة `slice_ident[index_ident]`.
    pub fn has_direct_index(&self, slice_ident: &str, index_ident: &str) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprIndex(node)
                    if expr_is_plain_ident(&node.expr, slice_ident)
                        && expr_is_plain_ident(&node.index, index_ident)
            )
        })
    }

    /// يتحقق من وجود استدعاء لمسار يمرّر المعرّف `arg_ident` ضمن وسائطه.
    pub fn has_call_with_arg_ident(&self, path_segments: &[&str], arg_ident: &str) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprCall(node) = ev else {
                return false;
            };
            if let Expr::Path(ep) = node.func.as_ref()
                && path_ends_with(&ep.path, path_segments)
            {
                return node
                    .args
                    .iter()
                    .any(|arg| expr_contains_ident(arg, arg_ident));
            }
            false
        })
    }

    /// يتحقق من وجود تعبير `&raw mut ...` (ميزة Rust 2024).
    pub fn has_raw_ref_mut(&self) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprRawAddr(node)
                    if matches!(node.mutability, syn::PointerMutability::Mut(_))
            )
        })
    }

    /// يتحقق من وجود تعبير `&raw const ...` (ميزة Rust 2024).
    pub fn has_raw_ref_const(&self) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprRawAddr(node)
                    if matches!(node.mutability, syn::PointerMutability::Const(_))
            )
        })
    }

    /// يتحقق من وجود استدعاء لمسار أو أسلوب `callee` بوسائط مطابقة بالضبط لأسماء المعرّفات `arg_idents`.
    pub fn has_call_with_exact_ident_args(&self, callee: &str, arg_idents: &[&str]) -> bool {
        any_in_block(self.block, |ev| match ev {
            AstEvent::ExprCall(node) => {
                matches!(
                    node.func.as_ref(),
                    Expr::Path(ep) if ep.path.segments.last().is_some_and(|seg| seg.ident == callee)
                ) && node.args.len() == arg_idents.len()
                    && node
                        .args
                        .iter()
                        .zip(arg_idents.iter())
                        .all(|(arg, expected)| expr_is_plain_ident(arg, expected))
            }
            AstEvent::ExprMethodCall(node) => {
                node.method == callee
                    && node.args.len() == arg_idents.len()
                    && node
                        .args
                        .iter()
                        .zip(arg_idents.iter())
                        .all(|(arg, expected)| expr_is_plain_ident(arg, expected))
            }
            _ => false,
        })
    }
}
