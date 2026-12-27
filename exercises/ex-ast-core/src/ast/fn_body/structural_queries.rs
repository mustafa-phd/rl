//! استعلامات بنيوية خالصة على `FnBody` (الفهرسة، الاستعارة، تقسيم الشرائح، السلاسل النصية).

use syn::{Expr, ExprPath, ExprUnary, UnOp};

use super::*;

impl<'a> FnBody<'a> {
    /// يتحقق من وجود تعبير فهرسة بثابت صحيح حرفي `[index]` داخل جسم الدالة.
    pub fn has_index_by_int(&self, index: u128) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprIndex(node) if expr_int_literal(&node.index) == Some(index)
            )
        })
    }

    /// يتحقق بشكل مستقل عن اسم المتغيّر من وجود إعادة استعارة متغيّرة صريحة `&mut *<ident>`
    /// (أو `&mut (*<ident>)`) داخل جسم الدالة.
    pub fn has_any_mut_reborrow(&self) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprReference(node) = ev else {
                return false;
            };
            if node.mutability.is_none() {
                return false;
            }
            let Expr::Unary(ExprUnary {
                op: UnOp::Deref(_),
                expr: inner,
                ..
            }) = unwrap_parens_and_groups(&node.expr)
            else {
                return false;
            };
            matches!(
                unwrap_parens_and_groups(inner),
                Expr::Path(ExprPath { path, .. }) if path.get_ident().is_some()
            )
        })
    }

    /// يتحقق من وجود ربط محلّي متغيّر `let mut <ident> = ...` داخل جسم الدالة.
    pub fn has_mut_local_binding(&self, ident: &str) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::Local(node) if pat_has_mut_binding(&node.pat, ident)
            )
        })
    }

    /// يتحقق من تفكيك نمط شريحة/مصفوفة متغيرة منفصلة على `&mut <target_ident>` أو `&mut <target_ident>[..]`
    /// أو `<target_ident>.as_mut_slice()`، أو عبر `let [ref mut a, ref mut b, ..] = <target_ident>;`.
    pub fn has_disjoint_mut_slice_pattern(&self, target_ident: &str, min_bindings: usize) -> bool {
        any_in_block(self.block, |ev| match ev {
            AstEvent::Local(local) => local.init.as_ref().is_some_and(|init| {
                (expr_is_mut_slice_borrow_of(&init.expr, target_ident)
                    && pat_is_slice_with_named_bindings(&local.pat, min_bindings))
                    || (expr_is_plain_ident(&init.expr, target_ident)
                        && pat_is_slice_with_ref_mut_bindings(&local.pat, min_bindings))
            }),
            AstEvent::ExprLet(expr_let) => {
                (expr_is_mut_slice_borrow_of(&expr_let.expr, target_ident)
                    && pat_is_slice_with_named_bindings(&expr_let.pat, min_bindings))
                    || (expr_is_plain_ident(&expr_let.expr, target_ident)
                        && pat_is_slice_with_ref_mut_bindings(&expr_let.pat, min_bindings))
            }
            AstEvent::ExprMatch(expr_match) => {
                (expr_is_mut_slice_borrow_of(&expr_match.expr, target_ident)
                    && expr_match
                        .arms
                        .iter()
                        .any(|arm| pat_is_slice_with_named_bindings(&arm.pat, min_bindings)))
                    || (expr_is_plain_ident(&expr_match.expr, target_ident)
                        && expr_match
                            .arms
                            .iter()
                            .any(|arm| pat_is_slice_with_ref_mut_bindings(&arm.pat, min_bindings)))
            }
            _ => false,
        })
    }

    /// يتحقق من وجود استدعاء حقيقي لأحد أساليب تقسيم الشرائح المتغيرة في `split_apis`
    /// دون التخلص من ناتجه عبر `let _ = ...;` أو `let (_, _) = ...;` أو جملة مهملة بلا ربط.
    pub fn has_non_wildcard_slice_split(&self, split_apis: &[&str]) -> bool {
        block_has_non_wildcard_slice_split(self.block, split_apis)
    }

    /// يتحقق من وجود سلسلة نصية حرفية تساوي `expected` بالضبط داخل جسم الدالة.
    pub fn has_string_literal(&self, expected: &str) -> bool {
        any_in_block(self.block, |ev| match ev {
            AstEvent::LitStr(node) => node.value() == expected,
            AstEvent::Macro(node) => tokens_contain_lit_str(node, expected),
            _ => false,
        })
    }
}
