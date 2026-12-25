//! تمثيل مستعار خالٍ من النسخ لجسم دالة أو أسلوب (`FnBody<'a>`) واستعلاماته البنيوية.

use quote::ToTokens;
use syn::{
    Attribute, BinOp, Block, Expr, ExprLit, ExprPath, ExprUnary, FnArg, GenericArgument, Lit,
    Signature, Type, UnOp, Visibility,
};

use super::attrs::{attr_matches_unsafe, attr_structurally_eq, parse_expected_outer_attr};
use super::branchless::is_branchless_select_block;
use super::generics::{sig_has_hrtb_trait_bound, sig_has_type_param_bounds};
use super::macros::tokens_contain_lit_str;
use super::pat_expr::{
    block_has_non_wildcard_slice_split, collect_pat_idents, expr_int_literal,
    expr_is_mut_slice_borrow_of, expr_is_plain_ident, format_tokens_compact, pat_binds_ident,
    pat_has_mut_binding, pat_is_slice_with_named_bindings, pat_is_slice_with_ref_mut_bindings,
    pat_is_wildcard, path_args_have_const_int, path_ends_with, type_contains_reference_to,
    type_root_ident, unwrap_parens_and_groups, unwrap_transparent_expr, unwrap_transparent_type,
};
use super::source::ParsedSource;
use super::taint::{
    block_contains_reachable_call, block_contains_reachable_call_with_source,
    block_has_call_with_secret_arg, block_has_call_with_tainted_arg,
    block_has_loop_ptr_call_with_tainted_arg, block_has_non_volatile_write_to_buf,
    block_has_unsafe_call_with_all_tainted_args, has_short_circuit_on_secret_bindings,
    has_short_circuit_on_tainted_bindings,
};
use super::walker::{
    AstEvent, any_in_block, any_in_signature, count_calls_in_block, expr_contains_ident,
    has_call_in_unsafe_block, has_loop_early_exit_in_block,
};

/// تمثيل مستعار خالٍ من النسخ لجسم دالة أو أسلوب داخل شجرة الـ AST.
#[derive(Clone, Copy)]
pub struct FnBody<'a> {
    pub(super) vis: Option<&'a Visibility>,
    pub(super) sig: Option<&'a Signature>,
    pub(super) attrs: &'a [Attribute],
    pub(super) block: &'a Block,
}

impl<'a> FnBody<'a> {
    /// يعيد كتلة الـ AST الداخلية.
    pub fn block(&self) -> &'a Block {
        self.block
    }

    /// يعيد توقيع الدالة إن وُجد.
    pub fn sig(&self) -> Option<&'a Signature> {
        self.sig
    }

    /// يعيد ما إذا كانت الدالة معرّفة بـ `pub`.
    pub fn is_pub(&self) -> bool {
        matches!(self.vis, Some(Visibility::Public(_)))
    }

    /// يعيد ما إذا كانت الدالة معرّفة بـ `extern "<abi>"`.
    pub fn has_extern_abi(&self, abi: &str) -> bool {
        self.sig
            .and_then(|s| s.abi.as_ref())
            .and_then(|a| a.name.as_ref())
            .is_some_and(|lit| lit.value() == abi)
    }

    /// يعيد ما إذا كانت الدالة معرّفة بـ `unsafe fn`.
    pub fn is_unsafe_fn(&self) -> bool {
        self.sig.is_some_and(|s| s.unsafety.is_some())
    }

    /// يعيد أسماء المعاملات المسماة للدالة (باستثناء `self` و`_`).
    pub fn param_names(&self) -> Vec<String> {
        let Some(sig) = self.sig else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for input in &sig.inputs {
            if let FnArg::Typed(pat_ty) = input {
                collect_pat_idents(&pat_ty.pat, &mut out);
            }
        }
        out
    }

    /// يتحقق من وجود معامل للدالة بنوع مملوك `Type::Path` يطابق `type_name`
    /// (وليس مرجعًا مثل `&T` أو `&mut T` أو `&'a T`).
    pub fn param_is_owned_type(&self, type_name: &str) -> bool {
        let Some(sig) = self.sig else {
            return false;
        };
        sig.inputs.iter().any(|input| {
            let FnArg::Typed(pat_ty) = input else {
                return false;
            };
            let ty = unwrap_transparent_type(&pat_ty.ty);
            matches!(
                ty,
                Type::Path(tp) if tp.path.segments.last().is_some_and(|s| s.ident == type_name)
            )
        })
    }

    /// يتحقق من وجود معامل للدالة يأخذ مرجعًا `Type::Reference` يستهدف `type_name`
    /// بغضّ النظر عن قابلية التعديل أو مدد الحياة أو التغليف.
    pub fn has_reference_param_to(&self, type_name: &str) -> bool {
        let Some(sig) = self.sig else {
            return false;
        };
        sig.inputs.iter().any(|input| {
            let FnArg::Typed(pat_ty) = input else {
                return false;
            };
            type_contains_reference_to(&pat_ty.ty, type_name, false)
        })
    }

    /// يعيد النص المرمَّز للتوقيع مضغوط المسافات (للمطابقة الدقيقة عند الحاجة).
    pub fn sig_compact(&self) -> String {
        self.sig
            .map_or_else(String::new, |s| format_tokens_compact(s.to_token_stream()))
    }

    /// يتحقق بنيويًا من وجود سمة محددة مباشرةً فوق تعريف الدالة (مثل `#[forbid(unsafe_code)]` أو `#[must_use]`).
    pub fn has_attr(&self, expected_attr: &str) -> bool {
        let Some(expected) = parse_expected_outer_attr(expected_attr) else {
            return false;
        };
        self.attrs
            .iter()
            .any(|attr| attr_structurally_eq(attr, &expected))
    }

    /// يتحقق من وجود سمة باسم المسار `attr_name` مباشرةً فوق الدالة
    /// (يقبل `#[must_use]` و`#[must_use = "..."]` وغيرها).
    pub fn has_attr_path(&self, attr_name: &str) -> bool {
        self.attrs
            .iter()
            .any(|attr| attr.path().is_ident(attr_name))
    }

    /// مرادف توافقي لـ [`Self::has_attr_path`].
    pub fn has_attr_ident(&self, attr_name: &str) -> bool {
        self.has_attr_path(attr_name)
    }

    /// يتحقق من وجود سمة Rust 2024 `#[unsafe(<name>)]` أو `#[unsafe(<name> = "<value>")]`
    /// مباشرةً فوق تعريف هذه الدالة.
    pub fn has_unsafe_attr(&self, attr_name: &str, expected_value: Option<&str>) -> bool {
        self.attrs
            .iter()
            .any(|attr| attr_matches_unsafe(attr, attr_name, expected_value))
    }

    /// يتحقق من وجود معرّف داخل التوقيع (وليس الجسم).
    pub fn sig_contains_ident(&self, ident: &str) -> bool {
        let Some(sig) = self.sig else {
            return false;
        };
        any_in_signature(sig, |ev| matches!(ev, AstEvent::Ident(id) if id == ident))
    }

    /// يتحقق من وجود قيد `where Self: Sized` (أو `core::marker::Sized` أو `std::marker::Sized`)
    /// على توقيع الدالة عبر فحص `syn::WhereClause` بنيويًا.
    pub fn has_where_self_sized(&self) -> bool {
        let Some(sig) = self.sig else {
            return false;
        };
        let Some(where_clause) = &sig.generics.where_clause else {
            return false;
        };
        where_clause.predicates.iter().any(|pred| {
            let syn::WherePredicate::Type(pt) = pred else {
                return false;
            };
            let is_self = matches!(
                unwrap_transparent_type(&pt.bounded_ty),
                Type::Path(tp) if tp.path.is_ident("Self")
            );
            if !is_self {
                return false;
            }
            pt.bounds.iter().any(|bound| {
                let syn::TypeParamBound::Trait(tb) = bound else {
                    return false;
                };
                if tb.modifier != syn::TraitBoundModifier::None {
                    return false;
                }
                let segs: Vec<String> = tb
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
                matches!(
                    seg_refs.as_slice(),
                    ["Sized"] | ["core", "marker", "Sized"] | ["std", "marker", "Sized"]
                )
            })
        })
    }

    /// يتحقق من وجود قيد عالي الرتبة (HRTB) مثل `for<'r> FromRow<'r>` في توقيع الدالة.
    pub fn has_hrtb_trait_bound(&self, trait_name: &str) -> bool {
        self.sig
            .is_some_and(|sig| sig_has_hrtb_trait_bound(sig, trait_name))
    }

    /// يتحقق من وجود مؤشّر دالة عالي الرتبة (`for<'a> fn(...)`) في توقيع الدالة.
    pub fn has_hrtb_fn_pointer(&self) -> bool {
        fn ty_has_hrtb(ty: &Type) -> bool {
            match unwrap_transparent_type(ty) {
                Type::BareFn(bf) => bf.lifetimes.as_ref().is_some_and(|lt| {
                    lt.lifetimes
                        .iter()
                        .any(|gp| matches!(gp, syn::GenericParam::Lifetime(_)))
                }),
                Type::Reference(r) => ty_has_hrtb(&r.elem),
                Type::Tuple(t) => t.elems.iter().any(ty_has_hrtb),
                Type::Slice(s) => ty_has_hrtb(&s.elem),
                Type::Array(a) => ty_has_hrtb(&a.elem),
                Type::Path(tp) => tp.path.segments.iter().any(|s| match &s.arguments {
                    syn::PathArguments::AngleBracketed(ab) => ab
                        .args
                        .iter()
                        .any(|a| matches!(a, GenericArgument::Type(inner) if ty_has_hrtb(inner))),
                    _ => false,
                }),
                _ => false,
            }
        }
        let Some(sig) = self.sig else {
            return false;
        };
        sig.inputs
            .iter()
            .any(|i| matches!(i, FnArg::Typed(pt) if ty_has_hrtb(&pt.ty)))
            || matches!(&sig.output, syn::ReturnType::Type(_, rt) if ty_has_hrtb(rt))
    }

    /// يتحقق بشكل مستقل عن الترتيب من وجود جميع قيود السمات المطلوبة (ومدة `'static` اختياريًا)
    /// على أحد معاملات النوع في التوقيع.
    pub fn has_type_param_bounds(&self, required_traits: &[&str], require_static: bool) -> bool {
        self.sig
            .is_some_and(|sig| sig_has_type_param_bounds(sig, required_traits, require_static))
    }

    /// يتحقق من وجود معرّف مستقل داخل جسم الدالة.
    pub fn contains_ident(&self, ident: &str) -> bool {
        any_in_block(
            self.block,
            |ev| matches!(ev, AstEvent::Ident(id) if id == ident),
        )
    }

    /// يتحقق من وجود مسار يطابق المقاطع المعطاة داخل جسم الدالة.
    pub fn contains_path(&self, segments: &[&str]) -> bool {
        any_in_block(
            self.block,
            |ev| matches!(ev, AstEvent::Path(path) if path_ends_with(path, segments)),
        )
    }

    /// يتحقق من وجود استدعاء دالة مرتبطة على النوع `type_name` باسم `method_name`،
    /// سواء بالصيغة المباشرة `T::from_row(...)` أو بصيغة UFCS المؤهَّلة `<T as FromRow>::from_row(...)`.
    pub fn contains_associated_call(&self, type_name: &str, method_name: &str) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprCall(call) = ev else {
                return false;
            };
            let Expr::Path(ep) = unwrap_transparent_expr(&call.func) else {
                return false;
            };
            if let Some(qself) = &ep.qself {
                type_root_ident(&qself.ty).as_deref() == Some(type_name)
                    && ep
                        .path
                        .segments
                        .last()
                        .is_some_and(|seg| seg.ident == method_name)
            } else {
                path_ends_with(&ep.path, &[type_name, method_name])
            }
        })
    }

    /// يتحقق من وجود تحويل `as <target>` (`usize`, `isize`, `*const`, `*mut`) داخل جسم الدالة.
    pub fn has_as_cast_to(&self, target: &str) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprCast(node) = ev else {
                return false;
            };
            match (target, node.ty.as_ref()) {
                ("*const", Type::Ptr(p)) => p.const_token.is_some(),
                ("*mut", Type::Ptr(p)) => p.mutability.is_some(),
                (name, Type::Path(tp)) => tp.path.is_ident(name),
                _ => false,
            }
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
            |ev| matches!(ev, AstEvent::ExprMethodCall(mc) if mc.method == method_name),
        )
    }

    /// يتحقق من وجود ربط متغير أو معامل محلي بالاسم `name` داخل الدالة.
    pub fn has_local_binding(&self, name: &str) -> bool {
        if self.param_names().iter().any(|p| p == name) {
            return true;
        }
        any_in_block(
            self.block,
            |ev| matches!(ev, AstEvent::Local(local) if pat_binds_ident(&local.pat, name)),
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
                    .is_some_and(|seg| seg.ident == callee)
                    && call
                        .args
                        .iter()
                        .any(|arg| expr_int_literal(arg) == Some(value))
            }
            AstEvent::ExprMethodCall(call) => {
                call.method == callee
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
                    seg.ident == callee && path_args_have_const_int(&seg.arguments, value)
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
            type_root_ident(&arr.elem).as_deref() == Some(elem_ty)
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
            AstEvent::Macro(node) => tokens_contain_lit_str(&node.tokens, expected),
            _ => false,
        })
    }

    /// يتحقق من وجود استدعاء ماكرو باسم `macro_name` (مثل `assert_eq` أو `matches`).
    pub fn contains_macro_call(&self, macro_name: &str) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::Macro(node)
                    if node.path.segments.last().is_some_and(|seg| seg.ident == macro_name)
            )
        })
    }

    /// يتحقق من وجود أي حلقة (`for` أو `while` أو `loop`) داخل جسم الدالة.
    pub fn has_loop(&self) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprForLoop | AstEvent::ExprWhile | AstEvent::ExprLoop
            )
        })
    }

    /// يتحقق من وجود أي تفرّع شرطي (`if` أو `match` أو `let ... else`) داخل جسم الدالة.
    pub fn has_branch(&self) -> bool {
        any_in_block(self.block, |ev| {
            matches!(
                ev,
                AstEvent::ExprIf(_) | AstEvent::ExprMatch(_) | AstEvent::LocalDiverge
            )
        })
    }

    /// يتحقق وفق قائمة سماح صارمة من أن جسم الدالة يقتصر على حسابات أعداد صحيحة بلا تفرّع.
    pub fn is_branchless_integer_select(&self) -> bool {
        is_branchless_select_block(self.block, None)
    }

    /// يتحقق وفق قائمة سماح صارمة مع الوعي بسياق الملف من أن جسم الدالة يقتصر على حسابات
    /// أعداد صحيحة بلا تفرّع، ويرفض تظليل `black_box` أو `hint` أو سمات العمليات البتّية.
    pub fn is_branchless_integer_select_in_source(&self, source: &ParsedSource) -> bool {
        is_branchless_select_block(self.block, Some(source))
    }

    /// يتحقق من وجود استدعاء `write_volatile` داخل حلقة مرتبطة بالمخزن `buf_param`
    /// وتستقبل مؤشرًا مشتقًا منه.
    pub fn has_volatile_zeroize_in_loop(&self, buf_param: &str) -> bool {
        block_has_loop_ptr_call_with_tainted_arg(self.block, &["write_volatile"], &[buf_param])
    }

    /// يتحقق مما إذا كان جسم الدالة ينفّذ كتابة غير متطايرة إلى المخزن `buf_param`.
    pub fn has_non_volatile_write_to_buf(&self, buf_param: &str) -> bool {
        block_has_non_volatile_write_to_buf(self.block, buf_param)
    }

    /// يتحقق من وجود استدعاء `compiler_fence(Ordering::SeqCst)` داخل جسم الدالة.
    pub fn has_compiler_fence_seq_cst(&self) -> bool {
        any_in_block(self.block, |ev| {
            let AstEvent::ExprCall(call) = ev else {
                return false;
            };
            let Expr::Path(ep) = unwrap_parens_and_groups(&call.func) else {
                return false;
            };
            if !ep
                .path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == "compiler_fence")
            {
                return false;
            }
            if call.args.len() != 1 {
                return false;
            }
            let Expr::Path(arg_ep) = unwrap_parens_and_groups(&call.args[0]) else {
                return false;
            };
            arg_ep.qself.is_none()
                && (path_ends_with(&arg_ep.path, &["Ordering", "SeqCst"])
                    || path_ends_with(&arg_ep.path, &["SeqCst"]))
        })
    }

    /// يتحقق من أن جسم `Drop::drop` لا يستخدم `.fill(...)` أو `panicking()` وأنه يمرّر
    /// شريحة مشتقة من `self` إلى `zeroize_fn`.
    pub fn has_zeroize_drop_on_self(&self, zeroize_fn: &str) -> bool {
        !self.contains_call("fill")
            && !self.contains_call("panicking")
            && self.has_call_with_tainted_arg(&[zeroize_fn], &["self"], &[], &[])
    }

    /// يتحقق من وجود أي كتلة `unsafe { ... }` داخل جسم الدالة.
    pub fn has_unsafe_block(&self) -> bool {
        any_in_block(self.block, |ev| matches!(ev, AstEvent::ExprUnsafe))
    }

    /// يتحقق من وجود استدعاء للدالة أو الأسلوب `callee` داخل كتلة `unsafe { ... }` صريحة.
    pub fn contains_call_in_unsafe_block(&self, callee: &str) -> bool {
        has_call_in_unsafe_block(self.block, callee)
    }

    /// يتحقق من وجود استدعاء قابل للوصول للدالة أو الأسلوب `callee` خارج الفروع الميتة ساكنًا
    /// (مثل `if false` و`while false` و`for _ in 0..0` وما بعد `return`/`break`).
    pub fn contains_reachable_call(&self, callee: &str) -> bool {
        block_contains_reachable_call(self.block, callee, false)
    }

    /// يتحقق من وجود استدعاء قابل للوصول للدالة أو الأسلوب `callee` مع فحص دوال المساعدة
    /// المعرَّفة في نفس الملف (`source`) للتحقّق من استدعائها الفعلي لمعاملات الإغلاق.
    pub fn contains_reachable_call_in_source(&self, source: &ParsedSource, callee: &str) -> bool {
        block_contains_reachable_call_with_source(self.block, Some(source), callee, false)
    }

    /// يتحقق من وجود استدعاء قابل للوصول للدالة أو الأسلوب `callee` داخل حلقة نشطة
    /// وخارج الفروع الميتة ساكنًا (مثل `if false` و`while false` و`for _ in 0..0`).
    pub fn contains_reachable_call_in_loop(&self, callee: &str) -> bool {
        block_contains_reachable_call(self.block, callee, true)
    }

    /// يتحقق من وجود خروج مبكر (`return` أو `break` أو `continue` أو `?`) داخل أي حلقة.
    pub fn has_loop_early_exit(&self) -> bool {
        has_loop_early_exit_in_block(self.block)
    }

    /// يتحقق من وجود تعبير `match` بذراع شاملة (`_`) أو ربط عام داخل جسم الدالة.
    pub fn has_wildcard_match_arm(&self) -> bool {
        any_in_block(
            self.block,
            |ev| matches!(ev, AstEvent::ExprMatch(node) if node.arms.iter().any(|arm| pat_is_wildcard(&arm.pat))),
        )
    }

    /// يتحقق من وجود تعبير `match` يفحص المعرّف `ident` داخل جسم الدالة.
    pub fn has_match_on_ident(&self, ident: &str) -> bool {
        any_in_block(
            self.block,
            |ev| matches!(ev, AstEvent::ExprMatch(node) if expr_contains_ident(&node.expr, ident)),
        )
    }

    /// يتحقق من وجود أي مقارنة قصيرة الدائرة على المعرّفات البذرية أو مصادر الأسرار
    /// أو المتغيّرات المحلية المربوطة/المُعاد تعيينها عبر النطاقات المتداخلة.
    pub fn has_short_circuit_on_tainted_bindings(
        &self,
        seed_idents: &[&str],
        source_calls: &[&str],
        source_fields: &[&str],
        safe_ct_calls: &[&str],
    ) -> bool {
        has_short_circuit_on_tainted_bindings(
            self.block,
            seed_idents,
            source_calls,
            source_fields,
            safe_ct_calls,
        )
    }

    pub(super) fn has_receiver_param(&self) -> bool {
        self.sig.is_some_and(|sig| {
            sig.inputs
                .iter()
                .any(|arg| matches!(arg, FnArg::Receiver(_)))
        })
    }

    /// يتحقق عبر المحلّل الموحّد من وجود أي مقارنة قصيرة الدائرة على معاملات الدالة المسماة
    /// (بما في ذلك `self`).
    pub fn has_short_circuit_on_params(&self, safe_ct_calls: &[&str]) -> bool {
        let mut params = self.param_names();
        if self.has_receiver_param() && !params.iter().any(|p| p == "self") {
            params.push("self".to_string());
        }
        let param_refs: Vec<&str> = params.iter().map(String::as_str).collect();
        self.has_short_circuit_on_tainted_bindings(&param_refs, &[], &[], safe_ct_calls)
    }

    /// يتحقق من وجود أي مقارنة قصيرة الدائرة على مصادر سرية أو متغيّرات مربوطة بها.
    pub fn has_short_circuit_on_secret_bindings(
        &self,
        source_calls: &[&str],
        source_fields: &[&str],
        safe_ct_calls: &[&str],
    ) -> bool {
        has_short_circuit_on_secret_bindings(self.block, source_calls, source_fields, safe_ct_calls)
    }

    /// يتحقق من تدفّق قيمة سرّية كوسيط أو مُستقبِل لاستدعاء إحدى الدوال في `target_calls`.
    pub fn has_call_with_secret_arg(
        &self,
        target_calls: &[&str],
        source_calls: &[&str],
        source_fields: &[&str],
    ) -> bool {
        block_has_call_with_secret_arg(self.block, target_calls, source_calls, source_fields)
    }

    /// يتحقق من تدفّق قيمة ملوَّثة كوسيط أو مُستقبِل لاستدعاء إحدى الدوال في `target_calls`.
    pub fn has_call_with_tainted_arg(
        &self,
        target_calls: &[&str],
        seed_idents: &[&str],
        source_calls: &[&str],
        source_fields: &[&str],
    ) -> bool {
        block_has_call_with_tainted_arg(
            self.block,
            target_calls,
            seed_idents,
            source_calls,
            source_fields,
        )
    }

    /// يتحقق من تدفّق أحد معاملات الدالة (بما في ذلك `self`) كوسيط أو مُستقبِل لاستدعاء في `target_calls`.
    pub fn has_call_with_tainted_param_arg(&self, target_calls: &[&str]) -> bool {
        let mut params = self.param_names();
        if self.has_receiver_param() && !params.iter().any(|p| p == "self") {
            params.push("self".to_string());
        }
        let param_refs: Vec<&str> = params.iter().map(String::as_str).collect();
        self.has_call_with_tainted_arg(target_calls, &param_refs, &[], &[])
    }

    /// يتحقق من وجود استدعاء واحد (حرّ أو أسلوب مؤشر) لإحدى الدوال في `target_calls` داخل كتلة
    /// `unsafe { ... }` فعلية بحيث يتلقّى وسائط متمايزة (بما فيها المُستقبِل في استدعاءات الأساليب)
    /// ملوّثة من كل مجموعة بذور مطلوبة في `required_seed_groups`.
    pub fn has_unsafe_call_with_all_tainted_args(
        &self,
        target_calls: &[&str],
        required_seed_groups: &[&[&str]],
    ) -> bool {
        block_has_unsafe_call_with_all_tainted_args(self.block, target_calls, required_seed_groups)
    }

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
