//! استعلامات التعبيرات والاستدعاءات والمصفوفات على `FnBody<'a>` المستخرجة من `ast/fn_body.rs`.

use std::collections::{HashMap, HashSet};

use proc_macro2::{Delimiter, TokenTree};
use syn::{BinOp, Expr, ExprCall, ExprLit, ExprPath, GenericArgument, Lit, Type, UseTree};

use super::FnBody;
use crate::ast::aliases::{alias_resolves_to, ident_eq, ident_matches_with_aliases};
use crate::ast::pat_expr::{
    expr_int_literal, pat_binds_ident, path_args_have_const_int, type_root_ident,
    unwrap_parens_and_groups, unwrap_transparent_expr,
};
use crate::ast::source::ParsedSource;
use crate::ast::walker::{
    AstEvent, WalkAction, any_in_block, any_in_file, count_calls_in_block, walk_block_prunable,
};
use crate::shared::{unwrap_type_parens_groups, with_stripped_ident};

const INDEX_OPS_TRAIT_METHODS: &[(&str, &str)] = &[("Index", "index"), ("IndexMut", "index_mut")];

const UNCHECKED_ARITH_OPS_TRAIT_METHODS: &[(&str, &str)] = &[
    ("Add", "add"),
    ("Sub", "sub"),
    ("Mul", "mul"),
    ("Div", "div"),
    ("Rem", "rem"),
    ("Shl", "shl"),
    ("Shr", "shr"),
    ("AddAssign", "add_assign"),
    ("SubAssign", "sub_assign"),
    ("MulAssign", "mul_assign"),
    ("DivAssign", "div_assign"),
    ("RemAssign", "rem_assign"),
    ("ShlAssign", "shl_assign"),
    ("ShrAssign", "shr_assign"),
];

fn ident_matches_opt_aliases(
    ident: &proc_macro2::Ident,
    target: &str,
    aliases: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    if ident_eq(ident, target) {
        return true;
    }
    aliases.is_some_and(|map| ident_matches_with_aliases(ident, target, map))
}

fn expr_call_matches_opt_aliases(
    node: &ExprCall,
    callee: &str,
    aliases: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    let Expr::Path(ep) = unwrap_transparent_expr(node.func.as_ref()) else {
        return false;
    };
    ep.path
        .segments
        .last()
        .is_some_and(|seg| ident_matches_opt_aliases(&seg.ident, callee, aliases))
}

fn expr_path_is_callable_ref(
    ep: &ExprPath,
    callee: &str,
    aliases: Option<&HashMap<String, Vec<String>>>,
    is_local_binding: impl FnOnce() -> bool,
) -> bool {
    let Some(last) = ep.path.segments.last() else {
        return false;
    };
    let is_qualified =
        ep.qself.is_some() || ep.path.leading_colon.is_some() || ep.path.segments.len() >= 2;
    if is_qualified {
        return ident_matches_opt_aliases(&last.ident, callee, aliases);
    }
    if !ident_eq(&last.ident, callee) {
        return aliases.is_some_and(|map| ident_matches_with_aliases(&last.ident, callee, map));
    }
    !is_local_binding()
}

fn token_trees_have_callable_ref(
    trees: &[TokenTree],
    callee: &str,
    aliases: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    for (idx, tt) in trees.iter().enumerate() {
        let TokenTree::Ident(ident) = tt else {
            continue;
        };
        let direct = ident_eq(ident, callee);
        let aliased =
            !direct && aliases.is_some_and(|map| ident_matches_with_aliases(ident, callee, map));
        if !direct && !aliased {
            continue;
        }
        let preceded_by_fn = idx
            .checked_sub(1)
            .and_then(|prev| trees.get(prev))
            .is_some_and(|tt| matches!(tt, TokenTree::Ident(prev) if prev == "fn"));
        if preceded_by_fn {
            continue;
        }
        let followed_by_parens = matches!(
            trees.get(idx + 1),
            Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
        );
        let preceded_by_path_sep = idx
            .checked_sub(2)
            .and_then(|start| trees.get(start..idx))
            .is_some_and(|pair| {
                matches!(
                    pair,
                    [TokenTree::Punct(p1), TokenTree::Punct(p2)]
                        if p1.as_char() == ':' && p2.as_char() == ':'
                )
            });
        if followed_by_parens || preceded_by_path_sep || aliased {
            return true;
        }
    }
    false
}

fn expr_path_matches_ops_trait_method(
    ep: &ExprPath,
    pairs: &[(&str, &str)],
    aliases: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    let segs = &ep.path.segments;
    if segs.len() < 2 {
        return false;
    }
    let trait_seg = &segs[segs.len() - 2];
    let method_seg = &segs[segs.len() - 1];
    pairs.iter().any(|&(trait_name, method_name)| {
        ident_matches_opt_aliases(&trait_seg.ident, trait_name, aliases)
            && ident_matches_opt_aliases(&method_seg.ident, method_name, aliases)
    })
}

fn use_tree_imports_ops_trait(
    tree: &UseTree,
    trait_name: &str,
    root_ok: bool,
    in_ops: bool,
) -> bool {
    match tree {
        UseTree::Path(p) => {
            if !root_ok {
                let is_core_or_std = ident_eq(&p.ident, "core") || ident_eq(&p.ident, "std");
                is_core_or_std && use_tree_imports_ops_trait(&p.tree, trait_name, true, false)
            } else if !in_ops {
                ident_eq(&p.ident, "ops")
                    && use_tree_imports_ops_trait(&p.tree, trait_name, true, true)
            } else {
                ident_eq(&p.ident, trait_name)
            }
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|item| use_tree_imports_ops_trait(item, trait_name, root_ok, in_ops)),
        UseTree::Name(n) => root_ok && in_ops && ident_eq(&n.ident, trait_name),
        UseTree::Rename(r) => root_ok && in_ops && ident_eq(&r.ident, trait_name),
        UseTree::Glob(_) => root_ok && in_ops,
    }
}

fn source_imports_ops_trait(parsed: &ParsedSource, trait_name: &str) -> bool {
    any_in_file(parsed.file(), |ev| {
        let AstEvent::ItemUse(node) = ev else {
            return false;
        };
        use_tree_imports_ops_trait(&node.tree, trait_name, false, false)
    })
}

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
                    && tp.path.segments.first().is_some_and(|seg| {
                        with_stripped_ident(&seg.ident, |name| {
                            alias_resolves_to(name, target, use_aliases)
                        })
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

    /// يتحقق من وجود استدعاء أو مرجع قيمة قابل للاستدعاء لـ `callee` داخل جسم الدالة
    /// (في `ExprCall` أو `ExprMethodCall` أو `ExprPath` في موضع القيمة أو الماكروز التنفيذية).
    pub fn contains_callable_ref(&self, callee: &str) -> bool {
        self.contains_callable_ref_with_aliases(callee, None)
    }

    /// نسخة واعية بالمصدر من [`Self::contains_callable_ref`] تحلّ الأسماء المستعارة `use ... as`
    /// عبر [`ParsedSource::use_aliases`].
    pub fn contains_callable_ref_in_source(&self, parsed: &ParsedSource, callee: &str) -> bool {
        self.contains_callable_ref_with_aliases(callee, Some(parsed.use_aliases()))
    }

    fn contains_callable_ref_with_aliases(
        &self,
        callee: &str,
        aliases: Option<&HashMap<String, Vec<String>>>,
    ) -> bool {
        walk_block_prunable(self.block, true, |ev, _| {
            let matched = match ev {
                AstEvent::ExprCall(ec) => expr_call_matches_opt_aliases(ec, callee, aliases),
                AstEvent::ExprMethodCall(mc) => ident_eq(&mc.method, callee),
                AstEvent::ExprPath(ep) => expr_path_is_callable_ref(ep, callee, aliases, || {
                    self.has_local_binding(callee)
                }),
                AstEvent::TokenTrees(trees) => {
                    token_trees_have_callable_ref(trees, callee, aliases)
                }
                _ => false,
            };
            if matched {
                WalkAction::Break
            } else {
                WalkAction::Continue
            }
        })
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

    /// يتحقق من وجود تعبير فهرسة `[...]` (`Expr::Index`) أو استدعاء/مرجع لسمات الفهرسة
    /// (`Index::index`, `IndexMut::index_mut`) داخل جسم الدالة.
    pub fn has_index_expr(&self) -> bool {
        self.has_index_expr_with_source(None)
    }

    /// نسخة واعية بالمصدر من [`Self::has_index_expr`] تحلّ الأسماء المستعارة `use ... as`
    /// واستيرادات `core::ops` / `std::ops` دون إيجابيات كاذبة على المتغيرات المحلية المسماة `index`.
    pub fn has_index_expr_in_source(&self, parsed: &ParsedSource) -> bool {
        self.has_index_expr_with_source(Some(parsed))
    }

    fn has_index_expr_with_source(&self, parsed: Option<&ParsedSource>) -> bool {
        let aliases = parsed.map(ParsedSource::use_aliases);
        any_in_block(self.block, |ev| match ev {
            AstEvent::ExprIndex(_) => true,
            AstEvent::ExprPath(ep) => {
                expr_path_matches_ops_trait_method(ep, INDEX_OPS_TRAIT_METHODS, aliases)
            }
            AstEvent::ExprMethodCall(mc) => parsed.is_some_and(|src| {
                INDEX_OPS_TRAIT_METHODS.iter().any(|&(trait_name, method)| {
                    ident_eq(&mc.method, method) && source_imports_ops_trait(src, trait_name)
                })
            }),
            _ => false,
        })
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

    /// يتحقق من وجود عملية حسابية أو إزاحة بتّية غير مفحوصة (`+`, `-`, `*`, `/`, `%`, `<<`, `>>`, `+=`, `-=`, `*=`, `/=`, `%=`, `<<=`, `>>=`)
    /// أو استدعاء/مرجع لسمات `core::ops` / `std::ops` المقابلة داخل جسم الدالة.
    pub fn has_unchecked_arith_op(&self) -> bool {
        self.has_unchecked_arith_op_with_source(None)
    }

    /// نسخة واعية بالمصدر من [`Self::has_unchecked_arith_op`] تحلّ الأسماء المستعارة `use ... as`
    /// واستيرادات `core::ops` / `std::ops` دون إيجابيات كاذبة على المتغيرات المحلية المسماة `add` أو `sub`.
    pub fn has_unchecked_arith_op_in_source(&self, parsed: &ParsedSource) -> bool {
        self.has_unchecked_arith_op_with_source(Some(parsed))
    }

    fn has_unchecked_arith_op_with_source(&self, parsed: Option<&ParsedSource>) -> bool {
        let aliases = parsed.map(ParsedSource::use_aliases);
        any_in_block(self.block, |ev| match ev {
            AstEvent::ExprBinary(node) => matches!(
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
            ),
            AstEvent::ExprPath(ep) => {
                expr_path_matches_ops_trait_method(ep, UNCHECKED_ARITH_OPS_TRAIT_METHODS, aliases)
            }
            AstEvent::ExprMethodCall(mc) => parsed.is_some_and(|src| {
                UNCHECKED_ARITH_OPS_TRAIT_METHODS
                    .iter()
                    .any(|&(trait_name, method)| {
                        ident_eq(&mc.method, method) && source_imports_ops_trait(src, trait_name)
                    })
            }),
            _ => false,
        })
    }
}
