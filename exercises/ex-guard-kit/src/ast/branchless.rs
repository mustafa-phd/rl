//! فحص الاختيار ثابت الزمن الخالي من التفرّع (`is_branchless_integer_select`)
//! مع رفض تظليل `black_box` أو `hint` أو سمات العمليات البتّية عبر `AstWalker`.

use syn::{BinOp, Block, Expr, ExprLit, File, ForeignItem, Lit, Pat, Type, UnOp, UseTree};

use super::pat_expr::{unwrap_parens_and_groups, unwrap_transparent_type};
use super::source::ParsedSource;
use super::walker::{AstEvent, any_in_file};

const PRIMITIVE_INT_IDENTS: &[&str] = &[
    "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
];

const BITWISE_TRAIT_IDENTS: &[&str] = &["BitAnd", "BitOr", "BitXor", "Not"];

fn type_is_primitive_int(ty: &Type) -> bool {
    match unwrap_transparent_type(ty) {
        Type::Path(tp) => {
            tp.qself.is_none()
                && tp
                    .path
                    .get_ident()
                    .is_some_and(|id| PRIMITIVE_INT_IDENTS.iter().any(|&want| id == want))
        }
        _ => false,
    }
}

fn pat_is_simple_select_binding(pat: &Pat) -> bool {
    match pat {
        Pat::Wild(_) => true,
        Pat::Ident(pi) => pi.subpat.is_none() && pi.by_ref.is_none(),
        Pat::Paren(pp) => pat_is_simple_select_binding(&pp.pat),
        Pat::Type(pt) => pat_is_simple_select_binding(&pt.pat) && type_is_primitive_int(&pt.ty),
        _ => false,
    }
}

fn expected_branchless_method_call_arity(method: &proc_macro2::Ident) -> Option<usize> {
    if method == "wrapping_neg" || method == "not" {
        Some(0)
    } else if method == "wrapping_sub"
        || method == "wrapping_add"
        || method == "wrapping_mul"
        || method == "bitand"
        || method == "bitor"
        || method == "bitxor"
    {
        Some(1)
    } else {
        None
    }
}

fn bitwise_trait_for_method(method: &proc_macro2::Ident) -> Option<&'static str> {
    if method == "bitand" {
        Some("BitAnd")
    } else if method == "bitor" {
        Some("BitOr")
    } else if method == "bitxor" {
        Some("BitXor")
    } else if method == "not" {
        Some("Not")
    } else {
        None
    }
}

fn use_tree_shadows_ident(
    tree: &UseTree,
    target_ident: &str,
    allowed_std_paths: &[&[&str]],
    prefix: &mut Vec<String>,
) -> bool {
    let path_is_allowed = |segs: &[String]| {
        allowed_std_paths.iter().any(|allowed| {
            segs.len() == allowed.len()
                && segs
                    .iter()
                    .zip(allowed.iter())
                    .all(|(seg, want)| seg == want)
        })
    };

    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            let shadowed = use_tree_shadows_ident(&p.tree, target_ident, allowed_std_paths, prefix);
            prefix.pop();
            shadowed
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|item| use_tree_shadows_ident(item, target_ident, allowed_std_paths, prefix)),
        UseTree::Name(n) => {
            if n.ident == "self" {
                prefix.last().is_some_and(|last| last == target_ident) && !path_is_allowed(prefix)
            } else if n.ident == target_ident {
                prefix.push(n.ident.to_string());
                let shadowed = !path_is_allowed(prefix);
                prefix.pop();
                shadowed
            } else {
                false
            }
        }
        UseTree::Rename(r) => {
            if r.rename != target_ident {
                return false;
            }
            if r.ident == "self" {
                !path_is_allowed(prefix)
            } else {
                prefix.push(r.ident.to_string());
                let shadowed = !path_is_allowed(prefix);
                prefix.pop();
                shadowed
            }
        }
        UseTree::Glob(_) => false,
    }
}

fn file_shadows_branchless_ident(
    file: &File,
    target_ident: &str,
    allowed_std_paths: &[&[&str]],
) -> bool {
    any_in_file(file, |ev| match ev {
        AstEvent::ItemFn(i) => i.sig.ident == target_ident,
        AstEvent::ItemStruct(i) => i.ident == target_ident,
        AstEvent::ItemEnum(i) => i.ident == target_ident,
        AstEvent::ItemTrait(i) => i.ident == target_ident,
        AstEvent::ItemTraitAlias(i) => i.ident == target_ident,
        AstEvent::ItemType(i) => i.ident == target_ident,
        AstEvent::ItemMod(i) => i.ident == target_ident,
        AstEvent::ItemConst(i) => i.ident == target_ident,
        AstEvent::ItemStatic(i) => i.ident == target_ident,
        AstEvent::ItemUnion(i) => i.ident == target_ident,
        AstEvent::ItemForeignMod(fm) => fm.items.iter().any(|fi| match fi {
            ForeignItem::Fn(f) => f.sig.ident == target_ident,
            ForeignItem::Static(s) => s.ident == target_ident,
            ForeignItem::Type(t) => t.ident == target_ident,
            _ => false,
        }),
        AstEvent::ItemUse(u) => {
            let mut prefix = Vec::new();
            use_tree_shadows_ident(&u.tree, target_ident, allowed_std_paths, &mut prefix)
        }
        _ => false,
    })
}

fn source_shadows_branchless_ident(
    source: Option<&ParsedSource>,
    target_ident: &str,
    allowed_std_paths: &[&[&str]],
) -> bool {
    source.is_some_and(|parsed| {
        file_shadows_branchless_ident(parsed.file(), target_ident, allowed_std_paths)
    })
}

pub(super) fn is_branchless_select_block(block: &Block, source: Option<&ParsedSource>) -> bool {
    if block.stmts.is_empty() {
        return false;
    }
    block
        .stmts
        .iter()
        .all(|stmt| is_branchless_select_stmt(stmt, source))
}

fn is_branchless_select_stmt(stmt: &syn::Stmt, source: Option<&ParsedSource>) -> bool {
    match stmt {
        syn::Stmt::Local(local) => {
            let Some(init) = &local.init else {
                return false;
            };
            init.diverge.is_none()
                && pat_is_simple_select_binding(&local.pat)
                && is_branchless_select_expr(&init.expr, source)
        }
        syn::Stmt::Expr(expr, _) => is_branchless_select_expr(expr, source),
        syn::Stmt::Item(_) | syn::Stmt::Macro(_) => false,
    }
}

fn is_branchless_select_expr(expr: &Expr, source: Option<&ParsedSource>) -> bool {
    match expr {
        Expr::Paren(ep) => is_branchless_select_expr(&ep.expr, source),
        Expr::Group(eg) => is_branchless_select_expr(&eg.expr, source),
        Expr::Block(eb) => eb.label.is_none() && is_branchless_select_block(&eb.block, source),
        Expr::Path(ep) => ep.qself.is_none() && ep.path.get_ident().is_some(),
        Expr::Lit(ExprLit {
            lit: Lit::Int(_), ..
        }) => true,
        Expr::Cast(ec) => {
            type_is_primitive_int(&ec.ty) && is_branchless_select_expr(&ec.expr, source)
        }
        Expr::Unary(eu) => {
            matches!(eu.op, UnOp::Not(_) | UnOp::Neg(_))
                && is_branchless_select_expr(&eu.expr, source)
        }
        Expr::Binary(eb) => {
            matches!(
                eb.op,
                BinOp::BitAnd(_)
                    | BinOp::BitOr(_)
                    | BinOp::BitXor(_)
                    | BinOp::Shl(_)
                    | BinOp::Shr(_)
                    | BinOp::Add(_)
                    | BinOp::Sub(_)
                    | BinOp::Mul(_)
                    | BinOp::BitAndAssign(_)
                    | BinOp::BitOrAssign(_)
                    | BinOp::BitXorAssign(_)
                    | BinOp::ShlAssign(_)
                    | BinOp::ShrAssign(_)
                    | BinOp::AddAssign(_)
                    | BinOp::SubAssign(_)
                    | BinOp::MulAssign(_)
            ) && is_branchless_select_expr(&eb.left, source)
                && is_branchless_select_expr(&eb.right, source)
        }
        Expr::Assign(ea) => {
            matches!(
                unwrap_parens_and_groups(&ea.left),
                Expr::Path(ep) if ep.qself.is_none() && ep.path.get_ident().is_some()
            ) && is_branchless_select_expr(&ea.right, source)
        }
        Expr::Return(er) => er
            .expr
            .as_deref()
            .is_some_and(|e| is_branchless_select_expr(e, source)),
        Expr::MethodCall(mc) => {
            if mc.turbofish.is_some()
                || expected_branchless_method_call_arity(&mc.method) != Some(mc.args.len())
            {
                return false;
            }
            if let Some(trait_name) = bitwise_trait_for_method(&mc.method)
                && source_shadows_branchless_ident(
                    source,
                    trait_name,
                    &[&["std", "ops", trait_name], &["core", "ops", trait_name]],
                )
            {
                return false;
            }
            is_branchless_select_expr(&mc.receiver, source)
                && mc
                    .args
                    .iter()
                    .all(|arg| is_branchless_select_expr(arg, source))
        }
        Expr::Call(ec) => is_branchless_select_call(ec, source),
        _ => false,
    }
}

fn is_allowed_bitwise_trait_path(seg_refs: &[&str], source: Option<&ParsedSource>) -> bool {
    match seg_refs {
        [trait_name] if BITWISE_TRAIT_IDENTS.contains(trait_name) => {
            !source_shadows_branchless_ident(
                source,
                trait_name,
                &[&["std", "ops", trait_name], &["core", "ops", trait_name]],
            )
        }
        ["ops", trait_name] if BITWISE_TRAIT_IDENTS.contains(trait_name) => {
            !source_shadows_branchless_ident(source, "ops", &[&["std", "ops"], &["core", "ops"]])
        }
        ["core", "ops", trait_name] if BITWISE_TRAIT_IDENTS.contains(trait_name) => {
            !source_shadows_branchless_ident(source, "core", &[])
        }
        ["std", "ops", trait_name] if BITWISE_TRAIT_IDENTS.contains(trait_name) => {
            !source_shadows_branchless_ident(source, "std", &[])
        }
        _ => false,
    }
}

fn is_branchless_select_call(call: &syn::ExprCall, source: Option<&ParsedSource>) -> bool {
    let Expr::Path(ep) = unwrap_parens_and_groups(&call.func) else {
        return false;
    };
    let Some(last) = ep.path.segments.last() else {
        return false;
    };
    let segs: Vec<String> = ep
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();

    if last.ident == "black_box" && ep.qself.is_none() {
        let valid_black_box_path = match seg_refs.as_slice() {
            ["black_box"] => !source_shadows_branchless_ident(
                source,
                "black_box",
                &[
                    &["std", "hint", "black_box"],
                    &["core", "hint", "black_box"],
                ],
            ),
            ["hint", "black_box"] => !source_shadows_branchless_ident(
                source,
                "hint",
                &[&["std", "hint"], &["core", "hint"]],
            ),
            ["core", "hint", "black_box"] => !source_shadows_branchless_ident(source, "core", &[]),
            ["std", "hint", "black_box"] => !source_shadows_branchless_ident(source, "std", &[]),
            _ => false,
        };
        return valid_black_box_path
            && call.args.len() == 1
            && call
                .args
                .iter()
                .all(|arg| is_branchless_select_expr(arg, source));
    }

    let Some(expected_arity) = expected_branchless_method_call_arity(&last.ident).map(|n| n + 1)
    else {
        return false;
    };
    if call.args.len() != expected_arity {
        return false;
    }

    let receiver_ok = if let Some(qself) = &ep.qself {
        if !type_is_primitive_int(&qself.ty) {
            false
        } else if qself.position == 0 {
            seg_refs.len() == 1
        } else {
            qself.position == seg_refs.len() - 1
                && is_allowed_bitwise_trait_path(&seg_refs[..qself.position], source)
        }
    } else if seg_refs.len() == 2 && PRIMITIVE_INT_IDENTS.contains(&seg_refs[0]) {
        true
    } else if seg_refs.len() >= 2 {
        is_allowed_bitwise_trait_path(&seg_refs[..seg_refs.len() - 1], source)
    } else {
        false
    };

    receiver_ok
        && call
            .args
            .iter()
            .all(|arg| is_branchless_select_expr(arg, source))
}
