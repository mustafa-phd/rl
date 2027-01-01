//! قاعدة تدقيق AST ضد اشتقاق أو تطبيق `Clone` على الأنواع الحاملة للأسرار التي تطبّق
//! `ZeroizeOnDrop` أو تصفّر حقولها يدويًا داخل `impl Drop`.

use std::collections::{BTreeMap, HashMap};

use ex_ast_core::ast::{ItemWalkOptions, walk_expanded_items};
use ex_ast_core::shared::{ident_to_owned_stripped, last_type_ident};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ExprCall, ExprMethodCall, Fields, Item, ItemImpl, Meta, Token, Type};

use super::SecurityAuditFinding;

const SCALAR_NON_SECRET_TYPES: &[&str] = &[
    "bool", "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
];

const AUDITED_BLINDED_DIGEST_CLONE_TYPES: &[&str] = &["BlindedKey"];

#[derive(Default)]
struct TypeCloneSecretInfo {
    has_zeroize_on_drop: bool,
    has_manual_drop_zeroize: bool,
    clone_line: Option<usize>,
    manual_clone_impls: Vec<(usize, bool)>,
    all_fields_arc_or_scalar: Option<bool>,
}

fn collect_derives_from_meta(meta: &Meta, out: &mut Vec<(String, usize)>) {
    if meta.path().is_ident("derive")
        && let Meta::List(ml) = meta
        && let Ok(paths) = ml.parse_args_with(Punctuated::<syn::Path, Token![,]>::parse_terminated)
    {
        for p in &paths {
            if let Some(seg) = p.segments.last() {
                out.push((
                    ident_to_owned_stripped(&seg.ident),
                    seg.ident.span().start().line.max(1),
                ));
            }
        }
        return;
    }
    if meta.path().is_ident("cfg_attr")
        && let Meta::List(ml) = meta
        && let Ok(nested) = ml.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
    {
        for nested_meta in nested.iter().skip(1) {
            collect_derives_from_meta(nested_meta, out);
        }
    }
}

fn collect_attr_derives(attrs: &[Attribute]) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    for attr in attrs {
        collect_derives_from_meta(&attr.meta, &mut out);
    }
    out
}

fn is_arc_or_scalar_type(ty: &Type) -> bool {
    let Type::Path(tp) = ty else {
        return false;
    };
    if tp.qself.is_some() {
        return false;
    }
    let Some(seg) = tp.path.segments.last() else {
        return false;
    };
    let name = ident_to_owned_stripped(&seg.ident);
    SCALAR_NON_SECRET_TYPES.contains(&name.as_str()) || name == "Arc" || name == "PhantomData"
}

fn fields_all_arc_or_scalar(fields: &Fields) -> bool {
    match fields {
        Fields::Named(named) => {
            !named.named.is_empty() && named.named.iter().all(|f| is_arc_or_scalar_type(&f.ty))
        }
        Fields::Unnamed(unnamed) => {
            !unnamed.unnamed.is_empty()
                && unnamed.unnamed.iter().all(|f| is_arc_or_scalar_type(&f.ty))
        }
        Fields::Unit => false,
    }
}

fn impl_body_calls_zeroize(imp: &ItemImpl) -> bool {
    struct ZeroizeCallFinder {
        found: bool,
    }

    impl<'ast> Visit<'ast> for ZeroizeCallFinder {
        fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
            if self.found {
                return;
            }
            if node.method == "zeroize" {
                self.found = true;
                return;
            }
            visit::visit_expr_method_call(self, node);
        }

        fn visit_expr_call(&mut self, node: &'ast ExprCall) {
            if self.found {
                return;
            }
            if let Expr::Path(ep) = node.func.as_ref()
                && ep
                    .path
                    .segments
                    .last()
                    .is_some_and(|seg| seg.ident == "zeroize")
            {
                self.found = true;
                return;
            }
            visit::visit_expr_call(self, node);
        }
    }

    let mut finder = ZeroizeCallFinder { found: false };
    visit::visit_item_impl(&mut finder, imp);
    finder.found
}

fn impl_body_calls_arc_clone(imp: &ItemImpl) -> bool {
    struct ArcCloneFinder {
        found: bool,
    }

    impl<'ast> Visit<'ast> for ArcCloneFinder {
        fn visit_expr_call(&mut self, node: &'ast ExprCall) {
            if self.found {
                return;
            }
            if let Expr::Path(ep) = node.func.as_ref() {
                let segs: Vec<String> = ep
                    .path
                    .segments
                    .iter()
                    .map(|s| ident_to_owned_stripped(&s.ident))
                    .collect();
                if segs.len() >= 2
                    && segs[segs.len() - 2] == "Arc"
                    && segs[segs.len() - 1] == "clone"
                {
                    self.found = true;
                    return;
                }
            }
            visit::visit_expr_call(self, node);
        }
    }

    let mut finder = ArcCloneFinder { found: false };
    visit::visit_item_impl(&mut finder, imp);
    finder.found
}

/// يدقّق البنى والتعدادات وتطبيقات السمات بحثًا عن أي نوع يطبّق `ZeroizeOnDrop` أو يصفّر
/// حقوله يدويًا في `impl Drop` بينما يشتقّ أو يطبّق `Clone` (بما في ذلك عبر `#[cfg_attr]`).
#[must_use]
pub fn audit_non_clone_secret(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let opts = ItemWalkOptions::default().with_skip_cfg_test(ctx.skip_cfg_test());
    let mut info_by_type: BTreeMap<String, TypeCloneSecretInfo> = BTreeMap::new();
    let mut struct_arc_only: HashMap<String, bool> = HashMap::new();

    walk_expanded_items(ctx.parsed, opts, &mut |item, _| match item {
        Item::Struct(st) => {
            let name = ident_to_owned_stripped(&st.ident);
            let arc_only = fields_all_arc_or_scalar(&st.fields);
            struct_arc_only.insert(name.clone(), arc_only);
            let entry = info_by_type.entry(name).or_default();
            entry.all_fields_arc_or_scalar = Some(arc_only);
            for (trait_name, line) in collect_attr_derives(&st.attrs) {
                if trait_name == "ZeroizeOnDrop" {
                    entry.has_zeroize_on_drop = true;
                } else if trait_name == "Clone" {
                    entry.clone_line.get_or_insert(line);
                }
            }
        }
        Item::Enum(en) => {
            let name = ident_to_owned_stripped(&en.ident);
            let entry = info_by_type.entry(name).or_default();
            for (trait_name, line) in collect_attr_derives(&en.attrs) {
                if trait_name == "ZeroizeOnDrop" {
                    entry.has_zeroize_on_drop = true;
                } else if trait_name == "Clone" {
                    entry.clone_line.get_or_insert(line);
                }
            }
        }
        Item::Impl(imp) => {
            let Some((_, trait_path, _)) = &imp.trait_ else {
                return;
            };
            let Some(trait_seg) = trait_path.segments.last() else {
                return;
            };
            let Some(self_ident) = last_type_ident(&imp.self_ty) else {
                return;
            };
            let trait_name = ident_to_owned_stripped(&trait_seg.ident);
            let self_name = ident_to_owned_stripped(self_ident);
            let entry = info_by_type.entry(self_name).or_default();
            if trait_name == "ZeroizeOnDrop" {
                entry.has_zeroize_on_drop = true;
            } else if trait_name == "Drop" {
                if impl_body_calls_zeroize(imp) {
                    entry.has_manual_drop_zeroize = true;
                }
            } else if trait_name == "Clone" {
                let line = imp.impl_token.span().start().line.max(1);
                let uses_arc_clone = impl_body_calls_arc_clone(imp);
                entry.manual_clone_impls.push((line, uses_arc_clone));
            }
        }
        _ => {}
    });

    let mut findings = Vec::new();
    for (name, info) in info_by_type {
        if !(info.has_zeroize_on_drop || info.has_manual_drop_zeroize) {
            continue;
        }
        let mut violating_line = info.clone_line;
        if violating_line.is_none() && !AUDITED_BLINDED_DIGEST_CLONE_TYPES.contains(&name.as_str())
        {
            let arc_only_fields = struct_arc_only.get(&name).copied();
            for (line, uses_arc_clone) in &info.manual_clone_impls {
                let is_safe_arc_wrapper = *uses_arc_clone && arc_only_fields.unwrap_or(true);
                if !is_safe_arc_wrapper {
                    violating_line = Some(*line);
                    break;
                }
            }
        }
        if let Some(line) = violating_line {
            let zeroize_desc = if info.has_zeroize_on_drop {
                "`ZeroizeOnDrop`"
            } else {
                "manual `Drop` zeroization"
            };
            findings.push(SecurityAuditFinding {
                audit: "non_clone_secret",
                kind: "non_clone_secret",
                line: line.max(1),
                item_name: name.clone(),
                detail: format!(
                    "non-clone-secret lint: `{name}` derives or implements `Clone` while implementing {zeroize_desc}; duplicating secret-bearing types leaks unzeroized copies — use single ownership, borrowing, or explicit `Arc` sharing"
                ),
            });
        }
    }
    findings
}
