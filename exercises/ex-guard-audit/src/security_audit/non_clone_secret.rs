//! قاعدة تدقيق AST ضد اشتقاق أو تطبيق `Clone` على الأنواع الحاملة للأسرار التي تطبّق
//! `ZeroizeOnDrop` أو تصفّر حقولها يدويًا داخل `impl Drop`.

use std::collections::BTreeMap;

use ex_ast_core::ast::attrs::{attrs_derive_line_with_polarity, attrs_have_derive_with_polarity};
use ex_ast_core::ast::cfg::CfgPolarity;
use ex_ast_core::shared::{ident_eq_raw, ident_to_owned_stripped, last_type_ident};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, ExprCall, ExprMethodCall, Fields, Item, ItemImpl, Type};

use super::SecurityAuditFinding;

const SCALAR_NON_SECRET_TYPES: &[&str] = &[
    "bool", "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
];

const AUDITED_BLINDED_DIGEST_CLONE_TYPES: &[&str] = &["BlindedKey"];

const DROP_SCRUB_CALL_TOKENS: &[&str] = &["zeroize", "write_volatile"];

#[derive(Default)]
struct TypeCloneSecretInfo {
    has_zeroize_on_drop: bool,
    has_manual_drop_zeroize: bool,
    clone_line: Option<usize>,
    manual_clone_impls: Vec<(usize, bool)>,
    all_fields_arc_or_scalar: Option<bool>,
}

fn record_type_derives(attrs: &[syn::Attribute], entry: &mut TypeCloneSecretInfo) {
    if attrs_have_derive_with_polarity(attrs, "ZeroizeOnDrop", CfgPolarity::MustHold) {
        entry.has_zeroize_on_drop = true;
    }
    if let Some(line) = attrs_derive_line_with_polarity(attrs, "Clone", CfgPolarity::MayHold) {
        entry.clone_line.get_or_insert(line);
    }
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

fn enum_fields_all_arc_or_scalar(en: &syn::ItemEnum) -> bool {
    let mut has_any_field = false;
    for variant in &en.variants {
        match &variant.fields {
            Fields::Named(named) => {
                for f in &named.named {
                    has_any_field = true;
                    if !is_arc_or_scalar_type(&f.ty) {
                        return false;
                    }
                }
            }
            Fields::Unnamed(unnamed) => {
                for f in &unnamed.unnamed {
                    has_any_field = true;
                    if !is_arc_or_scalar_type(&f.ty) {
                        return false;
                    }
                }
            }
            Fields::Unit => {}
        }
    }
    has_any_field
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
            let method = ident_to_owned_stripped(&node.method);
            if DROP_SCRUB_CALL_TOKENS.contains(&method.as_str()) {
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
                && let Some(seg) = ep.path.segments.last()
            {
                let callee = ident_to_owned_stripped(&seg.ident);
                if DROP_SCRUB_CALL_TOKENS.contains(&callee.as_str()) {
                    self.found = true;
                    return;
                }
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
        saw_arc_clone: bool,
        saw_non_arc_clone: bool,
    }

    impl<'ast> Visit<'ast> for ArcCloneFinder {
        fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
            if ident_eq_raw(&node.method, "clone") {
                self.saw_non_arc_clone = true;
            }
            visit::visit_expr_method_call(self, node);
        }

        fn visit_expr_call(&mut self, node: &'ast ExprCall) {
            if let Expr::Path(ep) = node.func.as_ref() {
                let segs: Vec<String> = ep
                    .path
                    .segments
                    .iter()
                    .map(|s| ident_to_owned_stripped(&s.ident))
                    .collect();
                if segs.last().map(String::as_str) == Some("clone") {
                    if matches!(segs.as_slice(), [.., prev, _] if prev == "Arc") {
                        self.saw_arc_clone = true;
                    } else {
                        self.saw_non_arc_clone = true;
                    }
                }
            }
            visit::visit_expr_call(self, node);
        }
    }

    let mut finder = ArcCloneFinder {
        saw_arc_clone: false,
        saw_non_arc_clone: false,
    };
    visit::visit_item_impl(&mut finder, imp);
    finder.saw_arc_clone && !finder.saw_non_arc_clone
}

#[derive(Default)]
struct NonCloneSecretSession {
    info_by_type: BTreeMap<String, TypeCloneSecretInfo>,
}

impl<'ast> crate::AstPassSession<'ast> for NonCloneSecretSession {
    fn on_expanded_item(
        &mut self,
        item: &Item,
        _item_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
        _ctx: &crate::AuditContext<'ast>,
        _findings: &mut Vec<SecurityAuditFinding>,
    ) {
        match item {
            Item::Struct(st) => {
                let name = ident_to_owned_stripped(&st.ident);
                let arc_only = fields_all_arc_or_scalar(&st.fields);
                let entry = self.info_by_type.entry(name).or_default();
                entry.all_fields_arc_or_scalar = Some(arc_only);
                record_type_derives(&st.attrs, entry);
            }
            Item::Enum(en) => {
                let name = ident_to_owned_stripped(&en.ident);
                let arc_only = enum_fields_all_arc_or_scalar(en);
                let entry = self.info_by_type.entry(name).or_default();
                entry.all_fields_arc_or_scalar = Some(arc_only);
                record_type_derives(&en.attrs, entry);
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
                let entry = self.info_by_type.entry(self_name).or_default();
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
        }
    }

    fn on_finish(
        &mut self,
        _ctx: &crate::AuditContext<'ast>,
        findings: &mut Vec<SecurityAuditFinding>,
    ) {
        for (name, info) in std::mem::take(&mut self.info_by_type) {
            if !(info.has_zeroize_on_drop || info.has_manual_drop_zeroize) {
                continue;
            }
            let mut violating_line = info.clone_line;
            if violating_line.is_none()
                && !AUDITED_BLINDED_DIGEST_CLONE_TYPES.contains(&name.as_str())
            {
                let arc_only_fields = info.all_fields_arc_or_scalar;
                for (line, uses_arc_clone) in &info.manual_clone_impls {
                    let is_safe_arc_wrapper = *uses_arc_clone && arc_only_fields.unwrap_or(false);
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
                let detail = format!(
                    "non-clone-secret lint: `{name}` derives or implements `Clone` while implementing {zeroize_desc}; duplicating secret-bearing types leaks unzeroized copies — use single ownership, borrowing, or explicit `Arc` sharing"
                );
                findings.push(SecurityAuditFinding {
                    audit: "non_clone_secret",
                    kind: "non_clone_secret",
                    line: line.max(1),
                    item_name: name,
                    detail,
                });
            }
        }
    }
}

/// قاعدة [`crate::AstPassRule`] لمنع اشتقاق أو تطبيق `Clone` للأنواع السرية المصفَّرة عند الإسقاط.
pub struct NonCloneSecretRule;

impl crate::AstPassRule for NonCloneSecretRule {
    fn pass_kind(&self) -> crate::AstPassKind {
        crate::AstPassKind::ExpandedItems
    }

    fn new_session<'ast>(
        &self,
        _ctx: &crate::AuditContext<'ast>,
    ) -> Box<dyn crate::AstPassSession<'ast> + 'ast> {
        Box::new(NonCloneSecretSession::default())
    }
}

/// يدقّق البنى والتعدادات وتطبيقات السمات بحثًا عن أي نوع يطبّق `ZeroizeOnDrop` أو يصفّر
/// حقوله يدويًا في `impl Drop` بينما يشتقّ أو يطبّق `Clone` (بما في ذلك عبر `#[cfg_attr]`).
#[must_use]
pub fn audit_non_clone_secret(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::run_ast_pass_rules(ctx, &[&NonCloneSecretRule])
}
