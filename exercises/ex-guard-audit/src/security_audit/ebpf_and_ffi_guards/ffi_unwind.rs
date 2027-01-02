//! حارس `extern_c_catch_unwind`: يرفض دوال `extern "C" fn` في بيئة `std` التي تفتقر إلى
//! `std::panic::catch_unwind` بما يشمل الدوال الحرة وطرق `impl` والطرق الافتراضية في `trait`.

use ex_ast_core::ast::{
    ParsedSource, attrs_has_effective_ident_in_prod, attrs_is_false_in_prod, attrs_is_test_only,
};
use ex_ast_core::shared::{attrs_have_test_fn_attr, ident_to_owned_stripped};
use syn::{Block, ImplItem, Item, Signature, TraitItem};

use super::super::SecurityAuditFinding;

fn file_is_no_std(parsed: &ParsedSource) -> bool {
    attrs_has_effective_ident_in_prod(&parsed.file().attrs, "no_std")
}

fn sig_is_non_unwind_extern(sig: &Signature) -> bool {
    let Some(abi) = &sig.abi else {
        return false;
    };
    match &abi.name {
        None => true,
        Some(lit) => {
            let val = lit.value();
            val != "Rust" && !val.ends_with("-unwind")
        }
    }
}

struct ExternCCatchUnwindSession<'ast> {
    ffi_ctx: Option<crate::ffi_audit::FileFfiContext<'ast>>,
}

impl<'ast> crate::AstPassSession<'ast> for ExternCCatchUnwindSession<'ast> {
    fn on_expanded_item(
        &mut self,
        item: &Item,
        walk_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
        ctx: &crate::AuditContext<'ast>,
        findings: &mut Vec<SecurityAuditFinding>,
    ) {
        let Some(ffi_ctx) = &self.ffi_ctx else {
            return;
        };
        let skip_cfg_test = ctx.skip_cfg_test();
        let is_skipped = |attrs: &[syn::Attribute]| {
            attrs_is_false_in_prod(attrs)
                || (skip_cfg_test && (attrs_is_test_only(attrs) || attrs_have_test_fn_attr(attrs)))
        };
        let mut check_fn = |attrs: &[syn::Attribute],
                            sig: &Signature,
                            block: &Block,
                            mod_path: &[String]| {
            if is_skipped(attrs) || !sig_is_non_unwind_extern(sig) {
                return;
            }
            if !crate::ffi_audit::unwind::block_is_guarded_by_catch_unwind(
                sig, block, ffi_ctx, mod_path,
            ) {
                let name = ident_to_owned_stripped(&sig.ident);
                let detail = format!(
                    "ffi-unwind lint: `extern \"C\" fn {name}` must wrap its body in `std::panic::catch_unwind` to prevent unwinding across the FFI boundary"
                );
                findings.push(SecurityAuditFinding {
                    audit: "extern_c_catch_unwind",
                    kind: "extern_c_missing_catch_unwind",
                    line: sig.ident.span().start().line.max(1),
                    item_name: name,
                    detail,
                });
            }
        };
        match item {
            Item::Fn(f) => check_fn(&f.attrs, &f.sig, &f.block, walk_ctx.mod_path),
            Item::Impl(imp) if !is_skipped(&imp.attrs) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        check_fn(&m.attrs, &m.sig, &m.block, walk_ctx.mod_path);
                    }
                }
            }
            Item::Trait(tr) if !is_skipped(&tr.attrs) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && let Some(block) = &m.default
                    {
                        check_fn(&m.attrs, &m.sig, block, walk_ctx.mod_path);
                    }
                }
            }
            _ => {}
        }
    }
}

/// قاعدة [`crate::AstPassRule`] لفرض `catch_unwind` داخل دوال `extern "C" fn`.
pub struct ExternCCatchUnwindRule;

impl crate::AstPassRule for ExternCCatchUnwindRule {
    fn pass_kind(&self) -> crate::AstPassKind {
        crate::AstPassKind::ExpandedItems
    }

    fn new_session<'ast>(
        &self,
        ctx: &crate::AuditContext<'ast>,
    ) -> Box<dyn crate::AstPassSession<'ast> + 'ast> {
        let ffi_ctx = if file_is_no_std(ctx.parsed) {
            None
        } else {
            let mut c = crate::ffi_audit::FileFfiContext::new(ctx.parsed, false);
            c.collect_ffi_items(ctx.parsed, ctx.skip_cfg_test());
            Some(c)
        };
        Box::new(ExternCCatchUnwindSession { ffi_ctx })
    }
}

/// يرفض دوال `extern "C" fn` في بيئة `std` التي لا تحيط جسمها بـ `std::panic::catch_unwind`
/// (دون استثناء دوال الأعداد الصحيحة غير القابلة للذعر وفق القاعدة التعليمية).
#[must_use]
pub fn audit_extern_c_requires_catch_unwind(
    ctx: &crate::AuditContext<'_>,
) -> Vec<SecurityAuditFinding> {
    crate::run_ast_pass_rules(ctx, &[&ExternCCatchUnwindRule])
}
