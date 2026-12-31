//! حارس `extern_c_catch_unwind`: يرفض دوال `extern "C" fn` في بيئة `std` التي تفتقر إلى
//! `std::panic::catch_unwind` بما يشمل الدوال الحرة وطرق `impl` والطرق الافتراضية في `trait`.

use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, attrs_has_effective_ident_in_prod, attrs_is_false_in_prod,
    attrs_is_test_only, walk_expanded_items,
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

/// يرفض دوال `extern "C" fn` في بيئة `std` التي لا تحيط جسمها بـ `std::panic::catch_unwind`
/// (دون استثناء دوال الأعداد الصحيحة غير القابلة للذعر وفق القاعدة التعليمية).
#[must_use]
pub fn audit_extern_c_requires_catch_unwind(
    ctx: &crate::AuditContext<'_>,
) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    if file_is_no_std(parsed) {
        return Vec::new();
    }
    let mut ffi_ctx = crate::ffi_audit::FileFfiContext::new(parsed, false);
    ffi_ctx.collect_ffi_items(parsed, skip_cfg_test);

    let opts = ItemWalkOptions::default()
        .with_fn_blocks(true)
        .with_skip_cfg_test(skip_cfg_test);
    let mut findings = Vec::new();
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
            sig, block, &ffi_ctx, mod_path,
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

    walk_expanded_items(parsed, opts, &mut |item, walk_ctx| match item {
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
    });
    findings
}
