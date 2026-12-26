//! وضع فحص كتل FFI (`Item::ForeignMod`) عبر `syn` 2 AST لـ Rust 2024:
//! يرصد كتل `extern` غير الموسومة بـ `unsafe extern`، والمتغيّرات `static mut` الخارجية،
//! والدوال ذات المعاملات المتغيّرة (`...`)، وكتل `extern` الخالية من ABI صريح.

use std::sync::Arc;

use ex_guard_kit::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
use syn::spanned::Spanned;
use syn::{ForeignItem, Item};

use crate::security_audit::SecurityAuditFinding;

/// ملخّص دالة خارجية معلَنة داخل كتلة `extern`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForeignFnInfo {
    pub name: String,
    pub abi: Option<Arc<str>>,
    pub is_unsafe_block: bool,
    pub is_variadic: bool,
    pub line: usize,
}

/// ملخّص متغيّر `static` خارجي معلَن داخل كتلة `extern`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForeignStaticInfo {
    pub name: String,
    pub abi: Option<Arc<str>>,
    pub is_mut: bool,
    pub is_unsafe_block: bool,
    pub line: usize,
}

/// ملخّص شامل لجميع كتل `Item::ForeignMod` الإنتاجية في ملف مصدري.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForeignModSummary {
    pub foreign_block_count: usize,
    pub functions: Vec<ForeignFnInfo>,
    pub statics: Vec<ForeignStaticInfo>,
}

/// يفحص جميع كتل `Item::ForeignMod` في الكود الإنتاجي ويُعيد ملخّصها البنيوي.
#[must_use]
pub fn inspect_foreign_mods(parsed: &ParsedSource) -> ForeignModSummary {
    let mut summary = ForeignModSummary::default();
    walk_expanded_items(
        parsed,
        ItemWalkOptions::default().with_skip_cfg_test(true),
        &mut |item, _ctx| {
            let Item::ForeignMod(fm) = item else {
                return;
            };
            summary.foreign_block_count += 1;
            let abi: Option<Arc<str>> = fm.abi.name.as_ref().map(|lit| Arc::from(lit.value()));
            let is_unsafe_block = fm.unsafety.is_some();
            for fi in &fm.items {
                match fi {
                    ForeignItem::Fn(ffn) => {
                        summary.functions.push(ForeignFnInfo {
                            name: ffn.sig.ident.to_string(),
                            abi: abi.as_ref().map(Arc::clone),
                            is_unsafe_block,
                            is_variadic: ffn.sig.variadic.is_some(),
                            line: ffn.sig.ident.span().start().line.max(1),
                        });
                    }
                    ForeignItem::Static(fst) => {
                        summary.statics.push(ForeignStaticInfo {
                            name: fst.ident.to_string(),
                            abi: abi.as_ref().map(Arc::clone),
                            is_mut: matches!(fst.mutability, syn::StaticMutability::Mut(_)),
                            is_unsafe_block,
                            line: fst.ident.span().start().line.max(1),
                        });
                    }
                    _ => {}
                }
            }
        },
    );
    summary
}

/// يدقّق كتل `Item::ForeignMod` وفق قواعد أمان Rust 2024 FFI.
#[must_use]
pub fn audit_foreign_mod_ffi(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    walk_expanded_items(
        parsed,
        ItemWalkOptions::default().with_skip_cfg_test(true),
        &mut |item, _ctx| {
            let Item::ForeignMod(fm) = item else {
                return;
            };
            let block_line = fm.abi.extern_token.span.start().line.max(1);
            if fm.unsafety.is_none() {
                let abi_label = fm.abi.name.as_ref().map_or_else(
                    || "extern".to_owned(),
                    |s| format!("extern \"{}\"", s.value()),
                );
                let detail = format!(
                    "Rust 2024 FFI lint: `{abi_label} {{ ... }}` must be declared `unsafe {abi_label} {{ ... }}`"
                );
                findings.push(SecurityAuditFinding {
                    audit: "ffi_audit",
                    kind: "ffi_bare_extern_block",
                    line: block_line,
                    item_name: abi_label,
                    detail,
                });
            }
            if fm.abi.name.is_none() {
                findings.push(SecurityAuditFinding {
                    audit: "ffi_audit",
                    kind: "ffi_missing_abi",
                    line: block_line,
                    item_name: "extern".to_owned(),
                    detail: "FFI lint: `extern` block omits explicit ABI (specify e.g. `unsafe extern \"C\"`)"
                        .to_owned(),
                });
            }
            for fi in &fm.items {
                match fi {
                    ForeignItem::Fn(ffn) if ffn.sig.variadic.is_some() => {
                        let name = ffn.sig.ident.to_string();
                        let detail = format!(
                            "FFI lint: variadic extern function `{name}(...)` bypasses argument type checking"
                        );
                        findings.push(SecurityAuditFinding {
                            audit: "ffi_audit",
                            kind: "ffi_variadic_extern_fn",
                            line: ffn.sig.ident.span().start().line.max(1),
                            item_name: name,
                            detail,
                        });
                    }
                    ForeignItem::Static(fst)
                        if matches!(fst.mutability, syn::StaticMutability::Mut(_)) =>
                    {
                        let name = fst.ident.to_string();
                        let detail = format!(
                            "FFI lint: foreign `static mut {name}` invites unsynchronized global mutable aliasing"
                        );
                        findings.push(SecurityAuditFinding {
                            audit: "ffi_audit",
                            kind: "ffi_extern_mut_static",
                            line: fst.span().start().line.max(1),
                            item_name: name,
                            detail,
                        });
                    }
                    _ => {}
                }
            }
        },
    );
    findings
}
