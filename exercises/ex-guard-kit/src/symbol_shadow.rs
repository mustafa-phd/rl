//! فاحص تظليل الرموز (MMIO / zeroize) بالتدفق المباشر لتيار الرموز مع كشف التظليل
//! عبر الماكرو المُعامَل (`macro_rules! def { ($n:ident) => { fn $n() {} }; }`).

use std::ops::ControlFlow;

use proc_macro2::TokenStream;
use syn::Item;
use syn::buffer::Cursor;

use crate::ParsedSource;
use ex_ast_core::ast::{
    FnBody, attrs_is_false_in_prod, ident_eq, visit_prod_items, walk_macro_cursor_tokens,
    walk_token_stream_cursor,
};
use ex_ast_core::index::{GlobAllowPolicy, use_tree_shadows_ident};

fn is_item_decl_kw(ident: &proc_macro2::Ident) -> bool {
    ident == "fn" || ident == "struct" || ident == "const" || ident == "static" || ident == "type"
}

fn cursor_emits_shadow_item(cursor: Cursor<'_>, symbols: &[&str]) -> ControlFlow<()> {
    if let Some((id, next)) = cursor.ident()
        && (is_item_decl_kw(&id) || id == "as")
        && let Some((target, _)) = next.ident()
        && symbols.iter().any(|&sym| ident_eq(&target, sym))
    {
        return ControlFlow::Break(());
    }
    ControlFlow::Continue(())
}

/// يفحص تيار رموز بالتدفق المباشر عبر مؤشّر `syn::buffer::Cursor` دون تخصيص `Vec<TokenTree>`
/// لكشف إعلان عنصر (`fn`/`struct`/`const`/`static`/`type`) أو إعادة تسمية (`as <sym>`) يظلّل أحد الرموز.
pub(crate) fn stream_emits_shadow_item(tokens: TokenStream, symbols: &[&str]) -> bool {
    walk_token_stream_cursor(tokens, |cursor| cursor_emits_shadow_item(cursor, symbols)).is_break()
}

/// يفحص وجود تظليل عبر `struct` أو متغير `enum` أو `macro_rules!` أو استدعاء ماكرو مُعامَل
/// (مثل `def!(read_volatile)`) في العناصر الإنتاجية لـ [`ParsedSource`].
pub(crate) fn parsed_has_type_or_macro_shadow(parsed: &ParsedSource, symbols: &[&str]) -> bool {
    let macro_index = parsed.macro_index();
    let mut found = false;
    visit_prod_items(&parsed.file().items, &mut |item| {
        if found {
            return;
        }
        match item {
            Item::Struct(st) if symbols.iter().any(|&sym| ident_eq(&st.ident, sym)) => {
                found = true;
            }
            Item::Enum(en)
                if en
                    .variants
                    .iter()
                    .any(|v| symbols.iter().any(|&sym| ident_eq(&v.ident, sym))) =>
            {
                found = true;
            }
            Item::Macro(mac) => {
                let name_matches = mac
                    .ident
                    .as_ref()
                    .is_some_and(|id| symbols.iter().any(|&sym| ident_eq(id, sym)));
                if name_matches {
                    found = true;
                    return;
                }
                // فحص رموز استدعاء/تعريف الماكرو بالتدفق المباشر
                if walk_macro_cursor_tokens(&mac.mac, |cursor| {
                    cursor_emits_shadow_item(cursor, symbols)
                })
                .is_break()
                {
                    found = true;
                    return;
                }
                // فحص التظليل عبر ماكرو مُعامَل مُعرَّف بـ `macro_rules!` في نفس الملف
                if !mac.mac.path.is_ident("macro_rules") && !macro_index.is_empty() {
                    for expanded in macro_index.expand_invocation_streams(&mac.mac) {
                        if stream_emits_shadow_item(expanded, symbols) {
                            found = true;
                            return;
                        }
                    }
                }
            }
            _ => {}
        }
    });
    found
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FnDefPolicy {
    ForbidAllFnDefs,
    AllowUniqueTopLevelFn,
    AllowUniqueMethodOrTopLevelFn,
}

fn count_top_level_prod_fn_defs(parsed: &ParsedSource, sym: &str) -> usize {
    parsed
        .file()
        .items
        .iter()
        .filter(|item| {
            matches!(
                item,
                Item::Fn(f) if !attrs_is_false_in_prod(&f.attrs) && ident_eq(&f.sig.ident, sym)
            )
        })
        .count()
}

const STD_GLOB_ROOTS: &[&str] = &["std", "core", "alloc"];

pub(crate) const BLACK_BOX_STD_PATHS: &[&[&str]] = &[
    &["core", "hint", "black_box"],
    &["std", "hint", "black_box"],
];
#[cfg(feature = "mmio-guard")]
pub(crate) const VOLATILE_MMIO_STD_PATHS: &[&[&str]] = &[
    &["core", "ptr", "read_volatile"],
    &["std", "ptr", "read_volatile"],
    &["core", "ptr", "write_volatile"],
    &["std", "ptr", "write_volatile"],
];
pub(crate) const VOLATILE_ZEROIZE_STD_PATHS: &[&[&str]] = &[
    &["core", "ptr", "write_volatile"],
    &["std", "ptr", "write_volatile"],
    &["core", "sync", "atomic", "compiler_fence"],
    &["std", "sync", "atomic", "compiler_fence"],
];
pub(crate) const PAE_HELPER_ALLOWED_PATHS: &[&[&str]] = &[
    &["crate", "pae_encoded_len"],
    &["crate", "tokens", "pae_encoded_len"],
];
pub(crate) const GATEWAY_CT_ALLOWED_PATHS: &[&[&str]] = &[
    &["crate", "ct_eq"],
    &["crate", "tokens", "ct_verify_pkce_s256_digest"],
    &["crate", "ct_verify_pkce_s256_digest"],
];
pub(crate) const POSITIONAL_CT_ALLOWED_PATHS: &[&[&str]] = &[&["crate", "ct_eq"]];

#[derive(Clone, Copy, Debug)]
pub(crate) struct UseImportPolicy<'a> {
    pub(crate) allowed_paths: &'a [&'a [&'a str]],
    pub(crate) glob_policy: GlobAllowPolicy<'a>,
}

impl<'a> UseImportPolicy<'a> {
    pub(crate) const fn std_globs_and_paths(allowed_paths: &'a [&'a [&'a str]]) -> Self {
        Self {
            allowed_paths,
            glob_policy: GlobAllowPolicy::StartsWith(STD_GLOB_ROOTS),
        }
    }
}

pub(crate) fn check_crate_helper_shadowing(
    parsed: &ParsedSource,
    file_label: &str,
    symbols: &[&str],
    policy: FnDefPolicy,
    guidance: &str,
) -> Result<(), String> {
    let allowed_paths: Vec<[&str; 2]> = symbols.iter().map(|&sym| ["crate", sym]).collect();
    let allowed_slices: Vec<&[&str]> = allowed_paths.iter().map(|p| p.as_slice()).collect();
    check_symbol_shadowing(
        parsed,
        file_label,
        symbols,
        policy,
        UseImportPolicy::std_globs_and_paths(&allowed_slices),
        guidance,
    )
}

pub(crate) fn check_symbol_shadowing(
    parsed: &ParsedSource,
    file_label: &str,
    symbols: &[&str],
    policy: FnDefPolicy,
    import_policy: UseImportPolicy<'_>,
    guidance: &str,
) -> Result<(), String> {
    match policy {
        FnDefPolicy::ForbidAllFnDefs => {
            if symbols.iter().any(|&sym| !parsed.fn_bodies(sym).is_empty()) {
                return Err(format!(
                    "انتهاك التظليل: يُمنع تعريف دالة محلية باسم `{}` في `{file_label}`؛ {guidance}",
                    symbols.join("` أو `")
                ));
            }
        }
        FnDefPolicy::AllowUniqueTopLevelFn => {
            let forbidden_fn_shadow = symbols.iter().any(|&sym| {
                let total = parsed.fn_bodies(sym).len();
                total > 1 || (total == 1 && count_top_level_prod_fn_defs(parsed, sym) != 1)
            });
            if forbidden_fn_shadow {
                return Err(format!(
                    "انتهاك التظليل: يُمنع تكرار أو تظليل الدالة `{}` بدالة متداخلة أو أسلوب في `{file_label}`؛ {guidance}",
                    symbols.join("` أو `")
                ));
            }
        }
        FnDefPolicy::AllowUniqueMethodOrTopLevelFn => {
            if symbols.iter().any(|&sym| parsed.fn_bodies(sym).len() > 1) {
                return Err(format!(
                    "انتهاك التظليل: يُمنع تكرار تعريف الدالة أو الأسلوب `{}` في `{file_label}`؛ {guidance}",
                    symbols.join("` أو `")
                ));
            }
        }
    }
    let use_aliases = parsed.use_aliases();
    if symbols.iter().any(|&sym| use_aliases.contains_key(sym)) {
        return Err(format!(
            "انتهاك التظليل: يُمنع إعادة تسمية استيراد (`use ... as`) باسم `{}` في `{file_label}`؛ {guidance}",
            symbols.join("` أو `")
        ));
    }
    let mut shadowed_use: Option<&str> = None;
    visit_prod_items(&parsed.file().items, &mut |item| {
        if shadowed_use.is_some() {
            return;
        }
        if let Item::Use(u) = item {
            for &sym in symbols {
                if use_tree_shadows_ident(
                    &u.tree,
                    sym,
                    import_policy.allowed_paths,
                    import_policy.glob_policy,
                ) {
                    shadowed_use = Some(sym);
                    return;
                }
            }
        }
    });
    if let Some(sym) = shadowed_use {
        return Err(format!(
            "انتهاك التظليل: يُمنع استيراد `{sym}` من مسار غير مسموح به أو عبر استيراد شمولي غير قياسي في `{file_label}`؛ {guidance}"
        ));
    }
    if symbols
        .iter()
        .any(|&sym| parsed.has_const_or_static_item(sym))
    {
        return Err(format!(
            "انتهاك التظليل: يُمنع تعريف ثابت (`const`) أو متغير ساكن (`static`) باسم `{}` في `{file_label}`؛ {guidance}",
            symbols.join("` أو `")
        ));
    }
    if parsed_has_type_or_macro_shadow(parsed, symbols) {
        return Err(format!(
            "انتهاك التظليل: يُمنع تعريف بنية أو متغير تعداد أو ماكرو (`macro_rules!`) يظلّل `{}` في `{file_label}`؛ {guidance}",
            symbols.join("` أو `")
        ));
    }
    Ok(())
}

pub(crate) fn check_fn_local_shadowing(
    body: &FnBody<'_>,
    fn_label: &str,
    symbols: &[&str],
) -> Result<(), String> {
    if symbols.iter().any(|&sym| body.has_local_binding(sym)) {
        return Err(format!(
            "انتهاك التظليل: يُمنع ربط متغير أو إغلاق محلي باسم `{}` داخل `{fn_label}`.",
            symbols.join("` أو `")
        ));
    }
    Ok(())
}
