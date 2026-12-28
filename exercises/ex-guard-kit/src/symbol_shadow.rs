//! فاحص تظليل الرموز (MMIO / zeroize) بالتدفق المباشر لتيار الرموز مع كشف التظليل
//! عبر الماكرو المُعامَل (`macro_rules! def { ($n:ident) => { fn $n() {} }; }`).

use proc_macro2::{TokenStream, TokenTree};
use syn::{Item, UseTree};

use crate::ParsedSource;
use ex_ast_core::ast::{FnBody, attrs_is_false_in_prod, ident_eq, ident_name, visit_prod_items};

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrevToken {
    None,
    ItemKw,
    AsKw,
}

fn is_item_decl_kw(ident: &proc_macro2::Ident) -> bool {
    ident == "fn" || ident == "struct" || ident == "const" || ident == "static" || ident == "type"
}

/// يفحص تيار رموز بالتدفق المباشر (O(1) ذاكرة إضافية لكل مستوى تداخل) دون تخصيص `Vec<TokenTree>`
/// لكشف إعلان عنصر (`fn`/`struct`/`const`/`static`/`type`) أو إعادة تسمية (`as <sym>`) يظلّل أحد الرموز.
pub(crate) fn stream_emits_shadow_item(tokens: TokenStream, symbols: &[&str]) -> bool {
    let mut prev = PrevToken::None;
    for tt in tokens {
        match tt {
            TokenTree::Group(g) => {
                if stream_emits_shadow_item(g.stream(), symbols) {
                    return true;
                }
                prev = PrevToken::None;
            }
            TokenTree::Ident(id) => {
                if matches!(prev, PrevToken::ItemKw | PrevToken::AsKw)
                    && symbols.iter().any(|&sym| ident_eq(&id, sym))
                {
                    return true;
                }
                if is_item_decl_kw(&id) {
                    prev = PrevToken::ItemKw;
                } else if id == "as" {
                    prev = PrevToken::AsKw;
                } else {
                    prev = PrevToken::None;
                }
            }
            TokenTree::Punct(_) | TokenTree::Literal(_) => {
                prev = PrevToken::None;
            }
        }
    }
    false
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
                if !mac.mac.tokens.is_empty()
                    && stream_emits_shadow_item(mac.mac.tokens.clone(), symbols)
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

fn use_tree_shadows_std_ident(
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
            prefix.push(ident_name(&p.ident));
            let shadowed =
                use_tree_shadows_std_ident(&p.tree, target_ident, allowed_std_paths, prefix);
            prefix.pop();
            shadowed
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|item| use_tree_shadows_std_ident(item, target_ident, allowed_std_paths, prefix)),
        UseTree::Name(n) => {
            if n.ident == "self" {
                prefix.last().is_some_and(|last| last == target_ident) && !path_is_allowed(prefix)
            } else if ident_eq(&n.ident, target_ident) {
                prefix.push(ident_name(&n.ident));
                let shadowed = !path_is_allowed(prefix);
                prefix.pop();
                shadowed
            } else {
                false
            }
        }
        UseTree::Rename(r) => {
            if !ident_eq(&r.rename, target_ident) {
                return false;
            }
            if r.ident == "self" {
                !path_is_allowed(prefix)
            } else {
                prefix.push(ident_name(&r.ident));
                let shadowed = !path_is_allowed(prefix);
                prefix.pop();
                shadowed
            }
        }
        UseTree::Glob(_) => !matches!(
            prefix.first().map(String::as_str),
            Some("std" | "core" | "alloc")
        ),
    }
}

pub(crate) fn check_std_use_shadowing(
    parsed: &ParsedSource,
    file_label: &str,
    target_ident: &str,
    allowed_std_paths: &[&[&str]],
    guidance: &str,
) -> Result<(), String> {
    let mut shadowed = false;
    visit_prod_items(&parsed.file().items, &mut |item| {
        if shadowed {
            return;
        }
        if let Item::Use(u) = item {
            let mut prefix = Vec::new();
            if use_tree_shadows_std_ident(&u.tree, target_ident, allowed_std_paths, &mut prefix) {
                shadowed = true;
            }
        }
    });
    if shadowed {
        return Err(format!(
            "انتهاك التظليل: يُمنع استيراد `{target_ident}` من مسار غير قياسي في `{file_label}`؛ {guidance}"
        ));
    }
    Ok(())
}

pub(crate) fn check_symbol_shadowing(
    parsed: &ParsedSource,
    file_label: &str,
    symbols: &[&str],
    policy: FnDefPolicy,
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
    }
    let use_aliases = parsed.use_aliases();
    if symbols.iter().any(|&sym| use_aliases.contains_key(sym)) {
        return Err(format!(
            "انتهاك التظليل: يُمنع إعادة تسمية استيراد (`use ... as`) باسم `{}` في `{file_label}`؛ {guidance}",
            symbols.join("` أو `")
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
