//! فاحص تظليل رموز MMIO بالتدفق المباشر لتيار الرموز (دون تجميع `Vec<TokenTree>` أو استنساخ
//! `TokenStream`) مع كشف التظليل عبر الماكرو المُعامَل (`macro_rules! def { ($n:ident) => { fn $n() {} }; }`)
//! ودعم استدعاءات UFCS المتطايرة في Rust 2024 (`<*const T>::read_volatile` / `<*mut T>::write_volatile`).

use proc_macro2::{TokenStream, TokenTree};
use syn::{Expr, Item, Type};

use crate::ParsedSource;
use crate::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use crate::ast::{FnBody, ident_eq, visit_prod_items};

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
pub(super) fn stream_emits_shadow_item(tokens: TokenStream, symbols: &[&str]) -> bool {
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
pub(super) fn parsed_has_type_or_macro_shadow(parsed: &ParsedSource, symbols: &[&str]) -> bool {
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

fn type_is_raw_ptr(ty: &Type) -> bool {
    match ty {
        Type::Ptr(_) => true,
        Type::Group(g) => type_is_raw_ptr(&g.elem),
        Type::Paren(p) => type_is_raw_ptr(&p.elem),
        _ => false,
    }
}

/// يتحقق مما إذا كان جسم الدالة يحتوي استدعاء UFCS مباشرًا على مؤشر خام في Rust 2024،
/// مثل `<*const u32>::read_volatile(ptr)` أو `<*mut u32>::write_volatile(ptr, val)`.
pub(crate) fn body_has_ufcs_ptr_volatile_call(body: &FnBody<'_>, intrinsic: &str) -> bool {
    walk_block_prunable(body.block(), true, |ev, _| match ev {
        AstEvent::Expr(Expr::Call(ec)) => {
            if let Expr::Path(ep) = ec.func.as_ref()
                && let Some(qself) = &ep.qself
                && type_is_raw_ptr(&qself.ty)
                && ep
                    .path
                    .segments
                    .last()
                    .is_some_and(|seg| ident_eq(&seg.ident, intrinsic))
            {
                WalkAction::Break
            } else {
                WalkAction::Continue
            }
        }
        _ => WalkAction::Continue,
    })
}
