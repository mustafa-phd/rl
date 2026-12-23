//! حزمة الماكروز الإجرائية (`proc-macro = true`) للمستوى 3 (درس 3.4):
//! - `#[derive(TypeName)]`: ماكرو اشتقاق يحافظ على الـ Generics عبر `split_for_impl()` ويرفض `union` بـ `syn::Error::new_spanned`.
//! - `#[audit_call("tag")]`: ماكرو سمة (`#[proc_macro_attribute]`) يتحقق من الوسم بـ `syn::Error::new_spanned` ويزوّد الدالة بعدّاد ذري (`AtomicUsize`) ودالة استعلام مرافقة `<fn>_audit_info()`.
//! - `route_table! { ... }`: ماكرو دالّي (`#[proc_macro]`) بمحلّل `syn::parse::Parse` مخصّص يولّد موجّه `match` صفري التكلفة.
//!
//! # رفض وسم فارغ في `#[audit_call]` بتشخيص دقيق الموضع
//! verify: uncoded-compile-fail
//! ```compile_fail
//! use level_03_derive::audit_call;
//!
//! #[audit_call("   ")]
//! fn sensitive_op() -> u32 {
//!     42
//! }
//! fn main() { let _ = sensitive_op(); }
//! ```
//!
//! # رفض طريقة HTTP غير مدعومة في `route_table!` بتشخيص دقيق الموضع
//! verify: uncoded-compile-fail
//! ```compile_fail
//! use level_03_derive::route_table;
//!
//! fn ok() -> &'static str { "ok" }
//! fn main() {
//!     let _router = route_table! {
//!         TRACE "/health" => ok;
//!     };
//! }
//! ```
//!
//! # رفض مسار لا يبدأ بـ `/` في `route_table!`
//! verify: uncoded-compile-fail
//! ```compile_fail
//! use level_03_derive::route_table;
//!
//! fn ok() -> &'static str { "ok" }
//! fn main() {
//!     let _router = route_table! {
//!         GET "health" => ok;
//!     };
//! }
//! ```

#![forbid(unsafe_code)]

use std::collections::HashSet;

use proc_macro::TokenStream;
use quote::{format_ident, quote};
use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::{Data, DeriveInput, Ident, ItemFn, LitStr, Token, parse_macro_input};

/// يولّد دالة `pub fn type_name() -> &'static str` تعيد اسم الهيكل أو التعداد وقت الترجمة
/// مع إزالة بادئة المعرّفات الخام (`r#`) إن وُجدت.
#[proc_macro_derive(TypeName)]
pub fn derive_type_name(input: TokenStream) -> TokenStream {
    let ast = parse_macro_input!(input as DeriveInput);
    if let Data::Union(u) = &ast.data {
        return syn::Error::new_spanned(u.union_token, "TypeName لا يدعم union")
            .to_compile_error()
            .into();
    }

    let name = &ast.ident;
    let name_str = name.to_string();
    let clean_name = name_str.strip_prefix("r#").unwrap_or(&name_str);
    let (impl_generics, ty_generics, where_clause) = ast.generics.split_for_impl();

    quote! {
        impl #impl_generics #name #ty_generics #where_clause {
            pub fn type_name() -> &'static str {
                #clean_name
            }
        }
    }
    .into()
}

/// ماكرو سمة (`#[proc_macro_attribute]`) يزوّد الدالة الحرّة بعدّاد استدعاءات ذري (`AtomicUsize`)
/// ودالة استعلام مرافقة `<fn_name>_audit_info() -> (&'static str, usize)` مع الحفاظ على توقيع الدالة الكامل
/// وتمرير سمات `#[cfg(...)]`.
///
/// ملاحظات:
/// - مخصّص للدوال الحرّة (وليس لتوابع `impl`) لأنه يولّد دالة مرافقة في نفس النطاق.
/// - يرفض `const fn` لأن العدّاد الذري يعمل وقت التشغيل فقط.
/// - مع `async fn` يزداد العدّاد عند أول استدعاء لـ `poll` على الـ `Future` المُعاد.
#[proc_macro_attribute]
pub fn audit_call(attr: TokenStream, item: TokenStream) -> TokenStream {
    let tag = parse_macro_input!(attr as LitStr);
    if tag.value().trim().is_empty() {
        return syn::Error::new_spanned(&tag, "وسم audit_call لا يجوز أن يكون فارغًا")
            .to_compile_error()
            .into();
    }

    let func = parse_macro_input!(item as ItemFn);
    if let Some(constness) = &func.sig.constness {
        return syn::Error::new_spanned(
            constness,
            "audit_call لا يدعم الدوال الثابتة (const fn) لأن العدّاد الذري يعمل وقت التشغيل فقط",
        )
        .to_compile_error()
        .into();
    }

    let attrs = &func.attrs;
    let cfg_attrs: Vec<_> = attrs
        .iter()
        .filter(|attr| attr.path().is_ident("cfg"))
        .collect();
    let vis = &func.vis;
    let sig = &func.sig;
    let block = &func.block;
    let fn_name = &sig.ident;
    let raw_fn_name = fn_name.to_string();
    let clean_fn_name = raw_fn_name.trim_start_matches("r#");
    let audit_mod = format_ident!("__audit_call_state_{}", clean_fn_name);
    let info_fn = format_ident!("{}_audit_info", clean_fn_name);

    quote! {
        #(#cfg_attrs)*
        #[doc(hidden)]
        #[allow(non_snake_case)]
        mod #audit_mod {
            pub(super) static COUNT: ::core::sync::atomic::AtomicUsize =
                ::core::sync::atomic::AtomicUsize::new(0);
        }

        #(#cfg_attrs)*
        #[allow(dead_code)]
        #vis fn #info_fn() -> (&'static str, usize) {
            (
                #tag,
                #audit_mod::COUNT.load(::core::sync::atomic::Ordering::Relaxed),
            )
        }

        #(#attrs)*
        #vis #sig {
            #audit_mod::COUNT.fetch_add(1, ::core::sync::atomic::Ordering::Relaxed);
            #block
        }
    }
    .into()
}

struct RouteEntry {
    method: Ident,
    path: LitStr,
    handler: Ident,
}

impl Parse for RouteEntry {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let method: Ident = input.parse()?;
        let path: LitStr = input.parse()?;
        input.parse::<Token![=>]>()?;
        let handler: Ident = input.parse()?;
        Ok(Self {
            method,
            path,
            handler,
        })
    }
}

struct RouteTable {
    entries: Punctuated<RouteEntry, Token![;]>,
}

impl Parse for RouteTable {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        Ok(Self {
            entries: Punctuated::parse_terminated(input)?,
        })
    }
}

/// ماكرو دالّي (`#[proc_macro]`) يحوّل جدول توجيه `METHOD "/path" => handler;` إلى دالة `match` صفرية التكلفة.
#[proc_macro]
pub fn route_table(input: TokenStream) -> TokenStream {
    let table = parse_macro_input!(input as RouteTable);
    let mut arms = Vec::with_capacity(table.entries.len());
    let mut seen = HashSet::with_capacity(table.entries.len());

    for entry in &table.entries {
        let method_str = entry.method.to_string();
        if !matches!(method_str.as_str(), "GET" | "POST" | "PUT" | "DELETE") {
            return syn::Error::new_spanned(
                &entry.method,
                "طريقة HTTP غير مدعومة (المسموح: GET, POST, PUT, DELETE)",
            )
            .to_compile_error()
            .into();
        }
        let path_val = entry.path.value();
        if !path_val.starts_with('/') {
            return syn::Error::new_spanned(&entry.path, "مسار التوجيه يجب أن يبدأ بـ '/'")
                .to_compile_error()
                .into();
        }
        if !seen.insert((method_str.clone(), path_val)) {
            return syn::Error::new_spanned(
                &entry.path,
                "مسار مكرّر في جدول التوجيه (نفس الطريقة والمسار)",
            )
            .to_compile_error()
            .into();
        }
        let path = &entry.path;
        let handler = &entry.handler;
        arms.push(quote! { (#method_str, #path) => ::core::option::Option::Some(#handler()), });
    }

    quote! {
        |method: &str, path: &str| match (method, path) {
            #(#arms)*
            _ => ::core::option::Option::None,
        }
    }
    .into()
}
