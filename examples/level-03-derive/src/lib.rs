//! حزمة الماكروز الإجرائية (`proc-macro = true`) للمستوى 3 (درس 3.4):
//! - `#[derive(TypeName)]`: ماكرو اشتقاق يحافظ على الـ Generics عبر `split_for_impl()` ويرفض `union` بـ `syn::Error::new_spanned`.
//! - `#[audit_call("tag")]`: ماكرو سمة (`#[proc_macro_attribute]`) يتحقق من الوسم بـ `syn::Error::new_spanned` ويزوّد الدالة بعدّاد ذري (`AtomicUsize`) ودالة استعلام مرافقة `<fn>_audit_info()`.
//! - `route_table! { ... }`: ماكرو دالّي (`#[proc_macro]`) بمحلّل `syn::parse::Parse` مخصّص يولّد موجّه `match` صفري التكلفة.
//!
//! # رفض وسم فارغ في `#[audit_call]` بتشخيص دقيق الموضع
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

use proc_macro::TokenStream;
use quote::{format_ident, quote};
use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::{parse_macro_input, Data, DeriveInput, Ident, ItemFn, LitStr, Token};

/// يولّد دالة `pub fn type_name() -> &'static str` تعيد اسم الهيكل أو التعداد وقت الترجمة.
#[proc_macro_derive(TypeName)]
pub fn derive_type_name(input: TokenStream) -> TokenStream {
    let ast = parse_macro_input!(input as DeriveInput);
    if let Data::Union(u) = &ast.data {
        return syn::Error::new_spanned(u.union_token, "TypeName لا يدعم union")
            .to_compile_error()
            .into();
    }

    let name = &ast.ident;
    let (impl_generics, ty_generics, where_clause) = ast.generics.split_for_impl();

    quote! {
        impl #impl_generics #name #ty_generics #where_clause {
            pub fn type_name() -> &'static str {
                stringify!(#name)
            }
        }
    }
    .into()
}

/// ماكرو سمة (`#[proc_macro_attribute]`) يزوّد الدالة بعدّاد استدعاءات ذري (`AtomicUsize`)
/// ودالة استعلام مرافقة `<fn_name>_audit_info() -> (&'static str, usize)` مع الحفاظ على توقيع الدالة الكامل.
#[proc_macro_attribute]
pub fn audit_call(attr: TokenStream, item: TokenStream) -> TokenStream {
    let tag = parse_macro_input!(attr as LitStr);
    if tag.value().trim().is_empty() {
        return syn::Error::new_spanned(&tag, "وسم audit_call لا يجوز أن يكون فارغًا")
            .to_compile_error()
            .into();
    }

    let func = parse_macro_input!(item as ItemFn);
    let attrs = &func.attrs;
    let vis = &func.vis;
    let sig = &func.sig;
    let block = &func.block;
    let fn_name = &sig.ident;
    let counter_ident = format_ident!(
        "__AUDIT_CALL_COUNT_{}",
        fn_name
            .to_string()
            .trim_start_matches("r#")
            .to_ascii_uppercase()
    );
    let info_fn = format_ident!("{}_audit_info", fn_name);

    quote! {
        #[doc(hidden)]
        static #counter_ident: ::std::sync::atomic::AtomicUsize =
            ::std::sync::atomic::AtomicUsize::new(0);

        #[allow(dead_code)]
        #vis fn #info_fn() -> (&'static str, usize) {
            (
                #tag,
                #counter_ident.load(::std::sync::atomic::Ordering::Relaxed),
            )
        }

        #(#attrs)*
        #vis #sig {
            #counter_ident.fetch_add(1, ::std::sync::atomic::Ordering::Relaxed);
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
        if !entry.path.value().starts_with('/') {
            return syn::Error::new_spanned(&entry.path, "مسار التوجيه يجب أن يبدأ بـ '/'")
                .to_compile_error()
                .into();
        }
        let path = &entry.path;
        let handler = &entry.handler;
        arms.push(quote! { (#method_str, #path) => Some(#handler()), });
    }

    quote! {
        |method: &str, path: &str| match (method, path) {
            #(#arms)*
            _ => None,
        }
    }
    .into()
}
