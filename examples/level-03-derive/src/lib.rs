//! حزمة ماكرو إجرائي (`proc-macro = true`) للمستوى 3 (درس 3.4).

use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, DeriveInput};

/// يولّد دالة `pub fn type_name() -> &'static str` تعيد اسم الهيكل أو التعداد وقت الترجمة.
#[proc_macro_derive(TypeName)]
pub fn derive_type_name(input: TokenStream) -> TokenStream {
    let ast = parse_macro_input!(input as DeriveInput);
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
