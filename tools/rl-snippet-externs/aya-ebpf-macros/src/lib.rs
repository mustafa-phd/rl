#![forbid(unsafe_code)]

//! Minimal host-compilable attribute-macro shims for `aya_ebpf::macros`.
//!
//! These identity attribute macros exist solely so `aya-ebpf` lesson snippets
//! compile cleanly on host targets during course verification without requiring
//! a `bpfel-unknown-none` toolchain.

extern crate proc_macro;

use proc_macro::TokenStream;

/// Host shim for `aya_ebpf::macros::map`.
#[proc_macro_attribute]
pub fn map(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
}

/// Host shim for `aya_ebpf::macros::xdp`.
#[proc_macro_attribute]
pub fn xdp(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
}

/// Host shim for `aya_ebpf::macros::tracepoint`.
#[proc_macro_attribute]
pub fn tracepoint(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
}
