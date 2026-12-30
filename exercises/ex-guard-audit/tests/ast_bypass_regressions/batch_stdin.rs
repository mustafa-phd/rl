use super::super::run_batch_stdin;

const SECURITY_BYPASS_CASES: &[(&str, &str, &str, &str)] = &[
    // 1-3: inactive cfg_attr no_std predicates
    (
        "cfg_doc",
        r#"#![cfg_attr(doc, no_std)] pub extern "C" fn f() -> i32 { 1 }"#,
        "extern_c_catch_unwind",
        "extern_c_missing_catch_unwind",
    ),
    (
        "cfg_miri",
        r#"#![cfg_attr(miri, no_std)] pub extern "C" fn f() -> i32 { 1 }"#,
        "extern_c_catch_unwind",
        "extern_c_missing_catch_unwind",
    ),
    (
        "cfg_windows",
        r#"#![cfg_attr(windows, no_std)] pub extern "C" fn f() -> i32 { 1 }"#,
        "extern_c_catch_unwind",
        "extern_c_missing_catch_unwind",
    ),
    // 4: Item::Trait default extern "C" method
    (
        "trait_extern_c",
        r#"pub trait Cb { extern "C" fn on_event() -> i32 { 1 } }"#,
        "extern_c_catch_unwind",
        "extern_c_missing_catch_unwind",
    ),
    // 5-11: 7 eBPF unchecked data() add forms
    (
        "ebpf_ufcs_data",
        r#"pub fn xdp(ctx: &XdpContext) -> usize { XdpContext::data(ctx) + 14 }"#,
        "ebpf_unchecked_data_add",
        "ebpf_unchecked_data_add",
    ),
    (
        "ebpf_add_trait",
        r#"pub fn xdp(ctx: &XdpContext) -> usize { core::ops::Add::add(ctx.data(), 14) }"#,
        "ebpf_unchecked_data_add",
        "ebpf_unchecked_data_add",
    ),
    (
        "ebpf_block_expr",
        r#"pub fn xdp(ctx: &XdpContext) -> usize { let d = { ctx.data() }; d + 14 }"#,
        "ebpf_unchecked_data_add",
        "ebpf_unchecked_data_add",
    ),
    (
        "ebpf_tuple_field",
        r#"pub fn xdp(ctx: &XdpContext) -> usize { let t = (ctx.data(), 0usize); t.0 + 14 }"#,
        "ebpf_unchecked_data_add",
        "ebpf_unchecked_data_add",
    ),
    (
        "ebpf_deref_ref",
        r#"pub fn xdp(ctx: &XdpContext) -> usize { let d = ctx.data(); let r = &d; *r + 14 }"#,
        "ebpf_unchecked_data_add",
        "ebpf_unchecked_data_add",
    ),
    (
        "ebpf_if_expr",
        r#"pub fn xdp(ctx: &XdpContext, ok: bool) -> usize { let d = if ok { ctx.data() } else { 0 }; d + 14 }"#,
        "ebpf_unchecked_data_add",
        "ebpf_unchecked_data_add",
    ),
    (
        "ebpf_stmt_macro",
        r#"macro_rules! bump { ($d:expr) => { let _x = $d + 14; }; } pub fn xdp(ctx: &XdpContext) { let d = ctx.data(); bump!(d); }"#,
        "ebpf_unchecked_data_add",
        "ebpf_unchecked_data_add",
    ),
    // 12-13: macro-generated verifier & prod_panics
    (
        "macro_verifier",
        r#"macro_rules! mk { () => { pub trait TokenVerifier { fn verify(&self) -> bool; } }; } mk!();"#,
        "verifier",
        "unsealed_verifier_trait",
    ),
    (
        "macro_prod_panic",
        r#"macro_rules! boom { ($x:expr) => { $x.unwrap() }; } pub fn run(v: Option<u8>) -> u8 { boom!(v) }"#,
        "prod_panics",
        "prod_unwrap",
    ),
    // 14-18: 5 transport_typestate bypasses
    (
        "quic_trait_impl",
        r#"pub struct QuicConnection { peer_addr: u32 } pub trait Mut { fn m(&mut self, a: u32); } impl Mut for QuicConnection { fn m(&mut self, a: u32) { self.peer_addr = a; } }"#,
        "transport_typestate",
        "transport_quic_peer_addr_mutation",
    ),
    (
        "quic_free_fn",
        r#"pub struct QuicConnection { peer_addr: u32 } pub fn m(c: &mut QuicConnection, a: u32) { c.peer_addr = a; }"#,
        "transport_typestate",
        "transport_quic_peer_addr_mutation",
    ),
    (
        "quic_self_alias",
        r#"pub struct QuicConnection { peer_addr: u32 } impl QuicConnection { pub fn m(&mut self, a: u32) { let this = self; this.peer_addr = a; } }"#,
        "transport_typestate",
        "transport_quic_peer_addr_mutation",
    ),
    (
        "quic_destructure",
        r#"pub struct QuicConnection { peer_addr: u32 } impl QuicConnection { pub fn m(&mut self, a: u32) { let Self { peer_addr, .. } = self; *peer_addr = a; } }"#,
        "transport_typestate",
        "transport_quic_peer_addr_mutation",
    ),
    (
        "quic_aliased_helper",
        r#"pub struct QuicConnection { peer_addr: u32 } impl QuicConnection { fn set_addr(&mut self, a: u32) { self.peer_addr = a; } pub fn m(&mut self, a: u32) { let f = Self::set_addr; f(self, a); } }"#,
        "transport_typestate",
        "transport_quic_peer_addr_mutation",
    ),
    // 19: ZeroizeOnDrop use alias
    (
        "zeroize_alias",
        r#"use zeroize::ZeroizeOnDrop as Zod; pub struct SecretBox<T>(T); impl<T> Zod for SecretBox<T> {}"#,
        "generic_zeroize_on_drop",
        "unbounded_generic_zeroize_on_drop",
    ),
    // 20-21: newtype_privacy single-field named & PhantomData tuple struct
    (
        "newtype_named",
        r#"pub struct ApiKey { pub raw: String }"#,
        "newtype_privacy",
        "public_newtype_field",
    ),
    (
        "newtype_phantom",
        r#"use core::marker::PhantomData; pub struct Token<T>(pub String, PhantomData<T>);"#,
        "newtype_privacy",
        "public_newtype_field",
    ),
];

const NOOP_STUB_CASES: &[(&str, &str)] = &[
    ("stub_unit", "fn main() { () }"),
    ("stub_nested_block", "fn main() { {} }"),
    ("stub_semicolon", "fn main() { ; }"),
];

fn json_escape(src: &str) -> String {
    let mut out = String::with_capacity(src.len() + 16);
    for ch in src.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

#[test]
fn batch_stdin_flags_all_24_ast_bypasses() {
    let mut reqs = Vec::with_capacity(SECURITY_BYPASS_CASES.len() + NOOP_STUB_CASES.len());
    for (id, src, check, _) in SECURITY_BYPASS_CASES {
        reqs.push(format!(
            r#"{{"id":"{id}","source":"{}","checks":["{check}"]}}"#,
            json_escape(src)
        ));
    }
    for (id, src) in NOOP_STUB_CASES {
        reqs.push(format!(
            r#"{{"id":"{id}","source":"{}","checks":["symbol_index"]}}"#,
            json_escape(src)
        ));
    }
    let payload = format!(r#"{{"requests":[{}]}}"#, reqs.join(","));
    let out = run_batch_stdin(&payload);

    for (id, _, _, expected_kind) in SECURITY_BYPASS_CASES {
        assert!(
            out.contains(id) && out.contains(expected_kind),
            "batch case `{id}` must report `{expected_kind}`, got:\n{out}"
        );
    }
    for (id, _) in NOOP_STUB_CASES {
        let marker = format!(r#""id":"{id}""#);
        let start = out
            .find(&marker)
            .unwrap_or_else(|| panic!("missing stub result `{id}` in:\n{out}"));
        let slice = &out[start..(start + 600).min(out.len())];
        assert!(
            slice.contains(r#""is_empty_body":true"#) && slice.contains(r#""is_stub_body":true"#),
            "stub case `{id}` must set is_empty_body:true and is_stub_body:true, got:\n{slice}"
        );
    }
}
