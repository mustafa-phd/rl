use ex_guard_audit::{
    AuditContext, ParsedSource, audit_ebpf_unchecked_data_add, audit_extern_c_requires_catch_unwind,
};

#[test]
fn inactive_cfg_attr_no_std_predicates_do_not_disable_extern_c_guard() {
    let bypasses = [
        (
            "cfg_attr(doc, no_std)",
            r#"
#![cfg_attr(doc, no_std)]
pub extern "C" fn f() -> i32 { 1 }
"#,
        ),
        (
            "cfg_attr(miri, no_std)",
            r#"
#![cfg_attr(miri, no_std)]
pub extern "C" fn f() -> i32 { 1 }
"#,
        ),
        (
            "cfg_attr(windows, no_std)",
            r#"
#![cfg_attr(windows, no_std)]
pub extern "C" fn f() -> i32 { 1 }
"#,
        ),
        (
            "cfg_attr(feature = \"no_std\", no_std)",
            r#"
#![cfg_attr(feature = "no_std", no_std)]
pub extern "C" fn f() -> i32 { 1 }
"#,
        ),
    ];

    for (label, src) in bypasses {
        let parsed = ParsedSource::parse(src).expect("parse bypass");
        let findings = audit_extern_c_requires_catch_unwind(&AuditContext::new(&parsed));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "extern_c_missing_catch_unwind"),
            "{label} must NOT disable extern_c_catch_unwind: {findings:?}"
        );
    }

    // Positive controls: genuine no_std crates must remain exempt.
    let valid_no_std = [
        (
            "direct #![no_std]",
            r#"
#![no_std]
pub extern "C" fn f() -> i32 { 1 }
"#,
        ),
        (
            "production #![cfg_attr(not(test), no_std)]",
            r#"
#![cfg_attr(not(test), no_std)]
pub extern "C" fn f() -> i32 { 1 }
"#,
        ),
    ];
    for (label, src) in valid_no_std {
        let parsed = ParsedSource::parse(src).expect("parse valid no_std");
        let findings = audit_extern_c_requires_catch_unwind(&AuditContext::new(&parsed));
        assert!(
            findings.is_empty(),
            "{label} should exempt extern_c_catch_unwind: {findings:?}"
        );
    }
}

#[test]
fn trait_default_extern_c_method_requires_catch_unwind() {
    let bypass = r#"
pub trait FfiCallback {
    extern "C" fn on_event(x: i32) -> i32 {
        x + 1
    }
}
"#;
    let parsed = ParsedSource::parse(bypass).expect("parse trait default bypass");
    let findings = audit_extern_c_requires_catch_unwind(&AuditContext::new(&parsed));
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "extern_c_missing_catch_unwind" && f.item_name == "on_event"),
        "unguarded trait default extern \"C\" fn must be flagged: {findings:?}"
    );

    let valid = r#"
pub trait FfiCallback {
    extern "C" fn on_event(x: i32) -> i32 {
        std::panic::catch_unwind(|| x + 1).unwrap_or(-1)
    }
}
"#;
    let parsed_valid = ParsedSource::parse(valid).expect("parse guarded trait default");
    let valid_findings = audit_extern_c_requires_catch_unwind(&AuditContext::new(&parsed_valid));
    assert!(
        valid_findings.is_empty(),
        "guarded trait default extern \"C\" fn must pass: {valid_findings:?}"
    );
}

#[test]
fn ebpf_unchecked_data_add_catches_all_7_indirect_forms() {
    let bypasses = [
        (
            "UFCS XdpContext::data",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    let d = XdpContext::data(ctx);
    d + 14
}
"#,
        ),
        (
            "core::ops::Add::add",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    core::ops::Add::add(ctx.data(), 14)
}
"#,
        ),
        (
            "block expression",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    let d = {
        let inner = ctx.data();
        inner
    };
    d + 14
}
"#,
        ),
        (
            "tuple field indexing",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    let pair = (ctx.data(), ctx.data_end());
    pair.0 + 14
}
"#,
        ),
        (
            "deref/ref chain",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    let d = ctx.data();
    let r = &&d;
    **r + 14
}
"#,
        ),
        (
            "if expression",
            r#"
pub fn xdp(ctx: &XdpContext, flag: bool) -> usize {
    let d = if flag { ctx.data() } else { 0 };
    d + 14
}
"#,
        ),
        (
            "statement macro",
            r#"
macro_rules! add_hdr {
    ($d:expr) => {
        let _next = $d + 14;
    };
}
pub fn xdp(ctx: &XdpContext) {
    let d = ctx.data();
    add_hdr!(d);
}
"#,
        ),
    ];

    for (label, src) in bypasses {
        let parsed = ParsedSource::parse(src).expect("parse ebpf bypass");
        let findings = audit_ebpf_unchecked_data_add(&AuditContext::new(&parsed));
        assert!(
            findings.iter().any(|f| f.kind == "ebpf_unchecked_data_add"),
            "eBPF bypass `{label}` must be flagged: {findings:?}"
        );
    }

    // Positive controls: checked_add and untainted tuple slot must pass.
    let valid = r#"
pub fn xdp_safe(ctx: &XdpContext) -> Option<usize> {
    let pair = (XdpContext::data(ctx), ctx.data_end());
    let _untainted_offset = pair.1 + 4;
    let next = pair.0.checked_add(14)?;
    if next > pair.1 { None } else { Some(next) }
}
"#;
    let parsed_valid = ParsedSource::parse(valid).expect("parse valid ebpf");
    let valid_findings = audit_ebpf_unchecked_data_add(&AuditContext::new(&parsed_valid));
    assert!(
        valid_findings.is_empty(),
        "checked_add and untainted tuple field must pass: {valid_findings:?}"
    );
}

#[test]
fn ebpf_unchecked_data_add_catches_tuple_rest_block_and_field_assign_bypasses() {
    let bypasses = [
        (
            "tuple rest destructuring from bound tuple",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    let pair = (0usize, ctx.data());
    let (.., d) = pair;
    d + 14
}
"#,
        ),
        (
            "tuple rest prefix and suffix from bound triple",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    let triple = (ctx.data(), 0usize, ctx.data_end());
    let (d, ..) = triple;
    d + 14
}
"#,
        ),
        (
            "nested tuple rest destructuring",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    let nested = ((0usize, ctx.data()), 1usize);
    let ((.., d), ..) = nested;
    d + 14
}
"#,
        ),
        (
            "block-expression reassignment with semicolon",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    let mut d = 0usize;
    let _ = {
        d = ctx.data();
    };
    d + 14
}
"#,
        ),
        (
            "block-expression reassignment tail value",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    let d = {
        let mut inner = 0usize;
        inner = ctx.data();
        inner
    };
    d + 14
}
"#,
        ),
        (
            "tuple field assignment",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    let mut t = (0usize, 0usize);
    t.1 = ctx.data();
    t.1 + 14
}
"#,
        ),
        (
            "nested tuple field assignment",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    let mut t = ((0usize, 0usize), 0usize);
    t.0.1 = ctx.data();
    t.0.1 + 14
}
"#,
        ),
        (
            "tuple destructuring assignment",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    let mut a = 0usize;
    let mut b = 0usize;
    (a, b) = (0usize, ctx.data());
    let _ = a;
    b + 14
}
"#,
        ),
        (
            "conditional block reassignment with clean else",
            r#"
pub fn xdp(ctx: &XdpContext, flag: bool) -> usize {
    let d = {
        let mut v = 0usize;
        if flag {
            v = ctx.data();
        } else {
            v = 0;
        }
        v
    };
    d + 14
}
"#,
        ),
    ];

    for (label, src) in bypasses {
        let parsed = ParsedSource::parse(src).expect("parse ebpf bypass");
        let findings = audit_ebpf_unchecked_data_add(&AuditContext::new(&parsed));
        assert!(
            findings.iter().any(|f| f.kind == "ebpf_unchecked_data_add"),
            "eBPF bypass `{label}` must be flagged: {findings:?}"
        );
    }
}

#[test]
fn ebpf_unchecked_data_add_allows_untainted_tuple_siblings_and_checked_add() {
    // Positive controls: untainted sibling tuple slots and checked_add remain clean.
    let valid_controls = [
        (
            "untainted sibling after tuple field assign",
            r#"
pub fn xdp_safe(ctx: &XdpContext) -> Option<usize> {
    let mut t = (0usize, 0usize);
    t.1 = ctx.data();
    let _ok = t.0 + 4;
    let next = t.1.checked_add(14)?;
    if next > ctx.data_end() { None } else { Some(next) }
}
"#,
        ),
        (
            "checked_add after tuple rest and block assign",
            r#"
pub fn xdp_safe(ctx: &XdpContext, flag: bool) -> Option<usize> {
    let pair = (0usize, ctx.data());
    let (clean, ..) = pair;
    let _ok = clean + 4;
    let mut d = 0usize;
    let _ = {
        if flag {
            d = ctx.data();
        }
    };
    let next = d.checked_add(14)?;
    if next > ctx.data_end() { None } else { Some(next) }
}
"#,
        ),
    ];

    for (label, src) in valid_controls {
        let parsed = ParsedSource::parse(src).expect("parse valid ebpf control");
        let findings = audit_ebpf_unchecked_data_add(&AuditContext::new(&parsed));
        assert!(
            findings.is_empty(),
            "eBPF positive control `{label}` must pass: {findings:?}"
        );
    }
}

#[test]
fn ebpf_unchecked_data_add_catches_wrapping_unchecked_struct_and_array_bypasses() {
    let bypasses = [
        (
            "wrapping_add method on tainted data",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    let d = ctx.data();
    d.wrapping_add(14)
}
"#,
        ),
        (
            "unchecked_add method on tainted data",
            r#"
pub unsafe fn xdp(ctx: &XdpContext) -> usize {
    let d = ctx.data();
    unsafe { d.unchecked_add(14) }
}
"#,
        ),
        (
            "UFCS usize::wrapping_add on ctx.data()",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    usize::wrapping_add(ctx.data(), 14)
}
"#,
        ),
        (
            "UFCS usize::unchecked_add on tainted var",
            r#"
pub unsafe fn xdp(ctx: &XdpContext) -> usize {
    let d = ctx.data();
    unsafe { usize::unchecked_add(d, 14) }
}
"#,
        ),
        (
            "named struct field taint from literal",
            r#"
struct Wrap { ptr: usize }
pub fn xdp(ctx: &XdpContext) -> usize {
    let w = Wrap { ptr: ctx.data() };
    w.ptr + 14
}
"#,
        ),
        (
            "named struct field taint via field assignment",
            r#"
struct Wrap { ptr: usize }
pub fn xdp(ctx: &XdpContext) -> usize {
    let mut w = Wrap { ptr: 0 };
    w.ptr = ctx.data();
    w.ptr + 14
}
"#,
        ),
        (
            "array literal index taint",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    let arr = [ctx.data(), 0usize];
    arr[0] + 14
}
"#,
        ),
        (
            "array repeat index taint",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    let arr = [ctx.data(); 2];
    arr[1] + 14
}
"#,
        ),
        (
            "array element assignment taint",
            r#"
pub fn xdp(ctx: &XdpContext) -> usize {
    let mut arr = [0usize; 2];
    arr[1] = ctx.data();
    arr[1] + 14
}
"#,
        ),
    ];

    for (label, src) in bypasses {
        let parsed = ParsedSource::parse(src).expect("parse ebpf bypass");
        let findings = audit_ebpf_unchecked_data_add(&AuditContext::new(&parsed));
        assert!(
            findings.iter().any(|f| f.kind == "ebpf_unchecked_data_add"),
            "eBPF bypass `{label}` must be flagged: {findings:?}"
        );
    }

    let valid_controls = [(
        "clean wrapping_add and struct/array without ctx.data()",
        r#"
struct Wrap { ptr: usize }
pub fn xdp_safe(ctx: &XdpContext) -> Option<usize> {
    let clean = 1usize;
    let _ = clean.wrapping_add(14);
    let w = Wrap { ptr: ctx.data() };
    let arr = [ctx.data(), 0usize];
    let a = w.ptr.checked_add(14)?;
    let b = arr[0].checked_add(14)?;
    if a > ctx.data_end() || b > ctx.data_end() { None } else { Some(a) }
}
"#,
    )];
    for (label, src) in valid_controls {
        let parsed = ParsedSource::parse(src).expect("parse valid ebpf control");
        let findings = audit_ebpf_unchecked_data_add(&AuditContext::new(&parsed));
        assert!(
            findings.is_empty(),
            "eBPF positive control `{label}` must pass: {findings:?}"
        );
    }
}

#[test]
fn ebpf_unchecked_data_add_does_not_taint_clean_tuples_in_non_ebpf_structs() {
    let clean_non_ebpf = r#"
pub struct InlineQueryParams<'a> {
    inline: [(&'a str, &'a str); 8],
    inline_len: usize,
}
impl<'a> InlineQueryParams<'a> {
    fn push(&mut self, key: &'a str, value: &'a str) {
        if self.inline_len < 8 {
            self.inline[self.inline_len] = (key, value);
            self.inline_len += 1;
        }
    }
}
struct Holder {
    pair: (usize, usize),
    len: usize,
}
pub fn clean_struct_and_array_tuples(a: usize, b: usize) -> usize {
    let mut h = Holder { pair: (a, b), len: 0 };
    h.len += 1;
    let arr = [(a, b); 2];
    arr[0].0 + h.len
}
"#;
    let parsed_clean = ParsedSource::parse(clean_non_ebpf).expect("parse clean non-ebpf");
    let clean_findings = audit_ebpf_unchecked_data_add(&AuditContext::new(&parsed_clean));
    assert!(
        clean_findings.is_empty(),
        "clean tuple assignments/literals must not falsely trigger ebpf-bounds: {clean_findings:?}"
    );

    let tainted_tuple_into_array = r#"
pub struct Ring {
    slots: [(usize, usize); 4],
    len: usize,
}
impl Ring {
    fn push_xdp(&mut self, ctx: &XdpContext) -> usize {
        self.slots[self.len] = (ctx.data(), ctx.data_end());
        self.slots[0].0 + 14
    }
}
"#;
    let parsed_tainted =
        ParsedSource::parse(tainted_tuple_into_array).expect("parse tainted tuple array");
    let tainted_findings = audit_ebpf_unchecked_data_add(&AuditContext::new(&parsed_tainted));
    assert!(
        tainted_findings
            .iter()
            .any(|f| f.kind == "ebpf_unchecked_data_add"),
        "tainted tuple assigned into array element must still be flagged: {tainted_findings:?}"
    );
}
