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
