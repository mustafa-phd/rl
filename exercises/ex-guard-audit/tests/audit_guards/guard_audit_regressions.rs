//! Wave 33A regression tests for `ex-guard-audit` (Workstreams 1, 3, 4, and 5).

use std::collections::HashSet;
use std::process::Command;

use ex_guard_audit::{
    AuditContext, ParsedSource, audit_anti_golfing, audit_canonical_ed25519_key,
    audit_contains_key_before_insert, audit_ebpf_unchecked_data_add,
    audit_extern_c_requires_catch_unwind, audit_foreign_mod_ffi, audit_mac_verifier_ct,
    audit_newtype_privacy, audit_prod_panics, audit_safe_raw_ptr_write, audit_ttl_store_hygiene,
};

fn all_ctx(p: &ParsedSource) -> AuditContext<'_> {
    AuditContext::new(p)
}
fn prod_ctx(p: &ParsedSource) -> AuditContext<'_> {
    AuditContext::new(p).with_skip_cfg_test(true)
}

// ---------------------------------------------------------------------------
// Workstream 1: safe_raw_ptr_write with mod-scoped aliases & Self receivers
// ---------------------------------------------------------------------------

#[test]
fn safe_raw_ptr_write_resolves_mod_scoped_aliases_and_self_receivers() {
    let mod_alias_src = r#"
mod inner {
    type RawBytePtr = *mut u8;
    pub fn write_byte(ptr: RawBytePtr) {
        unsafe { *ptr = 42; }
    }
}
"#;
    let parsed = ParsedSource::parse(mod_alias_src).expect("parse");
    let findings = audit_safe_raw_ptr_write(&all_ctx(&parsed));
    assert_eq!(
        findings.len(),
        1,
        "safe fn with mod-scoped raw-pointer alias must produce 1 finding, got: {findings:?}"
    );
    assert_eq!(findings[0].item_name, "write_byte");

    let self_receiver_src = r#"
pub struct RawBuf {
    pub ptr: *mut u8,
}
impl RawBuf {
    pub fn write_self(&mut self) {
        unsafe { *self.ptr = 1; }
    }
    pub fn write_other(other: &Self) {
        unsafe { *other.ptr = 2; }
    }
}
"#;
    let parsed = ParsedSource::parse(self_receiver_src).expect("parse");
    let findings = audit_safe_raw_ptr_write(&all_ctx(&parsed));
    assert_eq!(
        findings.len(),
        2,
        "safe &mut self and &Self methods on public raw-ptr struct must produce 2 findings, got: {findings:?}"
    );

    let nested_impl_src = r#"
pub fn host() {
    struct LocalPtr(pub *mut u8);
    impl LocalPtr {
        pub fn poke(&mut self) {
            unsafe { *self.0 = 9; }
        }
    }
}
"#;
    let parsed = ParsedSource::parse(nested_impl_src).expect("parse");
    let findings = audit_safe_raw_ptr_write(&all_ctx(&parsed));
    assert_eq!(
        findings.len(),
        1,
        "nested impl method inside fn body with pub raw-ptr field must be flagged, got: {findings:?}"
    );
}

#[test]
fn safe_raw_ptr_write_exempts_drop_and_private_field_receivers_but_flags_caller_ptrs() {
    let exempted_src = r#"
use std::pin::Pin;
use std::ptr::NonNull;

pub struct OwnedRawBox<T> {
    ptr: NonNull<T>,
}

impl<T> OwnedRawBox<T> {
    pub fn as_ref_val(&self) -> &T {
        unsafe { self.ptr.as_ref() }
    }
    pub fn as_mut_val(&mut self) -> &mut T {
        unsafe { self.ptr.as_mut() }
    }
    pub fn into_raw_val(self) -> T {
        unsafe { self.ptr.as_ptr().read() }
    }
    pub fn as_pinned(self: Pin<&Self>) -> &T {
        unsafe { self.ptr.as_ref() }
    }
}

impl<T> Drop for OwnedRawBox<T> {
    fn drop(&mut self) {
        unsafe { std::ptr::drop_in_place(self.ptr.as_ptr()); }
    }
}
"#;
    let parsed = ParsedSource::parse(exempted_src).expect("parse");
    let findings = audit_safe_raw_ptr_write(&all_ctx(&parsed));
    assert!(
        findings.is_empty(),
        "Drop::drop and receiver methods on private raw-ptr struct must be exempted, got: {findings:?}"
    );

    let caller_ptr_src = r#"
pub struct OwnedRawBox {
    ptr: *mut u8,
}

impl OwnedRawBox {
    pub fn write_caller(&mut self, caller: *mut u8) {
        unsafe { *caller = 7; }
    }
}
"#;
    let parsed = ParsedSource::parse(caller_ptr_src).expect("parse");
    let findings = audit_safe_raw_ptr_write(&all_ctx(&parsed));
    assert_eq!(
        findings.len(),
        1,
        "safe method accepting caller-supplied raw ptr must still be flagged, got: {findings:?}"
    );
    assert_eq!(findings[0].item_name, "write_caller");
}

#[test]
fn mac_verifier_ct_choice_and_short_circuit_rules() {
    let choice_pass = r#"
pub fn verify_mac_pair(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
    bool::from(constant_time_eq_choice(a, b) & constant_time_eq_choice(c, d))
}
"#;
    let parsed = ParsedSource::parse(choice_pass).expect("parse");
    let findings = audit_mac_verifier_ct(&all_ctx(&parsed));
    assert!(
        findings.is_empty(),
        "constant_time_eq_choice combined with bitwise & must pass, got: {findings:?}"
    );

    let short_circuit_fail = r#"
pub fn verify_mac_short_circuit(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> bool {
    constant_time_eq(a, b) && constant_time_eq(c, d)
}
"#;
    let parsed = ParsedSource::parse(short_circuit_fail).expect("parse");
    let findings = audit_mac_verifier_ct(&all_ctx(&parsed));
    assert_eq!(
        findings.len(),
        1,
        "constant_time_eq && constant_time_eq must be flagged, got: {findings:?}"
    );
    assert_eq!(findings[0].audit, "mac_verifier_ct");

    let expiry_pass = r#"
pub fn verify_mac_with_expiry(expected: &[u8], provided: &[u8], now_unix: u64, expires_at: u64) -> bool {
    constant_time_eq(expected, provided) && now_unix < expires_at
}
"#;
    let parsed = ParsedSource::parse(expiry_pass).expect("parse");
    let findings = audit_mac_verifier_ct(&all_ctx(&parsed));
    assert!(
        findings.is_empty(),
        "constant_time_eq && expiry check must pass, got: {findings:?}"
    );
}

// ---------------------------------------------------------------------------
// Workstream 3: const _: () = { ... } expression descent & macro FFI types
// ---------------------------------------------------------------------------

#[test]
fn const_wrapper_and_macro_ffi_types_are_audited_via_expanded_index() {
    let const_wrapped = r#"
const _: () = {
    pub fn bad_write(ptr: *mut u8) {
        unsafe { *ptr = 7; }
    }
};
"#;
    let parsed = ParsedSource::parse(const_wrapped).expect("parse");
    let findings = audit_safe_raw_ptr_write(&all_ctx(&parsed));
    assert_eq!(
        findings.len(),
        1,
        "const _: () = {{ ... }} wrapper must not hide safe_raw_ptr_write, got: {findings:?}"
    );

    let macro_repr_c = r#"
macro_rules! def_c_struct {
    ($name:ident) => {
        #[repr(C)]
        pub struct $name {
            pub len: usize,
        }
    };
}
def_c_struct!(PacketHeader);

pub extern "C" fn read_header(hdr: *const PacketHeader) -> usize {
    std::panic::catch_unwind(|| if hdr.is_null() { 0 } else { 1 }).unwrap_or(0)
}
"#;
    let parsed = ParsedSource::parse(macro_repr_c).expect("parse");
    let findings = audit_foreign_mod_ffi(&prod_ctx(&parsed));
    assert!(
        findings.is_empty(),
        "macro-generated #[repr(C)] struct must be recognized by ffi_audit, got: {findings:?}"
    );
}

// ---------------------------------------------------------------------------
// Workstream 4: --dump-registry CLI & skip_cfg_test parity
// ---------------------------------------------------------------------------

#[test]
fn cli_dump_registry_outputs_sorted_json_with_option_sensitivity_flags() {
    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
    let output = Command::new(bin)
        .arg("--dump-registry")
        .output()
        .expect("run ex-guard-audit --dump-registry");
    assert!(
        output.status.success(),
        "--dump-registry must succeed, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    assert!(stdout.starts_with("{\"audits\":["), "got: {stdout}");
    for expected in [
        "\"name\":\"ebpf_unchecked_data_add\"",
        "\"name\":\"extern_c_catch_unwind\"",
        "\"skip_cfg_test_sensitive\":true",
        "\"require_inline_mod_sensitive\":true",
        "\"check_sealed_unit_markers_sensitive\":true",
    ] {
        assert!(
            stdout.contains(expected),
            "registry JSON missing `{expected}`: {stdout}"
        );
    }
}

#[test]
fn newly_wired_audits_honor_skip_cfg_test_flag() {
    let ed25519_src = r#"
#[cfg(test)]
mod tests {
    pub fn verify_ed25519_sig(vk: &VerifyingKey, msg: &[u8]) -> bool {
        let _ = (vk, msg);
        true
    }
}
"#;
    let p = ParsedSource::parse_preserving_tests(ed25519_src).expect("parse");
    assert!(audit_canonical_ed25519_key(&prod_ctx(&p)).is_empty());
    assert!(!audit_canonical_ed25519_key(&all_ctx(&p)).is_empty());

    let newtype_src = r#"
#[cfg(test)]
mod tests {
    pub struct Email(pub String);
}
"#;
    let p = ParsedSource::parse_preserving_tests(newtype_src).expect("parse");
    assert!(audit_newtype_privacy(&prod_ctx(&p)).is_empty());
    assert!(!audit_newtype_privacy(&all_ctx(&p)).is_empty());

    let map_src = r#"
#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    pub fn probe(map: &mut HashMap<String, u32>, key: String) {
        if !map.contains_key(&key) {
            map.insert(key, 1);
        }
    }
}
"#;
    let p = ParsedSource::parse_preserving_tests(map_src).expect("parse");
    assert!(audit_contains_key_before_insert(&prod_ctx(&p)).is_empty());
    assert!(!audit_contains_key_before_insert(&all_ctx(&p)).is_empty());

    let ttl_src = r#"
#[cfg(test)]
mod tests {
    use ttl_store::KeyBlinder;
    pub struct SessionStore {
        blinder: KeyBlinder,
    }
}
"#;
    let p = ParsedSource::parse_preserving_tests(ttl_src).expect("parse");
    assert!(audit_ttl_store_hygiene(&prod_ctx(&p)).is_empty());
    assert!(!audit_ttl_store_hygiene(&all_ctx(&p)).is_empty());

    let panic_src = r#"
#[cfg(test)]
mod tests {
    pub fn boom(opt: Option<u32>) -> u32 {
        opt.unwrap()
    }
}
"#;
    let p = ParsedSource::parse_preserving_tests(panic_src).expect("parse");
    assert!(audit_prod_panics(&prod_ctx(&p)).is_empty());
    assert!(!audit_prod_panics(&all_ctx(&p)).is_empty());
}

// ---------------------------------------------------------------------------
// Workstream 5A: ebpf_unchecked_data_add & extern_c_catch_unwind
// ---------------------------------------------------------------------------

#[test]
fn ebpf_unchecked_data_add_flags_raw_add_and_allows_checked_add() {
    let bad = r#"
pub fn ptr_at(ctx: &XdpContext, offset: usize, len: usize) -> Result<usize, ()> {
    let start = ctx.data();
    if start + offset > ctx.data_end() {
        return Err(());
    }
    if ctx.data() + 14 + len > ctx.data_end() {
        return Err(());
    }
    Ok(start)
}
"#;
    let parsed = ParsedSource::parse(bad).expect("parse");
    let findings = audit_ebpf_unchecked_data_add(&all_ctx(&parsed));
    assert_eq!(
        findings.len(),
        2,
        "expected 2 unchecked ctx.data() addition findings, got: {findings:?}"
    );
    assert!(findings.iter().all(|f| f.kind == "ebpf_unchecked_data_add"));

    let good = r#"
pub fn ptr_at(ctx: &XdpContext, offset: usize, len: usize) -> Result<usize, ()> {
    let start = ctx.data();
    let end = start.checked_add(offset).and_then(|p| p.checked_add(len)).ok_or(())?;
    if end > ctx.data_end() {
        return Err(());
    }
    Ok(start)
}
"#;
    let parsed = ParsedSource::parse(good).expect("parse");
    assert!(audit_ebpf_unchecked_data_add(&all_ctx(&parsed)).is_empty());

    let cfg_test_only = r#"
#[cfg(test)]
mod tests {
    pub fn test_add(ctx: &XdpContext) -> usize {
        ctx.data() + 14
    }
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(cfg_test_only).expect("parse");
    assert!(audit_ebpf_unchecked_data_add(&prod_ctx(&parsed)).is_empty());
    assert_eq!(audit_ebpf_unchecked_data_add(&all_ctx(&parsed)).len(), 1);
}

#[test]
fn extern_c_catch_unwind_flags_infallible_std_exports_and_skips_no_std() {
    let unguarded = r#"
pub extern "C" fn bswap_and_rotr64(value: u64) -> u64 {
    value.swap_bytes().rotate_right(7)
}
"#;
    let parsed = ParsedSource::parse(unguarded).expect("parse");
    let findings = audit_extern_c_requires_catch_unwind(&all_ctx(&parsed));
    assert_eq!(
        findings.len(),
        1,
        "std extern \"C\" fn without catch_unwind must be flagged even for infallible int ops, got: {findings:?}"
    );
    assert_eq!(findings[0].kind, "extern_c_missing_catch_unwind");

    let guarded = r#"
pub extern "C" fn bswap_and_rotr64(value: u64) -> u64 {
    std::panic::catch_unwind(|| value.swap_bytes().rotate_right(7)).unwrap_or(0)
}
"#;
    let parsed = ParsedSource::parse(guarded).expect("parse");
    assert!(audit_extern_c_requires_catch_unwind(&all_ctx(&parsed)).is_empty());

    let no_std_src = r#"
#![no_std]
pub extern "C" fn bswap_and_rotr64(value: u64) -> u64 {
    value.swap_bytes().rotate_right(7)
}
"#;
    let parsed = ParsedSource::parse(no_std_src).expect("parse");
    assert!(audit_extern_c_requires_catch_unwind(&all_ctx(&parsed)).is_empty());

    let c_unwind_src = r#"
pub extern "C-unwind" fn may_unwind(value: u64) -> u64 {
    value + 1
}
"#;
    let parsed = ParsedSource::parse(c_unwind_src).expect("parse");
    assert!(audit_extern_c_requires_catch_unwind(&all_ctx(&parsed)).is_empty());

    let cfg_test_src = r#"
#[cfg(test)]
mod tests {
    pub extern "C" fn helper(value: u64) -> u64 { value }
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(cfg_test_src).expect("parse");
    assert!(audit_extern_c_requires_catch_unwind(&prod_ctx(&parsed)).is_empty());
    assert_eq!(
        audit_extern_c_requires_catch_unwind(&all_ctx(&parsed)).len(),
        1
    );
}

#[test]
fn extern_c_catch_unwind_rejects_shadows_dead_code_unguarded_stmts_and_non_closures() {
    let fake_mod_std = "mod std { pub mod panic { pub fn catch_unwind<F: FnOnce() -> R, R>(f: F) -> Result<R, ()> { Ok(f()) } } }";
    let bypasses = [
        ("local mod std shadow", format!("pub extern \"C\" fn f(x: u64) -> u64 {{ {fake_mod_std} std::panic::catch_unwind(|| x).unwrap_or(0) }}")),
        ("file mod std shadow", format!("{fake_mod_std} pub extern \"C\" fn f(x: u64) -> u64 {{ std::panic::catch_unwind(|| x).unwrap_or(0) }}")),
        ("extern crate shadow", "extern crate core as std; pub extern \"C\" fn f(x: u64) -> u64 { std::panic::catch_unwind(|| x).unwrap_or(0) }".to_string()),
        ("extern crate ::std shadow", "extern crate core as std; pub extern \"C\" fn f(x: u64) -> u64 { ::std::panic::catch_unwind(|| x).unwrap_or(0) }".to_string()),
        ("use shadow", "use fake::catch_unwind; pub extern \"C\" fn f(x: u64) -> u64 { catch_unwind(|| x).unwrap_or(0) }".to_string()),
        ("local let shadow", "use std::panic::catch_unwind; pub extern \"C\" fn f(x: u64) -> u64 { let catch_unwind = |g: fn() -> u64| Ok::<u64, ()>(g()); let _ = x; catch_unwind(|| 1).unwrap_or(0) }".to_string()),
        ("if false dead-code bypass", "pub extern \"C\" fn f(x: u64) -> u64 { if false { let _ = std::panic::catch_unwind(|| x); } x }".to_string()),
        ("unguarded stmt before catch_unwind", "fn boom(x: u64) -> u64 { assert!(x > 0); x } pub extern \"C\" fn f(x: u64) -> u64 { let y = boom(x); std::panic::catch_unwind(|| y).unwrap_or(0) }".to_string()),
        ("unguarded stmt after catch_unwind", "fn boom(x: u64) -> u64 { assert!(x > 0); x } pub extern \"C\" fn f(x: u64) -> u64 { let y = std::panic::catch_unwind(|| x).unwrap_or(0); boom(y) }".to_string()),
        ("non-closure fn item", "fn work() -> u64 { 1 } pub extern \"C\" fn f() -> u64 { let _ = std::panic::catch_unwind(work); 0 }".to_string()),
        ("non-closure fn param", "pub extern \"C\" fn f(g: fn() -> u64) -> u64 { std::panic::catch_unwind(g).unwrap_or(0) }".to_string()),
    ];
    for (desc, src) in bypasses {
        let parsed = ParsedSource::parse(&src).expect("parse bypass");
        let findings = audit_extern_c_requires_catch_unwind(&all_ctx(&parsed));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "extern_c_missing_catch_unwind"),
            "must reject ({desc}), got: {findings:?}"
        );
    }
    let valid_cases = [
        ("::std with file mod std", format!("{fake_mod_std} pub extern \"C\" fn f(x: u64) -> u64 {{ ::std::panic::catch_unwind(|| x).unwrap_or(0) }}")),
        ("::std with local mod std", format!("pub extern \"C\" fn f(x: u64) -> u64 {{ {fake_mod_std} ::std::panic::catch_unwind(|| x).unwrap_or(0) }}")),
        ("AssertUnwindSafe + match", "pub extern \"C\" fn f(p: *mut u64) -> u64 { match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { let _ = p; 7u64 })) { Ok(v) => v, Err(_) => 0 } }".to_string()),
        ("scoped block let shadow", "use std::panic::catch_unwind; pub extern \"C\" fn f(x: u64) -> u64 { { let catch_unwind = 1u64; let _ = catch_unwind; } catch_unwind(|| x).unwrap_or(0) }".to_string()),
    ];
    for (desc, src) in valid_cases {
        let parsed = ParsedSource::parse(&src).expect("parse valid");
        let findings = audit_extern_c_requires_catch_unwind(&all_ctx(&parsed));
        assert!(
            findings.is_empty(),
            "must accept ({desc}), got: {findings:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Workstream 5B: Extended anti_golfing rules
// ---------------------------------------------------------------------------

#[test]
fn extended_anti_golfing_catches_all_new_compression_classes() {
    let golfed = r#"
pub type L3 = (u8, usize, usize, bool);

pub struct TokenVault;
impl TokenVault {
    pub fn rotate_or_revoke(&mut self, token_id: u64) -> u64 {
        token_id + 1
    }
    fn rot(&mut self, token_id: u64) -> u64 {
        self.rotate_or_revoke(token_id)
    }
}

pub fn attest(d: &[u8], m: &[u8]) -> Result<u32, &'static str> {
    let mut left = 1u32;
    let mut right = 2u32;
    (left, right) = (3u32, 4u32);
    let bad = d.is_empty() || m.is_empty() || left == 0 || right == 0;
    if bad {
        return Err("bad");
    } else if left > 10 { return Err("too large"); } else {
        let choice = if right > 0 { Ok(left.saturating_add(1)) } else { Err("zero") };
        assert_eq!((left, right), (3u32, 4u32));
        choice
    }
}
"#;
    let parsed = ParsedSource::parse(golfed).expect("parse");
    let findings = audit_anti_golfing(&all_ctx(&parsed));
    let kinds: HashSet<&str> = findings.iter().map(|f| f.kind).collect();
    for expected in [
        "anti_golfing_opaque_tuple_alias",
        "anti_golfing_trivial_wrapper",
        "anti_golfing_single_letter_bindings",
        "anti_golfing_tuple_golf",
        "anti_golfing_chained_bool_guard",
        "anti_golfing_compressed_if_else",
        "anti_golfing_packed_tuple_assert",
    ] {
        assert!(
            kinds.contains(expected),
            "expected `{expected}` in extended anti_golfing findings, got: {findings:?}"
        );
    }
}

#[test]
fn extended_anti_golfing_allows_idiomatic_controls() {
    let clean = r#"
pub type RangePair = (usize, usize);

pub trait Rotator {
    fn rotate(&mut self, token_id: u64) -> u64;
}

pub struct TokenVault;
impl TokenVault {
    pub fn rotate_or_revoke(&mut self, token_id: u64) -> u64 {
        token_id + 1
    }
}

impl Rotator for TokenVault {
    fn rotate(&mut self, token_id: u64) -> u64 {
        self.rotate_or_revoke(token_id)
    }
}

pub fn add_pair(a: u64, b: u64) -> u64 {
    a + b
}

pub fn loop_and_coords(n: usize, x: i32, y: i32) -> i32 {
    let mut total = x + y;
    for i in 0..n {
        total += i as i32;
    }
    let mut first = 1;
    let mut second = 2;
    (first, second) = (second, first);
    if first > 0 && second > 0 && total >= 0 {
        assert_eq!(first, 2);
        assert_eq!(second, 1);
    }
    total
}
"#;
    let parsed = ParsedSource::parse(clean).expect("parse");
    let findings = audit_anti_golfing(&all_ctx(&parsed));
    assert!(
        findings.is_empty(),
        "idiomatic controls must not trigger extended anti_golfing rules, got: {findings:?}"
    );
}
