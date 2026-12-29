use ex_guard_kit::{DrillContract, ParsedSource, check_safety_comments_for_unsafe_blocks};

fn test_safety_scope_boundaries_and_same_line_literals() {
    for (label, src) in [
        (
            "SAFETY above fn opening brace",
            r#"
// SAFETY: misplaced above function
pub unsafe fn foo(p: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
        (
            "SAFETY above single-line fn opening brace",
            r#"
// SAFETY: misplaced above single-line function
pub unsafe fn foo(p: *const u32) -> u32 { unsafe { core::ptr::read_volatile(p) } }
"#,
        ),
        (
            "SAFETY above if opening brace",
            r#"
pub unsafe fn foo(cond: bool, p: *const u32) -> u32 {
    // SAFETY: misplaced above if
    if cond {
        unsafe { core::ptr::read_volatile(p) }
    } else {
        0
    }
}
"#,
        ),
        (
            "SAFETY above match opening brace",
            r#"
pub unsafe fn foo(x: u8, p: *const u32) -> u32 {
    // SAFETY: misplaced above match
    match x {
        _ => unsafe { core::ptr::read_volatile(p) },
    }
}
"#,
        ),
        (
            "SAFETY above plain block opening brace",
            r#"
pub unsafe fn foo(p: *const u32) -> u32 {
    // SAFETY: misplaced above block
    {
        unsafe { core::ptr::read_volatile(p) }
    }
}
"#,
        ),
    ] {
        assert!(
            check_safety_comments_for_unsafe_blocks(src).is_err(),
            "scope-bleed bypass `{label}` must be rejected"
        );
    }

    for (label, src) in [
        (
            "same-line string literal inside tuple before unsafe",
            r#"
pub unsafe fn foo(p: *const u32) -> (&'static str, u32) {
    // SAFETY: pointer is valid and aligned for volatile read.
    let _msg = ("value", unsafe { core::ptr::read_volatile(p) });
    _msg
}
"#,
        ),
        (
            "match arm with direct SAFETY inside match scope",
            r#"
pub unsafe fn foo(x: u8, p: *const u32) -> u32 {
    match x {
        // SAFETY: pointer is valid and aligned for volatile read.
        _ => unsafe { core::ptr::read_volatile(p) },
    }
}
"#,
        ),
        (
            "match scrutinee with direct SAFETY before match",
            r#"
pub unsafe fn foo(p: *const u32) -> u32 {
    // SAFETY: pointer is valid and aligned for volatile read.
    match unsafe { core::ptr::read_volatile(p) } {
        v => v,
    }
}
"#,
        ),
    ] {
        if let Err(err) = check_safety_comments_for_unsafe_blocks(src) {
            panic!("valid documented pattern `{label}` must pass: {err}");
        }
    }
}

fn test_cfg_test_generic_trait_impl_shadowing() {
    let distinct_generic_impl = r#"
pub struct Foo(u64);

impl From<u32> for Foo {
    fn from(v: u32) -> Self {
        Self(v as u64)
    }
}

#[cfg(test)]
impl From<u64> for Foo {
    fn from(v: u64) -> Self {
        Self(v)
    }
}
"#;
    if let Err(err) = ParsedSource::parse(distinct_generic_impl) {
        panic!("distinct #[cfg(test)] impl From<u64> for Foo must pass ParsedSource::parse: {err}");
    }

    let duplicate_generic_impl = r#"
pub struct Foo(u64);

impl From<u32> for Foo {
    fn from(v: u32) -> Self {
        Self(v as u64)
    }
}

#[cfg(test)]
impl From<u32> for Foo {
    fn from(v: u32) -> Self {
        Self(v as u64)
    }
}
"#;
    assert!(
        ParsedSource::parse(duplicate_generic_impl).is_err(),
        "duplicate #[cfg(test)] impl From<u32> for Foo must fail ParsedSource::parse"
    );

    let duplicate_qualified_generic_impl = r#"
pub struct Foo(u64);

impl From<u32> for Foo {
    fn from(v: u32) -> Self {
        Self(v as u64)
    }
}

#[cfg(test)]
impl core::convert::From<u32> for Foo {
    fn from(v: u32) -> Self {
        Self(v as u64)
    }
}
"#;
    assert!(
        ParsedSource::parse(duplicate_qualified_generic_impl).is_err(),
        "duplicate qualified #[cfg(test)] impl core::convert::From<u32> for Foo must fail"
    );

    let duplicate_lifetime_normalized_impl = r#"
pub struct Foo;

impl<'a> From<&'a str> for Foo {
    fn from(_: &'a str) -> Self {
        Self
    }
}

#[cfg(test)]
impl<'b> From<&'b str> for Foo {
    fn from(_: &'b str) -> Self {
        Self
    }
}
"#;
    assert!(
        ParsedSource::parse(duplicate_lifetime_normalized_impl).is_err(),
        "duplicate #[cfg(test)] impl From<&'b str> for Foo must collide with From<&'a str>"
    );
}

fn test_wave5_l10_drill04_reachability_regressions() {
    // 1) Drill 04 RequireFnCalls: arithmetic dead branches & unmutated let mut booleans rejected
    let drill04_contract =
        DrillContract::new("drill04.rs").require_fn_calls("inspect_packet", &["eval_seccomp"]);

    for (label, src) in [
        (
            "if 1 + 1 == 3 dead branch",
            r#"
pub fn inspect_packet(sc: u32) {
    if 1 + 1 == 3 {
        eval_seccomp(sc);
    }
}
"#,
        ),
        (
            "if 10 / 2 != 5 dead branch",
            r#"
pub fn inspect_packet(sc: u32) {
    if 10 / 2 != 5 {
        eval_seccomp(sc);
    }
}
"#,
        ),
        (
            "if 7 % 3 == 2 dead branch",
            r#"
pub fn inspect_packet(sc: u32) {
    if 7 % 3 == 2 {
        eval_seccomp(sc);
    }
}
"#,
        ),
        (
            "unmutated let mut never = false",
            r#"
pub fn inspect_packet(sc: u32) {
    let mut never = false;
    if never {
        eval_seccomp(sc);
    }
}
"#,
        ),
        (
            "match 1 + 1 dead arm",
            r#"
pub fn inspect_packet(sc: u32) {
    match 1 + 1 {
        3 => eval_seccomp(sc),
        _ => {}
    }
}
"#,
        ),
    ] {
        assert!(
            drill04_contract.verify(src).is_err(),
            "Drill 04 RequireFnCalls must reject `{label}`"
        );
    }

    // Positive: mutated let mut boolean and live arithmetic / checked-overflow fallback pass
    for (label, src) in [
        (
            "mutated let mut flag = false; flag = true;",
            r#"
pub fn inspect_packet(sc: u32, cond: bool) {
    let mut run = false;
    if cond {
        run = true;
    }
    if run {
        eval_seccomp(sc);
    }
}
"#,
        ),
        (
            "checked div-by-zero does not panic and stays conservative",
            r#"
pub fn inspect_packet(sc: u32) {
    if 1 / 0 == 0 {
        eval_seccomp(sc);
    }
}
"#,
        ),
        (
            "checked out-of-range shift does not panic",
            r#"
pub fn inspect_packet(sc: u32) {
    if (1 << 200) == 0 {
        eval_seccomp(sc);
    }
}
"#,
        ),
    ] {
        if let Err(err) = drill04_contract.verify(src) {
            panic!("Drill 04 RequireFnCalls must accept `{label}`: {err}");
        }
    }
}

fn test_wave5_l10_drill03_volatile_and_alias_regressions() {
    // 2) Drill 03 RequireVolatileMmioFn: rejects write_bytes, accepts aliased volatile imports
    let drill03_write =
        DrillContract::new("drill03.rs").require_volatile_mmio_fn("write_reg", "write_volatile", 2);
    let drill03_read =
        DrillContract::new("drill03.rs").require_volatile_mmio_fn("read_reg", "read_volatile", 1);

    let write_bytes_method = r#"
#![no_std]
use core::ptr::write_volatile;
pub unsafe fn write_reg(addr: *mut u32, val: u32) {
    // SAFETY: bypass test
    unsafe {
        addr.write_bytes(0, 1);
        write_volatile(addr, val);
    }
}
"#;
    assert!(
        drill03_write.verify(write_bytes_method).is_err(),
        "Drill 03 must reject addr.write_bytes(0, 1) inside unsafe"
    );

    let aliased_drill03 = r#"
#![no_std]
use core::ptr::{read_volatile as rv, write_volatile as wv};

pub unsafe fn read_reg(addr: *const u32) -> u32 {
    // SAFETY: caller guarantees valid aligned pointer
    unsafe { rv(addr) }
}

pub unsafe fn write_reg(addr: *mut u32, val: u32) {
    // SAFETY: caller guarantees valid aligned pointer
    unsafe { wv(addr, val) }
}
"#;
    if let Err(err) = drill03_read.verify(aliased_drill03) {
        panic!("Drill 03 read_reg with aliased read_volatile must pass: {err}");
    }
    if let Err(err) = drill03_write.verify(aliased_drill03) {
        panic!("Drill 03 write_reg with aliased write_volatile must pass: {err}");
    }

    // 3) RequireCallInUnsafeBlock resolves use_aliases()
    let unsafe_call_contract = DrillContract::new("unsafe_alias.rs")
        .require_call_in_unsafe_block("read_reg", "read_volatile");
    if let Err(err) = unsafe_call_contract.verify(aliased_drill03) {
        panic!("RequireCallInUnsafeBlock must accept aliased read_volatile: {err}");
    }

    let aliased_outside_unsafe = r#"
#![no_std]
use core::ptr::read_volatile as rv;
pub unsafe fn read_reg(addr: *const u32) -> u32 {
    rv(addr)
}
"#;
    assert!(
        unsafe_call_contract.verify(aliased_outside_unsafe).is_err(),
        "RequireCallInUnsafeBlock must still reject aliased call outside unsafe block"
    );

    // 4) Non-core fake read_volatile alias still rejected
    let fake_aliased = r#"
#![no_std]
mod fake {
    pub unsafe fn read_volatile<T>(p: *const T) -> T {
        unsafe { *p }
    }
}
use fake::read_volatile as rv;
pub unsafe fn read_reg(addr: *const u32) -> u32 {
    // SAFETY: fake bypass
    unsafe { rv(addr) }
}
"#;
    assert!(
        drill03_read.verify(fake_aliased).is_err(),
        "Drill 03 must reject aliased non-core fake::read_volatile"
    );
}

pub(super) fn run() {
    test_safety_scope_boundaries_and_same_line_literals();
    test_cfg_test_generic_trait_impl_shadowing();
    test_wave5_l10_drill04_reachability_regressions();
    test_wave5_l10_drill03_volatile_and_alias_regressions();
}
