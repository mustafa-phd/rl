use ex_guard_kit::shared::{
    attrs_have_test_fn_attr, compute_line_ranges, compute_line_starts,
    contains_ascii_case_insensitive, extract_type_ident, item_attrs, item_is_skipped_in_prod,
    last_type_ident, line_col_to_byte, line_col_to_byte_clamped, visit_prod_mod_items,
};
use ex_guard_kit::{
    DrillContract, ParsedSource, check_safety_comments_for_unsafe_blocks,
    verify_volatile_read_write_guard, verify_volatile_wait_ready_guard,
};

fn test_rust2024_safety_audit_constructs() {
    // 1) #[unsafe(no_mangle)]
    let missing_no_mangle = r#"
#[unsafe(no_mangle)]
pub extern "C" fn exported_add(a: i32, b: i32) -> i32 {
    a + b
}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(missing_no_mangle).is_err(),
        "#[unsafe(no_mangle)] without // SAFETY: must be rejected"
    );

    let valid_no_mangle = r#"
// SAFETY: symbol name is unique across the FFI crate and uses C ABI.
#[unsafe(no_mangle)]
pub extern "C" fn exported_add(a: i32, b: i32) -> i32 {
    a + b
}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(valid_no_mangle).is_ok(),
        "#[unsafe(no_mangle)] with // SAFETY: must pass"
    );

    // 2) #[unsafe(export_name = "...")] and stacked #[unsafe(...)]
    let missing_export_name = r#"
#[unsafe(export_name = "my_c_sym")]
pub extern "C" fn f() {}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(missing_export_name).is_err(),
        "#[unsafe(export_name = ...)] without // SAFETY: must be rejected"
    );

    let stacked_valid = r#"
// SAFETY: unique symbol name and linker section are verified by the linker script.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".rodata.custom")]
pub static MARKER: u32 = 1;
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(stacked_valid).is_ok(),
        "stacked #[unsafe(...)] with a single preceding // SAFETY: must pass"
    );

    // 3) unsafe extern "C"
    let missing_extern = r#"
unsafe extern "C" {
    fn c_abs(x: i32) -> i32;
}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(missing_extern).is_err(),
        "unsafe extern without // SAFETY: must be rejected"
    );

    let valid_extern = r#"
// SAFETY: c_abs matches the C standard library ABI signature.
unsafe extern "C" {
    fn c_abs(x: i32) -> i32;
}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(valid_extern).is_ok(),
        "unsafe extern with // SAFETY: must pass"
    );

    // 4) unsafe impl
    let missing_impl = r#"
pub struct Handle(*mut u8);
unsafe impl Send for Handle {}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(missing_impl).is_err(),
        "unsafe impl without // SAFETY: must be rejected"
    );

    let valid_impl = r#"
pub struct Handle(*mut u8);
// SAFETY: Handle owns its allocation uniquely and has no thread-local state.
unsafe impl Send for Handle {}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(valid_impl).is_ok(),
        "unsafe impl with // SAFETY: must pass"
    );

    // 5) Doc comments must NOT satisfy // SAFETY:
    for (label, src) in [
        (
            "/// on unsafe block",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    /// SAFETY: doc comment is not a safety rationale comment
    unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
        (
            "/** */ on #[unsafe(no_mangle)]",
            r#"
/** SAFETY: doc block comment must be rejected */
#[unsafe(no_mangle)]
pub extern "C" fn f() {}
"#,
        ),
        (
            "/// on unsafe impl",
            r#"
pub struct H(*mut u8);
/// SAFETY: doc comment must be rejected
unsafe impl Send for H {}
"#,
        ),
    ] {
        assert!(
            check_safety_comments_for_unsafe_blocks(src).is_err(),
            "doc comment bypass `{label}` must be rejected"
        );
    }
}

fn test_level10_shadowing_and_spin_loop_origin() {
    // Tuple struct, enum, and macro_rules! shadowing of MMIO / spin_loop symbols
    for (label, decl) in [
        ("tuple struct spin_loop", "struct spin_loop(u32);"),
        ("enum variant spin_loop", "enum Fake { spin_loop(u32) }"),
        (
            "macro_rules spin_loop",
            "macro_rules! spin_loop { () => {}; }",
        ),
    ] {
        let src = format!(
            r#"
{decl}
pub struct Reg(*const u32);
impl Reg {{
    pub fn read(&self) -> u32 {{ 0 }}
    pub fn wait_ready(&self, mask: u32) {{
        while self.read() & mask == 0 {{
            core::hint::spin_loop();
        }}
    }}
}}
"#
        );
        let parsed = ParsedSource::parse(&src).unwrap();
        assert!(
            verify_volatile_wait_ready_guard("mmio.rs", &parsed).is_err(),
            "MMIO symbol shadowing `{label}` must be rejected"
        );
    }

    // Local/foreign spin_loop must NOT satisfy verified core::hint::spin_loop
    let local_spin_loop = r#"
fn spin_loop() {}
pub struct Reg(*const u32);
impl Reg {
    pub fn read(&self) -> u32 { 0 }
    pub fn wait_ready(&self, mask: u32) {
        while self.read() & mask == 0 {
            spin_loop();
        }
    }
}
"#;
    let parsed_local = ParsedSource::parse(local_spin_loop).unwrap();
    assert!(
        verify_volatile_wait_ready_guard("mmio.rs", &parsed_local).is_err(),
        "local fn spin_loop() shadowing must be rejected"
    );

    let foreign_spin_loop = r#"
mod fake { pub fn spin_loop() {} }
pub struct Reg(*const u32);
impl Reg {
    pub fn read(&self) -> u32 { 0 }
    pub fn wait_ready(&self, mask: u32) {
        while self.read() & mask == 0 {
            fake::spin_loop();
        }
    }
}
"#;
    let parsed_foreign = ParsedSource::parse(foreign_spin_loop).unwrap();
    assert!(
        verify_volatile_wait_ready_guard("mmio.rs", &parsed_foreign).is_err(),
        "foreign fake::spin_loop() must be rejected"
    );

    // Aliased core::hint::spin_loop MUST be accepted
    let aliased_spin_loop = r#"
use core::hint::spin_loop as sl;
pub struct Reg(*const u32);
impl Reg {
    pub fn read(&self) -> u32 { 0 }
    pub fn wait_ready(&self, mask: u32) {
        while self.read() & mask == 0 {
            sl();
        }
    }
}
"#;
    let parsed_aliased = ParsedSource::parse(aliased_spin_loop).unwrap();
    assert!(
        verify_volatile_wait_ready_guard("mmio.rs", &parsed_aliased).is_ok(),
        "aliased core::hint::spin_loop must be accepted"
    );
}

fn test_level10_use_alias_match_let_iter_and_provenance() {
    // 1) Aliased non-volatile core::ptr::read caught inside unsafe
    let aliased_non_volatile = r#"
use core::ptr::read as my_read;
pub struct Reg(*mut u32);
impl Reg {
    pub fn read(&self) -> u32 {
        let _ = unsafe { my_read(self.0) };
        unsafe { core::ptr::read_volatile(self.0) }
    }
    pub fn write(&mut self, val: u32) {
        unsafe { core::ptr::write_volatile(self.0, val) }
    }
}
"#;
    let parsed_non_vol = ParsedSource::parse(aliased_non_volatile).unwrap();
    assert!(
        verify_volatile_read_write_guard("mmio.rs", &parsed_non_vol).is_err(),
        "aliased core::ptr::read inside unsafe must be rejected"
    );

    // 2) Constant-scrutinee match and refutable if let pruning
    let dead_match = r#"
pub unsafe fn f(p: *const u32) -> u32 {
    match 0u32 {
        1 => unsafe { core::ptr::read_volatile(p) },
        _ => 0,
    }
}
"#;
    let parsed_dead_match = ParsedSource::parse(dead_match).unwrap();
    let body_dead_match = parsed_dead_match.fn_body("f").unwrap();
    assert!(
        !body_dead_match.contains_reachable_call_in_source(&parsed_dead_match, "read_volatile"),
        "dead arm of constant-scrutinee match must be pruned"
    );

    let dead_if_let = r#"
pub unsafe fn f(p: *const u32) -> u32 {
    if let 1u32 = 0u32 {
        return unsafe { core::ptr::read_volatile(p) };
    }
    0
}
"#;
    let parsed_dead_let = ParsedSource::parse(dead_if_let).unwrap();
    let body_dead_let = parsed_dead_let.fn_body("f").unwrap();
    assert!(
        !body_dead_let.contains_reachable_call_in_source(&parsed_dead_let, "read_volatile"),
        "refutable constant if-let mismatch must be pruned"
    );

    // 3) Consuming iterator loops (.any / .find / .try_for_each)
    for (label, call_expr) in [
        (
            ".any",
            "(0..10).any(|_| { core::hint::spin_loop(); unsafe { core::ptr::read_volatile(reg) } & mask != 0 })",
        ),
        (
            ".find",
            "let _ = (0..10).find(|_| { core::hint::spin_loop(); unsafe { core::ptr::read_volatile(reg) } & mask != 0 });",
        ),
        (
            ".try_for_each",
            "let _ = (0..10).try_for_each(|_| -> Result<(), ()> { core::hint::spin_loop(); if unsafe { core::ptr::read_volatile(reg) } & mask != 0 { Err(()) } else { Ok(()) } });",
        ),
    ] {
        let src = format!(
            "pub unsafe fn wait_ready(reg: *const u32, mask: u32) {{\n    {call_expr}\n}}\n"
        );
        let parsed = ParsedSource::parse(&src).unwrap();
        let body = parsed.fn_body("wait_ready").unwrap();
        assert!(
            body.contains_reachable_call_in_loop_in_source(&parsed, "spin_loop"),
            "consuming iterator `{label}` must be recognized as an active loop"
        );
    }

    // 4) strict_pointer_provenance: NonNull::new_unchecked + arbitrary value expr
    let nonnull_mmio = r#"
use core::ptr::NonNull;
pub struct Reg(*mut u32);
impl Reg {
    pub fn read(&self) -> u32 {
        let nn = unsafe { NonNull::new_unchecked(self.0) };
        unsafe { core::ptr::read_volatile(nn.as_ptr()) }
    }
    pub fn write(&mut self, val: u32) {
        let nn = unsafe { NonNull::new_unchecked(self.0) };
        unsafe { core::ptr::write_volatile(nn.as_ptr(), val.wrapping_add(1)) }
    }
}
"#;
    let parsed_nonnull = ParsedSource::parse(nonnull_mmio).unwrap();
    if let Err(err) = verify_volatile_read_write_guard("mmio.rs", &parsed_nonnull) {
        panic!(
            "NonNull::new_unchecked + expression in value slot must pass strict_pointer_provenance: {err}"
        );
    }

    // 5) Diverging precondition allowed; non-diverging conditional volatile access rejected
    let diverging_precond = r#"
pub unsafe fn read_reg(addr: *const u32) -> u32 {
    if addr.is_null() {
        panic!("null MMIO pointer");
    }
    // SAFETY: caller guarantees addr is valid and aligned for volatile read.
    unsafe { core::ptr::read_volatile(addr) }
}
"#;
    let contract_read =
        DrillContract::new("mmio.rs").require_volatile_mmio_fn("read_reg", "read_volatile", 1);
    if let Err(err) = contract_read.verify(diverging_precond) {
        panic!("diverging null-check precondition before volatile read must pass: {err}");
    }

    let non_diverging_branch = r#"
pub unsafe fn read_reg(addr: *const u32) -> u32 {
    if !addr.is_null() {
        unsafe { core::ptr::read_volatile(addr) }
    } else {
        0
    }
}
"#;
    assert!(
        contract_read.verify(non_diverging_branch).is_err(),
        "non-diverging branch around volatile read must still be rejected"
    );
}

fn test_shared_helpers() {
    let file: syn::File = syn::parse_str(
        r#"
#[cfg(test)]
mod tests {
    #[test]
    fn ignored_fn() {}
}
mod inner {
    pub fn kept_fn() {}
}
pub struct Foo;
"#,
    )
    .unwrap();

    // item_attrs & item_is_skipped_in_prod
    assert!(!item_attrs(&file.items[0]).is_empty());
    assert!(item_is_skipped_in_prod(&file.items[0]));
    assert!(!item_is_skipped_in_prod(&file.items[1]));

    // attrs_have_test_fn_attr
    if let syn::Item::Mod(m) = &file.items[0]
        && let Some((_, items)) = &m.content
    {
        assert!(attrs_have_test_fn_attr(item_attrs(&items[0])));
    } else {
        panic!("expected inline mod");
    }

    // visit_prod_mod_items skips #[cfg(test)] and descends into prod mods
    let mut visited_fns = Vec::new();
    visit_prod_mod_items(&file.items, &mut |item| {
        if let syn::Item::Fn(f) = item {
            visited_fns.push(f.sig.ident.to_string());
        }
    });
    assert_eq!(visited_fns, vec!["kept_fn"]);

    // last_type_ident & extract_type_ident
    let ty_ref: syn::Type = syn::parse_str("&'a mut core::option::Option<u32>").unwrap();
    let ty_path: syn::Type = syn::parse_str("core::option::Option<u32>").unwrap();
    assert_eq!(
        last_type_ident(&ty_path)
            .map(ToString::to_string)
            .as_deref(),
        Some("Option")
    );
    assert_eq!(
        extract_type_ident(&ty_ref)
            .map(ToString::to_string)
            .as_deref(),
        Some("Option")
    );

    // compute_line_ranges / line_col_to_byte / compute_line_starts / line_col_to_byte_clamped
    let src = "abc\ndef\n";
    let ranges = compute_line_ranges(src);
    assert_eq!(line_col_to_byte(src, &ranges, 1, 0), Some(0));
    assert_eq!(line_col_to_byte(src, &ranges, 2, 1), Some(5));
    let starts = compute_line_starts(src);
    assert_eq!(
        line_col_to_byte_clamped(src, &starts, proc_macro2::LineColumn { line: 2, column: 1 }),
        5
    );
    assert_eq!(
        line_col_to_byte_clamped(
            src,
            &starts,
            proc_macro2::LineColumn {
                line: 99,
                column: 0
            }
        ),
        src.len()
    );

    // contains_ascii_case_insensitive
    assert!(contains_ascii_case_insensitive(
        "Hello SAFETY World",
        "safety"
    ));
    assert!(!contains_ascii_case_insensitive("Hello World", "safety"));
}

pub(super) fn run() {
    test_rust2024_safety_audit_constructs();
    test_level10_shadowing_and_spin_loop_origin();
    test_level10_use_alias_match_let_iter_and_provenance();
    test_shared_helpers();
}
