#![cfg(test)]
#![forbid(unsafe_code)]

//! اختبارات رفع السمات الداخلية والتحقق المستقل للحزم ومنع حذف سمات الأمان و`no_std`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rl_snippet_harness::{
    capture_stdout, detect_and_strip_no_mangle_for_in_process, emit_snippet_modules_from_manifest,
    extract_inner_attributes, is_forbidden_attr_strip_target, parse_snippet_manifest,
    record_stdout_line, rewrite_main_entrypoint, verify_standalone_crate_result,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "rl_attr_hoist_test_{}_{seq}_{tag}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create test temp dir");
    dir
}

#[test]
fn adding_unsafe_to_forbid_unsafe_snippet_fails_compilation() {
    let snippet_with_unsafe = r#"
#![forbid(unsafe_code)]
pub fn forged_unsafe(x: u32) -> u32 {
    unsafe { core::hint::unreachable_unchecked() }
}
"#;
    let err = verify_standalone_crate_result("forbid_unsafe_negative", snippet_with_unsafe, &[])
        .expect_err("adding `unsafe` to a `#![forbid(unsafe_code)]` snippet must fail compilation");
    assert!(
        err.contains("unsafe_code") || err.contains("E0453"),
        "expected unsafe_code forbid error, got:\n{err}"
    );

    // Also prove hoisting onto a generated `mod` enforces `#![forbid(unsafe_code)]`.
    let extracted = extract_inner_attributes(snippet_with_unsafe);
    assert_eq!(
        extracted.hoisted_module_attrs,
        vec!["#![forbid(unsafe_code)]"]
    );
    let hoisted_mod = format!(
        "mod inner {{\n    {}\n{}\n}}\n",
        extracted.hoisted_module_attrs.join("\n    "),
        extracted.body
    );
    let mod_err = verify_standalone_crate_result("forbid_unsafe_hoisted_mod", &hoisted_mod, &[])
        .expect_err("hoisted `#![forbid(unsafe_code)]` on module must reject `unsafe` block");
    assert!(
        mod_err.contains("unsafe_code") || mod_err.contains("E0453"),
        "expected unsafe_code error on hoisted module, got:\n{mod_err}"
    );
}

#[test]
fn importing_std_vec_in_no_std_snippet_fails_compilation() {
    let bad_no_std = r#"
#![no_std]
use std::vec::Vec;
pub fn make_vec() -> Vec<u8> {
    Vec::new()
}
"#;
    let err = verify_standalone_crate_result("no_std_negative", bad_no_std, &[])
        .expect_err("importing `std::vec::Vec` in a `#![no_std]` snippet must fail compilation");
    assert!(
        err.contains("E0433") || err.contains("use of unresolved module or unlinked crate `std`"),
        "expected unresolved `std` crate error, got:\n{err}"
    );

    let good_no_std = r#"
#![no_std]
pub fn add_checked(a: u32, b: u32) -> Option<u32> {
    a.checked_add(b)
}
"#;
    verify_standalone_crate_result("no_std_positive", good_no_std, &[])
        .expect("valid `#![no_std]` snippet must compile as standalone crate");
}

#[test]
fn unsafe_no_mangle_compiles_standalone_and_strips_cleanly_for_in_process_safe_crate() {
    let ffi_snippet = r#"
#[unsafe(no_mangle)]
pub extern "C" fn add_u32(a: u32, b: u32) -> u32 {
    a.wrapping_add(b)
}
"#;
    verify_standalone_crate_result("no_mangle_standalone", ffi_snippet, &[])
        .expect("verbatim `#[unsafe(no_mangle)]` snippet must compile as standalone crate");

    let (in_proc, found) = detect_and_strip_no_mangle_for_in_process(ffi_snippet);
    assert!(found);
    assert!(!in_proc.contains("no_mangle"));
    assert!(in_proc.contains("pub extern \"C\" fn add_u32"));
}

#[test]
fn manifest_parser_rejects_stripping_safety_no_std_or_no_mangle_attributes() {
    let forbidden_cases = [
        r##"["#![forbid(unsafe_code)]\n", ""]"##,
        r##"["#![no_std]\n", ""]"##,
        r##"["#![cfg_attr(not(test), no_std)]\n", ""]"##,
        r##"['#![cfg_attr(not(feature = "std"), no_std)]\n', '']"##,
        r##"["#[unsafe(no_mangle)]\n", ""]"##,
    ];
    for case in forbidden_cases {
        let toml = format!(
            "lessons_dir = \"lessons\"\n\n[[snippet]]\nmodule = \"bad\"\nlesson = \"01.md\"\nneedles = [\"fn x\"]\nreplacements = [{case}]\n"
        );
        let err = parse_snippet_manifest(&toml)
            .expect_err(&format!("manifest must reject stripping {case}"));
        assert!(
            err.contains("forbidden replacement"),
            "unexpected error for {case}: {err}"
        );
    }
}

#[test]
fn emits_hoisted_forbid_unsafe_and_standalone_test_from_manifest() {
    let dir = temp_dir("hoist_and_standalone");
    let lessons = dir.join("lessons");
    let out = dir.join("out");
    fs::create_dir_all(&lessons).expect("create lessons dir");
    fs::create_dir_all(&out).expect("create out dir");

    fs::write(
        lessons.join("01-safe.md"),
        "```rust\n#![no_std]\n#![forbid(unsafe_code)]\npub fn double(x: u32) -> u32 { x * 2 }\n```\n",
    )
    .expect("write lesson");

    let manifest_path = dir.join("snippets.toml");
    fs::write(
        &manifest_path,
        "lessons_dir = \"lessons\"\n\n[[snippet]]\nmodule = \"safe_nostd\"\nlesson = \"01-safe.md\"\nneedles = [\"fn double\"]\n",
    )
    .expect("write manifest");

    emit_snippet_modules_from_manifest(&dir, &manifest_path, &out);

    let gen_rs = fs::read_to_string(out.join("lesson_snippets_gen.rs")).expect("read gen");
    assert!(gen_rs.contains("#![forbid(unsafe_code)]"));
    assert!(gen_rs.contains("fn __rl_verify_standalone_crate()"));

    let standalone_rs =
        fs::read_to_string(out.join("safe_nostd.standalone.rs")).expect("read standalone");
    assert!(standalone_rs.contains("#![no_std]"));
    assert!(standalone_rs.contains("#![forbid(unsafe_code)]"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rewrites_main_entrypoint_and_captures_stdout_lines_per_thread() {
    let src = "fn main() -> u32 {\n    42\n}\n";
    let (rewritten, has_main, is_async) = rewrite_main_entrypoint(src, Some("run_demo"), false);
    assert!(has_main);
    assert!(!is_async);
    assert!(rewritten.contains("pub(crate) fn run_demo() -> u32"));

    let (ret, lines) = capture_stdout(|| {
        record_stdout_line("line-1".to_owned());
        record_stdout_line("line-2".to_owned());
        7u32
    });
    assert_eq!(ret, 7);
    assert_eq!(lines, vec!["line-1", "line-2"]);
}

#[test]
fn rejects_non_empty_commented_and_weakened_attribute_strip_bypasses() {
    let bypass_cases = [
        ("#![forbid(unsafe_code)]", ""),
        ("#![forbid(unsafe_code)]", "// stripped"),
        ("#![forbid(unsafe_code)]", ";"),
        ("#![forbid(unsafe_code)]", "// #![forbid(unsafe_code)]"),
        ("#![forbid(unsafe_code)]", "/* #![forbid(unsafe_code)] */"),
        ("#![forbid(unsafe_code)]", "#![allow(unsafe_code)]"),
        ("#![forbid(unsafe_code)]", "#![deny(unsafe_code)]"),
        ("#![no_std]", ""),
        ("#![no_std]", "// stripped"),
        ("#![no_std]", ";"),
        ("#![no_std]", "/* #![no_std] */"),
        ("#![no_std]", "const S: &str = \"#![no_std]\";"),
        ("#![cfg_attr(not(test), no_std)]", "// stripped"),
        ("#![cfg_attr(not(test), no_std)]", "/* #![no_std] */"),
        ("#[unsafe(no_mangle)]", ""),
        ("#[unsafe(no_mangle)]", "// stripped"),
        ("#[unsafe(no_mangle)]", ";"),
        ("#[unsafe(no_mangle)]", "/* #[unsafe(no_mangle)] */"),
        ("#[no_mangle]", "// stripped"),
        (
            "#![no_std]\n#![forbid(unsafe_code)]",
            "#![no_std]\n#![allow(unsafe_code)]",
        ),
        (
            "#[unsafe(no_mangle)]\npub extern \"C\" fn a() {}\n#[unsafe(no_mangle)]\npub extern \"C\" fn b() {}",
            "#[unsafe(no_mangle)]\npub extern \"C\" fn a() {}\npub extern \"C\" fn b() {}",
        ),
    ];

    for (from, to) in bypass_cases {
        assert!(
            is_forbidden_attr_strip_target(from, to).is_some(),
            "expected forbidden strip rejection for `{from}` -> `{to}`"
        );
    }

    let manifest_bypasses = [
        r##"["#![forbid(unsafe_code)]", "// stripped"]"##,
        r##"["#![forbid(unsafe_code)]", "#![allow(unsafe_code)]"]"##,
        r##"["#![no_std]", "/* #![no_std] */"]"##,
        r##"["#![cfg_attr(not(test), no_std)]", ";"]"##,
        r##"["#[unsafe(no_mangle)]", "// stripped"]"##,
    ];
    for case in manifest_bypasses {
        let toml = format!(
            "lessons_dir = \"lessons\"\n\n[[snippet]]\nmodule = \"bad\"\nlesson = \"01.md\"\nneedles = [\"fn x\"]\nreplacements = [{case}]\n"
        );
        let err = parse_snippet_manifest(&toml)
            .expect_err(&format!("manifest must reject bypass {case}"));
        assert!(
            err.contains("forbidden replacement"),
            "unexpected error for {case}: {err}"
        );
    }
}

#[test]
fn allows_replacements_that_preserve_all_protected_attributes() {
    let valid_cases = [
        (
            "#![forbid(unsafe_code)]\nfn demo() {}",
            "#![forbid(unsafe_code)]\npub(crate) fn demo() {}",
        ),
        (
            "#![no_std]\n#![forbid(unsafe_code)]",
            "#![no_std]\n#![forbid(unsafe_code)]\n// preserved",
        ),
        (
            "#![cfg_attr(not(test), no_std)]",
            "#![cfg_attr(not(test), no_std)]\n#![allow(dead_code)]",
        ),
        (
            "#[unsafe(no_mangle)]\npub extern \"C\" fn f() {}",
            "#[unsafe(no_mangle)]\n#[inline(never)]\npub extern \"C\" fn f() {}",
        ),
        ("fn plain() {}", "pub(crate) fn plain() {}"),
    ];

    for (from, to) in valid_cases {
        assert_eq!(
            is_forbidden_attr_strip_target(from, to),
            None,
            "expected valid replacement `{from}` -> `{to}`"
        );
    }

    let ok_manifest = r##"
lessons_dir = "lessons"

[[snippet]]
module = "ok"
lesson = "01.md"
needles = ["fn demo"]
replacements = [
  ["#![forbid(unsafe_code)]\nfn demo()", "#![forbid(unsafe_code)]\npub(crate) fn demo()"],
]
"##;
    parse_snippet_manifest(ok_manifest)
        .expect("manifest must allow replacement that preserves `#![forbid(unsafe_code)]`");
}
