//! اختبارات النظافة البنيوية والأداء لحزمة `ex-guard-kit`.
//!
//! تضمن عدم عودة الملفات المتضخمة أو تكرار `syn::visit::Visit` أو الاستنساخات المكلفة
//! في المسار الساخن داخل `src/`.

use std::path::{Path, PathBuf};

use ex_guard_kit::hygiene_test_support::{
    assert_file_line_budget, assert_forbid_unsafe_code_preserved,
    assert_no_forbidden_patterns_in_dir, assert_no_forbidden_patterns_in_file,
    assert_src_file_line_budget, assert_visit_impl_budget,
};

fn crate_src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

pub fn run() {
    let src_dir = crate_src_dir();
    let ast_dir = src_dir.join("ast");

    assert_src_file_line_budget(&src_dir, 600);
    assert_file_line_budget(
        &ast_dir.join("mod.rs"),
        60,
        "src/ast/mod.rs must remain a thin facade",
    );
    assert_visit_impl_budget(&src_dir, 10);
    assert_no_forbidden_patterns_in_dir(&src_dir, &["parse_terminated.parse2"]);
    assert_no_forbidden_patterns_in_dir(&ast_dir, &[".to_token_stream().to_string()", "strip_ws"]);
    assert_no_forbidden_patterns_in_dir(&ast_dir.join("cfg"), &[".tokens.clone()"]);
    assert_no_forbidden_patterns_in_file(&ast_dir.join("attrs.rs"), &[".tokens.clone()"]);
    assert_forbid_unsafe_code_preserved(&[src_dir.join("lib.rs")]);
}
