//! اختبارات النظافة البنيوية والأداء لحزمة `ex-guard-kit`.
//!
//! تضمن عدم عودة الملفات المتضخمة أو تكرار `syn::visit::Visit` أو الاستنساخات المكلفة
//! في المسار الساخن داخل `src/`.

use std::path::{Path, PathBuf};

#[path = "../../../ex-ast-core/tests/common/hygiene_support.rs"]
mod hygiene_support;

use hygiene_support::{
    assert_forbid_unsafe_code_preserved, assert_no_forbidden_patterns_in_dir,
    assert_no_forbidden_patterns_in_file, assert_src_file_line_budget, assert_visit_impl_budget,
};

fn crate_src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

pub fn run() {
    let src_dir = crate_src_dir();

    assert_src_file_line_budget(&src_dir, 600);
    assert_visit_impl_budget(&src_dir, 10);
    assert_no_forbidden_patterns_in_dir(&src_dir, &["parse_terminated.parse2"]);
    assert_no_forbidden_patterns_in_file(&src_dir.join("reachability.rs"), &[".clone()"]);
    assert_forbid_unsafe_code_preserved(&[src_dir.join("lib.rs")]);
}
