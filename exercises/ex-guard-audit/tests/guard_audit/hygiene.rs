//! اختبارات النظافة البنيوية والأداء لحزمة `ex-guard-audit`.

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

fn ast_core_src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ex-ast-core/src")
}

pub fn run() {
    let src_dir = crate_src_dir();
    let ast_core_dir = ast_core_src_dir();
    let shared_forbidden_clones = &[
        "parse_terminated.parse2",
        ".tokens.clone()",
        "seen_contains_key.clone()",
        "(*ty_item.ty).clone()",
    ];
    assert_src_file_line_budget(&src_dir, 600);
    assert_src_file_line_budget(&ast_core_dir, 600);
    assert_visit_impl_budget(&src_dir, 10);
    assert_no_forbidden_patterns_in_dir(&src_dir, shared_forbidden_clones);
    assert_no_forbidden_patterns_in_dir(&ast_core_dir, shared_forbidden_clones);
    assert_no_forbidden_patterns_in_dir(&src_dir, &["ts.clone()"]);
    assert_no_forbidden_patterns_in_file(
        &src_dir.join("bin/ex_guard_audit.rs"),
        &["display_path.clone()", "id.clone()"],
    );
    assert_no_forbidden_patterns_in_file(
        &src_dir.join("exercise_inspect.rs"),
        &["mac.tokens.clone()"],
    );
    assert_no_forbidden_patterns_in_file(
        &src_dir.join("security_audit/api_guard_calls.rs"),
        &["name.clone()"],
    );
    assert_no_forbidden_patterns_in_file(
        &src_dir.join("security_audit/map_entry_lookup.rs"),
        &["base.clone()"],
    );
    assert_forbid_unsafe_code_preserved(&[
        src_dir.join("lib.rs"),
        src_dir.join("bin/ex_guard_audit.rs"),
    ]);
}
