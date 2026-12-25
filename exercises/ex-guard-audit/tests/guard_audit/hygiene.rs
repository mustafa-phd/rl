//! اختبارات النظافة البنيوية والأداء لحزمة `ex-guard-audit`.

use std::fs;
use std::path::{Path, PathBuf};

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn crate_src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn test_src_file_line_budget() {
    let src_dir = crate_src_dir();
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    files.sort();
    assert!(!files.is_empty(), "expected .rs files under src/");

    for path in &files {
        let content = fs::read_to_string(path).expect("read src file");
        let line_count = content.lines().count();
        assert!(
            line_count <= 600,
            "file {} has {line_count} lines (max 600)",
            path.display()
        );
    }
}

fn test_visit_impl_budget() {
    let src_dir = crate_src_dir();
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);

    let mut visit_impl_count = 0usize;
    for path in &files {
        let content = fs::read_to_string(path).expect("read src file");
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed.starts_with("impl")
                && (trimmed.contains("Visit<") || trimmed.contains("VisitMut "))
                && trimmed.contains(" for ")
            {
                visit_impl_count += 1;
            }
        }
    }
    assert!(
        visit_impl_count <= 10,
        "expected <= 10 syn::visit::Visit/VisitMut impls across src/, found {visit_impl_count}"
    );
}

fn test_no_hot_path_clones_or_token_stringification() {
    let src_dir = crate_src_dir();
    let mut all_src = Vec::new();
    collect_rs_files(&src_dir, &mut all_src);

    for path in &all_src {
        let content = fs::read_to_string(path).expect("read src file");
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            assert!(
                !trimmed.contains("parse_terminated.parse2"),
                "forbidden `parse_terminated.parse2` in {}:{}",
                path.display(),
                idx + 1
            );
        }
    }

    let audit_bin = fs::read_to_string(src_dir.join("bin/ex_guard_audit.rs"))
        .expect("read src/bin/ex_guard_audit.rs");
    for (idx, line) in audit_bin.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        assert!(
            !trimmed.contains("display_path.clone()") && !trimmed.contains("id.clone()"),
            "forbidden borrowed-path clone in src/bin/ex_guard_audit.rs:{}",
            idx + 1
        );
    }

    let inspect_src = fs::read_to_string(src_dir.join("exercise_inspect.rs"))
        .expect("read src/exercise_inspect.rs");
    for (idx, line) in inspect_src.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        assert!(
            !trimmed.contains("mac.tokens.clone()"),
            "forbidden `mac.tokens.clone()` in src/exercise_inspect.rs:{}",
            idx + 1
        );
    }
}

fn test_forbid_unsafe_code_preserved() {
    let lib_rs = fs::read_to_string(crate_src_dir().join("lib.rs")).expect("read src/lib.rs");
    assert!(
        lib_rs.contains("#![forbid(unsafe_code)]"),
        "src/lib.rs must retain `#![forbid(unsafe_code)]`"
    );
    let bin_rs = fs::read_to_string(crate_src_dir().join("bin/ex_guard_audit.rs"))
        .expect("read src/bin/ex_guard_audit.rs");
    assert!(
        bin_rs.contains("#![forbid(unsafe_code)]"),
        "src/bin/ex_guard_audit.rs must retain `#![forbid(unsafe_code)]`"
    );
}

pub fn run() {
    test_src_file_line_budget();
    test_visit_impl_budget();
    test_no_hot_path_clones_or_token_stringification();
    test_forbid_unsafe_code_preserved();
}
