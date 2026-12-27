//! مساعدات اختبارات النظافة البنيوية المشتركة بين `ex-guard-kit` و`ex-guard-audit`.
//!
//! توحّد هذه الوحدة فحوصات ميزانية الأسطر (`<= 600`)، وسقف تطبيقات `syn::visit::Visit`/`VisitMut`
//! (`<= 10`)، ومنع الأنماط المكلفة في المسار الساخن، وبقاء `#![forbid(unsafe_code)]`.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

/// يجمع جميع ملفات `.rs` بشكل عودي تحت الدليل `dir`.
pub fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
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

/// يتحقق من أن جميع ملفات `.rs` تحت `src_dir` لا تتجاوز `max_lines` سطرًا.
pub fn assert_src_file_line_budget(src_dir: &Path, max_lines: usize) {
    let mut files = Vec::new();
    collect_rs_files(src_dir, &mut files);
    files.sort();
    assert!(!files.is_empty(), "expected .rs files under src/");

    for path in &files {
        let content = fs::read_to_string(path).expect("read src file");
        let line_count = content.lines().count();
        assert!(
            line_count <= max_lines,
            "file {} has {line_count} lines (max {max_lines})",
            path.display()
        );
    }
}

/// يتحقق من أن ملفًا محددًا لا يتجاوز `max_lines` سطرًا.
pub fn assert_file_line_budget(path: &Path, max_lines: usize, description: &str) {
    let line_count = fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
        .lines()
        .count();
    assert!(
        line_count <= max_lines,
        "{description} (<= {max_lines} lines), found {line_count}"
    );
}

/// يتحقق من أن عدد تطبيقات `syn::visit::Visit`/`VisitMut` عبر `src_dir` لا يتجاوز `max_impls`.
pub fn assert_visit_impl_budget(src_dir: &Path, max_impls: usize) {
    let mut files = Vec::new();
    collect_rs_files(src_dir, &mut files);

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
        visit_impl_count <= max_impls,
        "expected <= {max_impls} syn::visit::Visit/VisitMut impls across src/, found {visit_impl_count}"
    );
}

/// يتحقق من خلو ملف مفرد (باستثناء الأسطر المعلَّقة بـ `//`) من أي نمط محظور في `forbidden`.
pub fn assert_no_forbidden_patterns_in_file(path: &Path, forbidden: &[&str]) {
    let content =
        fs::read_to_string(path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        for &pattern in forbidden {
            assert!(
                !trimmed.contains(pattern),
                "forbidden `{pattern}` in {}:{}",
                path.display(),
                idx + 1
            );
        }
    }
}

/// يتحقق من خلو جميع ملفات `.rs` تحت `dir` من أي نمط محظور في `forbidden`.
pub fn assert_no_forbidden_patterns_in_dir(dir: &Path, forbidden: &[&str]) {
    let mut files = Vec::new();
    collect_rs_files(dir, &mut files);
    for path in &files {
        assert_no_forbidden_patterns_in_file(path, forbidden);
    }
}

/// يتحقق من احتفاظ كل ملف في `paths` بالسمة `#![forbid(unsafe_code)]`.
pub fn assert_forbid_unsafe_code_preserved(paths: &[PathBuf]) {
    for path in paths {
        let content =
            fs::read_to_string(path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
        assert!(
            content.contains("#![forbid(unsafe_code)]"),
            "{} must retain `#![forbid(unsafe_code)]`",
            path.display()
        );
    }
}
