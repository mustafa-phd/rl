//! حارس منع إعادة تكرار الدوال المساعدة الست الموحّدة في `ex-ast-core` داخل `ex-guard-audit` أو `ex-guard-kit`.

use std::fs;
use std::path::{Path, PathBuf};

use ex_ast_core::ast::ParsedSource;
use ex_ast_core::shared::with_stripped_ident;
use syn::visit::{self, Visit};
use syn::{ImplItemFn, ItemFn};

const CONSOLIDATED_HELPERS: &[&str] = &[
    "is_compound_assign_op",
    "pat_binds_ident",
    "unwrap_transparent_type",
    "type_root_ident",
    "has_derive_zeroize_on_drop",
    "intern_mod_path",
];

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("failed to read {dir:?}: {e}"));
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

struct DuplicateHelperVisitor<'a> {
    file_path: &'a Path,
    violations: Vec<String>,
}

impl<'ast> Visit<'ast> for DuplicateHelperVisitor<'_> {
    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        with_stripped_ident(&node.sig.ident, |name| {
            if CONSOLIDATED_HELPERS.contains(&name) {
                self.violations.push(format!(
                    "{}:{}: duplicate free fn `{name}` (must reuse ex-ast-core)",
                    self.file_path.display(),
                    node.sig.ident.span().start().line
                ));
            }
        });
        visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        with_stripped_ident(&node.sig.ident, |name| {
            if CONSOLIDATED_HELPERS.contains(&name) {
                self.violations.push(format!(
                    "{}:{}: duplicate impl method `{name}` (must reuse ex-ast-core)",
                    self.file_path.display(),
                    node.sig.ident.span().start().line
                ));
            }
        });
        visit::visit_impl_item_fn(self, node);
    }
}

#[test]
fn consolidated_syn_helpers_are_not_reduplicated_outside_ex_ast_core() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let exercises_dir = manifest_dir
        .parent()
        .expect("ex-guard-audit resides under exercises/");
    let dirs_to_scan = [
        exercises_dir.join("ex-guard-audit/src"),
        exercises_dir.join("ex-guard-kit/src"),
    ];

    let mut files = Vec::new();
    for dir in &dirs_to_scan {
        collect_rs_files(dir, &mut files);
    }
    assert!(
        !files.is_empty(),
        "expected Rust source files in ex-guard-audit/src and ex-guard-kit/src"
    );

    let mut all_violations = Vec::new();
    for path in &files {
        let src = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path:?}: {e}"));
        let parsed = ParsedSource::parse_preserving_tests(&src)
            .unwrap_or_else(|e| panic!("parse {path:?}: {e}"));
        let mut visitor = DuplicateHelperVisitor {
            file_path: path,
            violations: Vec::new(),
        };
        visitor.visit_file(parsed.file());
        all_violations.extend(visitor.violations);
    }

    assert!(
        all_violations.is_empty(),
        "found re-duplicated consolidated syn helpers outside ex-ast-core:\n{}",
        all_violations.join("\n")
    );
}
