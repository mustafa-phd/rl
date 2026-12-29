"""Unit tests for Wave 38B permanent guard-stack hygiene anti-regression checks."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks.guard_stack_hygiene import verify_guard_stack_hygiene

_REPO_ROOT = _SCRIPTS_DIR.parent


class GuardStackHygieneTests(unittest.TestCase):
    def test_rejects_wave_test_files_in_top_level_and_nested_test_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            top = root / "exercises" / "ex-ast-core" / "tests" / "wave42_new.rs"
            nested = root / "exercises" / "ex-guard-kit" / "tests" / "guard_kit" / "wave99_sub.rs"
            good = root / "exercises" / "ex-guard-audit" / "tests" / "topic_regressions.rs"
            for p in (top, nested, good):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("#[test]\nfn ok() {}\n", encoding="utf-8")

            errors: list[str] = []
            verify_guard_stack_hygiene(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("wave42_new.rs" in e for e in errors), errors)
            self.assertTrue(any("wave99_sub.rs" in e for e in errors), errors)

    def test_rejects_manual_enter_and_leave_scope_outside_scope_rs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            allowed = root / "exercises" / "ex-ast-core" / "src" / "ast" / "scope.rs"
            bad_src = root / "exercises" / "ex-guard-audit" / "src" / "bad_analyzer.rs"
            bad_test = root / "exercises" / "ex-guard-kit" / "tests" / "bad_scope_usage.rs"
            for p in (allowed, bad_src, bad_test):
                p.parent.mkdir(parents=True, exist_ok=True)

            allowed.write_text(
                "fn enter_scope(&mut self) -> usize { 0 }\n"
                "fn leave_scope(&mut self, _cp: usize) {}\n",
                encoding="utf-8",
            )
            bad_src.write_text(
                "fn f() {\n"
                "    let cp = stack.enter_scope();\n"
                "    stack.leave_scope(cp);\n"
                "}\n",
                encoding="utf-8",
            )
            bad_test.write_text(
                "#[test]\nfn t() { let _ = s.enter_scope(); }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_guard_stack_hygiene(root, errors)
            self.assertEqual(len(errors), 3, errors)
            self.assertTrue(any("bad_analyzer.rs:2:" in e and "enter_scope" in e for e in errors), errors)
            self.assertTrue(any("bad_analyzer.rs:3:" in e and "leave_scope" in e for e in errors), errors)
            self.assertTrue(any("bad_scope_usage.rs:2:" in e and "enter_scope" in e for e in errors), errors)
            self.assertFalse(any("src/ast/scope.rs" in e and e.startswith("exercises/ex-ast-core/src/ast/scope.rs") for e in errors), errors)

    def test_rejects_nonexistent_repo_relative_paths_in_guard_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            existing = root / "examples" / "demo" / "src" / "lib.rs"
            existing.parent.mkdir(parents=True, exist_ok=True)
            existing.write_text("pub fn ok() {}\n", encoding="utf-8")

            test_file = root / "exercises" / "ex-guard-audit" / "tests" / "path_check.rs"
            test_file.parent.mkdir(parents=True, exist_ok=True)
            test_file.write_text(
                'const OK_PATH: &str = "examples/demo/src/lib.rs";\n'
                'const MISSING_RS: &str = "examples/demo/src/missing.rs";\n'
                'const MISSING_MD: &str = "level-06-web-security/99-ghost.md";\n'
                'const MISSING_TOML: &str = "capstones/ghost/Cargo.toml";\n',
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_guard_stack_hygiene(root, errors)
            self.assertEqual(len(errors), 3, errors)
            self.assertTrue(
                any("path_check.rs:2:" in e and "examples/demo/src/missing.rs" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("path_check.rs:3:" in e and "level-06-web-security/99-ghost.md" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("path_check.rs:4:" in e and "capstones/ghost/Cargo.toml" in e for e in errors),
                errors,
            )

    def test_allows_clean_raii_scope_and_topic_tests_in_real_repo(self) -> None:
        errors: list[str] = []
        verify_guard_stack_hygiene(_REPO_ROOT, errors)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
