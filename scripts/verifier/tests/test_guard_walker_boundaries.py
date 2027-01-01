"""Unit tests for `verifier.security_checks.guard_walker_boundaries`."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from verifier.security_checks.guard_walker_boundaries import verify_guard_walker_boundaries
from verifier.snapshot import RepoSnapshot, use_snapshot


class TestGuardWalkerBoundaries(unittest.TestCase):
    def _run_guard(self, files: dict[str, str]) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel, content in files.items():
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            errors: list[str] = []
            with use_snapshot(RepoSnapshot.build(root)):
                verify_guard_walker_boundaries(root, errors)
            return errors

    def test_rejects_scan_macro_and_unwrap_closure_expr_outside_ex_ast_core(self) -> None:
        errors = self._run_guard(
            {
                "exercises/ex-guard-audit/src/local_walker.rs": (
                    "struct S;\n"
                    "impl S {\n"
                    "    fn scan_macro(&mut self) {}\n"
                    "}\n"
                    "fn unwrap_closure_expr() {}\n"
                ),
                "exercises/ex-ast-core/src/shared.rs": (
                    "pub fn unwrap_closure_expr() {}\n"
                    "fn scan_macro() {}\n"
                ),
            }
        )
        self.assertEqual(len(errors), 2, f"expected exactly 2 errors, got: {errors}")
        self.assertTrue(any("fn scan_macro" in e and "ex-guard-audit" in e for e in errors))
        self.assertTrue(
            any("fn unwrap_closure_expr" in e and "ex-guard-audit" in e for e in errors)
        )

    def test_ignores_comments_and_strings_mentioning_banned_names(self) -> None:
        errors = self._run_guard(
            {
                "exercises/ex-guard-kit/src/clean.rs": (
                    "// fn scan_macro() {}\n"
                    "pub const DOC: &str = \"fn unwrap_closure_expr() {}\";\n"
                    "pub fn ok() {}\n"
                ),
            }
        )
        self.assertEqual(errors, [])

    def test_caps_single_test_function_length_in_guard_crates(self) -> None:
        body_lines = "\n".join("    let _ = 1;" for _ in range(155))
        errors = self._run_guard(
            {
                "exercises/ex-guard-audit/tests/oversized.rs": (
                    "#[test]\n"
                    "fn test_monolith() {\n"
                    f"{body_lines}\n"
                    "}\n"
                ),
                "exercises/ex-guard-kit/tests/compact.rs": (
                    "#[test]\n"
                    "fn test_compact() {\n"
                    "    assert_eq!(1 + 1, 2);\n"
                    "}\n"
                ),
            }
        )
        self.assertEqual(len(errors), 1, f"expected 1 oversized test error, got: {errors}")
        self.assertIn("test_monolith", errors[0])
        self.assertIn("guard-walker-boundary lint", errors[0])


if __name__ == "__main__":
    unittest.main()
