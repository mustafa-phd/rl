"""End-to-end tests for internal tooling crate static guards and batch check profiles."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from verifier.cli.scoped_level_phase import run_rust_file_static_guards
from verifier.rust_audit.check_profiles import (
    INTERNAL_TOOLING_CRATES,
    is_structural_only_rs_file,
    resolve_rs_batch_checks,
)


def _write_synthetic_file(root: pathlib.Path, rel_posix: str, content: str) -> pathlib.Path:
    target = root / rel_posix
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


class TestRawIdentAndToolingGuards(unittest.TestCase):
    """Verify INTERNAL_TOOLING_CRATES enforce fn_length_budget and dedup guards."""

    def test_resolve_rs_batch_checks_includes_fn_length_budget_for_tooling_crates(self) -> None:
        for crate_id in sorted(INTERNAL_TOOLING_CRATES):
            rel = f"{crate_id}/src/sample.rs"
            self.assertTrue(is_structural_only_rs_file(rel, crate_id))
            checks = resolve_rs_batch_checks(
                rel,
                crate_id,
                "pub fn ok() { unsafe {} }\n",
                ("fn_length_budget", "safety", "security_drift"),
            )
            self.assertIn("fn_length_budget", checks)
            self.assertNotIn("safety", checks)
            self.assertNotIn("security_drift", checks)

    def test_run_rust_file_static_guards_catches_oversized_fn_in_ex_ast_core(self) -> None:
        body_lines = "\n".join(f"    let v{i} = {i};" for i in range(155))
        rs_text = f"pub fn oversized_helper() -> usize {{\n{body_lines}\n    v0\n}}\n"
        rel = "exercises/ex-ast-core/src/synthetic_oversized.rs"
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _write_synthetic_file(root, "exercises/ex-ast-core/Cargo.toml", "[package]\nname = \"ex-ast-core\"\n")
            rs_file = _write_synthetic_file(root, rel, rs_text)
            errors: list[str] = []
            run_rust_file_static_guards(rs_file, rs_text, root, errors, rel_posix=rel)
            self.assertTrue(
                any("guard-fn-length-budget" in e or "fn_length_budget" in e or "150" in e for e in errors),
                f"expected fn_length_budget failure for oversized fn in ex-ast-core, got: {errors}",
            )

    def test_run_rust_file_static_guards_catches_dedup_and_token_stream_in_ex_guard_audit(self) -> None:
        rs_text = (
            "pub fn unwrap_expr(e: &syn::Expr) -> &syn::Expr { e }\n"
            "pub fn bad_stringify(ty: &syn::Type) -> String {\n"
            "    ty.to_token_stream().to_string()\n"
            "}\n"
        )
        rel = "exercises/ex-guard-audit/src/synthetic_dedup.rs"
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _write_synthetic_file(root, "exercises/ex-guard-audit/Cargo.toml", "[package]\nname = \"ex-guard-audit\"\n")
            rs_file = _write_synthetic_file(root, rel, rs_text)
            errors: list[str] = []
            run_rust_file_static_guards(rs_file, rs_text, root, errors, rel_posix=rel)
            self.assertTrue(
                any("must not duplicate AST helper `fn unwrap_expr`" in e for e in errors),
                f"expected duplicate AST helper error, got: {errors}",
            )
            self.assertTrue(
                any(".to_token_stream().to_string()" in e for e in errors),
                f"expected to_token_stream().to_string() error, got: {errors}",
            )

    def test_run_rust_file_static_guards_allows_clean_tooling_file_without_learner_checks(self) -> None:
        # Contains patterns that learner crates disallow (e.g., inspecting `unwrap` / `unsafe`)
        # but satisfies fn_length_budget and ex-guard-audit dedup rules.
        rs_text = (
            "pub fn inspect_pattern(name: &str) -> bool {\n"
            "    name == \"unwrap\" || name == \"unsafe\"\n"
            "}\n"
        )
        rel = "exercises/ex-guard-audit/src/synthetic_clean.rs"
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _write_synthetic_file(root, "exercises/ex-guard-audit/Cargo.toml", "[package]\nname = \"ex-guard-audit\"\n")
            rs_file = _write_synthetic_file(root, rel, rs_text)
            errors: list[str] = []
            run_rust_file_static_guards(rs_file, rs_text, root, errors, rel_posix=rel)
            self.assertEqual(errors, [], f"expected zero errors on clean tooling file, got: {errors}")


if __name__ == "__main__":
    unittest.main()
