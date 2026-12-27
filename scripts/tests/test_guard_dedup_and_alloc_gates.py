"""Unit tests for guard-crate AST helper deduplication, ex-ast-core fn-length budget, and exercises alloc-budget coverage."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from verifier.cargo_checks.workspace_cargo_commands import _verify_exercises_alloc_budget_coverage
from verifier.security_checks.shared_primitive_deduplication import (
    _is_guard_or_exercise_harness_path,
    verify_shared_primitive_deduplication,
)


class GuardDedupAndAllocGatesTest(unittest.TestCase):
    def test_ex_ast_core_included_in_guard_fn_length_budget(self) -> None:
        self.assertTrue(_is_guard_or_exercise_harness_path("exercises/ex-ast-core/src/shared.rs"))
        body = "\n".join(f"    let _v{i} = {i};" for i in range(155))
        src = f"pub fn too_long() {{\n{body}\n}}\n"
        errors: list[str] = []
        verify_shared_primitive_deduplication(
            src, src, "exercises/ex-ast-core/src/oversized.rs", errors
        )
        self.assertTrue(
            any("guard-fn-length-budget lint" in e and "too_long" in e for e in errors),
            f"Expected guard-fn-length-budget error for ex-ast-core, got: {errors}",
        )

    def test_duplicate_ast_helpers_rejected_in_ex_guard_audit(self) -> None:
        for helper in ("unwrap_expr", "type_is_ident_resolved", "pat_single_ident", "collect_items"):
            src = f"pub fn {helper}() {{}}\n"
            errors: list[str] = []
            verify_shared_primitive_deduplication(
                src,
                src,
                "exercises/ex-guard-audit/src/security_audit/sample.rs",
                errors,
            )
            self.assertTrue(
                any("shared-primitive-dedup lint" in e and helper in e for e in errors),
                f"Expected duplicate AST helper error for {helper}, got: {errors}",
            )

    def test_exercises_alloc_budget_coverage_detects_missing_dep_and_test(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_dir = root / "exercises"
            ex_dir.mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-good", "ex-missing", "ex-good/proc-sub"]\n'
                '[workspace.dependencies]\nrl-alloc-counter = { path = "../examples/rl-alloc-counter" }\n',
                encoding="utf-8",
            )
            good = ex_dir / "ex-good"
            (good / "tests").mkdir(parents=True)
            (good / "Cargo.toml").write_text(
                '[package]\nname = "ex-good"\n[dev-dependencies]\nrl-alloc-counter = { workspace = true }\n',
                encoding="utf-8",
            )
            (good / "tests" / "allocation_budgets.rs").write_text(
                "use rl_alloc_counter::CountingAllocator;\n#[global_allocator]\nstatic A: CountingAllocator = CountingAllocator::new();\n",
                encoding="utf-8",
            )
            missing = ex_dir / "ex-missing"
            missing.mkdir(parents=True)
            (missing / "Cargo.toml").write_text(
                '[package]\nname = "ex-missing"\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            _verify_exercises_alloc_budget_coverage(root, errors)
            self.assertEqual(len(errors), 2, f"Expected 2 errors for ex-missing, got: {errors}")
            self.assertTrue(any("rl-alloc-counter" in e and "ex-missing" in e for e in errors))
            self.assertTrue(any("CountingAllocator" in e and "ex-missing" in e for e in errors))

    def test_workspace_feature_matrix_ci_parity_requires_default_and_all_features(self) -> None:
        from verifier.cargo_checks.discover_featured_std import (
            _verify_workspace_feature_matrix_ci_parity,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples").mkdir()
            (root / "exercises").mkdir()
            (root / "examples" / "Cargo.toml").write_text("[workspace]\nmembers = []\n", encoding="utf-8")
            (root / "exercises" / "Cargo.toml").write_text("[workspace]\nmembers = []\n", encoding="utf-8")
            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True)
            # Only --all-features steps -> missing default-features matrix entries
            wf.write_text(
                "jobs:\n  verify:\n    steps:\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features\n"
                "      - run: cargo clippy --locked --manifest-path examples/Cargo.toml --workspace --all-targets --all-features -- -D warnings\n"
                "      - run: cargo test --locked --manifest-path exercises/Cargo.toml --workspace --all-features --no-run\n"
                "      - run: cargo test --locked --manifest-path exercises/Cargo.toml --workspace --all-features --doc\n"
                "      - run: cargo clippy --locked --manifest-path exercises/Cargo.toml --workspace --all-targets --all-features -- -D warnings\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            _verify_workspace_feature_matrix_ci_parity(root, bad_errors)
            self.assertEqual(len(bad_errors), 5, bad_errors)
            self.assertTrue(all("default-features" in e for e in bad_errors), bad_errors)

            # Adding default-features steps -> 0 errors
            wf.write_text(
                wf.read_text(encoding="utf-8")
                + "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace\n"
                + "      - run: cargo clippy --locked --manifest-path examples/Cargo.toml --workspace --all-targets -- -D warnings\n"
                + "      - run: cargo test --locked --manifest-path exercises/Cargo.toml --workspace --no-run\n"
                + "      - run: cargo test --locked --manifest-path exercises/Cargo.toml --workspace --doc\n"
                + "      - run: cargo clippy --locked --manifest-path exercises/Cargo.toml --workspace --all-targets -- -D warnings\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            _verify_workspace_feature_matrix_ci_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])


if __name__ == "__main__":
    unittest.main()
