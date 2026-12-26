"""Unit tests for Wave 9F Seat 2 zero-slack SLOC ratchet and `tests/**/*.rs` <= 600 SLOC cap."""

from __future__ import annotations

import argparse
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier import exercise_checks  # noqa: E402
from verifier.cli import repo_phase  # noqa: E402
from verifier.core import Stats  # noqa: E402
from verifier.exercise_checks import (  # noqa: E402
    check_sloc_ceilings_zero_slack,
    sloc_and_inline,
    sloc_ceilings,
    verify_level04_readme_parity,
    verify_sloc_and_inline_test_guardrails,
)
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402


class TestWave9FZeroSlackSlocRatchet(unittest.TestCase):
    """Verify zero-slack ceiling enforcement, tests/**/*.rs SLOC cap, and dead-constant cleanup."""

    def test_all_four_ceiling_dicts_are_empty_and_zero_slack_passes_on_head(self) -> None:
        self.assertEqual(sloc_ceilings.INLINE_CFG_TEST_RATIO_CEILINGS_PCT, {})
        self.assertEqual(sloc_ceilings.SRC_FILE_SLOC_CEILINGS, {})
        self.assertEqual(sloc_ceilings.EXAMPLE_TEST_HELPER_FN_CEILINGS, {})
        self.assertEqual(sloc_ceilings.TEST_FN_SLOC_CEILINGS, {})
        self.assertEqual(check_sloc_ceilings_zero_slack(REPO_ROOT), [])

    def test_non_empty_ceiling_dicts_fail_check_sloc_ceilings_zero_slack(self) -> None:
        cases = [
            ("INLINE_CFG_TEST_RATIO_CEILINGS_PCT", {"examples/demo": 20.0}),
            ("SRC_FILE_SLOC_CEILINGS", {"examples/demo/src/lib.rs": 650}),
            ("EXAMPLE_TEST_HELPER_FN_CEILINGS", {("examples/demo/tests/t.rs", "helper"): 160}),
            ("TEST_FN_SLOC_CEILINGS", {("examples/demo/tests/t.rs", "big_test"): 180}),
        ]
        for dict_name, sample_entry in cases:
            with self.subTest(ceiling_dict=dict_name):
                target_dict = getattr(sloc_ceilings, dict_name)
                with mock.patch.dict(target_dict, sample_entry, clear=True):
                    issues = check_sloc_ceilings_zero_slack(REPO_ROOT)
                self.assertEqual(len(issues), 1, issues)
                self.assertIn(dict_name, issues[0])
                self.assertIn("sloc-ceilings-zero-slack lint", issues[0])

    def test_run_exercises_phase_wires_check_sloc_ceilings_zero_slack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "exercises").mkdir(parents=True)
            args = argparse.Namespace(
                skip_compile=True,
                check_starter_fail=False,
                check_drill_stub_rejection=False,
                verbose=False,
            )
            stats = Stats()
            errors: list[str] = []
            with mock.patch.dict(
                sloc_ceilings.SRC_FILE_SLOC_CEILINGS,
                {"exercises/ex-99-demo/src/lib.rs": 700},
                clear=True,
            ):
                repo_phase._run_exercises_phase(root, root, args, stats, errors)
            self.assertTrue(
                any(
                    "sloc-ceilings-zero-slack lint" in err
                    and "SRC_FILE_SLOC_CEILINGS" in err
                    for err in errors
                ),
                errors,
            )

    def test_tests_rs_files_enforce_600_sloc_budget_across_examples_and_exercises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_src = root / "examples" / "demo-crate" / "src"
            ex_tests = root / "examples" / "demo-crate" / "tests"
            ex_sub_tests = ex_tests / "nested"
            exercise_src = root / "exercises" / "ex-99-demo" / "src"
            exercise_tests = root / "exercises" / "ex-99-demo" / "tests"
            for directory in (ex_src, ex_sub_tests, exercise_src, exercise_tests):
                directory.mkdir(parents=True)

            (ex_src / "lib.rs").write_text("pub fn ok() -> u32 { 1 }\n", encoding="utf-8")
            (exercise_src / "lib.rs").write_text("pub fn ok() -> u32 { 1 }\n", encoding="utf-8")

            # Positive: 600 SLOC in tests/**/*.rs passes cleanly.
            at_budget = "\n".join(f"#[test] fn t_{i}() {{ assert_eq!({i}, {i}); }}" for i in range(600))
            (ex_tests / "at_budget.rs").write_text(at_budget + "\n", encoding="utf-8")
            (exercise_tests / "at_budget.rs").write_text(at_budget + "\n", encoding="utf-8")

            ok_errors: list[str] = []
            verify_sloc_and_inline_test_guardrails(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Negative: > 600 SLOC in examples/**/tests/**/*.rs and exercises/**/tests/**/*.rs fails.
            over_budget = "\n".join(f"#[test] fn t_{i}() {{ assert_eq!({i}, {i}); }}" for i in range(601))
            (ex_sub_tests / "bloated_example_suite.rs").write_text(
                over_budget + "\n", encoding="utf-8"
            )
            (exercise_tests / "bloated_exercise_suite.rs").write_text(
                over_budget + "\n", encoding="utf-8"
            )

            bad_errors: list[str] = []
            verify_sloc_and_inline_test_guardrails(root, bad_errors)
            self.assertEqual(len(bad_errors), 2, bad_errors)
            self.assertTrue(
                any(
                    "examples/demo-crate/tests/nested/bloated_example_suite.rs" in err
                    and "test-sloc-budget lint" in err
                    and "601 SLOC" in err
                    for err in bad_errors
                ),
                bad_errors,
            )
            self.assertTrue(
                any(
                    "exercises/ex-99-demo/tests/bloated_exercise_suite.rs" in err
                    and "test-sloc-budget lint" in err
                    and "601 SLOC" in err
                    for err in bad_errors
                ),
                bad_errors,
            )

    def test_dead_constants_removed_and_zero_slack_exported(self) -> None:
        self.assertFalse(hasattr(sloc_and_inline, "_INLINE_CFG_TEST_UPPER_EXAMPLE_CRATES"))
        self.assertFalse(hasattr(sloc_and_inline, "_SLOC_GUARDED_SRC_DIRS"))
        self.assertFalse(hasattr(exercise_checks, "_INLINE_CFG_TEST_UPPER_EXAMPLE_CRATES"))
        self.assertFalse(hasattr(exercise_checks, "_SLOC_GUARDED_SRC_DIRS"))
        self.assertIs(exercise_checks.check_sloc_ceilings_zero_slack, check_sloc_ceilings_zero_slack)

    def test_real_repo_passes_level04_readme_parity_and_strict_sloc_guardrails(self) -> None:
        errors: list[str] = []
        with use_snapshot(RepoSnapshot.build(REPO_ROOT)):
            verify_level04_readme_parity(REPO_ROOT, errors)
            verify_sloc_and_inline_test_guardrails(REPO_ROOT, errors)
            errors.extend(check_sloc_ceilings_zero_slack(REPO_ROOT))
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
