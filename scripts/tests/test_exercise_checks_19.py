"""Consolidated exercise_checks verifier tests (test_exercise_checks_19.py).

Consolidated from: test_wave10c_ast_and_verifier_bypasses.py, test_sloc_ratchet_wave9f.py, test_wave38a_stale_ttl_store_and_test_counts.py
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
import argparse
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
_REPO_ROOT = REPO_ROOT
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks.rust_block import extract_expected_stdout_lines  # noqa: E402
from verifier.exercise_checks.challenge_solution_parity import (  # noqa: E402
    verify_lesson_challenge_solution_parity,
)
from verifier.rust_audit import audit_ast_checks_via_audit  # noqa: E402
from verifier.snapshot import RepoSnapshot, use_snapshot  # noqa: E402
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
from verifier.exercise_checks import (
    _check_exercises_readme_count_row,
    _parse_plus_subcount_terms,
)
from verifier.markdown_checks import verify_stale_ttl_store_paths


class TestWave10CStdoutDelimiterScanner(unittest.TestCase):
    """Requirement 7: Rust-string-aware delimiter scanner in `extract_expected_stdout_lines`."""

    def test_inline_block_println_extracts_comment(self) -> None:
        body = (
            'if true { println!("first");\n'
            "    // first\n"
            "}\n"
        )
        self.assertEqual(extract_expected_stdout_lines(body), ["first"])

    def test_multiline_println_with_unbalanced_delimiters_in_literals(self) -> None:
        body = (
            "println!(\n"
            '    "open ( [ { {} {} {}",\n'
            '    r#"raw ( [ {"#,\n'
            '    b"bytes ( [ {".len(),\n'
            "    '(',\n"
            ");\n"
            "// open ( [ { raw ( [ { 11 (\n"
        )
        self.assertEqual(
            extract_expected_stdout_lines(body),
            ["open ( [ { raw ( [ { 11 ("],
        )

    def test_char_escape_and_byte_char_delimiters_do_not_break_scanner(self) -> None:
        body = (
            "println!(\n"
            "    \"{} {} {}\",\n"
            "    b'(',\n"
            "    '\\'',\n"
            "    ')',\n"
            ");\n"
            "// 40 ' )\n"
        )
        self.assertEqual(extract_expected_stdout_lines(body), ["40 ' )"])

class TestWave10CChallengeSolutionParity(unittest.TestCase):
    """Requirement 8: Remove `delegated_symbols` fallback exemption in `challenge_solution_parity.py`."""

    def _run_parity(self, md_text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            level_dir = root / "level-01-foundations"
            level_dir.mkdir(parents=True)
            (level_dir / "01-demo.md").write_text(md_text, encoding="utf-8")
            errors: list[str] = []
            with use_snapshot(RepoSnapshot.build(root)):
                verify_lesson_challenge_solution_parity(root, errors)
            return errors

    def test_fails_when_appendix_lacks_delegated_function(self) -> None:
        md = (
            "# 1.1 Demo\n\n"
            "## تحدي\n\n"
            "اكتب الدالة `fn compute_checksum(data: &[u8]) -> u32`.\n\n"
            "<details>\n"
            "<summary>الحل</summary>\n\n"
            "انظر الملحق لتنفيذ `compute_checksum`.\n\n"
            "</details>\n\n"
            "## ملحق: كود إضافي\n\n"
            "```rust\n"
            "fn unrelated_helper() -> u32 { 0 }\n"
            "```\n"
        )
        errors = self._run_parity(md)
        self.assertTrue(
            any("compute_checksum" in e and "challenge-solution-parity lint" in e for e in errors),
            f"expected missing compute_checksum error, got: {errors!r}",
        )

    def test_passes_when_appendix_defines_delegated_function(self) -> None:
        md = (
            "# 1.1 Demo\n\n"
            "## تحدي\n\n"
            "اكتب الدالة `fn compute_checksum(data: &[u8]) -> u32`.\n\n"
            "<details>\n"
            "<summary>الحل</summary>\n\n"
            "انظر الملحق لتنفيذ `compute_checksum`.\n\n"
            "</details>\n\n"
            "## ملحق: كود إضافي\n\n"
            "```rust\n"
            "fn compute_checksum(data: &[u8]) -> u32 { data.len() as u32 }\n"
            "```\n"
        )
        self.assertEqual(self._run_parity(md), [])

class TestWave10CAuditBatchBypasses(unittest.TestCase):
    """Requirements 4, 5, 6: `ex-guard-audit --batch-stdin` rejects FFI, panic, and ZeroizeOnDrop bypasses."""

    def test_ffi_audit_flags_dead_branch_and_shadowed_catch_unwind(self) -> None:
        dead_src = (
            'pub extern "C" fn dead_guard() -> i32 {\n'
            "    if false { let _ = std::panic::catch_unwind(|| 1); }\n"
            '    panic!("boom");\n'
            "}\n"
        )
        shadow_src = (
            'pub extern "C" fn shadow_guard() -> i32 {\n'
            "    fn catch_unwind<F: FnOnce() -> R, R>(f: F) -> Result<R, ()> { Ok(f()) }\n"
            '    catch_unwind(|| panic!("boom")).unwrap_or(-1)\n'
            "}\n"
        )
        dead_findings = audit_ast_checks_via_audit(dead_src, ("ffi_audit",))
        shadow_findings = audit_ast_checks_via_audit(shadow_src, ("ffi_audit",))
        self.assertTrue(
            any(f.get("kind") == "ffi_missing_catch_unwind" for f in dead_findings),
            dead_findings,
        )
        self.assertTrue(
            any(f.get("kind") == "ffi_missing_catch_unwind" for f in shadow_findings),
            shadow_findings,
        )

    def test_prod_panics_and_zeroize_on_drop_batch_audit(self) -> None:
        panic_src = (
            "pub fn f(r: Result<i32, i32>, o: Option<i32>) {\n"
            "    let _ = r.unwrap_err();\n"
            '    let _ = r.expect_err("x");\n'
            "    let _ = unsafe { o.unwrap_unchecked() };\n"
            '    std::panic::panic_any("x");\n'
            "}\n"
        )
        zeroize_src = (
            "pub struct SecretKey([u8; 32]);\n"
            "impl zeroize::ZeroizeOnDrop for SecretKey {}\n"
        )
        panic_findings = audit_ast_checks_via_audit(panic_src, ("prod_panics",))
        zeroize_findings = audit_ast_checks_via_audit(zeroize_src, ("ttl_store_hygiene",))
        panic_names = {f.get("item_name") for f in panic_findings}
        self.assertTrue(
            {"unwrap_err", "expect_err", "unwrap_unchecked", "panic_any"}.issubset(panic_names),
            panic_findings,
        )
        self.assertTrue(
            any(
                f.get("kind") == "ttl_empty_zeroize_on_drop_without_drop"
                for f in zeroize_findings
            ),
            zeroize_findings,
        )

class TestWave9FZeroSlackSlocRatchet(unittest.TestCase):
    """Verify zero-slack ceiling enforcement, tests/**/*.rs SLOC cap, and dead-constant cleanup."""

    def test_all_four_ceiling_dicts_are_empty_and_zero_slack_passes_on_head(self) -> None:
        self.assertEqual(sloc_ceilings.INLINE_CFG_TEST_RATIO_CEILINGS_PCT, {})
        self.assertEqual(sloc_ceilings.SRC_FILE_SLOC_CEILINGS, {})
        self.assertEqual(sloc_ceilings.EXAMPLE_TEST_HELPER_FN_CEILINGS, {})
        self.assertEqual(sloc_ceilings.TEST_FN_SLOC_CEILINGS, {})

    def test_non_empty_ceiling_dicts_fail_check_sloc_ceilings_zero_slack(self) -> None:
        cases = [
            ("INLINE_CFG_TEST_RATIO_CEILINGS_PCT", {"examples/demo": 20.0}),
            ("SRC_FILE_SLOC_CEILINGS", {"examples/demo/src/lib.rs": 650}),
            ("EXAMPLE_TEST_HELPER_FN_CEILINGS", {("examples/demo/tests/t.rs", "helper"): 160}),
            ("TEST_FN_SLOC_CEILINGS", {("examples/demo/tests/t.rs", "big_test"): 180}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for dict_name, sample_entry in cases:
                with self.subTest(ceiling_dict=dict_name):
                    target_dict = getattr(sloc_ceilings, dict_name)
                    with mock.patch.dict(target_dict, sample_entry, clear=True):
                        issues = check_sloc_ceilings_zero_slack(root)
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

class StaleTtlStorePathsGuardTests(unittest.TestCase):
    def test_rejects_removed_paths_in_prose_and_fenced_rust_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            doc = root / "capstones" / "mini-cms" / "README.md"
            doc.parent.mkdir(parents=True)
            text = (
                "# Mini CMS\n\n"
                "يستخدم `ttl_store::keyed::IdempotencyStore` للتكرارية و`ttl_store::AuthIssuer::try_new()` للجلسات.\n\n"
                "```rust\n"
                "use ttl_store::keyed::{KeyBlinder, IdempotencyStore};\n"
                "use ttl_store::{BoundedTtlStore, AuthIssuer, SessionAuthIssuer};\n"
                "```\n"
            )
            doc.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_stale_ttl_store_paths(doc, text, root, errors)
            self.assertEqual(len(errors), 4, errors)
            self.assertTrue(any("ttl_store::keyed::IdempotencyStore" in e for e in errors), errors)
            self.assertTrue(any("ttl_store::AuthIssuer" in e for e in errors), errors)
            self.assertTrue(any("IdempotencyStore" in e and ":6:" in e for e in errors), errors)
            self.assertTrue(any(":7:" in e for e in errors), errors)

    def test_allows_valid_ttl_store_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            doc = root / "level-06-web-and-application-security" / "sample.md"
            doc.parent.mkdir(parents=True)
            text = (
                "# Valid ttl_store usage\n\n"
                "يستخدم `ttl_store::BoundedTtlStore` و`ttl_store::MonotonicReplayStore` "
                "و`ttl_store::keyed::KeyedTtlStore` و`ttl_store::keyed::KeyBlinder` "
                "و`ttl_store::define_key_domains!`.\n\n"
                "```rust\n"
                "use ttl_store::{BoundedTtlStore, OverflowPolicy, SystemClock};\n"
                "use ttl_store::keyed::{BlindedKey, KeyBlinder, KeyedTtlStore};\n"
                "use idempotency_primitives::IdempotencyStore;\n"
                "use session_primitives::SessionAuthIssuer;\n"
                "```\n"
            )
            doc.write_text(text, encoding="utf-8")

            errors: list[str] = []
            verify_stale_ttl_store_paths(doc, text, root, errors)
            self.assertEqual(errors, [])

class TestCountHelpersTighteningTests(unittest.TestCase):
    def test_numbered_drills_parses_as_n_while_unnumbered_stays_one(self) -> None:
        self.assertEqual(
            _parse_plus_subcount_terms(
                "46 اختبارًا: 37 وحدة + 6 `drills/` + 1 فحص تخصيص + 7 `loom`"
            ),
            [37, 6, 1, 7],
        )
        self.assertEqual(
            _parse_plus_subcount_terms(
                "46 اختبارًا: 37 وحدة + 1 `drills/` (6 ملفات) + 1 فحص تخصيص + 7 `loom`"
            ),
            [37, 1, 1, 7],
        )
        self.assertEqual(
            _parse_plus_subcount_terms(
                "بمجموع 37 اختبار وحدة + اختبار `drills_compile_and_pass` لـ **6 تدريبات** + 1 اختبار تخصيص + 7 اختبارات `loom`"
            ),
            [37, 1, 1, 7],
        )
        self.assertEqual(
            _parse_plus_subcount_terms(
                "38 اختبارًا: 37 وحدة + `drills/`"
            ),
            [37, 1],
        )

    def test_bare_integers_and_allocation_terms_do_not_bypass_sum_checks(self) -> None:
        self.assertEqual(
            _parse_plus_subcount_terms("31 اختبارًا: 24 + 5 `drills/` + 5 `milestone`"),
            [24, 5, 5],
        )
        self.assertEqual(
            _parse_plus_subcount_terms(
                "36 اختبارًا: 30 وحدة + 1 `drills/` (4 ملفات) + 4 `milestone` + 1 تخصيص"
            ),
            [30, 1, 4, 1],
        )

        bad_rows = [
            "| **`ex-04-atomics`** | المستوى 4 | (46 اختبارًا: 37 وحدة + 6 `drills/` + 1 فحص تخصيص + 7 `loom`) |",
            "| **`ex-08-perf-swar`** | المستوى 8 | (31 اختبارًا: 24 + 5 `drills/` + 5 `milestone`) |",
            "| **`ex-06-web-security`** | المستوى 6 | (36 اختبارًا: 30 وحدة + 1 `drills/` (4 ملفات) + 4 `milestone` + 2 تخصيص) |",
        ]
        for crate, expected in (("ex-04-atomics", 46), ("ex-08-perf-swar", 31), ("ex-06-web-security", 36)):
            errors: list[str] = []
            _check_exercises_readme_count_row(crate, expected, bad_rows, errors)
            self.assertTrue(
                any("parenthetical sub-count sum" in e for e in errors),
                f"expected sum mismatch error for {crate}, got: {errors}",
            )

        good_rows = [
            "| **`ex-04-atomics`** | المستوى 4 | (46 اختبارًا: 37 وحدة + 1 `drills/` (6 ملفات) + 1 فحص تخصيص + 7 `loom`) |",
            "| **`ex-08-perf-swar`** | المستوى 8 | (31 اختبارًا: 24 وحدة + 5 `milestone` + 1 `drills/` (5 ملفات) + 1 فحص تخصيص) |",
            "| **`ex-06-web-security`** | المستوى 6 | (36 اختبارًا: 30 وحدة + 1 `drills/` (4 ملفات) + 4 `milestone` + 1 تخصيص) |",
        ]
        for crate, expected in (("ex-04-atomics", 46), ("ex-08-perf-swar", 31), ("ex-06-web-security", 36)):
            errors = []
            _check_exercises_readme_count_row(crate, expected, good_rows, errors)
            self.assertEqual(errors, [], f"unexpected error for {crate}: {errors}")


if __name__ == "__main__":
    unittest.main()
