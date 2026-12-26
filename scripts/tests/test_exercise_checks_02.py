#!/usr/bin/env python3
"""Focused unit tests split from `test_exercise_checks.py` (part 02)."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.parse

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402


class TestStarterFailAndNearMissExpectError(unittest.TestCase):
    def test_parse_cargo_test_output_summaries_and_passing_names(self) -> None:
        stdout = (
            "\nrunning 3 tests\n"
            "test tests::alpha ... FAILED\n"
            "test tests::beta ... ok\n"
            "test tests::gamma ... FAILED\n\n"
            "test result: FAILED. 1 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n\n"
            "running 1 test\n"
            "test integ_case ... FAILED\n\n"
            "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
        )
        summary = verify_course.parse_cargo_test_output(stdout, "")
        self.assertEqual(summary.summaries_found, 2)
        self.assertEqual(summary.passed, 1)
        self.assertEqual(summary.failed, 3)
        self.assertEqual(summary.ignored, 0)
        self.assertEqual(summary.passing_tests, ("tests::beta",))
        self.assertFalse(summary.compile_error)

        compile_err = verify_course.parse_cargo_test_output(
            "",
            "error[E0425]: cannot find value `missing` in this scope\n"
            "error: could not compile `ex-demo` (lib test) due to 1 previous error\n",
        )
        self.assertTrue(compile_err.compile_error)
        self.assertEqual(compile_err.summaries_found, 0)

        # `#[should_panic]` passing lines include ` - should panic` before `... ok`
        panic_stdout = (
            "\nrunning 3 tests\n"
            "test tests::panics_ok - should panic ... ok\n"
            "test tests::panics_fail - should panic ... FAILED\n"
            "test tests::normal_ok ... ok\n\n"
            "test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        )
        panic_summary = verify_course.parse_cargo_test_output(panic_stdout, "")
        self.assertEqual(panic_summary.passed, 2)
        self.assertEqual(panic_summary.failed, 1)
        self.assertEqual(panic_summary.passing_tests, ("tests::panics_ok", "tests::normal_ok"))

    def test_verify_starter_tests_fail_detects_passing_zero_tests_and_clean_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            crate_dir = root / "exercises" / "ex-01-mini"
            (crate_dir / "src").mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["ex-01-mini"]\n\n'
                '[workspace.package]\nedition = "2024"\n',
                encoding="utf-8",
            )
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-01-mini"\nversion = "0.1.0"\nedition.workspace = true\n',
                encoding="utf-8",
            )
            lib_rs = crate_dir / "src" / "lib.rs"

            # 1. Clean unsolved starter (all tests fail) -> passes starter-fail check
            lib_rs.write_text(
                "#[cfg(test)]\nmod tests {\n"
                "    #[test]\n    fn unsolved_one() { todo!(\"implement me\") }\n"
                "    #[test]\n    fn unsolved_two() { todo!(\"implement me\") }\n"
                "}\n",
                encoding="utf-8",
            )
            stats_ok = verify_course.Stats()
            errors_ok: list[str] = []
            verify_course.verify_starter_tests_fail(root, stats_ok, errors_ok)
            self.assertEqual(errors_ok, [])
            self.assertEqual(stats_ok.starter_tests_failed, 2)

            # 2. Accidentally passing test -> fails starter-fail check and names the passing test
            lib_rs.write_text(
                "#[cfg(test)]\nmod tests {\n"
                "    #[test]\n    fn unsolved_one() { todo!(\"implement me\") }\n"
                "    #[test]\n    fn accidentally_passing() { assert_eq!(1 + 1, 2); }\n"
                "}\n",
                encoding="utf-8",
            )
            stats_pass = verify_course.Stats()
            errors_pass: list[str] = []
            verify_course.verify_starter_tests_fail(root, stats_pass, errors_pass)
            self.assertEqual(len(errors_pass), 1)
            self.assertIn("starter-fail lint", errors_pass[0])
            self.assertIn("1 passed", errors_pass[0])
            self.assertIn("tests::accidentally_passing", errors_pass[0])

            # 2b. Accidentally passing `#[should_panic]` test -> names the passing test
            lib_rs.write_text(
                "#[cfg(test)]\nmod tests {\n"
                "    #[test]\n    fn unsolved_one() { todo!(\"implement me\") }\n"
                "    #[test]\n    #[should_panic]\n    fn accidentally_passing_panic() { todo!(\"boom\") }\n"
                "}\n",
                encoding="utf-8",
            )
            stats_panic = verify_course.Stats()
            errors_panic: list[str] = []
            verify_course.verify_starter_tests_fail(root, stats_panic, errors_panic)
            self.assertEqual(len(errors_panic), 1)
            self.assertIn("starter-fail lint", errors_panic[0])
            self.assertIn("1 passed", errors_panic[0])
            self.assertIn("tests::accidentally_passing_panic", errors_panic[0])

            # 3. Zero tests discovered -> fails starter-fail check
            lib_rs.write_text("pub fn noop() {}\n", encoding="utf-8")
            stats_zero = verify_course.Stats()
            errors_zero: list[str] = []
            verify_course.verify_starter_tests_fail(root, stats_zero, errors_zero)
            self.assertEqual(len(errors_zero), 1)
            self.assertIn("zero starter tests discovered", errors_zero[0])

    def test_near_miss_expect_error_matches_and_rejects_mismatched_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            # 1. Comment `// expect_error: E0382` matching E0382 -> passes
            ok_comment_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=10,
                fence_len=3,
                info="rust",
                body=(
                    "// ❌ expect_error: E0382\n"
                    "fn main() {\n"
                    "    let s = String::from(\"hi\");\n"
                    "    let _t = s;\n"
                    "    println!(\"{s}\");\n"
                    "}\n"
                ),
            )
            # 2. Fence attribute `rust,compile_fail,E0382` matching E0382 -> passes
            ok_fence_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=20,
                fence_len=3,
                info="rust,compile_fail,E0382",
                body=(
                    "fn main() {\n"
                    "    let s = String::from(\"hi\");\n"
                    "    let _t = s;\n"
                    "    println!(\"{s}\");\n"
                    "}\n"
                ),
            )
            # 3. `expect_error: E0382` failing with a syntax error instead of E0382 -> fails
            syntax_mismatch_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=30,
                fence_len=3,
                info="rust,compile_fail",
                body=(
                    "// expect_error: E0382\n"
                    "fn main( {\n"
                    "    let x = ;\n"
                    "}\n"
                ),
            )
            # 4. Fence `expect_error=E0507` emitting E0382 instead -> fails
            wrong_code_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=40,
                fence_len=3,
                info="rust,compile_fail,expect_error=E0507",
                body=(
                    "fn main() {\n"
                    "    let s = String::from(\"hi\");\n"
                    "    let _t = s;\n"
                    "    println!(\"{s}\");\n"
                    "}\n"
                ),
            )
            # 5. Unannotated near-miss remains backward-compatible -> passes
            unannotated_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=50,
                fence_len=3,
                info="rust",
                body=(
                    "// ❌ خطأ مقصود\n"
                    "fn main() {\n"
                    "    let x: u32 = \"not_a_number\";\n"
                    "}\n"
                ),
            )

            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                work_dir = pathlib.Path(work)
                for blk in (
                    ok_comment_block,
                    ok_fence_block,
                    syntax_mismatch_block,
                    wrong_code_block,
                    unannotated_block,
                ):
                    verify_course.verify_rust_block(blk, root, work_dir, stats, errors, False)

            self.assertEqual(stats.nearmiss_ok, 3)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any(":30:" in e and "expects E0382" in e for e in errors))
            self.assertTrue(any(":40:" in e and "expects E0507" in e and "E0382" in e for e in errors))

    def test_extract_inline_error_codes_precedence_and_string_literal_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "05-lifetimes.md"
            lesson.parent.mkdir(parents=True)

            # 1. Inline Arabic `//` comment without `expect_error:` extracts E0515
            inline_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=73,
                fence_len=3,
                info="rust",
                body=(
                    "// ❌ مرجع معلّق\n"
                    "fn dangling<'a>() -> &'a str {\n"
                    '    let s = String::from("temp");\n'
                    "    &s // خطأ ترجمة E0515: إرجاع مرجع لقيمة محلية\n"
                    "}\n"
                    "fn main() { let _ = dangling(); }\n"
                ),
            )
            self.assertEqual(
                verify_course.extract_block_expected_error_codes(inline_block),
                ["E0515"],
            )

            # 2. Explicit fence attribute takes precedence over general inline `//` comments
            fence_precedence = verify_course.CodeBlock(
                file_path=lesson,
                line_no=80,
                fence_len=3,
                info="rust,compile_fail,E0382",
                body=(
                    "// note: contrast with E0507\n"
                    "fn main() {\n"
                    '    let s = String::from("hi");\n'
                    "    let _t = s;\n"
                    '    println!("{s}");\n'
                    "}\n"
                ),
            )
            self.assertEqual(
                verify_course.extract_block_expected_error_codes(fence_precedence),
                ["E0382"],
            )

            # 3. Explicit `// expect_error:` takes precedence over general inline `//` comments
            comment_precedence = verify_course.CodeBlock(
                file_path=lesson,
                line_no=90,
                fence_len=3,
                info="rust",
                body=(
                    "// ❌ expect_error: E0382\n"
                    "// note: not E0507\n"
                    "fn main() {\n"
                    '    let s = String::from("hi");\n'
                    "    let _t = s;\n"
                    '    println!("{s}");\n'
                    "}\n"
                ),
            )
            self.assertEqual(
                verify_course.extract_block_expected_error_codes(comment_precedence),
                ["E0382"],
            )

            # 4. String literals containing `//` and `E####` are masked, while real trailing comments work
            literal_block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=100,
                fence_len=3,
                info="rust",
                body=(
                    "// ❌ اختبار قناع النصوص\n"
                    "fn main() {\n"
                    '    let url = "https://example.com/E0999";\n'
                    '    let fake = "// expect_error: E0888";\n'
                    "    let _ = (url, fake);\n"
                    '    let s = String::from("hi");\n'
                    "    let _t = s;\n"
                    '    println!("{s}"); // خطأ E0382\n'
                    "}\n"
                ),
            )
            self.assertEqual(
                verify_course.extract_block_expected_error_codes(literal_block),
                ["E0382"],
            )

            # 5. End-to-end rustc --edition 2024 verification of inline E0515 and literal_block
            stats = verify_course.Stats()
            errors: list[str] = []
            with tempfile.TemporaryDirectory() as work:
                work_dir = pathlib.Path(work)
                verify_course.verify_rust_block(inline_block, root, work_dir, stats, errors, False)
                verify_course.verify_rust_block(literal_block, root, work_dir, stats, errors, False)
            self.assertEqual(errors, [])
            self.assertEqual(stats.nearmiss_ok, 2)

if __name__ == "__main__":
    unittest.main()
