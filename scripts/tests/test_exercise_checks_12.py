#!/usr/bin/env python3
"""Focused unit tests split from `test_exercise_checks.py` (part 12)."""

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


class TestExerciseGuardAntiRegression(unittest.TestCase):
    def _create_valid_guard_kit(self, root: pathlib.Path) -> None:
        drills_rs = root / "exercises" / "ex-guard-kit" / "src" / "drills.rs"
        drills_rs.parent.mkdir(parents=True, exist_ok=True)
        drills_rs.write_text(
            "pub fn run() { let _ = crate::verifier_audit::audit_parsed_verifiers(&parsed, \"a.rs\"); }\n",
            encoding="utf-8",
        )
        tests_rs = root / "exercises" / "ex-guard-kit" / "tests" / "guard_kit_tests.rs"
        tests_rs.parent.mkdir(parents=True, exist_ok=True)
        tests_rs.write_text(
            "fn test_ws() { let _ = ex_guard_kit::audit_parsed_verifiers(&parsed, \"a.rs\"); }\n",
            encoding="utf-8",
        )

    def test_rejects_body_compact_in_code_but_ignores_comments_and_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)
            crate_lib = root / "exercises" / "ex-01-demo" / "src" / "lib.rs"
            crate_lib.parent.mkdir(parents=True, exist_ok=True)
            crate_lib.write_text(
                "fn check(b: &FnBody) -> bool {\n"
                "    b.body_compact().contains(\"?\")\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("body_compact", errors[0])

            # Comments and string literals must not trigger false positives.
            crate_lib.write_text(
                "// body_compact was removed\n"
                "fn check() -> &'static str { \"body_compact\" }\n",
                encoding="utf-8",
            )
            clean_errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, clean_errors)
            self.assertEqual(clean_errors, [])

    def test_rejects_raw_comment_stripper_and_string_enum_parser(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)
            drills_test = root / "exercises" / "ex-06-demo" / "tests" / "drills.rs"
            drills_test.parent.mkdir(parents=True, exist_ok=True)
            drills_test.write_text(
                "fn strip_rust_comments(src: &str) -> String { src.to_string() }\n"
                "fn enum_decl_has_variants(src: &str) -> bool { !src.is_empty() }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("strip_rust_comments" in e for e in errors), errors)
            self.assertTrue(any("enum_decl_has_variants" in e for e in errors), errors)

    def test_rejects_missing_verifier_audit_wiring(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            drills_rs = root / "exercises" / "ex-guard-kit" / "src" / "drills.rs"
            drills_rs.parent.mkdir(parents=True, exist_ok=True)
            drills_rs.write_text("pub fn run() {}\n", encoding="utf-8")
            tests_rs = root / "exercises" / "ex-guard-kit" / "tests" / "guard_kit_tests.rs"
            tests_rs.parent.mkdir(parents=True, exist_ok=True)
            tests_rs.write_text("fn main() {}\n", encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("src/drills.rs" in e and "verifier_audit" in e for e in errors), errors)
            self.assertTrue(
                any("tests/guard_kit_tests.rs" in e and "verifier_audit" in e for e in errors),
                errors,
            )

    def test_rejects_inline_parsed_source_parse_in_drill_suite_guard_callbacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)
            crate_lib = root / "exercises" / "ex-10-demo" / "src" / "lib.rs"
            crate_lib.parent.mkdir(parents=True, exist_ok=True)
            crate_lib.write_text(
                "fn run() {\n"
                "    let _ = DrillSuite::new()\n"
                "        .with_source_guard(|_, raw| {\n"
                "            let parsed = ParsedSource::parse(raw)?;\n"
                "            Ok(())\n"
                "        })\n"
                "        .with_parsed_guard(|_, raw, _parsed| {\n"
                "            let _ = ParsedSource::parse_or_panic(raw);\n"
                "            Ok(())\n"
                "        });\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any(".with_source_guard(...)" in e for e in errors), errors)
            self.assertTrue(any(".with_parsed_guard(...)" in e for e in errors), errors)

    def test_rejects_named_local_helper_calling_parsed_source_parse_in_drill_suite_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)
            crate_lib = root / "exercises" / "ex-10-demo" / "src" / "lib.rs"
            crate_lib.parent.mkdir(parents=True, exist_ok=True)
            crate_lib.write_text(
                "fn reparse_guard(_name: &str, raw: &str) -> Result<(), String> {\n"
                "    let _ = ParsedSource::parse(raw);\n"
                "    Ok(())\n"
                "}\n"
                "fn run() {\n"
                "    let _ = DrillSuite::new().with_source_guard(reparse_guard);\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("reparse_guard", errors[0])
            self.assertIn("ParsedSource::parse*", errors[0])

    def test_accepts_single_pass_drill_suite_guards_and_ignores_ex_guard_kit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)
            # ex-guard-kit's own tests may exercise with_source_guard + ParsedSource::parse directly.
            gk_tests = root / "exercises" / "ex-guard-kit" / "tests" / "guard_kit_tests.rs"
            gk_tests.write_text(
                "fn test_ws() {\n"
                "    let _ = ex_guard_kit::audit_parsed_verifiers(&parsed, \"a.rs\");\n"
                "    let _ = DrillSuite::new().with_source_guard(|_, raw| {\n"
                "        let _ = ParsedSource::parse(raw)?;\n"
                "        Ok(())\n"
                "    });\n"
                "}\n",
                encoding="utf-8",
            )
            # Learner crate using contract_backed_source_guard and single-pass with_parsed_guard.
            crate_lib = root / "exercises" / "ex-10-demo" / "src" / "lib.rs"
            crate_lib.parent.mkdir(parents=True, exist_ok=True)
            crate_lib.write_text(
                "fn run() {\n"
                "    let _ = DrillSuite::new()\n"
                "        .with_source_guard(ex_guard_kit::contract_backed_source_guard)\n"
                "        .with_parsed_guard(|_, _, parsed| {\n"
                "            let _ = parsed.find_fn(\"foo\");\n"
                "            Ok(())\n"
                "        });\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_repeated_uncached_include_str_parses_and_allows_cached_or_inline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)

            # Compliant file: cached parses repeated on the same include_str!, single uncached
            # include_str! parse, inline synthetic fixture parses, and commented-out parse calls.
            compliant_mod = root / "exercises" / "ex-08-demo" / "src" / "swar.rs"
            compliant_mod.parent.mkdir(parents=True, exist_ok=True)
            compliant_mod.write_text(
                "fn cached_helper() -> ParsedSource {\n"
                "    ParsedSource::parse_cached_or_panic(include_str!(\"swar.rs\"))\n"
                "}\n"
                "fn cached_again() -> ParsedSource {\n"
                "    ParsedSource::parse_cached(include_str!(\"swar.rs\")).unwrap()\n"
                "}\n"
                "fn single_uncached_other() {\n"
                "    let _ = ParsedSource::parse_or_panic(include_str!(\"other.rs\"));\n"
                "    // ParsedSource::parse_or_panic(include_str!(\"other.rs\"));\n"
                "}\n"
                "fn inline_fixtures() {\n"
                "    let _ = ParsedSource::parse_or_panic(\"fn a() {}\");\n"
                "    let _ = ParsedSource::parse_or_panic(\"fn b() {}\");\n"
                "    let src = \"fn c() {}\";\n"
                "    let _ = ParsedSource::parse(src);\n"
                "    let _ = ParsedSource::parse_or_panic(src);\n"
                "}\n",
                encoding="utf-8",
            )

            # ex-guard-kit itself is exempt from the repeated uncached include_str! lint.
            gk_mod = root / "exercises" / "ex-guard-kit" / "tests" / "raw_parse_test.rs"
            gk_mod.write_text(
                "fn raw_parse_twice() {\n"
                "    let _ = ParsedSource::parse(include_str!(\"../src/lib.rs\"));\n"
                "    let _ = ParsedSource::parse_or_panic(include_str!(\"../src/lib.rs\"));\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(errors, [])

            # Regression 1: repeated direct uncached parse / parse_or_panic / parse_for_test_harness_drill
            reg_direct = root / "exercises" / "ex-08-demo" / "src" / "repeated_direct.rs"
            reg_direct.write_text(
                "fn t1() {\n"
                "    let _ = ex_guard_kit::ParsedSource::parse(include_str!(\"repeated_direct.rs\"));\n"
                "}\n"
                "fn t2() {\n"
                "    let _ = ex_guard_kit::ParsedSource::parse_or_panic(include_str!(\"repeated_direct.rs\"));\n"
                "}\n"
                "fn t3() {\n"
                "    let _ = ex_guard_kit::ParsedSource::parse_for_test_harness_drill(\n"
                "        include_str!(\"repeated_direct.rs\"),\n"
                "    );\n"
                "}\n",
                encoding="utf-8",
            )

            # Regression 2: repeated uncached parse via a module-level const include_str! binding
            reg_const = root / "exercises" / "ex-08-demo" / "tests" / "repeated_const.rs"
            reg_const.parent.mkdir(parents=True, exist_ok=True)
            reg_const.write_text(
                "const SRC: &str = include_str!(\"../src/swar.rs\");\n"
                "fn t1() { let _ = ParsedSource::parse(SRC); }\n"
                "fn t2() { let _ = ParsedSource::parse_or_panic(SRC); }\n",
                encoding="utf-8",
            )

            # Regression 3: formerly grandfathered paths now enforce zero legacy exceptions
            reg_ex03 = root / "exercises" / "ex-03-errors-and-macros" / "src" / "lib.rs"
            reg_ex03.parent.mkdir(parents=True, exist_ok=True)
            reg_ex03.write_text(
                "fn t1() { let _ = ParsedSource::parse(include_str!(\"lib.rs\")); }\n"
                "fn t2() { let _ = ParsedSource::parse(include_str!(\"lib.rs\")); }\n",
                encoding="utf-8",
            )
            reg_ex07 = root / "exercises" / "ex-07-unsafe-ffi" / "src" / "edition2024.rs"
            reg_ex07.parent.mkdir(parents=True, exist_ok=True)
            reg_ex07.write_text(
                "fn t1() { let _ = ParsedSource::parse(include_str!(\"edition2024.rs\")); }\n"
                "fn t2() { let _ = ParsedSource::parse_or_panic(include_str!(\"edition2024.rs\")); }\n",
                encoding="utf-8",
            )

            errors = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 4, errors)
            self.assertTrue(
                any(
                    "repeated_direct.rs" in e
                    and "repeated-uncached-parse lint" in e
                    and "3 uncached" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "repeated_const.rs" in e
                    and "repeated-uncached-parse lint" in e
                    and "2 uncached" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "exercises/ex-03-errors-and-macros/src/lib.rs" in e
                    and "repeated-uncached-parse lint" in e
                    and "2 uncached" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "exercises/ex-07-unsafe-ffi/src/edition2024.rs" in e
                    and "repeated-uncached-parse lint" in e
                    and "2 uncached" in e
                    for e in errors
                ),
                errors,
            )

    def test_rejects_drill_guard_contracts_and_self_tests_in_learner_lib_rs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)

            # Compliant guarded crate: doc comment in src/lib.rs mentions drills_compile_and_pass,
            # while actual drill contract + self-checks live cleanly in tests/drills.rs.
            guarded = root / "exercises" / "ex-07-demo"
            (guarded / "drills").mkdir(parents=True)
            (guarded / "drills" / "01_sample.rs").write_text("fn main() {}\n", encoding="utf-8")
            (guarded / "src").mkdir(parents=True)
            (guarded / "src" / "lib.rs").write_text(
                "//! Run `cargo test -p ex-07-demo drills_compile_and_pass`.\n"
                "pub fn add(a: u32, b: u32) -> u32 { a + b }\n",
                encoding="utf-8",
            )
            (guarded / "tests").mkdir(parents=True)
            (guarded / "tests" / "drills.rs").write_text(
                "#[test]\n"
                "fn drills_compile_and_pass() {\n"
                "    let suite = DrillSuite::new();\n"
                "    suite.assert_contract_self_checks(&[]);\n"
                "}\n",
                encoding="utf-8",
            )

            # ex-04-atomics must also isolate drills_compile_and_pass under tests/drills.rs.
            ex04 = root / "exercises" / "ex-04-atomics"
            (ex04 / "drills").mkdir(parents=True)
            (ex04 / "drills" / "01_rc_not_send.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex04 / "src").mkdir(parents=True)
            (ex04 / "src" / "lib.rs").write_text(
                "//! Run `cargo test -p ex-04-atomics drills_compile_and_pass`.\n"
                "pub fn ok() {}\n",
                encoding="utf-8",
            )
            (ex04 / "tests").mkdir(parents=True)
            (ex04 / "tests" / "drills.rs").write_text(
                "#[test]\n"
                "fn drills_compile_and_pass() {\n"
                "    let suite = DrillSuite::new();\n"
                "    suite.assert_contract_self_checks(&[]);\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(errors, [])

            # Regression: placing drills_compile_and_pass in ex-04-atomics/src/lib.rs must fail.
            (ex04 / "src" / "lib.rs").write_text(
                "#[test]\nfn drills_compile_and_pass() {}\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("ex-04-atomics/src/lib.rs", errors[0])
            self.assertIn("drill-harness-isolation lint", errors[0])
            self.assertIn("drills_compile_and_pass", errors[0])
            (ex04 / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")

            # Regression: leak drill_contract, verify_drill_source_invariants, drills_compile_and_pass,
            # and assert_drill_contract_self_checks back into learner src/lib.rs.
            (guarded / "src" / "lib.rs").write_text(
                "fn drill_contract(_name: &str) {}\n"
                "fn verify_drill_source_invariants(_name: &str, _src: &str) {}\n"
                "fn assert_drill_contract_self_checks() {}\n"
                "#[test]\n"
                "fn drills_compile_and_pass() {}\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("drill-harness-isolation lint", errors[0])
            for sym in (
                "drill_contract",
                "verify_drill_source_invariants",
                "drills_compile_and_pass",
                "assert_drill_contract_self_checks",
            ):
                self.assertIn(sym, errors[0])

    def test_rejects_deprecated_fetch_update_guard_without_try_update(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)

            crate_dir = root / "exercises" / "ex-05-web-db"
            (crate_dir / "drills").mkdir(parents=True)
            (crate_dir / "drills" / "02_send_sync_app_state.rs").write_text(
                "fn main() {}\n", encoding="utf-8"
            )
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (crate_dir / "tests" / "drill_engine").mkdir(parents=True)
            (crate_dir / "tests" / "drill_harness.rs").write_text(
                "#[test]\nfn drills_compile_and_pass() {}\n",
                encoding="utf-8",
            )

            # Clean pass: guard checks `try_update` alongside `fetch_update`.
            guard_mod = crate_dir / "tests" / "drill_engine" / "mod.rs"
            guard_mod.write_text(
                "pub fn check(body: &FnBody) -> bool {\n"
                "    body.contains_call(\"try_update\") || body.contains_call(\"fetch_update\")\n"
                "}\n"
                "pub fn self_checks(suite: &DrillSuite) {\n"
                "    suite.assert_contract_self_checks(&[]);\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(errors, [])

            # Regression: guard checks deprecated `fetch_update` without accepting `try_update`.
            guard_mod.write_text(
                "pub fn check(body: &FnBody) -> bool {\n"
                "    body.contains_call(\"fetch_add\") || body.contains_call(\"fetch_update\")\n"
                "}\n"
                "pub fn self_checks(suite: &DrillSuite) {\n"
                "    suite.assert_contract_self_checks(&[]);\n"
                "}\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("deprecated-atomic-guard lint", errors[0])
            self.assertIn("fetch_update", errors[0])
            self.assertIn("try_update", errors[0])

    def test_requires_uniform_tests_harness_and_assert_contract_self_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_guard_kit(root)

            # Compliant ex-05-web-db split harness (tests/drill_engine/mod.rs + tests/drill_harness.rs)
            ex05 = root / "exercises" / "ex-05-web-db"
            (ex05 / "drills").mkdir(parents=True)
            (ex05 / "drills" / "01_typestate.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex05 / "src").mkdir(parents=True)
            (ex05 / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (ex05 / "tests" / "drill_engine").mkdir(parents=True)
            (ex05 / "tests" / "drill_engine" / "mod.rs").write_text(
                "pub fn assert_drill_contract_self_checks(suite: &DrillSuite) {\n"
                "    suite.assert_contract_self_checks(&[]);\n"
                "}\n",
                encoding="utf-8",
            )
            (ex05 / "tests" / "drill_harness.rs").write_text(
                "#[test]\nfn drills_compile_and_pass() {}\n",
                encoding="utf-8",
            )

            # Compliant standard guarded crate using DrillSuite::assert_contract_self_checks UFCS
            ex09 = root / "exercises" / "ex-09-demo"
            (ex09 / "drills").mkdir(parents=True)
            (ex09 / "drills" / "01_ct.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ex09 / "src").mkdir(parents=True)
            (ex09 / "src" / "lib.rs").write_text("pub fn ct() {}\n", encoding="utf-8")
            (ex09 / "tests").mkdir(parents=True)
            (ex09 / "tests" / "drills.rs").write_text(
                "#[test]\n"
                "fn drills_compile_and_pass() {\n"
                "    DrillSuite::assert_contract_self_checks(&suite, &[]);\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(errors, [])

            # Regression 1: drop assert_contract_self_checks (only mentioned in a comment) in ex-09
            (ex09 / "tests" / "drills.rs").write_text(
                "#[test]\n"
                "fn drills_compile_and_pass() {\n"
                "    // suite.assert_contract_self_checks(&[]);\n"
                "}\n",
                encoding="utf-8",
            )
            # Regression 2: remove tests/drill_engine/mod.rs from ex-05-web-db
            (ex05 / "tests" / "drill_engine" / "mod.rs").unlink()

            errors = []
            verify_course.verify_exercise_guard_anti_regression(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(
                any(
                    "ex-09-demo" in e
                    and "drill-self-check-coverage lint" in e
                    and "assert_contract_self_checks" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "ex-05-web-db" in e
                    and "drill-harness-uniformity lint" in e
                    and "tests/drill_engine/mod.rs" in e
                    for e in errors
                ),
                errors,
            )

    def test_real_repo_passes_exercise_guard_anti_regression(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_exercise_guard_anti_regression(repo_root, errors)
        self.assertEqual(errors, [])

if __name__ == "__main__":
    unittest.main()
