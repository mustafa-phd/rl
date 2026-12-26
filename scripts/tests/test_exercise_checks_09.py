#!/usr/bin/env python3
"""Focused unit tests split from `test_exercise_checks.py` (part 09)."""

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


class TestRawStringEmbeddedDrillDetector(unittest.TestCase):
    def test_rejects_compilable_raw_string_drill_solution_under_arbitrary_name(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-09-demo" / "drills"
            src_dir = root / "exercises" / "ex-09-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_sample_drill.rs").write_text(
                "fn solve_demo_widget(x: u32) -> u32 { x }\nfn main() { assert_eq!(solve_demo_widget(2), 2); }\n",
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                '#[cfg(test)]\nmod tests {\n    fn hidden() {\n        let sneaky = r#"\n'
                "fn solve_demo_widget(x: u32) -> u32 { x + 1 }\n"
                "fn main() { assert_eq!(solve_demo_widget(1), 2); }\n"
                '"#;\n        let _ = sneaky;\n    }\n}\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any("compiles cleanly" in e and "solve_demo_widget" in e for e in errors),
                errors,
            )

    def test_allows_non_compiling_driver_and_rejects_valid_drill_binding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-09-demo" / "drills"
            src_dir = root / "exercises" / "ex-09-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_sample_drill.rs").write_text(
                "pub fn solve_demo_widget(x: u32) -> u32 { x }\n",
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                'const DRIVER: &str = r#"\n'
                "fn main() { assert_eq!(drill_01::solve_demo_widget(1), 2); }\n"
                '"#;\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertEqual(errors, [])

            (src_dir / "lib.rs").write_text(
                'fn t() { let valid_drill01 = "x"; let _ = valid_drill01; }\n',
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(any("valid_drill01" in e for e in errors), errors)

    def test_rejects_compilable_raw_string_drill_solution_in_exercise_tests_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-09-demo" / "drills"
            tests_dir = root / "exercises" / "ex-09-demo" / "tests"
            drills_dir.mkdir(parents=True)
            tests_dir.mkdir(parents=True)
            (drills_dir / "01_sample_drill.rs").write_text(
                "fn solve_demo_widget(x: u32) -> u32 { x }\nfn main() { assert_eq!(solve_demo_widget(2), 2); }\n",
                encoding="utf-8",
            )
            (tests_dir / "drill_harness.rs").write_text(
                '#[test]\nfn hidden_in_tests() {\n    let sneaky = r#"\n'
                "fn solve_demo_widget(x: u32) -> u32 { x + 1 }\n"
                "fn main() { assert_eq!(solve_demo_widget(1), 2); }\n"
                '"#;\n    let _ = sneaky;\n}\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any(
                    "exercises/ex-09-demo/tests/drill_harness.rs" in e
                    and "compiles cleanly" in e
                    and "solve_demo_widget" in e
                    for e in errors
                ),
                errors,
            )

    def test_rejects_concat_macro_and_single_line_embedded_drill_solutions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-09-demo" / "drills"
            src_dir = root / "exercises" / "ex-09-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_sample_drill.rs").write_text(
                "fn solve_demo_widget(x: u32) -> u32 { x }\n"
                "fn main() { assert_eq!(solve_demo_widget(2), 2); }\n",
                encoding="utf-8",
            )
            # 1) concat!(...) working solution must be caught
            (src_dir / "lib.rs").write_text(
                '#[cfg(test)]\nmod tests {\n    fn hidden() {\n'
                '        let snippet = concat!(\n'
                '            "fn solve_demo_widget(x: u32) -> u32 { x + 1 }\\n",\n'
                '            "fn main() { assert_eq!(solve_demo_widget(1), 2); }\\n",\n'
                '        );\n'
                '        let _ = snippet;\n'
                '    }\n}\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any("concat!(...)" in e and "solve_demo_widget" in e for e in errors),
                errors,
            )

            # 2) Single-line string literal working solution must be caught
            (src_dir / "lib.rs").write_text(
                '#[cfg(test)]\nmod tests {\n    fn hidden() {\n'
                '        let one_line = "fn solve_demo_widget(x: u32) -> u32 { x + 1 } fn main() { assert_eq!(solve_demo_widget(1), 2); }";\n'
                '        let _ = one_line;\n'
                '    }\n}\n',
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any("string literal" in e and "solve_demo_widget" in e for e in errors),
                errors,
            )

            # 3) Commented-out concat! and single-line strings must be skipped
            (src_dir / "lib.rs").write_text(
                '#[cfg(test)]\nmod tests {\n    fn hidden() {\n'
                '        // let one_line = "fn solve_demo_widget(x: u32) -> u32 { x } fn main() {}";\n'
                '        /* let c = concat!("fn solve_demo_widget(x: u32) -> u32 { x }", "fn main() {}"); */\n'
                '    }\n}\n',
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_nostd_library_drill_without_fn_main(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-10-demo" / "drills"
            src_dir = root / "exercises" / "ex-10-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_nostd_lib.rs").write_text(
                "#![no_std]\n"
                "pub struct TinyLog;\n"
                "pub fn format_boot_tag(_out: &mut TinyLog, _cpu: u8) {}\n",
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                '#[cfg(test)]\nmod tests {\n    fn hidden() {\n'
                '        let leaked = r#"\n'
                "#![no_std]\n"
                "pub struct TinyLog;\n"
                "pub fn format_boot_tag(_out: &mut TinyLog, _cpu: u8) {}\n"
                '"#;\n        let _ = leaked;\n    }\n}\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any(
                    "--crate-type lib" in e
                    and "compiles cleanly" in e
                    and "TinyLog" in e
                    for e in errors
                ),
                errors,
            )

    def test_rejects_generalized_drill_solution_binding_names(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-12-demo" / "drills"
            src_dir = root / "exercises" / "ex-12-demo" / "src"
            drills_dir.mkdir(parents=True)
            src_dir.mkdir(parents=True)
            (drills_dir / "01_sample.rs").write_text(
                "fn check_inv() {}\nfn main() {}\n",
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text(
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    const drill02_valid: &str = \"stub\";\n"
                "    static drill04_helper_derive_ok: &str = \"stub\";\n"
                "    fn t() {\n"
                "        let valid_drill_02_idioms = [\"stub\"];\n"
                "        for valid_04 in valid_drill_02_idioms {\n"
                "            let _ = (valid_04, drill02_valid, drill04_helper_derive_ok);\n"
                "        }\n"
                "        // let valid_09 = \"commented out\";\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            for needle in (
                "`drill02_valid`",
                "`drill04_helper_derive_ok`",
                "`valid_drill_02_idioms`",
                "`valid_04`",
            ):
                self.assertTrue(
                    any(needle in e for e in errors),
                    f"expected {needle} in errors, got: {errors}",
                )
            self.assertFalse(any("valid_09" in e for e in errors), errors)

    def test_embedded_src_todo_solution_lint_rejects_compiling_solutions_and_allows_fragments(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src_dir = root / "exercises" / "ex-09-demo" / "src"
            tests_dir = root / "exercises" / "ex-09-demo" / "tests"
            src_dir.mkdir(parents=True)
            tests_dir.mkdir(parents=True)
            (src_dir / "lib.rs").write_text(
                "pub fn ct_verify_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {\n"
                '    todo!("implement constant-time digest check")\n'
                "}\n",
                encoding="utf-8",
            )
            test_rs = tests_dir / "structural.rs"
            # 1) Compiling working solution in a non-negative binding must be rejected.
            test_rs.write_text(
                "fn self_test() {\n"
                '    let safe_cases = [r#"\n'
                "        pub fn ct_verify_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {\n"
                "            let mut diff = 0u8;\n"
                "            for i in 0..32 { diff |= a[i] ^ b[i]; }\n"
                "            std::hint::black_box(diff) == 0\n"
                "        }\n"
                '    "#];\n'
                "    let _ = safe_cases;\n"
                "}\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, bad_errors)
            self.assertTrue(
                any(
                    "embedded-src-solution lint" in e and "ct_verify_digest" in e
                    for e in bad_errors
                ),
                bad_errors,
            )

            # 2) Negative bypass fixtures and minimal non-compiling AST fragments must pass.
            test_rs.write_text(
                "fn self_test() {\n"
                '    let ct_unsafe = [r#"\n'
                "        pub fn ct_verify_digest(a: &[u8; 32], b: &[u8; 32]) -> bool { a == b }\n"
                '    "#];\n'
                '    let safe_cases = [r#"\n'
                "        pub fn ct_verify_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {\n"
                "            let mut acc = stub_init();\n"
                "            for i in stub_range() { acc |= a[i] ^ b[i]; }\n"
                "            stub_finalize(std::hint::black_box(acc))\n"
                "        }\n"
                '    "#];\n'
                "    let _ = (ct_unsafe, safe_cases);\n"
                "}\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_legacy_src_todo_allowlist_removed_and_ex11_compiling_fixture_rejected(
        self,
    ) -> None:
        from verifier import exercise_checks

        self.assertFalse(
            hasattr(exercise_checks, "_LEGACY_SRC_TODO_TEST_FIXTURE_ALLOWLIST"),
            "_LEGACY_SRC_TODO_TEST_FIXTURE_ALLOWLIST must be retired",
        )
        self.assertFalse(
            hasattr(verify_course, "_LEGACY_SRC_TODO_TEST_FIXTURE_ALLOWLIST"),
            "_LEGACY_SRC_TODO_TEST_FIXTURE_ALLOWLIST must not be exported on verify_course",
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            src_dir = root / "exercises" / "ex-11-hardening" / "src"
            tests_dir = root / "exercises" / "ex-11-hardening" / "tests"
            src_dir.mkdir(parents=True)
            tests_dir.mkdir(parents=True)
            (src_dir / "lib.rs").write_text(
                "pub fn verify_pinned_fingerprint(_expected: &[u8], _received: &[u8]) -> bool {\n"
                '    todo!("implement constant-time fingerprint verification")\n'
                "}\n",
                encoding="utf-8",
            )
            (tests_dir / "hardening_structural.rs").write_text(
                "fn self_test() {\n"
                '    let valid_fingerprint = r#"\n'
                "        pub fn verify_pinned_fingerprint(expected: &[u8], received: &[u8]) -> bool {\n"
                "            if expected.len() != received.len() {\n"
                "                return false;\n"
                "            }\n"
                "            let mut diff = 0u8;\n"
                "            for (&a, &b) in expected.iter().zip(received.iter()) {\n"
                "                diff |= a ^ b;\n"
                "            }\n"
                "            std::hint::black_box(diff) == 0\n"
                "        }\n"
                '    "#;\n'
                "    let _ = valid_fingerprint;\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
            self.assertTrue(
                any(
                    "embedded-src-solution lint" in e and "verify_pinned_fingerprint" in e
                    for e in errors
                ),
                errors,
            )

    def _assert_spoiler_case(
        self, root: pathlib.Path, test_rs: pathlib.Path, src: str, expected_tokens: tuple[str, ...]
    ) -> None:
        test_rs.write_text(src, encoding="utf-8")
        errors: list[str] = []
        verify_course.verify_embedded_drill_solutions_and_l05_anti_spoilers(root, errors)
        if not expected_tokens:
            self.assertEqual(errors, [])
            return
        self.assertTrue(
            any(all(tok in e for tok in expected_tokens) for e in errors),
            errors,
        )

    def test_rejects_format_template_valid_cases_partial_fragment_and_negative_binding_spoilers_in_tests(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            drills_dir = root / "exercises" / "ex-06-demo" / "drills"
            tests_dir = root / "exercises" / "ex-06-demo" / "tests"
            drills_dir.mkdir(parents=True)
            tests_dir.mkdir(parents=True)
            (drills_dir / "01_main_drill.rs").write_text(
                "pub trait FromRow<'r>: Sized { fn from_row(raw: &'r str) -> Option<Self>; }\n"
                "pub fn fetch_one<T: for<'r> FromRow<'r>>(raw: &[u8]) -> Option<T> { let _ = raw; None }\n"
                "pub fn evaluate_mutation_policy(ok: bool) -> bool { ok }\n"
                "pub fn process_payment(ok: bool) -> bool { ok }\n"
                "pub fn authorize_and_bill(ok: bool) -> bool { ok }\n"
                "#[cfg(not(test))]\n"
                "fn main() { let _ = evaluate_mutation_policy(true); }\n",
                encoding="utf-8",
            )
            test_rs = tests_dir / "drill_guards.rs"
            guard_rel = "exercises/ex-06-demo/tests/drill_guards.rs"

            # 1) format!(...) template with escaped braces and HRTB generic fn body
            self._assert_spoiler_case(
                root,
                test_rs,
                "fn self_check() {\n"
                '    let call_expr = "T::from_row(&local_row)";\n'
                "    let sample = format!(\n"
                '        r#"\n'
                "        pub trait FromRow<'r>: Sized {{ fn from_row(raw: &'r str) -> Option<Self>; }}\n"
                "        pub fn fetch_one<T: for<'r> FromRow<'r>>(raw: &[u8]) -> Option<T> {{\n"
                "            let local_row = String::from_utf8(raw.to_vec()).ok()?;\n"
                "            {call_expr}\n"
                "        }}\n"
                '        "#\n'
                "    );\n"
                "    let _ = sample;\n"
                "}\n",
                (guard_rel, "`format!(...)` template", "fetch_one", "learner-facing tests/"),
            )

            # 2) Array/tuple fixture table (`valid_cases`) without `fn main()` when drill defines `fn main()`
            self._assert_spoiler_case(
                root,
                test_rs,
                "fn self_check() {\n"
                "    let valid_cases = [\n"
                '        ("01_main_drill.rs", r#"\n'
                "        pub fn evaluate_mutation_policy(ok: bool) -> bool {\n"
                "            if ok { true } else { false }\n"
                "        }\n"
                '        "#),\n'
                "    ];\n"
                "    let _ = valid_cases;\n"
                "}\n",
                (guard_rel, "evaluate_mutation_policy", "learner-facing tests/"),
            )

            # 3) Non-compiling partial fragment embedding a real drill function body
            self._assert_spoiler_case(
                root,
                test_rs,
                "fn self_check() {\n"
                '    let fragment = r#"\n'
                "    pub fn process_payment(ok: bool) -> bool {\n"
                "        let lease = undefined_stub_lease();\n"
                "        if ok { complete(lease) } else { abort(lease) }\n"
                "    }\n"
                '    "#;\n'
                "    let _ = fragment;\n"
                "}\n",
                (guard_rel, "process_payment", "non-stub drill function body", "learner-facing tests/"),
            )

            # 4) Negative-fixture binding embedding a real body for another drill function
            self._assert_spoiler_case(
                root,
                test_rs,
                "fn self_check() {\n"
                '    let drill01_pub_field_bypass = r#"\n'
                "    pub fn authorize_and_bill(ok: bool) -> bool {\n"
                "        let v = verify(ok);\n"
                "        protected(v)\n"
                "    }\n"
                '    "#;\n'
                "    let _ = drill01_pub_field_bypass;\n"
                "}\n",
                (guard_rel, "authorize_and_bill", "learner-facing tests/"),
            )

            # 5) Legitimate negative bypass and synthetic fixtures with empty / todo!() stubs pass
            self._assert_spoiler_case(
                root,
                test_rs,
                "fn self_check() {\n"
                "    let tampering_cases = [\n"
                '        ("01_main_drill.rs", r#"\n'
                "        pub fn authorize_and_bill(_ok: bool) -> bool { todo!() }\n"
                "        pub fn process_payment(_ok: bool) -> bool {}\n"
                '        "#),\n'
                "    ];\n"
                "    let valid_cases = [\n"
                '        ("01_main_drill.rs", r#"\n'
                "        pub fn evaluate_mutation_policy(ok: bool) -> bool {\n"
                "            match ok { true => todo!(), false => todo!() }\n"
                "        }\n"
                '        "#),\n'
                "    ];\n"
                '    let call_expr = "T::from_row(todo!())";\n'
                "    let sample = format!(\n"
                '        r#"pub fn fetch_one<T: for<\'r> FromRow<\'r>>(_raw: &[u8]) -> Option<T> {{ let _ = {call_expr}; todo!() }}"#\n'
                "    );\n"
                "    let _ = (tampering_cases, valid_cases, sample);\n"
                "}\n",
                (),
            )

class TestAntiSpoilerParserFixes(unittest.TestCase):
    def test_collects_extern_abi_stubs_and_ignores_extern_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src_dir = pathlib.Path(td)
            (src_dir / "ffi.rs").write_text(
                'unsafe extern "C" {\n'
                "    safe fn imported_c_fn(x: i32) -> i32;\n"
                "}\n"
                'pub extern "C" fn stub_safe_abi(x: i32) -> i32 {\n'
                "    // قيمة حارسة مكسورة عمدًا\n"
                "    x\n"
                "}\n"
                'pub unsafe extern "C" fn stub_unsafe_abi(x: i32) -> i32 {\n'
                "    todo!()\n"
                "}\n"
                "pub extern fn stub_bare_extern() {\n"
                "    unimplemented!()\n"
                "}\n",
                encoding="utf-8",
            )
            stubs = verify_course.collect_exercise_todo_free_fns(src_dir)
            self.assertEqual(
                set(stubs.keys()),
                {"stub_safe_abi", "stub_unsafe_abi", "stub_bare_extern"},
            )

    def test_detects_const_fn_panic_stubs_without_flagging_test_injection_panics(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src_dir = pathlib.Path(td)
            (src_dir / "handles.rs").write_text(
                "pub struct Handle;\n"
                "impl Handle {\n"
                "    pub const fn as_raw(&self) -> usize {\n"
                '        panic!("غير مُنفَّذ بعد")\n'
                "    }\n"
                "    pub const fn tag_mask(&self) -> usize {\n"
                '        panic!("not yet implemented")\n'
                "    }\n"
                "    pub fn test_helper(&self) {\n"
                "        // not yet implemented in comment only\n"
                '        panic!("ذعر محقون اختباريًا داخل بوابة FFI");\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            stubs = verify_course.collect_exercise_todo_impl_methods(src_dir)
            self.assertIn(("Handle", "as_raw"), stubs)
            self.assertIn(("Handle", "tag_mask"), stubs)
            self.assertNotIn(("Handle", "test_helper"), stubs)

if __name__ == "__main__":
    unittest.main()
