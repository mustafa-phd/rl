#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 07)."""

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


class TestSecurityDriftGuardrailsPart5(unittest.TestCase):
    def _make_block(
        self,
        root: pathlib.Path,
        body: str,
        info: str = "rust,ignore",
        rel_path: str = "level-06-web-and-application-security/01-auth.md",
        start_line: int = 20,
    ) -> verify_course.CodeBlock:
        lesson = root / rel_path
        lesson.parent.mkdir(parents=True, exist_ok=True)
        return verify_course.CodeBlock(
            file_path=lesson,
            line_no=start_line,
            fence_len=3,
            info=info,
            body=body,
        )

    def test_duplicate_ct_eq_definitions_per_lesson_rejected_and_single_or_nearmiss_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "03-demo.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)

            good_ct_eq = (
                "fn ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() { return false; }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= std::hint::black_box(x ^ y); }\n"
                "    std::hint::black_box(diff) == 0\n"
                "}\n"
            )
            good_constant_time_eq = (
                "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() { return false; }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= std::hint::black_box(x ^ y); }\n"
                "    std::hint::black_box(diff) == 0\n"
                "}\n"
            )
            near_miss_ct_eq = "// ❌ near-miss\n" + good_ct_eq

            # Single positive definition + near-miss definition -> passes
            blocks_ok = [
                verify_course.CodeBlock(lesson, 10, 3, "rust", good_ct_eq),
                verify_course.CodeBlock(lesson, 30, 3, "rust", near_miss_ct_eq),
                verify_course.CodeBlock(lesson, 50, 3, "rust,compile_fail", good_constant_time_eq),
            ]
            ok_errors: list[str] = []
            verify_course.verify_duplicate_ct_eq_definitions(lesson, blocks_ok, root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Duplicate `fn ct_eq` across two positive blocks -> fails
            blocks_dup_same = [
                verify_course.CodeBlock(lesson, 10, 3, "rust", good_ct_eq),
                verify_course.CodeBlock(lesson, 40, 3, "rust", good_ct_eq),
            ]
            dup_same_errors: list[str] = []
            verify_course.verify_duplicate_ct_eq_definitions(
                lesson, blocks_dup_same, root, dup_same_errors
            )
            self.assertEqual(len(dup_same_errors), 1)
            self.assertIn("level-06-web-and-application-security/03-demo.md", dup_same_errors[0])
            self.assertIn("2 times", dup_same_errors[0])
            self.assertIn("`fn ct_eq` (line 10)", dup_same_errors[0])
            self.assertIn("`fn ct_eq` (line 40)", dup_same_errors[0])

            # `fn ct_eq` + `fn constant_time_eq` across positive blocks -> fails
            blocks_dup_mixed = [
                verify_course.CodeBlock(lesson, 12, 3, "rust", good_ct_eq),
                verify_course.CodeBlock(lesson, 55, 3, "rust", good_constant_time_eq),
            ]
            dup_mixed_errors: list[str] = []
            verify_course.verify_duplicate_ct_eq_definitions(
                lesson, blocks_dup_mixed, root, dup_mixed_errors
            )
            self.assertEqual(len(dup_mixed_errors), 1)
            self.assertIn("`fn ct_eq` (line 12)", dup_mixed_errors[0])
            self.assertIn("`fn constant_time_eq` (line 55)", dup_mixed_errors[0])

    def test_constant_time_helper_hint_mod_and_subtle_glob_imports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "secret-primitives" / "src" / "imports.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            valid_cases = [
                (
                    "std_hint_mod",
                    "use std::hint;\n"
                    "fn ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                    "    let mut diff = 0u8;\n"
                    "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= hint::black_box(x ^ y); }\n"
                    "    hint::black_box(diff) == 0\n"
                    "}\n",
                ),
                (
                    "core_hint_mod",
                    "use core::hint;\n"
                    "fn ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                    "    let mut diff = 0u8;\n"
                    "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= hint::black_box(x ^ y); }\n"
                    "    hint::black_box(diff) == 0\n"
                    "}\n",
                ),
                (
                    "subtle_glob",
                    "use subtle::*;\n"
                    "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                    "    bool::from(a.ct_eq(b))\n"
                    "}\n",
                ),
            ]
            for name, text in valid_cases:
                with self.subTest(case=name):
                    errors: list[str] = []
                    verify_course.verify_rust_file_security_drift_guardrails(
                        rs_file, text, root, errors
                    )
                    self.assertEqual(errors, [])

            # `hint::black_box(` without `use std::hint;` / `use core::hint;` must fail.
            no_import = (
                "fn ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= hint::black_box(x ^ y); }\n"
                "    hint::black_box(diff) == 0\n"
                "}\n"
            )
            no_import_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, no_import, root, no_import_errors
            )
            self.assertEqual(len(no_import_errors), 1)
            self.assertIn("fn ct_eq", no_import_errors[0])

if __name__ == "__main__":
    unittest.main()
