#!/usr/bin/env python3
"""Regression unit tests for Wave 9B Seat 8 Level 1.1 & 1.2 verifier guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402
from verifier.markdown_checks.concept_first_opening import (  # noqa: E402
    verify_concept_first_opening,
)
from verifier.markdown_checks.pedagogical_ordering import (  # noqa: E402
    verify_pedagogical_ordering,
)
from verifier.markdown_checks.short_fn_main import (  # noqa: E402
    verify_level_quality_guardrails,
    verify_short_fn_main_wrappers,
)

REPO_ROOT = SCRIPTS_DIR.parent
L1_1_REL = "level-01-foundations/01-cargo-variables-and-types.md"
L1_2_REL = "level-01-foundations/02-functions-and-control-flow.md"


class TestWave9BLevel1VerifierGuards(unittest.TestCase):
    """Ensure early Lesson 1.1 Cargo/fn main() and early Lesson 1.2 Turbofish are permanently rejected."""

    def _run_l1_checks(self, rel_path: str, md_body: str) -> tuple[list[str], list[str], list[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            ped_errs: list[str] = []
            cf_errs: list[str] = []
            fn_errs: list[str] = []
            verify_pedagogical_ordering(md_file, md_body, root, ped_errs)
            verify_concept_first_opening(md_file, md_body, root, cf_errs)
            verify_short_fn_main_wrappers(md_file, md_body, root, fn_errs)
            return ped_errs, cf_errs, fn_errs

    def test_l1_1_rejects_early_cargo_and_fn_main_under_opening_heading(self) -> None:
        bad_opening = (
            "# 1.1 المتغيرات\n\n"
            "## مثال عملي: تشغيل أول برنامج\n\n"
            "شغّل `cargo new hello_rust` ثم `cargo run` واطبع بـ `println!`.\n\n"
            "```rust\n"
            "fn main() {\n"
            '    println!("Hello, Rust!");\n'
            "    // Hello, Rust!\n"
            "}\n"
            "```\n"
        )
        ped_errs, cf_errs, fn_errs = self._run_l1_checks(L1_1_REL, bad_opening)
        self.assertTrue(any("fn main()" in e for e in ped_errs), ped_errs)
        self.assertTrue(any("cargo new" in e or "cargo run" in e for e in cf_errs), cf_errs)
        self.assertTrue(any("short-fn-main lint" in e for e in fn_errs), fn_errs)

    def test_l1_1_rejects_cargo_run_heading_before_tuples_section(self) -> None:
        bad_order = (
            "# 1.1 المتغيرات\n\n"
            "نستخدم `println!` للطباعة.\n\n"
            "## كيف تشغّل أول برنامج؟\n\n"
            "شغّل المشروع بـ `cargo run`:\n\n"
            "```rust\n"
            "fn main() {\n"
            '    println!("Hello, Rust!");\n'
            "    // Hello, Rust!\n"
            "}\n"
            "```\n\n"
            "## الأنواع البدائية\n\n"
            "شرح.\n\n"
            "## الثوابت (`const` ثم `static`)\n\n"
            "شرح.\n\n"
            "## المصفوفات (`Arrays`)\n\n"
            "شرح.\n\n"
            "## الصفوف (`Tuples`)\n\n"
            "شرح.\n"
        )
        ped_errs, _, _ = self._run_l1_checks(L1_1_REL, bad_order)
        self.assertTrue(
            any("Cargo run section must appear AFTER the Tuples section" in e for e in ped_errs),
            ped_errs,
        )

    def test_l1_1_accepts_valid_closing_cargo_section_after_tuples(self) -> None:
        good_l1_1 = (
            "# 1.1 المتغيرات\n\n"
            "## 1. طباعة أول رسالة (`println!`)\n\n"
            "نستخدم `println!` للطباعة.\n\n"
            "```rust\n"
            'println!("Hello, Rust!");\n'
            "// Hello, Rust!\n"
            "```\n\n"
            "## 2. الأنواع البدائية\n\n"
            "شرح الأنواع.\n\n"
            "## 3. الثوابت (`const` ثم `static`)\n\n"
            "شرح الثوابت.\n\n"
            "## 4. المصفوفات (`Arrays`)\n\n"
            "شرح المصفوفات.\n\n"
            "## 5. الصفوف (`Tuples`)\n\n"
            "شرح الصفوف.\n\n"
            "## كيف تشغّل برامجك على جهازك عبر Cargo؟\n\n"
            "شغّل المشروع بـ `cargo new hello_rust` ثم `cargo run` داخل `fn main()`:\n\n"
            "```rust\n"
            "fn main() {\n"
            '    println!("Hello, Rust!");\n'
            "    // Hello, Rust!\n"
            "}\n"
            "```\n"
        )
        ped_errs, cf_errs, fn_errs = self._run_l1_checks(L1_1_REL, good_l1_1)
        self.assertEqual(ped_errs, [])
        self.assertEqual(cf_errs, [])
        self.assertEqual(fn_errs, [])

    def test_l1_2_rejects_unexplained_turbofish_and_accepts_type_inferred_parse(self) -> None:
        bad_l1_2 = (
            "# 1.2 الدوال\n\n"
            "## العوامل الأساسية\n\n"
            "شرح العوامل.\n\n"
            "## مطابقة الأنماط بـ `match`\n\n"
            "شرح المطابقة.\n\n"
            "## `Option<T>` و`Result<T, E>`\n\n"
            "شرح النتيجة.\n\n"
            "```rust\n"
            "fn parse_port(raw: &str) -> u16 {\n"
            "    raw.parse::<u16>().unwrap_or(8080)\n"
            "}\n"
            "assert_eq!(parse_port(\"443\"), 443);\n"
            "```\n"
        )
        ped_errs, _, _ = self._run_l1_checks(L1_2_REL, bad_l1_2)
        self.assertTrue(
            any("::<" in e and "Turbofish" in e for e in ped_errs),
            ped_errs,
        )

        good_l1_2_inferred = bad_l1_2.replace("raw.parse::<u16>()", "raw.parse()")
        ped_errs_ok, _, _ = self._run_l1_checks(L1_2_REL, good_l1_2_inferred)
        self.assertEqual(ped_errs_ok, [])

        good_l1_2_explained = (
            "# 1.2 الدوال\n\n"
            "## العوامل الأساسية\n\n"
            "شرح العوامل.\n\n"
            "## مطابقة الأنماط بـ `match`\n\n"
            "شرح المطابقة.\n\n"
            "## `Option<T>` و`Result<T, E>`\n\n"
            "شرح النتيجة.\n\n"
            "### صيغة Turbofish (`::<T>`)\n\n"
            "نشرح `::<T>` صراحةً قبل استخدامها.\n\n"
            "```rust\n"
            "fn parse_port(raw: &str) -> u16 {\n"
            "    raw.parse::<u16>().unwrap_or(8080)\n"
            "}\n"
            "assert_eq!(parse_port(\"443\"), 443);\n"
            "```\n"
        )
        ped_errs_explained, _, _ = self._run_l1_checks(L1_2_REL, good_l1_2_explained)
        self.assertEqual(ped_errs_explained, [])

    def test_live_level_1_1_and_1_2_pass_all_pedagogy_and_quality_guards(self) -> None:
        for rel in (L1_1_REL, L1_2_REL):
            md_file = REPO_ROOT / rel
            text = md_file.read_text(encoding="utf-8")
            errs: list[str] = []
            verify_pedagogical_ordering(md_file, text, REPO_ROOT, errs)
            verify_concept_first_opening(md_file, text, REPO_ROOT, errs)
            verify_short_fn_main_wrappers(md_file, text, REPO_ROOT, errs)
            verify_level_quality_guardrails(md_file, text, REPO_ROOT, errs)
            verify_course.verify_len_structure(md_file, text, REPO_ROOT, errs)
            self.assertEqual(errs, [], f"{rel} failed checks: {errs}")


if __name__ == "__main__":
    unittest.main()
