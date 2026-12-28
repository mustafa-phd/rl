#!/usr/bin/env python3
"""Unit tests for Track 1 macro-golfing, jammed-line, principal-judgment width, and H2 guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from verifier.core import CodeBlock, is_non_core_teaching_h2  # noqa: E402
from verifier.markdown_checks import verify_per_section_four_step_flow  # noqa: E402
from verifier.markdown_checks.rust_block_length import (  # noqa: E402
    _detect_anti_golfing_line_violation,
    verify_lesson_rust_line_lengths,
)
from verifier.markdown_checks.short_fn_main import (  # noqa: E402
    _is_jammed_multi_statement_line,
    verify_rebuilt_non_rust_line_lengths,
)
from verifier.markdown_checks.walkthrough_identifiers import (  # noqa: E402
    verify_walkthrough_identifier_parity,
)


class MacroGolfingAndH2GuardTests(unittest.TestCase):
    def test_single_line_macro_rules_golfing_detected_by_line_and_ast(self) -> None:
        golfed_multi_arm = "macro_rules! dispatch { (a) => { 1 }; (b) => { 2 }; }"
        self.assertIsNotNone(_detect_anti_golfing_line_violation(golfed_multi_arm))

        golfed_item_body = "macro_rules! make_fn { ($n:ident) => { fn $n() {} }; }"
        self.assertIsNotNone(_detect_anti_golfing_line_violation(golfed_item_body))

        concise_expr = "macro_rules! twice_sum { ($x:expr) => { $x + $x }; }"
        self.assertIsNone(_detect_anti_golfing_line_violation(concise_expr))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling-errors-testing-macros" / "04-declarative-macros.md"
            lesson.parent.mkdir(parents=True)
            block = CodeBlock(
                file_path=lesson,
                line_no=10,
                fence_len=3,
                info="rust",
                body=golfed_multi_arm + "\n",
                end_line=12,
            )
            errors: list[str] = []
            verify_lesson_rust_line_lengths(lesson, [block], root, errors)
            self.assertTrue(
                any("jammed-rust-line lint" in e and "macro_rules!" in e for e in errors),
                errors,
            )

    def test_jammed_multi_statement_line_parens_and_macro_arrows(self) -> None:
        # Jammed statements inside parens / macro blocks must be flagged
        self.assertTrue(_is_jammed_multi_statement_line("let a = 1; let b = 2;"))
        self.assertTrue(_is_jammed_multi_statement_line("run_once!(let a = 1; let b = 2;);"))
        self.assertTrue(
            _is_jammed_multi_statement_line("select! { a => { f(); }, b => { g(); } }")
        )

        # Legitimate macro DSL syntax & map literals must NOT be flagged
        self.assertFalse(_is_jammed_multi_statement_line("let arr = [0u8; 64];"))
        self.assertFalse(_is_jammed_multi_statement_line("str_map! { k1 => 80u16, k2 => 443u16 }"))
        self.assertFalse(_is_jammed_multi_statement_line("prop_oneof![1 => a(), 2 => b()]"))
        self.assertFalse(_is_jammed_multi_statement_line("modes!(Read: 1; Write: 2);"))

    def test_principal_judgment_strict_rust_and_non_rust_line_widths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "principal-judgment" / "01-architecture-tradeoffs.md"
            lesson.parent.mkdir(parents=True)

            long_rust = "let very_long_identifier_for_testing_strict_width_limit = " + "a" * 55 + ";"
            self.assertGreater(len(long_rust), 100)
            block = CodeBlock(
                file_path=lesson,
                line_no=5,
                fence_len=3,
                info="rust",
                body=long_rust + "\n",
                end_line=7,
            )
            rust_errors: list[str] = []
            verify_lesson_rust_line_lengths(lesson, [block], root, rust_errors)
            self.assertTrue(
                any("exceeds strict rebuilt-level guardrail limit of 100 chars" in e for e in rust_errors),
                rust_errors,
            )

            long_text = "x" * 115
            md = f"# درس\n\n```text\n{long_text}\n```\n"
            non_rust_errors: list[str] = []
            verify_rebuilt_non_rust_line_lengths(lesson, md, root, non_rust_errors)
            self.assertTrue(
                any("exceeds strict rebuilt-level guardrail limit of 110 chars" in e for e in non_rust_errors),
                non_rust_errors,
            )

    def test_position_aware_practical_example_h2_classifier(self) -> None:
        self.assertTrue(is_non_core_teaching_h2("## مثال عملي", is_opening_section=True))
        self.assertTrue(is_non_core_teaching_h2("## 1. مثال عملي: خادم بسيط", is_opening_section=True))
        self.assertFalse(is_non_core_teaching_h2("## مثال عملي", is_opening_section=False))
        self.assertFalse(is_non_core_teaching_h2("## 3. مثال عملي: تطبيق", is_opening_section=False))
        self.assertTrue(is_non_core_teaching_h2("## تحدي", is_opening_section=False))
        self.assertTrue(is_non_core_teaching_h2("## ملحق التحصين", is_opening_section=False))

    def test_advanced_hardening_no_longer_whole_file_exempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "advanced-hardening.md"
            lesson.parent.mkdir(parents=True)
            md = (
                "# التحصين المتقدم\n\n"
                "## 1. عزل المفاتيح\n\n"
                "```rust\n"
                "fn seal_token(input: u64) -> u64 {\n"
                "    input ^ 0x55\n"
                "}\n"
                "```\n\n"
                "**ما يحدث خطوة خطوة:**\n"
                "1. نستدعي الدالة `ghost_unseal` دون وجودها في الشيفرة.\n"
            )
            step_errors: list[str] = []
            verify_per_section_four_step_flow(lesson, md, root, step_errors)
            self.assertTrue(
                any("section-framing lint" in e for e in step_errors),
                step_errors,
            )
            wt_errors: list[str] = []
            verify_walkthrough_identifier_parity(lesson, md, root, wt_errors)
            self.assertTrue(
                any("walkthrough-identifier-parity" in e for e in wt_errors),
                wt_errors,
            )

    def test_unspaced_eq_operator_detected_and_lex_masked(self) -> None:
        # Direct unspaced `==` comparisons must be rejected
        for bad in ("if a==b {", "assert!(p.0==[true]);", "let ok = x== 1;", "let ok = x ==1;"):
            msg = _detect_anti_golfing_line_violation(bad)
            self.assertIsNotNone(msg, bad)
            self.assertIn("`==`", msg or "")

        # Properly spaced `==`, multi-line wrapped `==`, `===`, and Verus `==>` must pass
        for ok in (
            "if a == b {",
            "assert!(p.0 == [true]);",
            "== expected",
            "actual ==",
            "let x = a === b;",
            "forall|i: int| 0 <= i < n ==> a[i] == 0,",
        ):
            self.assertIsNone(_detect_anti_golfing_line_violation(ok), ok)

        # Lex-masked full block check: `==` in strings, chars, and comments is ignored;
        # unspaced `==` in real code is flagged.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-02-domain-and-abstractions" / "01-structs-enums-and-adts.md"
            lesson.parent.mkdir(parents=True)
            safe_block = CodeBlock(
                file_path=lesson,
                line_no=10,
                fence_len=3,
                info="rust",
                body=(
                    'let s = "a==b"; // comment x==y\n'
                    "let eq = '=';\n"
                    "let ok = s.len() == 4 && eq == '=';\n"
                ),
                end_line=14,
            )
            safe_errors: list[str] = []
            verify_lesson_rust_line_lengths(lesson, [safe_block], root, safe_errors)
            self.assertEqual(safe_errors, [])

            bad_block = CodeBlock(
                file_path=lesson,
                line_no=20,
                fence_len=3,
                info="rust",
                body="let p = ([true],);\nassert!(p.0==[true]);\n",
                end_line=23,
            )
            bad_errors: list[str] = []
            verify_lesson_rust_line_lengths(lesson, [bad_block], root, bad_errors)
            self.assertTrue(
                any("jammed-rust-line lint" in e and "`==`" in e for e in bad_errors),
                bad_errors,
            )


if __name__ == "__main__":
    unittest.main()
