#!/usr/bin/env python3
"""Unit tests for Wave 27B Seat 84 permanent anti-regression verifier guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.concept_manifest import verify_cross_level_concepts
from verifier.core import extract_fenced_blocks
from verifier.markdown_checks import (
    check_walkthrough_print_claim_parity,
    verify_core_snippet_line_cap,
    verify_lesson_code_block_governance,
    verify_no_duplicate_pub_mod_in_challenge_solution,
    verify_predict_section_no_comment_spoilers,
)
from verifier.rust_audit import lex_rust2024_via_audit
from verifier.security_checks import verify_level11_security_code_guardrails


class TestWave27BVerifierGuards(unittest.TestCase):
    """Tests for walkthrough print parity, predict spoilers, L1 concepts, E0599, toml cap, pub mod."""

    def test_walkthrough_print_claim_parity_flags_missing_print_macro(self) -> None:
        errors: list[str] = []
        check_walkthrough_print_claim_parity(
            "level-01-foundations/01-intro.md",
            20,
            "1. تطبع `ready=true` على الشاشة.",
            "let ready = true;\nlet _ = ready;\n",
            "let ready = true;\nlet _ = ready;\n",
            False,
            False,
            errors,
        )
        self.assertTrue(any("walkthrough-print-claim-parity" in e for e in errors), errors)

        ok_errors: list[str] = []
        check_walkthrough_print_claim_parity(
            "level-01-foundations/01-intro.md",
            20,
            "1. تطبع `ready=true` على الشاشة.",
            'let ready = true;\nprintln!("ready={ready}");\n',
            'let ready = true;\nprintln!("ready={ready}");\n',
            False,
            False,
            ok_errors,
        )
        self.assertEqual(ok_errors, [])

    def test_predict_section_no_comment_spoilers_allows_strings_and_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "01-sample.md"
            lesson.parent.mkdir(parents=True)

            bad_md = (
                "# درس\n\n"
                "## توقّع النتيجة\n\n"
                "```rust\n"
                "let x = 42; // يطبع 42\n"
                "println!(\"{x}\");\n"
                "```\n\n"
                "<details><summary>الجواب</summary>\n\n"
                "```rust\n"
                "// تعليق داخل الجواب مسموح\n"
                "println!(\"42\");\n"
                "```\n\n"
                "</details>\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            errors: list[str] = []
            verify_predict_section_no_comment_spoilers(lesson, bad_md, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("predict-spoiler lint", errors[0])

            good_md = (
                "# درس\n\n"
                "## توقّع النتيجة\n\n"
                "```rust\n"
                'let url = "https://example.com//ok";\n'
                "// SAFETY: مؤشر صالح ومحاذٍ\n"
                "println!(\"{url}\");\n"
                "```\n\n"
                "<details><summary>الجواب</summary>\n\n"
                "الجواب هنا.\n"
                "</details>\n"
            )
            lesson.write_text(good_md, encoding="utf-8")
            ok_errors: list[str] = []
            verify_predict_section_no_comment_spoilers(lesson, good_md, root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_level1_forward_reference_manifest_catches_unwrap_vec_repeat_and_bin_hex_fmt(self) -> None:
        mask_fn = lambda s: lex_rust2024_via_audit(s).masked_code
        errors: list[str] = []
        verify_cross_level_concepts(
            "level-01-foundations/02-functions-and-control-flow.md",
            [
                (10, 'let n: i32 = "42".parse().unwrap();\n'),
                (20, "let buf = vec![0u8; 4];\n"),
                (30, 'println!("{n:#b} {n:#x}");\n'),
            ],
            mask_fn,
            errors,
        )
        joined = "\n".join(errors)
        self.assertIn(".unwrap()", joined)
        self.assertIn("vec![val; n]", joined)
        self.assertIn("binary/hex format specifier", joined)

    def test_non_tautological_e0599_rejects_undefined_custom_method(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-02-domain-and-abstractions" / "06-sample.md"
            lesson.parent.mkdir(parents=True)

            bad_md = (
                "# درس\n\n"
                "```rust,compile_fail,E0599\n"
                "struct Draft;\n"
                "let d = Draft;\n"
                "d.publish_now(); // ❌ E0599\n"
                "```\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            blocks = extract_fenced_blocks(lesson, bad_md)
            errors: list[str] = []
            verify_lesson_code_block_governance(lesson, bad_md, blocks, root, errors)
            self.assertTrue(any("tautological E0599" in e for e in errors), errors)

            good_md = (
                "# درس\n\n"
                "```rust,compile_fail,E0599\n"
                "struct Draft;\n"
                "struct Published;\n"
                "impl Published { fn publish_now(&self) {} }\n"
                "let d = Draft;\n"
                "d.publish_now(); // ❌ E0599\n"
                "```\n"
            )
            lesson.write_text(good_md, encoding="utf-8")
            good_blocks = extract_fenced_blocks(lesson, good_md)
            good_errors: list[str] = []
            verify_lesson_code_block_governance(lesson, good_md, good_blocks, root, good_errors)
            self.assertFalse(any("tautological E0599" in e for e in good_errors), good_errors)

    def test_toml_block_exceeding_explicit_cap_is_flagged_and_default_allows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling-errors-testing-macros" / "01-sample.md"
            lesson.parent.mkdir(parents=True)
            toml_lines = "\n".join(f'k{i} = "v{i}"' for i in range(16))
            md = f"# درس\n\n```toml\n{toml_lines}\n```\n"
            lesson.write_text(md, encoding="utf-8")
            default_errors: list[str] = []
            verify_core_snippet_line_cap(lesson, md, root, default_errors)
            self.assertEqual(default_errors, [])

            explicit_errors: list[str] = []
            verify_core_snippet_line_cap(lesson, md, root, explicit_errors, max_non_empty_lines=15)
            self.assertTrue(any("TOML block has 16 lines" in e for e in explicit_errors), explicit_errors)

    def test_duplicate_pub_mod_in_challenge_solution_is_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-02-domain-and-abstractions" / "06-sample.md"
            lesson.parent.mkdir(parents=True)
            md = (
                "# درس\n\n"
                "## تحدي عملي\n\n"
                "<details><summary>الحل</summary>\n\n"
                "```rust\n"
                "pub mod vault { pub struct Key; }\n"
                "```\n\n"
                "```rust\n"
                "pub mod vault { pub struct Token; }\n"
                "```\n\n"
                "</details>\n"
            )
            lesson.write_text(md, encoding="utf-8")
            errors: list[str] = []
            verify_no_duplicate_pub_mod_in_challenge_solution(lesson, md, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("challenge-duplicate-pub-mod lint", errors[0])

    def test_discarded_audit_log_wired_through_python_security_guard(self) -> None:
        errors: list[str] = []
        verify_level11_security_code_guardrails(
            'async fn handler(st: &State) { let _ = st.append_audit_log("ok").await; }\n',
            "examples/demo/src/lib.rs:1",
            errors,
            skip_cfg_test=True,
        )
        self.assertTrue(any("audit-log-discard lint" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
