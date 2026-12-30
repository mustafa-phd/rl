"""Isolated unit tests for Wave 48 Level 6 inline security guard rules."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from verifier.markdown_checks.level06_inline_guard_rules import verify_level06_inline_guard_rules
from verifier.markdown_checks.level06_snippet_security import verify_level06_snippet_security_guards


class TestWave48Level06InlineGuards(unittest.TestCase):
    """Verify visible-guard enforcement and collapsed combined-code <details> rejection."""

    def _run_inline_check(self, lesson_name: str, content: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_path = root / "level-06-web-and-application-security" / lesson_name
            md_path.parent.mkdir(parents=True, exist_ok=True)
            md_path.write_text(content, encoding="utf-8")
            errors: list[str] = []
            verify_level06_inline_guard_rules(md_path, content, root, errors)
            return errors

    def _run_security_check(self, lesson_name: str, content: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_path = root / "level-06-web-and-application-security" / lesson_name
            md_path.parent.mkdir(parents=True, exist_ok=True)
            md_path.write_text(content, encoding="utf-8")
            errors: list[str] = []
            verify_level06_snippet_security_guards(md_path, content, root, errors)
            return errors

    def test_valid_visible_guard_and_allowed_pedagogical_spoilers_pass(self) -> None:
        content = (
            "# Lesson 6.6\n\n"
            "```rust\n"
            "fn decode_ascii_path(raw: &str) -> Result<String, ()> { Ok(raw.to_string()) }\n"
            "fn classify_route(raw: &str) -> bool { decode_ascii_path(raw).is_ok() }\n"
            "```\n\n"
            "<details>\n"
            "<summary>تحقق من توقعك</summary>\n\n"
            "الإجابة الصحيحة: يُرفض المسار.\n\n"
            "</details>\n\n"
            "<details>\n"
            "<summary>الحل المقترح</summary>\n\n"
            "```rust\n"
            "fn exercise_solution(val: u32) -> bool { val > 0 }\n"
            "```\n\n"
            "</details>\n"
        )
        errors = self._run_inline_check("06-infrastructure-dos-and-patch-bypass.md", content)
        self.assertEqual(errors, [])

    def test_collapsed_combined_code_details_rejected(self) -> None:
        content = (
            "# Lesson 6.6\n\n"
            "```rust\n"
            "fn decode_ascii_path(raw: &str) -> Result<String, ()> { Ok(raw.to_string()) }\n"
            "fn classify_route(raw: &str) -> bool { decode_ascii_path(raw).is_ok() }\n"
            "```\n\n"
            "<details>\n"
            "<summary>النسخة الموحّدة الكاملة</summary>\n\n"
            "```rust\n"
            "fn classify_route_full(raw: &str) -> bool { !raw.is_empty() }\n"
            "```\n\n"
            "</details>\n"
        )
        errors = self._run_inline_check("06-infrastructure-dos-and-patch-bypass.md", content)
        self.assertTrue(any("collapsed <details> block wraps Rust code" in err for err in errors))

    def test_duplicate_rust_inside_allowed_spoiler_rejected(self) -> None:
        content = (
            "# Lesson 6.6\n\n"
            "```rust\n"
            "fn decode_ascii_path(raw: &str) -> Result<String, ()> { Ok(raw.to_string()) }\n"
            "fn classify_route(raw: &str) -> bool { decode_ascii_path(raw).is_ok() }\n"
            "```\n\n"
            "<details>\n"
            "<summary>الحل المقترح</summary>\n\n"
            "```rust\n"
            "fn decode_ascii_path(raw: &str) -> Result<String, ()> { Ok(raw.to_string()) }\n"
            "fn classify_route(raw: &str) -> bool { decode_ascii_path(raw).is_ok() }\n"
            "```\n\n"
            "</details>\n"
        )
        errors = self._run_inline_check("06-infrastructure-dos-and-patch-bypass.md", content)
        self.assertTrue(any("duplicates visible main-body code" in err for err in errors))

    def test_mandatory_guard_hidden_in_details_fails_security_gate(self) -> None:
        content = (
            "# Lesson 6.6\n\n"
            "<details>\n"
            "<summary>الحل المقترح</summary>\n\n"
            "```rust\n"
            "fn decode_ascii_path(raw: &str) -> Result<String, ()> {\n"
            "    if raw.contains(\"%25\") { return Err(()); }\n"
            "    Ok(raw.to_string())\n"
            "}\n"
            "fn classify_route(raw: &str) -> bool { decode_ascii_path(raw).is_ok() }\n"
            "```\n\n"
            "</details>\n"
        )
        inline_errors = self._run_inline_check("06-infrastructure-dos-and-patch-bypass.md", content)
        sec_errors = self._run_security_check("06-infrastructure-dos-and-patch-bypass.md", content)
        self.assertTrue(any("missing complete visible" in err for err in inline_errors))
        self.assertTrue(any("classify_route" in err for err in sec_errors))

    def test_split_incomplete_visible_guards_rejected_for_01_05_05b_05c(self) -> None:
        cases = [
            (
                "01-authentication-identity-and-ato.md",
                "# L6.1\n\nمقارنة ثابتة الزمن مكافئة لـ `subtle::ConstantTimeEq`.\n\n"
                "```rust\nmod session_tier { pub struct Primary; }\n```\n",
                2,
            ),
            (
                "05-protocol-ssrf-and-request-smuggling.md",
                "# L6.5\n\n```rust\nasync fn send_pinned_https_request() {}\n```\n",
                1,
            ),
            (
                "05b-cache-poisoning-and-race-conditions.md",
                "# L6.5b\n\n```rust\nfn check_cache_deception(p: &str) -> bool { !p.is_empty() }\n```\n",
                2,
            ),
            (
                "05c-routing-webhooks-and-graphql-security.md",
                "# L6.5c\n\n```rust\nfn preflight_depth(q: &str) -> usize { q.len() }\n```\n",
                2,
            ),
        ]
        for lesson_name, content, min_errors in cases:
            with self.subTest(lesson=lesson_name):
                errors = self._run_inline_check(lesson_name, content)
                self.assertGreaterEqual(len(errors), min_errors)


if __name__ == "__main__":
    unittest.main()
