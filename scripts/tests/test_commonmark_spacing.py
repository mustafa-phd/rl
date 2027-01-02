"""Unit tests for `verifier.markdown_checks.commonmark_spacing`."""

from __future__ import annotations

import pathlib
import sys
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
_REPO_ROOT = _SCRIPTS_DIR.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks.commonmark_spacing import (  # noqa: E402
    verify_commonmark_spacing,
)


class CommonMarkSpacingTests(unittest.TestCase):
    def _run_check(self, rel_posix: str, text: str) -> list[str]:
        errors: list[str] = []
        verify_commonmark_spacing(
            _REPO_ROOT / rel_posix,
            text,
            _REPO_ROOT,
            errors,
            rel_posix=rel_posix,
        )
        return errors

    def test_accepts_clean_headings_fences_and_details_blocks(self) -> None:
        text = (
            "# Title\n\n"
            "Intro paragraph.\n\n"
            "## Section\n\n"
            "<!-- verify: uncoded-compile-fail -->\n"
            "```rust\n"
            "# not a heading\n"
            "<summary>raw</summary>\n"
            "no blank line needed inside fence\n"
            "```\n\n"
            "<details>\n"
            "<summary>Answer</summary>\n\n"
            "**Bold** answer.\n\n"
            "</details>\n"
        )
        errors = self._run_check("level-06-web-and-application-security/99-synthetic.md", text)
        self.assertEqual(errors, [])

    def test_rejects_missing_blank_line_after_summary(self) -> None:
        text = (
            "# Title\n\n"
            "<details>\n"
            "<summary>Answer</summary>\n"
            "**Bold** immediately after summary.\n\n"
            "</details>\n"
        )
        errors = self._run_check("level-10-os-nostd-and-ebpf/99-synthetic.md", text)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("`</summary>`", errors[0])

    def test_allows_summary_immediately_followed_by_closing_details(self) -> None:
        text = (
            "# Title\n\n"
            "<details>\n"
            "<summary>Empty</summary>\n"
            "</details>\n"
        )
        errors = self._run_check("level-10-os-nostd-and-ebpf/99-synthetic.md", text)
        self.assertEqual(errors, [])

    def test_rejects_missing_md022_heading_blank_lines(self) -> None:
        text = (
            "# Title\n"
            "Immediate text.\n"
            "## Next\n"
            "More text.\n"
        )
        errors = self._run_check("level-06-web-and-application-security/99-synthetic.md", text)
        self.assertEqual(len(errors), 3, errors)
        self.assertTrue(all("MD022" in e for e in errors))

    def test_rejects_missing_md031_top_level_fence_blank_lines(self) -> None:
        text = (
            "# Title\n\n"
            "Intro.\n"
            "```rust\n"
            "let x = 1;\n"
            "```\n"
            "Outro.\n"
        )
        errors = self._run_check("level-06-web-and-application-security/99-synthetic.md", text)
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(all("MD031" in e for e in errors))

    def test_exempts_blockquote_and_list_indented_fences(self) -> None:
        text = (
            "# Title\n\n"
            "> Callout:\n"
            "> ```bash\n"
            "> cargo test\n"
            "> ```\n\n"
            "- Bullet item:\n"
            "  ```text\n"
            "  nested\n"
            "  ```\n"
            "- Next item.\n"
        )
        errors = self._run_check("level-08-performance-profiling-simd/99-synthetic.md", text)
        self.assertEqual(errors, [])

    def test_accepts_pipe_table_with_trailing_blank_line_details_or_inside_fence(self) -> None:
        text = (
            "# Title\n\n"
            "| A | B |\n"
            "| --- | --- |\n"
            "| 1 | 2 |\n\n"
            "Following paragraph.\n\n"
            "<details>\n"
            "<summary>Table</summary>\n\n"
            "| X | Y |\n"
            "| --- | --- |\n"
            "| 3 | 4 |\n"
            "</details>\n\n"
            "```markdown\n"
            "| Fenced | Table |\n"
            "| --- | --- |\n"
            "| a | b |\n"
            "Immediate text inside fence is fine.\n"
            "```\n"
        )
        errors = self._run_check("level-06-web-and-application-security/99-synthetic.md", text)
        self.assertEqual(errors, [])

    def test_rejects_pipe_table_missing_trailing_blank_line(self) -> None:
        text = (
            "# Title\n\n"
            "| Model | Strength |\n"
            "| --- | --- |\n"
            "| ReBAC | Graph paths |\n"
            "Prose immediately after table without blank line.\n"
        )
        errors = self._run_check("level-06-web-and-application-security/99-synthetic.md", text)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("MD058", errors[0])
        self.assertIn(":5:", errors[0])

    def test_legacy_budget_removed_and_zero_budget_enforced(self) -> None:
        from verifier.markdown_checks import commonmark_spacing

        self.assertFalse(hasattr(commonmark_spacing, "_LEGACY_MD022_MD031_BUDGET"))
        text = "# Title\nImmediate text.\n"
        errors = self._run_check(
            "level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md",
            text,
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("MD022", errors[0])


if __name__ == "__main__":
    unittest.main()
