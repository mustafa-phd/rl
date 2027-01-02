"""Unit tests for `verifier.markdown_checks.details_spacing`."""

from __future__ import annotations

import pathlib
import sys
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
_REPO_ROOT = _SCRIPTS_DIR.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks.details_spacing import verify_details_spacing  # noqa: E402


class DetailsSpacingTests(unittest.TestCase):
    def _run_check(self, rel_posix: str, text: str) -> list[str]:
        errors: list[str] = []
        verify_details_spacing(
            _REPO_ROOT / rel_posix,
            text,
            _REPO_ROOT,
            errors,
            rel_posix=rel_posix,
        )
        return errors

    def test_accepts_properly_spaced_details_block(self) -> None:
        text = (
            "Intro paragraph.\n\n"
            "<details><summary>Hint</summary>\n\n"
            "Body paragraph with **Markdown**.\n\n"
            "</details>\n"
        )
        errors = self._run_check(
            "level-06-web-and-application-security/99-synthetic.md",
            text,
        )
        self.assertEqual(errors, [])

    def test_rejects_missing_blank_line_before_details(self) -> None:
        text = (
            "Intro paragraph.\n"
            "<details><summary>Hint</summary>\n\n"
            "Body.\n\n"
            "</details>\n"
        )
        errors = self._run_check(
            "level-06-web-and-application-security/99-synthetic.md",
            text,
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("before `<details>`", errors[0])

    def test_rejects_missing_blank_line_after_summary(self) -> None:
        text = (
            "Intro paragraph.\n\n"
            "<details><summary>Hint</summary>\n"
            "Body.\n\n"
            "</details>\n"
        )
        errors = self._run_check(
            "level-06-web-and-application-security/99-synthetic.md",
            text,
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("after `</summary>`", errors[0])

    def test_rejects_missing_blank_line_before_closing_details(self) -> None:
        text = (
            "Intro paragraph.\n\n"
            "<details><summary>Hint</summary>\n\n"
            "Body.\n"
            "</details>\n"
        )
        errors = self._run_check(
            "level-06-web-and-application-security/99-synthetic.md",
            text,
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("before `</details>`", errors[0])

    def test_ignores_details_tags_inside_fenced_code_blocks(self) -> None:
        text = (
            "Example HTML:\n\n"
            "```html\n"
            "Before\n"
            "<details><summary>Raw</summary>\n"
            "Inside\n"
            "</details>\n"
            "```\n"
        )
        errors = self._run_check(
            "level-06-web-and-application-security/99-synthetic.md",
            text,
        )
        self.assertEqual(errors, [])

    def test_ignores_non_course_markdown_files(self) -> None:
        text = (
            "Intro.\n"
            "<details><summary>Note</summary>\n"
            "Body.\n"
            "</details>\n"
        )
        errors = self._run_check("README.md", text)
        self.assertEqual(errors, [])

    def test_all_level06_lessons_have_zero_details_spacing_errors(self) -> None:
        l6_dir = _REPO_ROOT / "level-06-web-and-application-security"
        lessons = sorted(p for p in l6_dir.glob("*.md") if p.name != "README.md")
        self.assertEqual(len(lessons), 12)
        for lesson in lessons:
            rel_posix = lesson.relative_to(_REPO_ROOT).as_posix()
            errors = self._run_check(rel_posix, lesson.read_text(encoding="utf-8"))
            self.assertEqual(errors, [], f"Unexpected errors in {rel_posix}: {errors}")

    def test_legacy_budget_removed_and_zero_budget_enforced(self) -> None:
        from verifier.markdown_checks import details_spacing

        self.assertFalse(hasattr(details_spacing, "_LEGACY_DETAILS_SPACING_BUDGET"))
        text = (
            "Intro.\n\n"
            "<details><summary>Hint</summary>\n\n"
            "Body.\n"
            "</details>\n"
        )
        errors = self._run_check(
            "level-02-domain-and-abstractions/01-structs-enums-and-adts.md",
            text,
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("before `</details>`", errors[0])


if __name__ == "__main__":
    unittest.main()
