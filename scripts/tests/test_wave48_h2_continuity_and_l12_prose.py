"""Isolated fast-tier unit tests for H2 numbering continuity and Level 12.5 SlabStorage prose guard."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks.level08_level12_regression_guards import (  # noqa: E402
    verify_level12_slabstorage_unsafe_prose_guard,
)
from verifier.markdown_checks.prose_hygiene_and_h2_guards import (  # noqa: E402
    verify_h2_numbering_continuity,
)

_L12_05_REL = "level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md"


class TestWave48H2ContinuityAndLevel12Prose(unittest.TestCase):
    """Isolated temp-dir tests for H2 continuity and Level 12.5 SlabStorage prose."""

    def test_h2_continuity_accepts_sequences_starting_at_0_or_1_and_skips_fences(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-06-web-and-application-security" / "demo.md"
            md.parent.mkdir(parents=True, exist_ok=True)

            valid_from_0 = (
                "# درس\n\n"
                "## 0. الهجوم أولًا\n\n"
                "## 1. الدفاع\n\n"
                "## مثال عملي\n\n"
                "```markdown\n"
                "## 9. عنوان داخل كتلة كود يجب تجاهله\n"
                "```\n\n"
                "## 2. الخلاصة\n"
            )
            errors_0: list[str] = []
            verify_h2_numbering_continuity(md, valid_from_0, root, errors_0)
            self.assertEqual(errors_0, [])

            valid_from_1 = (
                "# درس\n\n"
                "## 1. البداية\n\n"
                "## مثال عملي\n\n"
                "## 2. المتابعة\n\n"
                "## 3. الختام\n"
            )
            errors_1: list[str] = []
            verify_h2_numbering_continuity(md, valid_from_1, root, errors_1)
            self.assertEqual(errors_1, [])

            valid_after_unnumbered = (
                "# درس\n\n"
                "## مثال عملي: افتتاحية غير مرقّمة\n\n"
                "## 1. البداية\n\n"
                "## 2. المتابعة\n"
            )
            errors_after_unnumbered: list[str] = []
            verify_h2_numbering_continuity(md, valid_after_unnumbered, root, errors_after_unnumbered)
            self.assertEqual(errors_after_unnumbered, [])

    def test_h2_continuity_rejects_skipped_numbers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-03-tooling-errors-testing-macros" / "demo.md"
            md.parent.mkdir(parents=True, exist_ok=True)

            for seq_label, text, expected_msg in (
                ("2->4", "# درس\n## 1. أ\n## 2. ب\n## مثال عملي\n## 4. ج\n", "expected `## 3.`"),
                ("1->3", "# درس\n## 1. أ\n## مثال عملي\n## 3. ب\n", "expected `## 2.`"),
                ("0->2", "# درس\n## 0. أ\n## مثال عملي\n## 2. ب\n", "expected `## 1.`"),
                ("unnumbered->2", "# درس\n## مثال عملي\n## 2. أ\n## 3. ب\n", "expected `## 1.`"),
                (
                    "two-unnumbered->3",
                    "# درس\n## مخطط\n## مثال عملي\n## 3. أ\n## 4. ب\n",
                    "expected `## 1.`",
                ),
                ("unnumbered->0", "# درس\n## مثال عملي\n## 0. أ\n## 1. ب\n", "expected `## 1.`"),
                ("bare-start-2", "# درس\n## 2. أ\n## 3. ب\n", "expected `## 1.`"),
            ):
                errors: list[str] = []
                verify_h2_numbering_continuity(md, text, root, errors)
                self.assertEqual(len(errors), 1, (seq_label, errors))
                self.assertIn("h2-continuity lint", errors[0])
                self.assertIn(expected_msg, errors[0])

    def test_level12_slabstorage_unsafe_prose_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / _L12_05_REL
            md.parent.mkdir(parents=True, exist_ok=True)

            bad_prose = (
                "# 12.5 المشروع\n\n"
                "| **L7–L8** | `SlabStorage` + `RingQueue` | تحت `#![forbid(unsafe_code)]` |\n"
            )
            errors: list[str] = []
            verify_level12_slabstorage_unsafe_prose_guard(
                md, bad_prose, root, errors, rel_posix=_L12_05_REL
            )
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("level12-slabstorage-unsafe-prose lint", errors[0])

            good_prose = (
                "# 12.5 المشروع\n\n"
                "| **L7–L8** | `SlabStorage` + `RingQueue` | جذر `#![deny(unsafe_code)]` مع "
                "`#[forbid(unsafe_code)]` لسائر الوحدات وحصر `slot_pool` تحت `Miri` |\n"
            )
            errors_ok: list[str] = []
            verify_level12_slabstorage_unsafe_prose_guard(
                md, good_prose, root, errors_ok, rel_posix=_L12_05_REL
            )
            self.assertEqual(errors_ok, [])


if __name__ == "__main__":
    unittest.main()
