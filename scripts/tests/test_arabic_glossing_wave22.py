"""Wave 22 tests: min_files=1 acronym coverage, mixed-case jargon scanner, and zero-jargon glossary parity."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks.arabic_glossary_registry import (  # noqa: E402
    PROSE_ACRONYM_EXEMPTIONS,
    PROSE_MIXED_CASE_EXEMPTIONS,
    TRACKED_GLOSSARY_TERMS,
)
from verifier.markdown_checks.arabic_term_glossing import (  # noqa: E402
    verify_first_use_term_glossing,
    verify_glossary_registry_parity,
    verify_prose_acronym_coverage,
    verify_prose_mixed_case_term_coverage,
)


class ArabicGlossingWave22Tests(unittest.TestCase):
    def test_ascii_removed_from_exemptions_and_tracked(self) -> None:
        self.assertNotIn("ASCII", PROSE_ACRONYM_EXEMPTIONS)
        tracked = {spec.term for spec in TRACKED_GLOSSARY_TERMS}
        self.assertIn("ASCII", tracked)

    def test_key_recurring_acronyms_and_mixed_case_terms_registered(self) -> None:
        tracked = {spec.term for spec in TRACKED_GLOSSARY_TERMS}
        expected_acronyms = {
            "LLVM", "OWASP", "ASCII", "POSIX", "FSM", "SAT", "SMT", "CORS",
            "QUIC", "ROP", "HAL", "SIEM", "ASVS", "SRE", "BFT", "JOSE",
            "mTLS", "ASLR", "KASLR", "GAT", "NLL", "MIR",
        }
        expected_mixed_case = {
            "Inlining", "Auto-Vectorization", "Flamegraph",
            "Cache Miss", "Nibble", "Bad Speculation",
        }
        self.assertEqual(set(), expected_acronyms - tracked)
        self.assertEqual(set(), expected_mixed_case - tracked)

    def test_single_file_acronym_flagged_by_default_min_files_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "# عنوان XYZZY\n\n"
                "يستخدم هذا النظام تقنية QWXRT في المسار الحرج.\n\n"
                "```rust\nlet _ = ZZZZZ;\n```\n\n"
                "الكود المضمّن `YYYYY` والرابط https://example.com/WWWWW والمسار src/VVVVV/mod.rs.\n\n"
                "**المصادر:** مرجع UUUUU\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_prose_acronym_coverage(root, [lesson], errors)
            self.assertEqual(len(errors), 1, f"Unexpected errors: {errors}")
            self.assertIn("`QWXRT`", errors[0])

    def test_mixed_case_scanner_flags_recurring_jargon_and_ignores_code_and_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson1 = root / "level-01-foundations" / "01-a.md"
            lesson2 = root / "level-01-foundations" / "02-b.md"
            lesson1.parent.mkdir(parents=True)
            lesson1.write_text(
                "# عنوان HyperTurbo\n\n"
                "نعتمد على تقنية Zero-Friction لتحسين المسار.\n\n"
                "```rust\nlet _ = FakeCamel;\n```\n\n"
                "مع `InlineCamel` و https://example.com/UrlCamel و src/PathCamel/lib.rs.\n\n"
                "**المصادر:** SourceCamel\n",
                encoding="utf-8",
            )
            lesson2.write_text(
                "# عنوان ثانٍ\n\n"
                "تظهر تقنية Zero-Friction مجددًا في الاختبار.\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_prose_mixed_case_term_coverage(root, [lesson1, lesson2], errors)
            self.assertEqual(len(errors), 1, f"Unexpected errors: {errors}")
            self.assertIn("`Zero-Friction`", errors[0])
            self.assertIn("prose-mixed-case-coverage lint", errors[0])

    def test_mixed_case_exemptions_are_strictly_bounded(self) -> None:
        self.assertIn("Near-Miss", PROSE_MIXED_CASE_EXEMPTIONS)
        self.assertLessEqual(len(PROSE_MIXED_CASE_EXEMPTIONS), 30)

    def test_live_repo_zero_glossary_and_glossing_errors(self) -> None:
        all_files = sorted(REPO_ROOT.rglob("*.md"))
        parity_errors: list[str] = []
        coverage_errors: list[str] = []
        glossing_errors: list[str] = []

        verify_glossary_registry_parity(REPO_ROOT, parity_errors)
        verify_prose_acronym_coverage(REPO_ROOT, all_files, coverage_errors)
        for md_file in all_files:
            verify_first_use_term_glossing(
                md_file,
                md_file.read_text(encoding="utf-8"),
                REPO_ROOT,
                glossing_errors,
            )

        self.assertEqual(parity_errors, [])
        self.assertEqual(coverage_errors, [])
        self.assertEqual(glossing_errors, [])


if __name__ == "__main__":
    unittest.main()
