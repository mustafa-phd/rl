"""Fast unit tests for H1/body-before-appendix acronym glossing and H2 multi-concept density guards."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from verifier.markdown_checks.arabic_term_glossing import verify_first_use_term_glossing
from verifier.markdown_checks.concept_ordering_and_structural_guards import (
    verify_h2_multi_concept_density_guard,
)
from verifier.markdown_checks.rule_registry import MARKDOWN_RULE_REGISTRY


class TestH1AndBodyBeforeAppendixAcronymGlossing(unittest.TestCase):
    """Verify H1 raw acronym checks and body-before-appendix glossing enforcement."""

    def _run_glossing(self, markdown_text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-11-reverse-engineering-and-hardening" / "02-memory-mitigations-and-side-channels.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            lesson.write_text(markdown_text, encoding="utf-8")
            errors: list[str] = []
            verify_first_use_term_glossing(lesson, markdown_text, root, errors)
            return errors

    def test_h1_bundling_multiple_raw_acronyms_without_opening_gloss_fails(self) -> None:
        md = (
            "# 11.2 دفاعات استغلال الذاكرة (`PIE`, `CFI`, `CET`, `PAC`)\n\n"
            "نظرة عامة قصيرة بلا شرح للاختصارات.\n\n"
            "## 1. المقدمة\n\n"
            "نشرح لاحقًا **الثنائي المستقل عن الموضع (`PIE`)** و**سلامة تدفق التحكم (`CFI`)**.\n"
        )
        errors = self._run_glossing(md)
        self.assertTrue(
            any("H1 title bundles" in err and "PIE" in err and "CFI" in err for err in errors),
            f"Expected H1 bundling error, got: {errors}",
        )

    def test_h1_acronyms_glossed_in_opening_overview_passes(self) -> None:
        md = (
            "# 11.2 دفاعات استغلال الذاكرة (`PIE` و`CFI`)\n\n"
            "يعتمد التحصين على **الثنائي المستقل عن الموضع (`PIE`)** و**سلامة تدفق التحكم (`CFI`)**.\n\n"
            "## 1. المقدمة\n\n"
            "نستخدم `PIE` و`CFI` في هذا الدرس.\n"
        )
        errors = self._run_glossing(md)
        self.assertEqual(errors, [])

    def test_body_acronym_deferred_to_appendix_fails_with_deferred_message(self) -> None:
        md = (
            "# 11.2 دفاعات استغلال الذاكرة\n\n"
            "مقدمة عربية واضحة بلا اختصارات.\n\n"
            "## 1. القسم الأول\n\n"
            "تعمل آلية `CFI` في هذا المسار.\n\n"
            "## ملحق: التحصين المتقدّم\n\n"
            "- **سلامة تدفق التحكم (`CFI`):** تتحقق من أهداف القفز غير المباشر.\n"
        )
        errors = self._run_glossing(md)
        self.assertTrue(
            any("deferred" in err or "before its first Arabic gloss in the appendix" in err for err in errors),
            f"Expected body-before-appendix error, got: {errors}",
        )

    def test_h1_single_acronym_deferred_to_appendix_fails(self) -> None:
        md = (
            "# 11.2 حماية `CFI`\n\n"
            "مقدمة عامة دون شرح.\n\n"
            "## 1. القسم الأول\n\n"
            "محتوى عام بلا ذكر للاختصار.\n\n"
            "## ملحق: التحصين المتقدّم\n\n"
            "- **سلامة تدفق التحكم (`CFI`):** تعريف مؤجّل في الملحق.\n"
        )
        errors = self._run_glossing(md)
        self.assertTrue(
            any("H1 acronym `CFI`" in err and "appendix" in err for err in errors),
            f"Expected H1 deferred-to-appendix error, got: {errors}",
        )

    def test_body_acronym_glossed_before_first_use_passes(self) -> None:
        md = (
            "# 11.2 دفاعات استغلال الذاكرة والقنوات الجانبية\n\n"
            "نعتمد **سلامة تدفق التحكم (`CFI`)** و**بت منع التنفيذ (`NX`)**.\n\n"
            "## 1. القسم الأول\n\n"
            "تعمل `CFI` مع `NX` لحماية الذاكرة.\n\n"
            "## ملحق: التحصين المتقدّم\n\n"
            "تفاصيل إضافية حول `CFI`.\n"
        )
        errors = self._run_glossing(md)
        self.assertEqual(errors, [])


class TestH2MultiConceptDensityGuard(unittest.TestCase):
    """Verify calibrated H2 multi-concept density guard and rule registration."""

    def _run_density(self, markdown_text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-08-performance-profiling-simd" / "03-zero-allocation-and-hot-paths.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            lesson.write_text(markdown_text, encoding="utf-8")
            errors: list[str] = []
            verify_h2_multi_concept_density_guard(lesson, markdown_text, root, errors)
            return errors

    def test_rule_is_registered_in_markdown_rule_registry(self) -> None:
        rule_ids = {rule.rule_id for rule in MARKDOWN_RULE_REGISTRY}
        self.assertIn("h2_multi_concept_density", rule_ids)

    def test_oversized_h2_with_three_h3_subtopics_fails(self) -> None:
        filler = "\n".join(f"سطر شرح رقم {i}." for i in range(60))
        md = (
            "# 8.3 درس تجريبي\n\n"
            "## 1. قسم متضخم يجمع ثلاثة موضوعات\n\n"
            f"### أ. الموضوع الأول\n\n{filler}\n\n"
            f"### ب. الموضوع الثاني\n\n{filler}\n\n"
            f"### ج. الموضوع الثالث\n\n{filler}\n"
        )
        errors = self._run_density(md)
        self.assertEqual(len(errors), 1, f"Expected 1 h2-density error, got: {errors}")
        self.assertIn("h2-density lint", errors[0])

    def test_h2_with_four_h3_subtopics_past_160_lines_fails(self) -> None:
        filler = "\n".join(f"سطر شرح رقم {i}." for i in range(42))
        md = (
            "# 8.3 درس تجريبي\n\n"
            "## 2. قسم متضخم بأربعة موضوعات\n\n"
            f"### أ. الموضوع الأول\n\n{filler}\n\n"
            f"### ب. الموضوع الثاني\n\n{filler}\n\n"
            f"### ج. الموضوع الثالث\n\n{filler}\n\n"
            f"### د. الموضوع الرابع\n\n{filler}\n"
        )
        errors = self._run_density(md)
        self.assertEqual(len(errors), 1, f"Expected 1 h2-density error, got: {errors}")
        self.assertIn("h2-density lint", errors[0])

    def test_single_concept_h2_and_near_miss_excluded_passes(self) -> None:
        filler = "\n".join(f"سطر شرح رقم {i}." for i in range(60))
        md = (
            "# 8.3 درس تجريبي\n\n"
            "## 1. قسم بفرعَين فقط وخطأ قريب\n\n"
            f"### أ. الموضوع الأول\n\n{filler}\n\n"
            f"### ب. الموضوع الثاني\n\n{filler}\n\n"
            f"### خطأ قريب (Near-Miss)\n\n{filler}\n"
        )
        errors = self._run_density(md)
        self.assertEqual(errors, [])

    def test_dense_appendix_section_is_exempt(self) -> None:
        filler = "\n".join(f"سطر شرح رقم {i}." for i in range(60))
        md = (
            "# 8.3 درس تجريبي\n\n"
            "## 1. قسم قصير\n\n"
            "محتوى موجز.\n\n"
            "## ملحق: التحصين المتقدّم للإنتاج\n\n"
            f"### 1. البند الأول\n\n{filler}\n\n"
            f"### 2. البند الثاني\n\n{filler}\n\n"
            f"### 3. البند الثالث\n\n{filler}\n"
        )
        errors = self._run_density(md)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
