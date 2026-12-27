#!/usr/bin/env python3
"""Unit tests for per-core-H2 four-step CS50+ clarity enforcement."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks.concept_first_opening import (  # noqa: E402
    verify_concept_first_opening,
)
from verifier.markdown_checks.walkthrough_identifiers import (  # noqa: E402
    verify_walkthrough_identifier_parity,
)
from verifier.meta_lint import verify_verifier_meta_lint  # noqa: E402

REPO_ROOT = SCRIPTS_DIR.parent


class TestFourStepBodySections(unittest.TestCase):
    """Verify per-core-H2 Step 1 problem/analogy/brevity and Step 4 walkthrough rules."""

    def _run_both(
        self, rel_path: str, md_text: str
    ) -> tuple[list[str], list[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True, exist_ok=True)
            md_file.write_text(md_text, encoding="utf-8")
            cf_errs: list[str] = []
            wt_errs: list[str] = []
            verify_concept_first_opening(md_file, md_text, root, cf_errs)
            verify_walkthrough_identifier_parity(md_file, md_text, root, wt_errs)
            return cf_errs, wt_errs

    def test_valid_opening_and_body_h2_sections_pass(self) -> None:
        md = (
            "# 5.3 درس تجريبي\n\n"
            "## 1. القسم الافتتاحي\n\n"
            "**المشكلة:** كيف نمنع قراءة قيمة غير صالحة قبل التحقق منها؟\n\n"
            "**التشبيه:** تخيّل القفل كبوابة فحص تتحقق من الختم قبل الدخول.\n\n"
            "```rust\n"
            "let token_len = 32usize;\n"
            'println!("{token_len}");\n'
            "// 32\n"
            "```\n\n"
            "**ما يحدث خطوة خطوة:**\n"
            "1. نخزّن طول الرمز في `token_len`.\n"
            "2. نطبع القيمة للتحقق من الحجم.\n\n"
            "## 2. القسم الثاني في جسم الدرس\n\n"
            "**المشكلة في جملة:** كيف نضمن التحقق الثابت من التوقيع في كل طلب؟\n\n"
            "**تشبيه حسي واضح:** مثل خزنة لا تُفتح إلا بمفتاح يطابق القفل كاملًا.\n\n"
            "```rust\n"
            "let verified = true;\n"
            'println!("{verified}");\n'
            "// true\n"
            "```\n\n"
            "**شرح خطوةً بخطوة:**\n"
            "1. نحفظ نتيجة التحقق في `verified`.\n"
            "2. نعرض النتيجة النهائية بوضوح.\n"
        )
        cf_errs, wt_errs = self._run_both(
            "level-05-web-and-databases/03-demo.md", md
        )
        self.assertEqual(cf_errs, [])
        self.assertEqual(wt_errs, [])

    def test_body_h2_missing_problem_analogy_and_walkthrough_rejected(self) -> None:
        md = (
            "# 7.6 درس تجريبي\n\n"
            "## 1. القسم الافتتاحي السليم\n\n"
            "**المشكلة:** كيف نحمي الاستيراد الخارجي من السلوك غير المعرّف؟\n\n"
            "**التشبيه:** مثل عقد موقّع يوضح مسؤولية كل طرف عند البوابة.\n\n"
            "```rust\n"
            "let ok = true;\n"
            'println!("{ok}");\n'
            "// true\n"
            "```\n\n"
            "**ما يحدث خطوة خطوة:**\n"
            "1. نعرّف المتغير `ok` بالقيمة `true`.\n"
            "2. نطبع النتيجة للتحقق.\n\n"
            "## 2. قسم أساسي ناقص في جسم الدرس\n\n"
            "هذا شرح عام دون سطر مشكلة ودون تشبيه ودون شرح خطوة بخطوة.\n\n"
            "```rust\n"
            "let count = 7u32;\n"
            'println!("{count}");\n'
            "// 7\n"
            "```\n"
        )
        cf_errs, wt_errs = self._run_both(
            "level-07-unsafe-ffi-and-miri/06-demo.md", md
        )
        self.assertTrue(
            any("missing Step 1 problem line" in e and "قسم أساسي ناقص" in e for e in cf_errs),
            cf_errs,
        )
        self.assertTrue(
            any("missing Step 1 analogy line" in e and "قسم أساسي ناقص" in e for e in cf_errs),
            cf_errs,
        )
        self.assertTrue(
            any("missing a Step 4 walkthrough" in e and "قسم أساسي ناقص" in e for e in wt_errs),
            wt_errs,
        )

    def test_body_h2_analogy_before_problem_rejected(self) -> None:
        md = (
            "# 2.1 درس\n\n"
            "## 1. قسم بترتيب معكوس\n\n"
            "**التشبيه:** مثل مفتاح يفتح بابًا واحدًا فقط.\n\n"
            "**المشكلة:** كيف نمنع تمرير قيمة خاطئة إلى الدالة؟\n\n"
            "```rust\n"
            "let x = 1;\n"
            "```\n\n"
            "**شرح خطوةً بخطوة:**\n"
            "1. نُهيّئ المتغير `x` بالقيمة `1`.\n"
            "2. ننتقل إلى الخطوة التالية.\n"
        )
        cf_errs, wt_errs = self._run_both(
            "level-02-domain-and-abstractions/01-demo.md", md
        )
        self.assertTrue(
            any("must appear before the analogy" in e for e in cf_errs),
            cf_errs,
        )
        self.assertEqual(wt_errs, [])

    def test_excluded_h2_sections_are_exempt_from_four_step_requirements(self) -> None:
        md = (
            "# 8.1 درس\n\n"
            "## 1. القسم الأساسي\n\n"
            "**المشكلة:** كيف نرتّب الحقول في الذاكرة لتقليل الفجوات؟\n\n"
            "**التشبيه:** مثل ترتيب الصناديق على رف واحد حسب الحجم.\n\n"
            "```rust\n"
            "let n = 8usize;\n"
            'println!("{n}");\n'
            "// 8\n"
            "```\n\n"
            "**ما يحدث خطوة خطوة:**\n"
            "1. نحفظ الحجم في `n`.\n"
            "2. نطبع الحجم المتوقع.\n\n"
            "## توقّع النتيجة\n\n"
            "توقّع مخرج الشيفرة التالية قبل التشغيل:\n\n"
            "```rust\n"
            "let q = 2;\n"
            "```\n\n"
            "## تحدي\n\n"
            "عدّل الشيفرة التالية لحل التحدي:\n\n"
            "```rust\n"
            "let c = 3;\n"
            "```\n\n"
            "## قسم متقدم يمكن تخطيه: تفاصيل إضافية\n\n"
            "تفاصيل اختيارية للقراءة الثانية:\n\n"
            "```rust\n"
            "let adv = 4;\n"
            "```\n\n"
            "## ملحق: التحصين المتقدّم للإنتاج\n\n"
            "تفاصيل إنتاجية إضافية:\n\n"
            "```rust\n"
            "let prod = 5;\n"
            "```\n\n"
            "## قائمة التحقق\n\n"
            "تأكد من النقاط التالية قبل الانتقال:\n\n"
            "```rust\n"
            "let done = true;\n"
            "```\n"
        )
        cf_errs, wt_errs = self._run_both(
            "level-08-performance-profiling-simd/01-demo.md", md
        )
        self.assertEqual(cf_errs, [])
        self.assertEqual(wt_errs, [])

    def test_problem_line_brevity_rejects_multi_sentence_and_over_220_chars(self) -> None:
        long_problem = "عندما " + ("نكرّر التحقق في المسار الساخن " * 10) + "تضيع الدورات."
        self.assertGreater(len(long_problem), 220)
        md = (
            "# 1.8 التباين\n\n"
            "## 1. جملتان في المشكلة\n\n"
            "**المشكلة في جملة:** هل يسمح المترجم بتقصير عمر الثابت؟ وماذا لو مرّرنا دالةً؟\n\n"
            "**التشبيه:** مثل متجر يسلّمك سلعة صالحة لسنة حين تطلب يومًا.\n\n"
            "```rust\n"
            "let a = 1;\n"
            "```\n\n"
            "**ما يحدث خطوة خطوة:**\n"
            "1. نعرّف `a`.\n"
            "2. ننهي المثال.\n\n"
            "## 2. مشكلة طويلة جدًا\n\n"
            f"**المشكلة:** {long_problem}\n\n"
            "**التشبيه:** مثل صف طويل عند بوابة واحدة.\n\n"
            "```rust\n"
            "let b = 2;\n"
            "```\n\n"
            "**ما يحدث خطوة خطوة:**\n"
            "1. نعرّف `b`.\n"
            "2. ننهي المثال.\n"
        )
        cf_errs, wt_errs = self._run_both(
            "level-01-foundations/08-demo.md", md
        )
        self.assertTrue(
            any("has 2 sentences (max 1 sentence)" in e for e in cf_errs),
            cf_errs,
        )
        self.assertTrue(
            any("max <= 220" in e for e in cf_errs),
            cf_errs,
        )
        self.assertEqual(wt_errs, [])

    def test_problem_line_ignores_dots_and_question_marks_inside_backticks_and_versions(
        self,
    ) -> None:
        md = (
            "# 3.2 الأخطاء\n\n"
            "## 1. عامل الاستفهام\n\n"
            "**المشكلة:** كيف يمرّر معامل `?` الخطأ من `fs::read_to_string(...)` في إصدار Rust 1.100.1 دون تداخل `match`؟\n\n"
            "**التشبيه:** مثل مخرج طوارئ ينقلك مباشرةً عند أول خلل.\n\n"
            "```rust\n"
            "let v = 1;\n"
            "```\n\n"
            "**ما يحدث خطوة خطوة:**\n"
            "1. نعرّف `v`.\n"
            "2. ننتقل للخطوة التالية.\n"
        )
        cf_errs, wt_errs = self._run_both(
            "level-03-tooling-errors-testing-macros/02-demo.md", md
        )
        self.assertEqual(cf_errs, [])
        self.assertEqual(wt_errs, [])

    def test_modified_verifier_modules_pass_meta_lint(self) -> None:
        meta_errs: list[str] = []
        verify_verifier_meta_lint(REPO_ROOT, meta_errs)
        relevant = [
            e
            for e in meta_errs
            if "concept_first_opening.py" in e or "walkthrough_identifiers.py" in e
        ]
        self.assertEqual(relevant, [])


if __name__ == "__main__":
    unittest.main()
