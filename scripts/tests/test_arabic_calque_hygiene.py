"""Isolated unit tests for context-aware Arabic calque and tatweel-hybrid hygiene rules."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from verifier.markdown_checks.arabic_glossary_registry import CONTEXT_AWARE_CALQUE_RULES
from verifier.markdown_checks.let_underscore_drop import (
    _CONTEXT_CALQUE_HAS_UNMAPPED,
    _CONTEXT_CALQUE_RULE_STEMS,
    verify_arabic_terminology_hygiene,
)


def _lint_markdown(content: str, rel_name: str = "level-07-unsafe-ffi-and-miri/05-demo.md") -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        path = root / rel_name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        errors: list[str] = []
        verify_arabic_terminology_hygiene(path, content, root, errors)
        return errors


class ArabicCalqueHygieneTests(unittest.TestCase):
    def test_all_context_calque_rules_have_fast_prefilter_stems(self) -> None:
        self.assertFalse(
            _CONTEXT_CALQUE_HAS_UNMAPPED,
            "Every rule in CONTEXT_AWARE_CALQUE_RULES must register stems in _CONTEXT_CALQUE_RULE_STEMS.",
        )
        for rule in CONTEXT_AWARE_CALQUE_RULES:
            self.assertIn(rule.name, _CONTEXT_CALQUE_RULE_STEMS)
            self.assertTrue(_CONTEXT_CALQUE_RULE_STEMS[rule.name])

    def test_sanitizer_medical_calque_rejects_bad_and_allows_safe(self) -> None:
        bad = (
            "# فحص الذاكرة\n\n"
            "تشغيل المعقّمات أثناء الاختبار يكشف الأخطاء.\n"
            "يعتمد التحقق على مُطهّر العناوين ومُطهّرات الخيوط.\n"
            "استخدم معقّم الذاكرة لاكتشاف القراءة غير المهيّأة.\n"
        )
        errs = _lint_markdown(bad)
        self.assertEqual(len(errs), 3, f"Expected 3 sanitizer errors, got: {errs}")
        for err in errs:
            self.assertIn("(sanitizer-medical-calque)", err)

        safe = (
            "# فاحصات الذاكرة والخيوط\n\n"
            "تُشغَّل فاحصات الذاكرة والخيوط (`Sanitizers`) مثل فاحص العناوين (`ASan`) لاكتشاف الأخطاء.\n"
            "مرّر ناتج `HTML` عبر معقّم مثل `ammonia` لمنع ثغرات `XSS`.\n"
            "افصل السجل التشخيصي الداخلي عن رسالة العميل المُعقَّمة.\n"
            "استخدم فاحص العناوين بدلًا من معقّم العناوين في الشرح.\n"
        )
        self.assertEqual(_lint_markdown(safe), [])

    def test_closure_shutdown_calque_rejects_closures_and_allows_shutdown_and_io(self) -> None:
        bad = (
            "# الدوال المغلقة\n\n"
            "تسمح اللغة بتمرير الإغلاقات إلى دوال المكررات بسهولة.\n"
            "يعيد الفرعان إغلاقَين مختلفَي النوع.\n"
            "عرّف إغلاقًا يلتقط المتغير من بيئته وينفّذ السمة `Fn`.\n"
            "يُستخدم الإغلاق (`Closure`) مع `FnOnce` لنقل الملكية.\n"
        )
        errs = _lint_markdown(bad)
        self.assertEqual(len(errs), 4, f"Expected 4 closure-calque errors, got: {errs}")
        for err in errs:
            self.assertIn("(closure-shutdown-calque)", err)

        safe = (
            "# الإغلاق الآمن والدوال المغلقة\n\n"
            "تلتقط الدالة المغلقة (`Closure`) المتغيرات من بيئتها، وتنفّذ الدوال المغلقة السمة `Fn`.\n"
            "يدعم الخادم الإغلاق الآمن (`Graceful Shutdown`) عند وصول إشارة `SIGTERM`.\n"
            "تضمن `Drop` إغلاق الملف وإغلاق المقبس وإغلاق الاتصال تلقائيًا دون تسريب.\n"
            "عند إغلاق القناة تتوقف المهمة المستقبلة بسلاسة.\n"
            "يعتمد التصميم على إغلاق السمات عبر `mod sealed` لحماية الثوابت.\n"
            "لا تقل إغلاقات عند شرح الدوال المغلقة في Rust.\n"
        )
        self.assertEqual(_lint_markdown(safe), [])

    def test_pepper_seasoning_calque_rejects_bad_and_allows_safe(self) -> None:
        bad = "أضف التتبيلة السرية إلى تجزئة كلمة المرور قبل الحفظ.\n"
        errs = _lint_markdown(bad)
        self.assertEqual(len(errs), 1)
        self.assertIn("(pepper-seasoning-calque)", errs[0])

        safe = (
            "أضف مفتاحًا سريًا على الخادم (`Pepper`) لحماية التجزئات.\n"
            "استخدم مفتاحًا سريًا على الخادم بدلًا من التتبيلة السرية.\n"
        )
        self.assertEqual(_lint_markdown(safe), [])

    def test_vlan_peeling_calque_rejects_bad_and_allows_safe(self) -> None:
        bad = "ينفّذ مرشّح XDP تقشير وسوم VLAN قبل فحص عنوان IP.\n"
        errs = _lint_markdown(bad)
        self.assertEqual(len(errs), 1)
        self.assertIn("(vlan-peeling-calque)", errs[0])

        safe = (
            "ينفّذ مرشّح XDP تجريد وسوم `VLAN`/`QinQ` قبل فحص عنوان IP.\n"
            "لا تكتب تقشير عند شرح تجريد وسوم الشبكة.\n"
        )
        self.assertEqual(_lint_markdown(safe), [])

    def test_tatweel_backtick_hybrid_rejects_bad_and_allows_natural_arabic(self) -> None:
        bad = (
            "تُخزَّن القيمة في الـ `Stack` لتفادي التخصيص.\n"
            "اربط القرار بالـ `ADR` قبل التنفيذ.\n"
            "يُرسل الطلب للـ `HSM` لتوقيعه.\n"
            "عند إلغاء الـ `Future` تتوقف المهمة.\n"
            "جهّز الـ Fixtures قبل تشغيل الاختبارات.\n"
            "تضمن السمة تطابق الحجم والمحاذاة والـ ABI بالكامل.\n"
            "تفرض القائمة البيضاء قيودًا صارمة للـ Syscalls المسموحة.\n"
            "تجنّب التخصيص المتكرر على الـ **Heap** في المسار الساخن.\n"
            "تقارن الدالة البايتات الـ `32` كافةً بزمن ثابت.\n"
            "يوضّح الجدول الحزم الـ 35 وأمر التحقق لكل منها.\n"
            "```rust\n"
            "// استعارة قراءة تشير إلى مخزن الـ Vec\n"
            "let x = 1;\n"
            "```\n"
            "```bash\n"
            "# تشغيل فحص الحزم الـ 35 محليًا\n"
            "cargo test\n"
            "```\n"
        )
        errs = _lint_markdown(bad)
        self.assertEqual(len(errs), 12, f"Expected 12 tatweel-hybrid errors, got: {errs}")
        for err in errs:
            self.assertIn("(tatweel-backtick-hybrid)", err)

        safe = (
            "تُخزَّن القيمة في ذاكرة المكدس (`Stack`) لتفادي التخصيص.\n"
            "اربط القرار بسجل القرار المعماري (`ADR`) قبل التنفيذ.\n"
            "يُرسل الطلب إلى وحدة `HSM` لتوقيعه.\n"
            "عند إلغاء العملية المؤجّلة (`Future`) تتوقف المهمة.\n"
            "نفّذ الفحص بـ Miri وبـ `cargo test` ومرّر المعامل لـ T وكـ `Box`.\n"
            "اللغة الـعربية الفصيحة تقبل التطويل الزخرفي قبل الحروف العربية.\n"
            "لا تكتب الـ `Stack` أو الـ Fixtures؛ استخدم ذاكرة المكدس بدلًا من ذلك.\n"
            "```rust\n"
            "// استعارة قراءة تشير إلى مخزن المتجه `Vec`\n"
            "let x = 1;\n"
            "```\n"
        )
        self.assertEqual(_lint_markdown(safe), [])


if __name__ == "__main__":
    unittest.main()
