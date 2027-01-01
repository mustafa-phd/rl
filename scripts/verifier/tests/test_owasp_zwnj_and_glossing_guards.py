"""Isolated fast-tier unit tests for ZWNJ, slash-acronym glossing, SIEM stems, and OWASP matrix."""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[2]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks.arabic_glossary_registry import TRACKED_GLOSSARY_TERMS  # noqa: E402
from verifier.markdown_checks.arabic_term_glossing import verify_first_use_term_glossing  # noqa: E402
from verifier.markdown_checks.let_underscore_drop import verify_arabic_terminology_hygiene  # noqa: E402
from verifier.markdown_checks.prose_hygiene_and_h2_guards import (  # noqa: E402
    verify_no_zwnj_in_glossary_json,
    verify_no_zwnj_in_markdown,
    verify_owasp_matrix_bilingual_titles,
)

_OWASP_REL = "level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md"


class TestWave48OwaspZwnjAndGlossing(unittest.TestCase):
    """Isolated temp-dir tests for Wave 48 Arabic clarity and verifier gates."""

    def test_zwnj_rejected_in_markdown_and_accepted_when_clean(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-06-web-and-application-security" / "05-demo.md"
            md.parent.mkdir(parents=True, exist_ok=True)

            bad_text = "# عنوان\n\nالاستجابة خلال ملي\u200cثانية واحدة.\n"
            md.write_text(bad_text, encoding="utf-8")
            errors: list[str] = []
            verify_no_zwnj_in_markdown(md, bad_text, root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("unicode-zwnj lint", errors[0])

            clean_text = "# عنوان\n\nالاستجابة خلال ملي ثانية واحدة.\n"
            errors_clean: list[str] = []
            verify_no_zwnj_in_markdown(md, clean_text, root, errors_clean)
            self.assertEqual(errors_clean, [])

    def test_zwnj_rejected_in_glossary_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            glossary = root / "glossary.json"
            glossary.write_text('{"text": "ست\u200cعشري"}\n', encoding="utf-8")
            errors: list[str] = []
            verify_no_zwnj_in_glossary_json(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("glossary.json:1", errors[0])

            glossary.write_text('{"text": "ست عشري"}\n', encoding="utf-8")
            errors_clean: list[str] = []
            verify_no_zwnj_in_glossary_json(root, errors_clean)
            self.assertEqual(errors_clean, [])

    def test_slash_joined_kms_hsm_scanned_while_file_paths_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-06-web-and-application-security" / "01b-demo.md"
            md.parent.mkdir(parents=True, exist_ok=True)

            unglossed = (
                "# درس تجريبي\n\n"
                "يحفظ المفتاح داخل `KMS/HSM` وراجع `src/KMS/HSM.rs` للتفاصيل.\n"
            )
            errors: list[str] = []
            verify_first_use_term_glossing(md, unglossed, root, errors)
            self.assertTrue(any("`KMS`" in e for e in errors), errors)
            self.assertTrue(any("`HSM`" in e for e in errors), errors)

            glossed = (
                "# درس تجريبي\n\n"
                "يحفظ المفتاح داخل نظام إدارة المفاتيح (`KMS`) أو وحدة الأمان العتادية (`HSM`).\n"
            )
            errors_ok: list[str] = []
            verify_first_use_term_glossing(md, glossed, root, errors_ok)
            self.assertEqual(errors_ok, [])

            path_only = "# درس تجريبي\n\nراجع الملف `examples/KMS/lib.rs` للتفاصيل.\n"
            errors_path: list[str] = []
            verify_first_use_term_glossing(md, path_only, root, errors_path)
            self.assertEqual(errors_path, [])

    def test_tightened_siem_gloss_rejects_generic_alert_prose(self) -> None:
        siem_specs = [s for s in TRACKED_GLOSSARY_TERMS if s.term == "SIEM"]
        self.assertEqual(len(siem_specs), 1)
        self.assertNotIn("أمن", siem_specs[0].gloss_stems)
        self.assertNotIn("تنبيه", siem_specs[0].gloss_stems)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-06-web-and-application-security" / "07-demo.md"
            md.parent.mkdir(parents=True, exist_ok=True)

            generic_line = "# درس\n\nتنبيهات `SIEM` لأحداث الدخول الفاشلة.\n"
            errors: list[str] = []
            verify_first_use_term_glossing(md, generic_line, root, errors)
            self.assertTrue(any("`SIEM`" in e for e in errors), errors)

            glossed_line = (
                "# درس\n\n"
                "تصدير السجلات إلى منصة إدارة معلومات وأحداث الأمن (`SIEM`).\n"
            )
            errors_ok: list[str] = []
            verify_first_use_term_glossing(md, glossed_line, root, errors_ok)
            self.assertEqual(errors_ok, [])

    def test_owasp_matrix_bilingual_column2_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / _OWASP_REL
            md.parent.mkdir(parents=True, exist_ok=True)

            bad_matrix = (
                "# مصفوفة OWASP\n\n"
                "| الرمز | الثغرة | السبب |\n"
                "| --- | --- | --- |\n"
                "| **A01** | **Broken Access Control** | سبب |\n"
                "| **A10** | **Mishandling of Exceptional Conditions** *(جديد 2025)* | سبب |\n"
                "| **ASI01** | **Agent Goal Hijack** (اختطاف هدف الوكيل) | سبب |\n"
            )
            errors: list[str] = []
            verify_owasp_matrix_bilingual_titles(md, bad_matrix, root, errors, rel_posix=_OWASP_REL)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("`A01`" in e for e in errors), errors)
            self.assertTrue(any("`A10`" in e for e in errors), errors)

            good_matrix = (
                "# مصفوفة OWASP\n\n"
                "| الرمز | الثغرة | السبب |\n"
                "| --- | --- | --- |\n"
                "| **A01** | **Broken Access Control** (كسر التحكم بالوصول) | سبب |\n"
                "| **A10** | **Mishandling of Exceptional Conditions** (سوء معالجة الحالات الاستثنائية — *جديد 2025*) | سبب |\n"
                "| **ASI01** | **Agent Goal Hijack** (اختطاف هدف الوكيل) | سبب |\n"
            )
            errors_ok: list[str] = []
            verify_owasp_matrix_bilingual_titles(md, good_matrix, root, errors_ok, rel_posix=_OWASP_REL)
            self.assertEqual(errors_ok, [])

    def test_unified_tatweel_hybrid_rule_covers_prose_numeric_and_fenced_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-09-networking-crypto-and-pqc" / "02-demo.md"
            md.parent.mkdir(parents=True, exist_ok=True)

            bad = (
                "# درس تجريبي\n\n"
                "تُخزَّن القيمة في الـ `Stack` دون تخصيص.\n"
                "يستدعي المهاجم الـ Syscalls المحظورة ويكسر الـ **Heap**.\n"
                "تقارن الدالة البايتات الـ `32` والـ 35 حزمة بالتساوي.\n"
                "```rust\n"
                "// استعارة تشير إلى مخزن الـ Vec\n"
                "let n = 1;\n"
                "```\n"
            )
            md.write_text(bad, encoding="utf-8")
            errors: list[str] = []
            verify_arabic_terminology_hygiene(md, bad, root, errors)
            tatweel_errs = [e for e in errors if "(tatweel-backtick-hybrid)" in e]
            self.assertEqual(len(tatweel_errs), 4, tatweel_errs)

            safe = (
                "# درس تجريبي\n\n"
                "تُخزَّن القيمة في ذاكرة المكدس (`Stack`) وتُفحص بـ Miri لـ T وكـ `Box`.\n"
                "تقارن الدالة البايتات الاثنتين والثلاثين كافةً؛ والـعربية تقبل التطويل الزخرفي.\n"
                "لا تكتب الـ `32` أو الـ Heap؛ استخدم صياغة عربية طبيعية بدلًا من ذلك.\n"
                "```rust\n"
                "// استعارة تشير إلى مخزن المتجه `Vec`\n"
                "let n = 1;\n"
                "```\n"
            )
            md.write_text(safe, encoding="utf-8")
            errors_ok: list[str] = []
            verify_arabic_terminology_hygiene(md, safe, root, errors_ok)
            self.assertEqual(errors_ok, [])


if __name__ == "__main__":
    unittest.main()
