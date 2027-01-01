"""Isolated fast-tier unit tests for CS50 prose hygiene and Lesson 1.1 header-internals guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.markdown_checks import (  # noqa: E402
    prose_hygiene_and_h2_guards as prose_hygiene_mod,
)
from verifier.markdown_checks.pedagogical_ordering import (  # noqa: E402
    verify_pedagogical_ordering,
)
from verifier.markdown_checks.prose_hygiene_and_h2_guards import (  # noqa: E402
    verify_no_legacy_worksheet_scaffolding,
)

_L1_1_REL = "level-01-foundations/01-cargo-variables-and-types.md"


class TestCs50ProseAndL1HeaderGuardrails(unittest.TestCase):
    """Verify permanent anti-regression guards for worksheet labels, step headings, and L1.1."""

    def test_no_legacy_worksheet_track_allowlist_remains(self) -> None:
        self.assertFalse(
            hasattr(prose_hygiene_mod, "_LEGACY_WORKSHEET_TRACK_ALLOWLIST"),
            "_LEGACY_WORKSHEET_TRACK_ALLOWLIST must be deleted so all tracks enforce zero exemptions",
        )
        self.assertFalse(
            hasattr(prose_hygiene_mod, "_LEGACY_WORKSHEET_LABELS"),
            "_LEGACY_WORKSHEET_LABELS fallback must be deleted in favor of _WORKSHEET_PROMPT_RE",
        )

    def test_rejects_pattern_worksheet_variants_across_all_tracks_with_zero_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l20_lesson = root / "level-20-network-edge-and-protocols" / "01-demo.md"
            l20_lesson.parent.mkdir(parents=True, exist_ok=True)
            triplet_md = (
                "# 20.1 درس\n\n"
                "## 1. القسم الأول\n\n"
                "**المشكلة:** كيف نضبط طبقة الربط؟\n\n"
                "**التشبيه:** مثل بوابة شحن منظّمة.\n\n"
                "**أين ينكسر التشبيه:** العتاد الفعلي يتعامل مع إطارات خام.\n"
            )
            l20_errors: list[str] = []
            verify_no_legacy_worksheet_scaffolding(l20_lesson, triplet_md, root, l20_errors)
            self.assertEqual(len(l20_errors), 3, l20_errors)
            self.assertTrue(all("legacy-worksheet-scaffolding lint" in e for e in l20_errors), l20_errors)

            l10_lesson = root / "level-10-os-nostd-and-ebpf" / "02-mmio-volatile-and-interrupts.md"
            l10_lesson.parent.mkdir(parents=True, exist_ok=True)
            l10_bad_md = (
                "# 10.2 درس\n\n"
                "## 7. اختيار الآلية\n\n"
                "**المشكلة في جملة واحدة:** كيف تختار الآلية الصحيحة؟\n\n"
                "**تشبيه ملموس وحدوده:** مثل لوحة تحكم صناعية.\n\n"
                "**أين ينكسر التشبيه؟** حدود العتاد.\n\n"
                "**التشبيه الملموس:** خزانة مفاتيح.\n\n"
                "**كود قصير:**\n"
                "```rust\n"
                "let x = 1;\n"
                "```\n"
            )
            l10_errors: list[str] = []
            verify_no_legacy_worksheet_scaffolding(l10_lesson, l10_bad_md, root, l10_errors)
            self.assertEqual(len(l10_errors), 5, l10_errors)
            self.assertTrue(all("legacy-worksheet-scaffolding lint" in e for e in l10_errors), l10_errors)

            # Natural Arabic prose without bold worksheet tags passes cleanly on enforced tracks.
            l10_good_md = (
                "# 10.2 درس\n\n"
                "## 7. مقارنة: `volatile` مقابل `Atomic`\n\n"
                "كثيرًا ما يخلط المبرمجون بين `volatile` و`Atomic*` وتعطيل المقاطعات عند التعامل مع العتاد.\n\n"
                "تخيّل ثلاث أدوات أمان في مصنع: لكل أداة دور محدد ولا تغني إحداهما عن الأخرى مع `DMA` و`D-Cache`.\n\n"
                "> **الخطأ:** استخدام `volatile` للتزامن.\n"
                "> **التصحيح:** استخدم `Atomic*`.\n"
            )
            l10_good_errors: list[str] = []
            verify_no_legacy_worksheet_scaffolding(l10_lesson, l10_good_md, root, l10_good_errors)
            self.assertEqual(l10_good_errors, [])

            # Previously allowlisted Wave 2/3 tracks now reject all worksheet prompt variants with 0 exemptions.
            previously_allowlisted_tracks = (
                "level-01-foundations",
                "level-05-web-and-databases",
                "level-09-networking-crypto-and-pqc",
                "principal-judgment",
            )
            for track in previously_allowlisted_tracks:
                lesson = root / track / "01-demo.md"
                lesson.parent.mkdir(parents=True, exist_ok=True)
                bad_md = (
                    "# درس تجريبي\n\n"
                    "## 1. القسم الأول\n\n"
                    "**المشكلة:** وصف ميكانيكي يجب رفضه الآن.\n\n"
                    "**التشبيه:** تشبيه ميكانيكي يجب رفضه الآن.\n\n"
                    "**المشكلة في جملة:** وسم قديم مرفوض دائمًا.\n"
                )
                track_errors: list[str] = []
                verify_no_legacy_worksheet_scaffolding(lesson, bad_md, root, track_errors)
                self.assertEqual(len(track_errors), 3, (track, track_errors))
                self.assertTrue(
                    all("legacy-worksheet-scaffolding lint" in e for e in track_errors),
                    (track, track_errors),
                )
                self.assertIn("**المشكلة:**", track_errors[0])
                self.assertIn("**التشبيه:**", track_errors[1])
                self.assertIn("**المشكلة في جملة:**", track_errors[2])

    def test_rejects_rigid_step_headings_and_accepts_concept_headings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling-errors-testing-macros" / "04b-procedural-macros.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)

            bad_md = (
                "# 3.4b درس\n\n"
                "## 1. الماكرو المشتق\n\n"
                "### أ) الخطوة 1: تحليل المدخلات\n\n"
                "### ب) الخطوة 2: توليد التنفيذ\n\n"
                "### الخطوة 1 — كود معطوب\n\n"
                "### الخطوة 3 — الإصلاح\n"
            )
            errors: list[str] = []
            verify_no_legacy_worksheet_scaffolding(lesson, bad_md, root, errors)
            self.assertEqual(len(errors), 4, errors)
            self.assertTrue(all("rigid-step-heading lint" in e for e in errors), errors)

            good_md = (
                "# 3.4b درس\n\n"
                "## 1. الماكرو المشتق\n\n"
                "### تحليل `DeriveInput` ورفض البنى غير المدعومة\n\n"
                "### مثال معطوب يكشفه Miri\n\n"
                "```markdown\n"
                "### الخطوة 1: داخل كتلة كود لا يُفحص\n"
                "```\n"
            )
            good_errors: list[str] = []
            verify_no_legacy_worksheet_scaffolding(lesson, good_md, root, good_errors)
            self.assertEqual(good_errors, [])

    def test_lesson_01_blocks_premature_header_internals_before_appendix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l1_1 = root / _L1_1_REL
            l1_1.parent.mkdir(parents=True, exist_ok=True)

            bad_md = (
                "# 1.1 درس\n\n"
                "## 1. الطباعة\n\n"
                "نستخدم الماكرو `println!` للطباعة.\n\n"
                "```rust\n"
                "println!(\"Hello, Rust!\");\n"
                "// Hello, Rust!\n"
                "```\n\n"
                "## 7. أين تعيش القيم في الذاكرة؟ (`Stack` مقابل `Heap`)\n\n"
                "ترويسة `String` تتكون من (`ptr`, `len`, `cap`) وحجمها 24 بايتًا على المكدّس.\n\n"
                "## قسم متقدم يمكن تخطيه: تفاصيل الذاكرة والتمثيل العتادي (`size_of`، `align_of`، و `::<T>` — Turbofish)\n\n"
                "هنا نوضح التمثيل الداخلي.\n"
            )
            bad_errors: list[str] = []
            verify_pedagogical_ordering(l1_1, bad_md, root, bad_errors, rel_posix=_L1_1_REL)
            header_errs = [e for e in bad_errors if "24-byte `(ptr, len, cap)`" in e]
            self.assertEqual(len(header_errs), 2, bad_errors)

            good_md = (
                "# 1.1 درس\n\n"
                "## 1. الطباعة\n\n"
                "نستخدم الماكرو `println!` للطباعة.\n\n"
                "```rust\n"
                "println!(\"Hello, Rust!\");\n"
                "// Hello, Rust!\n"
                "```\n\n"
                "## 7. أين تعيش القيم في الذاكرة؟ (`Stack` مقابل `Heap`)\n\n"
                "القيم ثابتة الحجم تعيش على المكدّس، والبيانات المتمدّدة تُخزَّن على الكومة.\n\n"
                "## قسم متقدم يمكن تخطيه: تفاصيل الذاكرة والتمثيل العتادي (`size_of`، `align_of`، و `::<T>` — Turbofish)\n\n"
                "تتكون ترويسة `String` على المكدّس من (`ptr`, `len`, `cap`) بحجم 24 بايتًا.\n"
            )
            good_errors: list[str] = []
            verify_pedagogical_ordering(l1_1, good_md, root, good_errors, rel_posix=_L1_1_REL)
            header_errs_ok = [e for e in good_errors if "24-byte `(ptr, len, cap)`" in e]
            self.assertEqual(header_errs_ok, [], good_errors)


if __name__ == "__main__":
    unittest.main()
