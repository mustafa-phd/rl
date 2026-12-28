#!/usr/bin/env python3
"""Unit tests for Wave 28C Seat 95 strict verifier gates (insights 747fbf20 & ac9240b8)."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from verifier.core import (  # noqa: E402
    is_course_track_markdown_path,
    iter_course_track_markdown_files,
)
from verifier.markdown_checks.arabic_term_glossing import (  # noqa: E402
    verify_first_use_term_glossing,
    verify_prose_acronym_coverage,
    verify_prose_mixed_case_term_coverage,
)
from verifier.markdown_checks.core_snippet_line import (  # noqa: E402
    verify_per_section_four_step_flow,
)
from verifier.markdown_checks.index_and_manifest import (  # noqa: E402
    verify_bibliography_parity,
)
from verifier.markdown_checks.let_underscore_drop import (  # noqa: E402
    verify_arabic_terminology_hygiene,
)
from verifier.markdown_checks.level01_02_pedagogy_tables import (  # noqa: E402
    PEDAGOGY_TABLES,
)
from verifier.markdown_checks.pedagogical_ordering import (  # noqa: E402
    verify_pedagogical_ordering,
)
from verifier.markdown_checks.wave8c_pedagogy_guards import (  # noqa: E402
    verify_l5_l6_l11_analogy_and_walkthrough_guards,
)


class Wave28cSeat95Workstream2Tests(unittest.TestCase):
    """Tests for insight 747fbf20: shared doc inventory, proximity glossing, single-file terms, fenced calques."""

    def test_shared_doc_inventory_discovers_nested_principal_judgment_exercises(self) -> None:
        self.assertTrue(
            is_course_track_markdown_path(
                pathlib.PurePosixPath("principal-judgment/exercises/04-hostile-design-review-critique.md")
            )
        )
        self.assertTrue(
            is_course_track_markdown_path(
                pathlib.PurePosixPath("level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md")
            )
        )
        self.assertTrue(
            is_course_track_markdown_path(
                pathlib.PurePosixPath("level-03-tooling-errors-testing-macros/README.md")
            )
        )
        self.assertFalse(
            is_course_track_markdown_path(
                pathlib.PurePosixPath("level-03-tooling-errors-testing-macros/README.md"),
                include_readmes=False,
            )
        )
        self.assertFalse(is_course_track_markdown_path(pathlib.PurePosixPath("docs/notes.md")))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            nested = root / "principal-judgment" / "exercises" / "04-review.md"
            nested.parent.mkdir(parents=True)
            nested.write_text(
                "# تمرين\n\nنستخدم `MTTR` دون شرح.\n\n**المصادر:** [مرجع](https://practice-rust.beatai.org/ch01.html)\n",
                encoding="utf-8",
            )
            (root / "مصادر.txt").write_text("# المصادر\n", encoding="utf-8")

            discovered = [
                p.relative_to(root).as_posix()
                for p in iter_course_track_markdown_files(root, include_readmes=False)
            ]
            self.assertEqual(discovered, ["principal-judgment/exercises/04-review.md"])

            gloss_errs: list[str] = []
            verify_first_use_term_glossing(nested, nested.read_text(encoding="utf-8"), root, gloss_errs)
            self.assertTrue(any("MTTR" in e for e in gloss_errs), gloss_errs)

            bib_errs: list[str] = []
            verify_bibliography_parity(root, bib_errs)
            self.assertTrue(any("practice-rust.beatai.org" in e for e in bib_errs), bib_errs)

    def test_mini_cms_readme_no_longer_exempt_from_glossing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = root / "capstones" / "mini-cms-reference" / "README.md"
            readme.parent.mkdir(parents=True)

            unglossed = "# مشروع\n\nيعتمد النظام على `HMAC` لتوقيع الجلسات.\n"
            errs: list[str] = []
            verify_first_use_term_glossing(readme, unglossed, root, errs)
            self.assertTrue(any("HMAC" in e for e in errs), errs)

            glossed = "# مشروع\n\nيعتمد النظام على رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC`) لتوقيع الجلسات.\n"
            errs_ok: list[str] = []
            verify_first_use_term_glossing(readme, glossed, root, errs_ok)
            self.assertEqual(errs_ok, [])

    def test_proximity_glossing_rejects_distant_unrelated_stem_and_accepts_nearby(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "01-test.md"
            lesson.parent.mkdir(parents=True)

            # Unrelated stem ("التجزئة") placed > 150 chars away from `HMAC` on the same line
            filler = "كلمة توضيحية إضافية لشرح سياق الهندسة المعمارية للخدمة " * 5
            distant = f"# درس\n\nنراجع رمز مصادقة الرسالة بالتجزئة أولًا، {filler} ثم نضبط حدود `HMAC` بدقة.\n"
            errs_far: list[str] = []
            verify_first_use_term_glossing(lesson, distant, root, errs_far)
            self.assertTrue(any("HMAC" in e for e in errs_far), errs_far)

            # Nearby gloss within +/-150 chars passes
            nearby = f"# درس\n\n{filler} ثم نضبط رمز مصادقة الرسالة بالتجزئة (`HMAC`) بدقة.\n"
            errs_near: list[str] = []
            verify_first_use_term_glossing(lesson, nearby, root, errs_near)
            self.assertEqual(errs_near, [])

    def test_single_file_mixed_case_and_backtick_acronym_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "01-test.md"
            lesson.parent.mkdir(parents=True)

            # Single-file unregistered mixed-case term and parenthesized backtick acronym WITHOUT adjacent Arabic gloss
            bad_md = "# درس\n\nFooBarBaz (`QWXZ`)\n"
            lesson.write_text(bad_md, encoding="utf-8")

            mc_errs: list[str] = []
            verify_prose_mixed_case_term_coverage(root, [lesson], mc_errs)
            self.assertTrue(any("FooBarBaz" in e for e in mc_errs), mc_errs)

            acr_errs: list[str] = []
            verify_prose_acronym_coverage(root, [lesson], acr_errs, include_mixed_case=False)
            self.assertTrue(any("QWXZ" in e for e in acr_errs), acr_errs)

            # Single-file terms WITH adjacent local Arabic gloss (>= 2 Arabic words within +/-80 chars)
            # plus escaped `\n` / `\t` sequences (which must not trigger false acronym hits)
            good_md = (
                "# درس\n\n"
                "نستخدم أداة الفحص المتقدمة FooBarBaz ونطبع السطر بفاصل `\\n` مع بروتوكول النقل السريع (`QWXZ`).\n"
            )
            lesson.write_text(good_md, encoding="utf-8")

            mc_errs_ok: list[str] = []
            verify_prose_mixed_case_term_coverage(root, [lesson], mc_errs_ok)
            self.assertEqual(mc_errs_ok, [])

            acr_errs_ok: list[str] = []
            verify_prose_acronym_coverage(root, [lesson], acr_errs_ok, include_mixed_case=False)
            self.assertEqual(acr_errs_ok, [])

    def test_fenced_text_and_bash_calques_and_banned_terms_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-04-concurrency-and-tokio" / "03-test.md"
            lesson.parent.mkdir(parents=True)

            md = (
                "# درس\n\n"
                "```text\n"
                "مفاعل الحلقات يعمل داخل صندوق رمل مع سكر نحوي\n"
                "```\n\n"
                "```bash\n"
                "# ملاحظة: لا تقبل المدخلات بشكل أعمى عبر السلك\n"
                "echo ok\n"
                "```\n"
            )
            errs: list[str] = []
            verify_arabic_terminology_hygiene(lesson, md, root, errs)
            joined = "\n".join(errs)
            self.assertIn("مفاعل", joined)
            self.assertIn("صندوق رمل", joined)
            self.assertIn("سكر نحوي", joined)
            self.assertIn("بشكل أعمى", joined)


class Wave28cSeat95Workstream3Tests(unittest.TestCase):
    """Tests for insight ac9240b8: practical-example walkthroughs, H3 analogies, Step 1 framing, L3-L4 tables."""

    def test_practical_example_walkthrough_required_on_non_final_positive_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "01-test.md"
            lesson.parent.mkdir(parents=True)

            opening = (
                "# درس\n\n"
                "**التشبيه:** مثل بوابة فحص أولية للطلبات؛ ويتوقف التشبيه لأن البوابة البرمجية تطبق قواعد ثابتة.\n\n"
                "```rust\n"
                "let init = 1u8;\n"
                "println!(\"{init}\");\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. نهيّئ قيمة `init` الأولية.\n"
                "2. نطبع القيمة للتأكد من سلامة التنفيذ.\n\n"
            )

            missing_first_walkthrough = opening + (
                "## 2. مثال عملي: التحقق من المنفذ\n\n"
                "**المشكلة:** كيف نتحقق من صحة المدخلات قبل تمريرها إلى الخدمة؟\n\n"
                "**التشبيه:** مثل بوابة تفتيش عند مدخل المطار؛ ويتوقف التشبيه لأن البوابة البشرية لا تُجري فحصًا حتميًا.\n\n"
                "```rust\n"
                "let port = 8080u16;\n"
                "println!(\"{port}\");\n"
                "```\n\n"
                "```rust\n"
                "let host = \"127.0.0.1\";\n"
                "println!(\"{host}\");\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. نعرّف عنوان `host` المحلي.\n"
                "2. نطبع العنوان بعد التحقق من المنفذ.\n"
            )
            errs: list[str] = []
            verify_l5_l6_l11_analogy_and_walkthrough_guards(lesson, missing_first_walkthrough, root, errs)
            self.assertTrue(
                any("walkthrough before the next positive block" in e for e in errs),
                errs,
            )

            both_walked = opening + (
                "## 2. مثال عملي: التحقق من المنفذ\n\n"
                "**المشكلة:** كيف نتحقق من صحة المدخلات قبل تمريرها إلى الخدمة؟\n\n"
                "**التشبيه:** مثل بوابة تفتيش عند مدخل المطار؛ ويتوقف التشبيه لأن البوابة البشرية لا تُجري فحصًا حتميًا.\n\n"
                "```rust\n"
                "let port = 8080u16;\n"
                "println!(\"{port}\");\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. نعرّف رقم المنفذ `port`.\n"
                "2. نطبع الرقم للتحقق من صحته.\n\n"
                "```rust\n"
                "let host = \"127.0.0.1\";\n"
                "println!(\"{host}\");\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. نعرّف عنوان `host` المحلي.\n"
                "2. نطبع العنوان بعد التحقق من المنفذ.\n"
            )
            errs_ok: list[str] = []
            verify_l5_l6_l11_analogy_and_walkthrough_guards(lesson, both_walked, root, errs_ok)
            self.assertEqual(errs_ok, [])

    def test_pre_appendix_h3_teaching_subsection_requires_grounded_analogy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "01-test.md"
            lesson.parent.mkdir(parents=True)

            missing_h3_analogy = (
                "# درس\n\n"
                "## 1. التحقق من الجلسة\n\n"
                "**المشكلة:** كيف نمنع تزوير رمز الجلسة عند استقبال كل طلب وارد؟\n\n"
                "**التشبيه:** يشبه الختم المائي على جواز السفر؛ ويتوقف التشبيه لأن التوقيع الرقمي يُفحص رياضيًا.\n\n"
                "### 1.1 تدوير الرمز\n\n"
                "نعيد توليد الرمز عند تسجيل الدخول لحماية الجلسة من الاختطاف.\n\n"
                "```rust\n"
                "let token = 42u64;\n"
                "println!(\"{token}\");\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. نولّد قيمة `token` جديدة.\n"
                "2. نطبع القيمة للتحقق من تدوير الرمز.\n"
            )
            errs: list[str] = []
            verify_l5_l6_l11_analogy_and_walkthrough_guards(lesson, missing_h3_analogy, root, errs)
            self.assertTrue(
                any("missing a grounded '**التشبيه:**' analogy" in e and "line 9" in e for e in errs),
                errs,
            )

            with_h3_analogy_and_appendix = (
                "# درس\n\n"
                "## 1. التحقق من الجلسة\n\n"
                "**المشكلة:** كيف نمنع تزوير رمز الجلسة عند استقبال كل طلب وارد؟\n\n"
                "**التشبيه:** يشبه الختم المائي على جواز السفر؛ ويتوقف التشبيه لأن التوقيع الرقمي يُفحص رياضيًا.\n\n"
                "### 1.1 تدوير الرمز\n\n"
                "**التشبيه:** مثل تبديل مفتاح الغرفة عند كل نزيل جديد؛ ويتوقف التشبيه لأن الرمز يُبطَل فوريًا في الذاكرة.\n\n"
                "```rust\n"
                "let token = 42u64;\n"
                "println!(\"{token}\");\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. نولّد قيمة `token` جديدة.\n"
                "2. نطبع القيمة للتحقق من تدوير الرمز.\n\n"
                "### تحدي إضافي\n\n"
                "```rust\n"
                "let check = 1u8;\n"
                "println!(\"{check}\");\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. نعرّف المتغير `check`.\n"
                "2. نطبع قيمته للتحقق.\n\n"
                "## ملحق التحصين\n\n"
                "### 1. تفاصيل إضافية\n\n"
                "```rust\n"
                "let extra = 2u8;\n"
                "println!(\"{extra}\");\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. نعرّف المتغير الإضافي `extra`.\n"
                "2. نطبع القيمة للتوثيق.\n"
            )
            errs_ok: list[str] = []
            verify_l5_l6_l11_analogy_and_walkthrough_guards(lesson, with_h3_analogy_and_appendix, root, errs_ok)
            self.assertEqual(errs_ok, [])

    def test_per_section_four_step_flow_requires_explicit_step1_framing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling-errors-testing-macros" / "01-test.md"
            lesson.parent.mkdir(parents=True)

            # Analogy-only before code (0 non-analogy Step 1 framing words) must fail
            analogy_only = (
                "# درس\n\n"
                "## 1. إدارة الاعتماديات\n\n"
                "**التشبيه:** يشبه قائمة المكونات في وصفة الطبخ؛ ويتوقف التشبيه لأن ملف القفل يثبت البصمة الرقمية.\n\n"
                "```rust\n"
                "let version = 1u32;\n"
                "println!(\"{version}\");\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. نعرّف رقم الإصدار `version`.\n"
                "2. نطبعه للتحقق.\n"
            )
            errs_analogy_only: list[str] = []
            verify_per_section_four_step_flow(lesson, analogy_only, root, errs_analogy_only)
            self.assertTrue(
                any("Step 1" in e and "line 3" in e for e in errs_analogy_only),
                errs_analogy_only,
            )

            # Non-core section with < 3 Arabic framing words must also fail
            bare_challenge = (
                "# درس\n\n"
                "## تحدي\n\n"
                "جرب:\n\n"
                "```rust\n"
                "let x = 1u32;\n"
                "println!(\"{x}\");\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. نعرّف `x`.\n"
                "2. نطبع قيمة `x`.\n"
            )
            errs_challenge: list[str] = []
            verify_per_section_four_step_flow(lesson, bare_challenge, root, errs_challenge)
            self.assertTrue(
                any("Step 1" in e and "line 3" in e for e in errs_challenge),
                errs_challenge,
            )

            # Explicit Step 1 framing + grounded analogy + code + walkthrough passes
            complete = (
                "# درس\n\n"
                "## 1. إدارة الاعتماديات\n\n"
                "**المشكلة:** كيف نضمن تكرار البناء نفسه على أجهزة الفريق دون تغير الإصدارات؟\n\n"
                "**التشبيه:** يشبه قائمة المكونات في وصفة الطبخ؛ ويتوقف التشبيه لأن ملف القفل يثبت البصمة الرقمية.\n\n"
                "```rust\n"
                "let version = 1u32;\n"
                "println!(\"{version}\");\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. نعرّف رقم الإصدار `version`.\n"
                "2. نطبعه للتحقق.\n\n"
                "## تحدي\n\n"
                "عدّل المثال التالي لطباعة رقم الإصدار المحدث:\n\n"
                "```rust\n"
                "let x = 2u32;\n"
                "println!(\"{x}\");\n"
                "```\n\n"
                "**شرح خطوةً بخطوة:**\n"
                "1. نعرّف المتغير `x`.\n"
                "2. نطبع قيمة `x`.\n"
            )
            errs_ok: list[str] = []
            verify_per_section_four_step_flow(lesson, complete, root, errs_ok)
            self.assertEqual(errs_ok, [])

    def test_level03_and_level04_pedagogy_tables_reject_forward_syntax(self) -> None:
        l3_01 = "level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md"
        l3_04 = "level-03-tooling-errors-testing-macros/04-declarative-macros.md"
        l4_01 = "level-04-concurrency-and-tokio/01-threads-channels-and-sync.md"
        l4_04 = "level-04-concurrency-and-tokio/04-async-internals-pin-and-executors.md"

        self.assertIn(l3_01, PEDAGOGY_TABLES)
        self.assertIn(l3_04, PEDAGOGY_TABLES)
        self.assertIn(l4_01, PEDAGOGY_TABLES)
        self.assertIn(l4_04, PEDAGOGY_TABLES)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            # Level 3 Lesson 3.1 using `macro_rules!` (introduced in 3.4) and `#[test]` (introduced in 3.3)
            f3_01 = root / l3_01
            f3_01.parent.mkdir(parents=True)
            bad_l3 = (
                "# درس\n\n"
                "```rust\n"
                "macro_rules! hi { () => {}; }\n"
                "#[test]\n"
                "fn t() {}\n"
                "```\n"
            )
            errs_l3: list[str] = []
            verify_pedagogical_ordering(f3_01, bad_l3, root, errs_l3)
            self.assertTrue(any("macro_rules!" in e for e in errs_l3), errs_l3)
            self.assertTrue(any("#[test" in e for e in errs_l3), errs_l3)

            # Level 3 Lesson 3.4 allows `macro_rules!` and `#[test]`
            f3_04 = root / l3_04
            errs_l3_ok: list[str] = []
            verify_pedagogical_ordering(f3_04, bad_l3, root, errs_l3_ok)
            self.assertFalse(any("macro_rules!" in e or "#[test]" in e for e in errs_l3_ok), errs_l3_ok)

            # Level 4 Lesson 4.1 using `AtomicU64` (introduced in 4.2) and `tokio::spawn` (introduced in 4.5)
            f4_01 = root / l4_01
            f4_01.parent.mkdir(parents=True)
            bad_l4 = (
                "# درس\n\n"
                "```rust\n"
                "use std::sync::atomic::AtomicU64;\n"
                "async fn run(x: AtomicU64) { let _ = tokio::spawn(async move { let _ = x; }); }\n"
                "```\n"
            )
            errs_l4: list[str] = []
            verify_pedagogical_ordering(f4_01, bad_l4, root, errs_l4)
            self.assertTrue(any("AtomicU64" in e for e in errs_l4), errs_l4)
            self.assertTrue(any("tokio::" in e for e in errs_l4), errs_l4)

            # Level 4 Lesson 4.4 allows `async fn` / `Pin` but forbids `tokio::` (introduced in 4.5)
            f4_04 = root / l4_04
            bad_l4_04 = (
                "# درس\n\n"
                "```rust\n"
                "async fn run() { let _ = tokio::spawn(async {}); }\n"
                "```\n"
            )
            errs_l4_04: list[str] = []
            verify_pedagogical_ordering(f4_04, bad_l4_04, root, errs_l4_04)
            self.assertTrue(any("tokio::" in e for e in errs_l4_04), errs_l4_04)
            self.assertFalse(any("async/Pin" in e for e in errs_l4_04), errs_l4_04)


if __name__ == "__main__":
    unittest.main()
