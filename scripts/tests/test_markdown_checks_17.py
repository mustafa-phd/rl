"""Consolidated markdown_checks verifier tests (test_markdown_checks_17.py).

Consolidated from: test_wave28c_seat95_strict_gates.py, test_wave48_level06_inline_guards.py
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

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
from verifier.markdown_checks.pedagogy_rules import (  # noqa: E402
    verify_l5_l6_l11_analogy_and_walkthrough_guards,
)
from verifier.markdown_checks.level06_inline_guard_rules import verify_level06_inline_guard_rules
from verifier.markdown_checks.level06_snippet_security import verify_level06_snippet_security_guards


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

            # Single-file terms WITH explicit local Arabic gloss syntax (parenthetical apposition)
            # plus escaped `\n` / `\t` sequences (which must not trigger false acronym hits)
            good_md = (
                "# درس\n\n"
                "نستخدم أداة الفحص المتقدمة (FooBarBaz) ونطبع السطر بفاصل `\\n` مع بروتوكول النقل السريع (`QWXZ`).\n"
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

    def test_practical_example_allows_natural_prose_while_post_code_prose_still_enforced(self) -> None:
        from verifier.markdown_checks.core_snippet_line import verify_post_code_walkthroughs

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "01-test.md"
            lesson.parent.mkdir(parents=True)

            opening = (
                "# درس\n\n"
                "يوضّح هذا المثال التهيئة الأولية قبل فحص المنفذ.\n\n"
                "```rust\n"
                "let init = 1u8;\n"
                "println!(\"{init}\");\n"
                "```\n\n"
                "نطبع القيمة الأولية للتأكد من سلامة التنفيذ.\n\n"
            )

            missing_first_prose = opening + (
                "## 2. مثال عملي: التحقق من المنفذ\n\n"
                "نتحقق من صحة المنفذ قبل تمرير الطلب إلى الخدمة.\n\n"
                "```rust\n"
                "let port = 8080u16;\n"
                "println!(\"{port}\");\n"
                "```\n\n"
                "```rust\n"
                "let host = \"127.0.0.1\";\n"
                "println!(\"{host}\");\n"
                "```\n\n"
                "نعرض العنوان بعد التحقق من المنفذ.\n"
            )
            post_errs: list[str] = []
            verify_post_code_walkthroughs(lesson, missing_first_prose, root, post_errs)
            self.assertTrue(
                any("post-code-walkthrough lint" in e for e in post_errs),
                post_errs,
            )

            both_explained_naturally = opening + (
                "## 2. مثال عملي: التحقق من المنفذ\n\n"
                "نتحقق من صحة المنفذ قبل تمرير الطلب إلى الخدمة.\n\n"
                "```rust\n"
                "let port = 8080u16;\n"
                "println!(\"{port}\");\n"
                "```\n\n"
                "يضبط هذا الجزء رقم المنفذ للتحقق من صحته.\n\n"
                "```rust\n"
                "let host = \"127.0.0.1\";\n"
                "println!(\"{host}\");\n"
                "```\n\n"
                "نعرّف عنوان الخادم المحلي ونعرضه بعد التحقق.\n"
            )
            errs_ok: list[str] = []
            verify_l5_l6_l11_analogy_and_walkthrough_guards(lesson, both_explained_naturally, root, errs_ok)
            verify_post_code_walkthroughs(lesson, both_explained_naturally, root, errs_ok)
            self.assertEqual(errs_ok, [])

    def test_pre_appendix_h3_teaching_subsection_allows_natural_prose_without_rigid_analogy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "01-test.md"
            lesson.parent.mkdir(parents=True)

            natural_h3 = (
                "# درس\n\n"
                "## 1. التحقق من الجلسة\n\n"
                "نمنع تزوير رمز الجلسة بالتحقق الرياضي من التوقيع عند كل طلب وارد.\n\n"
                "### 1.1 تدوير الرمز\n\n"
                "نعيد توليد الرمز عند تسجيل الدخول لحماية الجلسة من الاختطاف.\n\n"
                "```rust\n"
                "let token = 42u64;\n"
                "println!(\"{token}\");\n"
                "```\n\n"
                "نولّد قيمة `token` جديدة ونطبعها للتحقق من التدوير.\n"
            )
            errs: list[str] = []
            verify_l5_l6_l11_analogy_and_walkthrough_guards(lesson, natural_h3, root, errs)
            self.assertEqual(errs, [])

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
                any("section-framing" in e and "line 3" in e for e in errs_analogy_only),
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
                any("section-framing" in e and "line 3" in e for e in errs_challenge),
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

class TestWave48Level06InlineGuards(unittest.TestCase):
    """Verify visible-guard enforcement and collapsed combined-code <details> rejection."""

    def _run_inline_check(self, lesson_name: str, content: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_path = root / "level-06-web-and-application-security" / lesson_name
            md_path.parent.mkdir(parents=True, exist_ok=True)
            md_path.write_text(content, encoding="utf-8")
            errors: list[str] = []
            verify_level06_inline_guard_rules(md_path, content, root, errors)
            return errors

    def _run_security_check(self, lesson_name: str, content: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_path = root / "level-06-web-and-application-security" / lesson_name
            md_path.parent.mkdir(parents=True, exist_ok=True)
            md_path.write_text(content, encoding="utf-8")
            errors: list[str] = []
            verify_level06_snippet_security_guards(md_path, content, root, errors)
            return errors

    def test_valid_visible_guard_and_allowed_pedagogical_spoilers_pass(self) -> None:
        content = (
            "# Lesson 6.6\n\n"
            "```rust\n"
            "fn decode_ascii_path(raw: &str) -> Result<String, ()> { Ok(raw.to_string()) }\n"
            "fn classify_route(raw: &str) -> bool { decode_ascii_path(raw).is_ok() }\n"
            "```\n\n"
            "<details>\n"
            "<summary>تحقق من توقعك</summary>\n\n"
            "الإجابة الصحيحة: يُرفض المسار.\n\n"
            "</details>\n\n"
            "<details>\n"
            "<summary>الحل المقترح</summary>\n\n"
            "```rust\n"
            "fn exercise_solution(val: u32) -> bool { val > 0 }\n"
            "```\n\n"
            "</details>\n"
        )
        errors = self._run_inline_check("06-infrastructure-dos-and-patch-bypass.md", content)
        self.assertEqual(errors, [])

    def test_collapsed_combined_code_details_rejected(self) -> None:
        content = (
            "# Lesson 6.6\n\n"
            "```rust\n"
            "fn decode_ascii_path(raw: &str) -> Result<String, ()> { Ok(raw.to_string()) }\n"
            "fn classify_route(raw: &str) -> bool { decode_ascii_path(raw).is_ok() }\n"
            "```\n\n"
            "<details>\n"
            "<summary>النسخة الموحّدة الكاملة</summary>\n\n"
            "```rust\n"
            "fn classify_route_full(raw: &str) -> bool { !raw.is_empty() }\n"
            "```\n\n"
            "</details>\n"
        )
        errors = self._run_inline_check("06-infrastructure-dos-and-patch-bypass.md", content)
        self.assertTrue(any("collapsed <details> block wraps Rust code" in err for err in errors))

    def test_duplicate_rust_inside_allowed_spoiler_rejected(self) -> None:
        content = (
            "# Lesson 6.6\n\n"
            "```rust\n"
            "fn decode_ascii_path(raw: &str) -> Result<String, ()> { Ok(raw.to_string()) }\n"
            "fn classify_route(raw: &str) -> bool { decode_ascii_path(raw).is_ok() }\n"
            "```\n\n"
            "<details>\n"
            "<summary>الحل المقترح</summary>\n\n"
            "```rust\n"
            "fn decode_ascii_path(raw: &str) -> Result<String, ()> { Ok(raw.to_string()) }\n"
            "fn classify_route(raw: &str) -> bool { decode_ascii_path(raw).is_ok() }\n"
            "```\n\n"
            "</details>\n"
        )
        errors = self._run_inline_check("06-infrastructure-dos-and-patch-bypass.md", content)
        self.assertTrue(any("duplicates visible main-body code" in err for err in errors))

    def test_mandatory_guard_hidden_in_details_fails_security_gate(self) -> None:
        content = (
            "# Lesson 6.6\n\n"
            "<details>\n"
            "<summary>الحل المقترح</summary>\n\n"
            "```rust\n"
            "fn decode_ascii_path(raw: &str) -> Result<String, ()> {\n"
            "    if raw.contains(\"%25\") { return Err(()); }\n"
            "    Ok(raw.to_string())\n"
            "}\n"
            "fn classify_route(raw: &str) -> bool { decode_ascii_path(raw).is_ok() }\n"
            "```\n\n"
            "</details>\n"
        )
        inline_errors = self._run_inline_check("06-infrastructure-dos-and-patch-bypass.md", content)
        sec_errors = self._run_security_check("06-infrastructure-dos-and-patch-bypass.md", content)
        self.assertTrue(any("missing complete visible" in err for err in inline_errors))
        self.assertTrue(any("classify_route" in err for err in sec_errors))

    def test_split_incomplete_visible_guards_rejected_for_01_05_05b_05c(self) -> None:
        cases = [
            (
                "01-authentication-identity-and-ato.md",
                "# L6.1\n\nمقارنة ثابتة الزمن مكافئة لـ `subtle::ConstantTimeEq`.\n\n"
                "```rust\nmod session_tier { pub struct Primary; }\n```\n",
                2,
            ),
            (
                "05-protocol-ssrf-and-request-smuggling.md",
                "# L6.5\n\n```rust\nasync fn send_pinned_https_request() {}\n```\n",
                1,
            ),
            (
                "05b-cache-poisoning-and-race-conditions.md",
                "# L6.5b\n\n```rust\nfn check_cache_deception(p: &str) -> bool { !p.is_empty() }\n```\n",
                2,
            ),
            (
                "05c-routing-webhooks-and-graphql-security.md",
                "# L6.5c\n\n```rust\nfn preflight_depth(q: &str) -> usize { q.len() }\n```\n",
                2,
            ),
        ]
        for lesson_name, content, min_errors in cases:
            with self.subTest(lesson=lesson_name):
                errors = self._run_inline_check(lesson_name, content)
                self.assertGreaterEqual(len(errors), min_errors)


if __name__ == "__main__":
    unittest.main()
