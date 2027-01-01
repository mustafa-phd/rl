#!/usr/bin/env python3
"""Isolated unit tests for jargon-density and first-use inline glossing checks."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks import (
    DEFAULT_MAX_LESSON_BACKTICK_TOKENS,
    MARKDOWN_RULE_REGISTRY,
    verify_first_use_term_glossing,
    verify_lesson_backtick_token_density,
)
from verifier.markdown_checks.arabic_glossary_registry import (
    PROSE_SINGLE_WORD_EXEMPTIONS,
    TRACKED_GLOSSARY_TERMS,
)


def _write_lesson(root: Path, rel: str, body: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    return path


class TestLessonBacktickTokenDensity(unittest.TestCase):
    """Positive and negative cases for verify_lesson_backtick_token_density."""

    def test_rule_is_registered_in_markdown_registry(self) -> None:
        rules = {r.rule_id: r for r in MARKDOWN_RULE_REGISTRY}
        self.assertIn("lesson_backtick_token_density", rules)
        rule = rules["lesson_backtick_token_density"]
        self.assertEqual(rule.scope, "lesson")
        self.assertTrue(callable(rule.runner))

    def test_rejects_prose_and_bullet_above_limit(self) -> None:
        tokens_13 = " و".join(f"`tok_{i}`" for i in range(13))
        body = (
            "# 1.1 درس تجريبي\n\n"
            f"هذه فقرة كثيفة تحوي رموزًا كثيرة: {tokens_13}.\n\n"
            f"- نقطة كثيفة تحوي أيضًا: {tokens_13}.\n"
        )
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = _write_lesson(root, "level-01-foundations/01-demo.md", body)
            verify_lesson_backtick_token_density(path, body, root, errors)
        self.assertEqual(len(errors), 2)
        self.assertIn(":3:", errors[0])
        self.assertIn("13 backticked tokens", errors[0])
        self.assertIn(":5:", errors[1])

    def test_accepts_twelve_tokens_and_exempt_sections(self) -> None:
        tokens_12 = " و".join(f"`tok_{i}`" for i in range(12))
        tokens_16 = " و".join(f"`big_{i}`" for i in range(16))
        body = (
            f"# 1.1 عنوان يضم {tokens_16}\n\n"
            f"هذه فقرة مقبولة عند الحد الأعلى بالضبط: {tokens_12}.\n\n"
            f"| العمود | التفاصيل |\n"
            f"| --- | --- |\n"
            f"| جدول | {tokens_16} |\n\n"
            "```rust\n"
            f"// {tokens_16}\n"
            "fn main() {}\n"
            "```\n\n"
            f"**المصادر:** {tokens_16}\n\n"
            "## ملحق التحصين الإنتاجي: تفاصيل متقدمة\n\n"
            f"ملحق اختياري معفى: {tokens_16}.\n"
        )
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = _write_lesson(root, "level-01-foundations/01-demo.md", body)
            verify_lesson_backtick_token_density(path, body, root, errors)
        self.assertEqual(DEFAULT_MAX_LESSON_BACKTICK_TOKENS, 12)
        self.assertEqual(errors, [])


class TestFirstUseInlineGlossing(unittest.TestCase):
    """Positive and negative cases for tightened first-use Arabic glossing."""

    def test_standalone_tools_registered_in_glossary_and_unexempted(self) -> None:
        tracked = {entry.term for entry in TRACKED_GLOSSARY_TERMS}
        for tool in ("seccomp", "Landlock", "Kani"):
            self.assertIn(tool, tracked)
        for exempted in ("Kani", "Landlock", "Seccomp"):
            self.assertNotIn(exempted, PROSE_SINGLE_WORD_EXEMPTIONS)

    def test_rejects_unglossed_acronyms_and_standalone_tools(self) -> None:
        body = (
            "# 10.3 درس العزل والتحقق\n\n"
            "نعتمد على LLVM وMiri مع منع ABA وTOCTOU عبر RAII عند حدود FFI وELF.\n\n"
            "كما نطبّق العزل عبر `seccomp`/`Landlock` ونتحقق عبر `Kani`.\n"
        )
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = _write_lesson(root, "level-10-os-nostd-and-ebpf/03-demo.md", body)
            verify_first_use_term_glossing(path, body, root, errors)
        joined = "\n".join(errors)
        for term in (
            "LLVM",
            "Miri",
            "ABA",
            "TOCTOU",
            "RAII",
            "FFI",
            "ELF",
            "seccomp",
            "Landlock",
            "Kani",
        ):
            self.assertIn(f"`{term}`", joined, f"Expected gloss error for {term}")

    def test_rejects_distant_gloss_beyond_lesson_radius(self) -> None:
        padding = " ".join(["كلمة"] * 25)
        body = (
            "# 12.1 درس التحقق\n\n"
            f"تعمل أداة فحص النماذج المحدود في التحقق الصوري {padding} باستخدام `Kani`.\n"
        )
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = _write_lesson(
                root, "level-12-formal-verification-and-capstone/01-demo.md", body
            )
            verify_first_use_term_glossing(path, body, root, errors)
        self.assertTrue(any("`Kani`" in err for err in errors), errors)

    def test_accepts_local_arabic_glosses_for_acronyms_and_tools(self) -> None:
        body = (
            "# 10.3 درس العزل والتحقق\n\n"
            "تستخدم Rust خلفية التحسين وتوليد الشيفرة (**LLVM**) ومُفسّر السلوك غير المعرّف (**Miri**).\n\n"
            "ونمنع مشكلة تغيّر القيمة وعودتها (**ABA**) وثغرة وقت الفحص مقابل وقت الاستخدام (**TOCTOU**) "
            "عبر تخصيص الموارد المرتبط بعمر الكائن (**RAII**) عند واجهة الدوال الأجنبية (**FFI**) "
            "وصيغة الملفات التنفيذية القابلة للربط (**ELF**).\n\n"
            "كما نعزل العملية عبر مرشّح استدعاءات النظام (`seccomp`) وآلية تقييد نظام الملفات (`Landlock`) "
            "ونبرهن الثوابت بأداة فحص النماذج المحدود (`Kani`).\n"
        )
        errors: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = _write_lesson(root, "level-10-os-nostd-and-ebpf/03-demo.md", body)
            verify_first_use_term_glossing(path, body, root, errors)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
