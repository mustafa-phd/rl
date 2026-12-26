#!/usr/bin/env python3
"""Focused unit tests split from `test_markdown_checks.py` (part 05)."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.parse

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402


class TestHardenedListLenAndSourceGuardrails(unittest.TestCase):
    def _valid_lesson(
        self,
        *,
        include_roadmap: bool = True,
        extra_section: str = "",
        takeaways: Optional[list[str]] = None,
        include_hr: bool = True,
        sources_line: str = "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n",
    ) -> str:
        roadmap = "> **خريطة الدرس:** خريطة موجزة.\n\n" if include_roadmap else ""
        if takeaways is None:
            takeaways = ["- نقطة أولى.", "- نقطة ثانية."]
        closing_block = ""
        if include_hr:
            closing_block = "---\n\n" + "\n".join(takeaways) + "\n\n"
        return (
            "# 1.1\n\n"
            f"{roadmap}"
            "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
            "## مثال عملي\n\n"
            "### خطأ قريب\n\n"
            "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
            "## خطأ شائع\n\n"
            "## توقّع النتيجة\n\n"
            "## تحدي\n\n"
            "<details><summary>الحل</summary>ok</details>\n\n"
            f"{extra_section}"
            f"{closing_block}"
            f"{sources_line}"
        )

    def test_multiline_indented_bullet_joins_and_enforces_500_char_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-02-domain-and-abstractions" / "02b-typestate.md"
            lesson.parent.mkdir(parents=True)

            # Joined length = len("- " + "a"*250) + 1 + len("b"*247) = 252 + 1 + 247 = 500 -> OK
            ok_text = "- " + ("a" * 250) + "\n  " + ("b" * 247) + "\n"
            errors_ok: list[str] = []
            verify_course.verify_lesson_bullet_length(lesson, ok_text, root, errors_ok)
            self.assertEqual(errors_ok, [])

            # Joined length = 252 + 1 + 248 = 501 -> flagged with line range 1-2
            over_text = "- " + ("a" * 250) + "\n  " + ("b" * 248) + "\n"
            errors_over: list[str] = []
            verify_course.verify_lesson_bullet_length(lesson, over_text, root, errors_over)
            self.assertEqual(len(errors_over), 1)
            self.assertIn("level-02-domain-and-abstractions/02b-typestate.md:1-2", errors_over[0])
            self.assertIn("501 chars", errors_over[0])

    def test_list_block_volume_and_item_caps_and_breaks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web-and-application-security" / "01c-demo.md"
            lesson.parent.mkdir(parents=True)

            # 12 short items -> passes item cap and char cap
            ok_12 = "\n".join(f"- item {i}" for i in range(12)) + "\n"
            errors_ok: list[str] = []
            verify_course.verify_list_block_limits(lesson, ok_12, root, errors_ok)
            self.assertEqual(errors_ok, [])

            # 13 short items -> fails item cap
            over_13 = "\n".join(f"- item {i}" for i in range(13)) + "\n"
            errors_items: list[str] = []
            verify_course.verify_list_block_limits(lesson, over_13, root, errors_items)
            self.assertEqual(len(errors_items), 1)
            self.assertIn("13 items", errors_items[0])

            # 13 items broken by a subheading, table, or fenced code block -> passes
            broken_heading = (
                "\n".join(f"- item {i}" for i in range(7))
                + "\n\n### قسم فرعي\n\n"
                + "\n".join(f"- item {i}" for i in range(7, 13))
                + "\n"
            )
            broken_table = (
                "\n".join(f"- item {i}" for i in range(7))
                + "\n\n| أ | ب |\n|---|---|\n| 1 | 2 |\n\n"
                + "\n".join(f"- item {i}" for i in range(7, 13))
                + "\n"
            )
            broken_fence = (
                "\n".join(f"- item {i}" for i in range(7))
                + "\n\n```text\ncheckpoint\n```\n\n"
                + "\n".join(f"- item {i}" for i in range(7, 13))
                + "\n"
            )
            for candidate in (broken_heading, broken_table, broken_fence):
                errs: list[str] = []
                verify_course.verify_list_block_limits(lesson, candidate, root, errs)
                self.assertEqual(errs, [])

            # 6 items * 380 chars = 2280 chars (> 2200) -> fails char cap only
            over_chars = "\n".join("- " + ("x" * 378) for _ in range(6)) + "\n"
            errors_chars: list[str] = []
            verify_course.verify_list_block_limits(lesson, over_chars, root, errors_chars)
            self.assertEqual(len(errors_chars), 1)
            self.assertIn("2280 chars", errors_chars[0])

            # Zero disables char and item caps independently
            errors_disabled: list[str] = []
            verify_course.verify_list_block_limits(
                lesson, over_13 + "\n### break\n" + over_chars, root, errors_disabled, max_chars=0, max_items=0
            )
            self.assertEqual(errors_disabled, [])

            # CLI flags --max-list-block-chars=0 and --max-list-block-items=0
            (root / "README.md").write_text(
                "# Course\n\n" + over_13 + "\n### break\n\n" + over_chars,
                encoding="utf-8",
            )
            rc_fail = verify_course.main(["--root", str(root)])
            self.assertEqual(rc_fail, 1)
            rc_pass = verify_course.main(
                [
                    "--root",
                    str(root),
                    "--max-list-block-chars",
                    "0",
                    "--max-list-block-items",
                    "0",
                ]
            )
            self.assertEqual(rc_pass, 0)

    def test_verify_len_structure_roadmap_takeaways_and_summary_headings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            # Valid baseline (2 takeaways, roadmap, no summary heading)
            errors_ok: list[str] = []
            verify_course.verify_len_structure(lesson, self._valid_lesson(), root, errors_ok)
            self.assertEqual(errors_ok, [])

            # Missing roadmap
            errors_no_map: list[str] = []
            verify_course.verify_len_structure(
                lesson, self._valid_lesson(include_roadmap=False), root, errors_no_map
            )
            self.assertTrue(any("**خريطة الدرس:**" in e for e in errors_no_map), errors_no_map)

            # Fewer than 2 takeaways (1) and more than 4 takeaways (5)
            errors_too_few: list[str] = []
            verify_course.verify_len_structure(
                lesson, self._valid_lesson(takeaways=["- نقطة واحدة فقط."]), root, errors_too_few
            )
            self.assertTrue(any("1 bullet(s)" in e for e in errors_too_few), errors_too_few)

            errors_too_many: list[str] = []
            verify_course.verify_len_structure(
                lesson,
                self._valid_lesson(takeaways=[f"- نقطة {i}." for i in range(5)]),
                root,
                errors_too_many,
            )
            self.assertTrue(any("5 bullet(s)" in e for e in errors_too_many), errors_too_many)

            # Labeled summary headings rejected (الخلاصة / ملخص / Summary)
            for heading in ("## الخلاصة\n\n", "### ملخص الدرس\n\n", "## Summary\n\n"):
                errors_sum: list[str] = []
                verify_course.verify_len_structure(
                    lesson, self._valid_lesson(extra_section=heading), root, errors_sum
                )
                self.assertTrue(
                    any("labeled summary heading" in e for e in errors_sum),
                    f"expected summary heading error for {heading!r}, got {errors_sum}",
                )

    def test_readme_table_row_length_checks_subcrate_readmes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel_str in (
                "examples/level-12-verification/README.md",
                "exercises/ex-01-ownership/README.md",
            ):
                readme = root / rel_str
                readme.parent.mkdir(parents=True, exist_ok=True)
                exact = "| " + ("a" * (verify_course.DEFAULT_MAX_README_TABLE_ROW_CHARS - 4)) + " |"
                over = "| " + ("a" * (verify_course.DEFAULT_MAX_README_TABLE_ROW_CHARS - 3)) + " |"

                errors_ok: list[str] = []
                verify_course.verify_readme_table_row_length(readme, f"{exact}\n", root, errors_ok)
                self.assertEqual(errors_ok, [])

                errors_fail: list[str] = []
                verify_course.verify_readme_table_row_length(readme, f"{over}\n", root, errors_fail)
                self.assertEqual(len(errors_fail), 1)
                self.assertIn(f"{rel_str}:1", errors_fail[0])

    def test_strict_source_urls_flags_unlinked_citation_text_above_24_chars(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-08-performance-profiling-simd" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            # Clean linked citations with Arabic separators -> passes strict mode
            clean_line = (
                "**المصادر:** [The Rust Performance Book](https://nnethercote.github.io/perf-book/)، "
                "و [Linux Kernel Docs](https://docs.kernel.org/) | **التالي:** [8.2](02.md)\n"
            )
            errors_clean: list[str] = []
            verify_course.verify_source_urls(lesson, clean_line, root, errors_clean, strict_all=True)
            self.assertEqual(errors_clean, [])

            # Unlinked citation text > 24 chars -> passes non-strict, fails strict
            mixed_line = (
                "**المصادر:** [The Rust Performance Book](https://nnethercote.github.io/perf-book/)، "
                "Brendan Gregg Systems Performance 2nd Edition | **التالي:** [8.2](02.md)\n"
            )
            errors_non_strict: list[str] = []
            verify_course.verify_source_urls(lesson, mixed_line, root, errors_non_strict, strict_all=False)
            self.assertEqual(errors_non_strict, [])

            errors_strict: list[str] = []
            verify_course.verify_source_urls(lesson, mixed_line, root, errors_strict, strict_all=True)
            self.assertEqual(len(errors_strict), 1)
            self.assertIn("unlinked citation text", errors_strict[0])

class TestToolchainPolicyProse(unittest.TestCase):
    def test_rejects_msrv_fallback_prose_and_fenced_code_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "02-functions-and-control-flow.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "- إذا كنت تدعم إصدارات Rust أقدم (**MSRV** أقل من 1.100) فاستخدم `Infallible`.\n"
                "> إذا كان مشروعك يستهدف إصدار MSRV أقدم من 1.87.0 فاستخدم `n % 7 == 0`.\n"
                "```rust\n"
                "fn check(n: u32) -> bool {\n"
                "    n.is_multiple_of(7) // مستقر منذ Rust 1.87.0 (للإصدارات الأقدم: n % 7 == 0)\n"
                "}\n"
                "```\n"
                "- وللتوافق مع مترجمات أقدم استخدم حلقة `is_char_boundary`.\n"
                "- مع `std::convert::Infallible` لتوافق MSRV الأقدم.\n"
                "- For MSRV < 1.91.0 use a manual loop.\n"
            )
            errors: list[str] = []
            verify_course.verify_toolchain_policy_prose(lesson, text, root, errors)
            self.assertGreaterEqual(len(errors), 6)
            for line_no in (1, 2, 5, 8, 9, 10):
                self.assertTrue(
                    any(f":{line_no}:" in e and "MSRV fallback advice" in e for e in errors),
                    f"Expected MSRV fallback error on line {line_no}, got: {errors}",
                )

    def test_rejects_resolver2_baseline_framing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling-errors-testing-macros" / "01-cargo-and-workspaces.md"
            lesson.parent.mkdir(parents=True)
            text = (
                '- **لماذا `resolver = "2"` ضروري (ومتى نرقّي إلى `"3"`)؟**\n'
                '- Feature Flags يجب أن تكون إضافية دائمًا تحت `resolver = "2"`.\n'
                '- Use `resolver = "2"` as the baseline in workspaces.\n'
            )
            errors: list[str] = []
            verify_course.verify_toolchain_policy_prose(lesson, text, root, errors)
            self.assertEqual(len(errors), 3)
            for line_no in (1, 2, 3):
                self.assertTrue(
                    any(f":{line_no}:" in e and 'resolver = "2"' in e for e in errors),
                    f"Expected resolver=2 baseline error on line {line_no}, got: {errors}",
                )

    def test_rejects_stale_rustc_18x_19x_toolchain_pins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-08-performance-profiling-simd" / "02-profiling-and-benchmarking.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "على معمارية Zen 4 (`rustc 1.88+ --release`) نقيس التسريع.\n"
                "اختبرنا البناء عبر `rustc 1.95+ --profile profiling`.\n"
                "تشغيل قياس `rustc 1.91.0+ --target x86_64-unknown-linux-gnu`.\n"
            )
            errors: list[str] = []
            verify_course.verify_toolchain_policy_prose(lesson, text, root, errors)
            self.assertEqual(len(errors), 3)
            for line_no in (1, 2, 3):
                self.assertTrue(
                    any(f":{line_no}:" in e and "rustc toolchain pin" in e for e in errors),
                    f"Expected stale rustc pin error on line {line_no}, got: {errors}",
                )

    def test_allows_legitimate_historical_comparisons_and_modern_toolchain_prose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-07-unsafe-ffi-and-miri" / "06-rust-2024-edition-features.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "# مقارنة تاريخية ومرجعية\n\n"
                "| القاعدة | في Rust 2021 | في Rust 2024 |\n"
                "| --- | --- | --- |\n"
                "| `unsafe extern \"C\"` | `extern \"C\"` بلا `unsafe` | `unsafe extern \"C\"` |\n\n"
                "| المحلّل | الإصدار الافتراضي | متى تستخدمه؟ |\n"
                "| --- | --- | --- |\n"
                '| **`resolver = "2"`** | تاريخي (2021) | مرجعي تاريخيًا فقط قبل Edition 2024 |\n'
                '| **`resolver = "3"`** | **Edition 2024 (المعتمد)** | الخيار القياسي الموصى به |\n\n'
                "- النسخة الحديثة **`v0`** (الافتراضية في **`rustc 1.97+`**؛ بينما يولّد `rustc 1.85–1.96` بادئة `_ZN`).\n"
                "- التشويه التقليدي **`legacy`** (الافتراضي تاريخيًا حتى `rustc 1.96` ولا يزال يظهر في سلاسل الأدوات الأقدم).\n"
                "| **`a.as_chunks::<8>()`** (Rust 1.88+) | يحذف فحوصات الحدود |\n"
                "| **Rust 1.87+ و Edition 2024** | تعليمات القيم النقية آمنة داخل `#[target_feature]` |\n"
                "- قياسات المرجع على `rustc 1.100.1+ --release` مع `resolver = \"3\"`.\n"
                "- نختم بمحلّل التبعيات `resolver = \"3\"` مقابل `resolver = \"2\"`.\n"
            )
            errors: list[str] = []
            verify_course.verify_toolchain_policy_prose(lesson, text, root, errors)
            self.assertEqual(errors, [])

    def test_rejects_leaked_prompt_meta_label_in_prose_and_headings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-12-formal-verification-and-capstone" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            bad_text = (
                "## التأسيس التدريجي (من سالب المطلق): التحويل الثنائي\n"
                "شرح ( من   سالب المطلق ) غير مرغوب فيه.\n"
            )
            errors: list[str] = []
            verify_course.verify_toolchain_policy_prose(lesson, bad_text, root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(all("leaked internal prompt-meta label" in e for e in errors))

            clean_text = (
                "## التأسيس التدريجي: التحويل الثنائي\n"
                "نبني المفهوم خطوة بخطوة بوضوح.\n"
            )
            clean_errors: list[str] = []
            verify_course.verify_toolchain_policy_prose(lesson, clean_text, root, clean_errors)
            self.assertEqual(clean_errors, [])

class TestBibliographyParityAndMirrorGuard(unittest.TestCase):
    def test_normalize_source_url_handles_case_fragments_and_trailing_slashes(self) -> None:
        self.assertEqual(
            verify_course.normalize_source_url("HTTPS://Docs.RS/libsql/"),
            "https://docs.rs/libsql",
        )
        self.assertEqual(
            verify_course.normalize_source_url(
                "https://datatracker.ietf.org/doc/html/rfc8446#section-5.5"
            ),
            "https://datatracker.ietf.org/doc/html/rfc8446",
        )
        self.assertEqual(
            verify_course.normalize_source_url("https://docs.rs/libsql"),
            verify_course.normalize_source_url("https://docs.rs/libsql///#top"),
        )

    def test_valid_bibliography_parity_passes_with_normalization_and_general_refs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "مصادر.txt").write_text(
                "# مصادر دورة هندسة الأنظمة والأمن بلغة Rust (1 مستوى — 1 درسًا)\n\n"
                "## المصادر العامة والمرجعية\n"
                "- Rust By Practice — https://practice.course.rs/\n"
                "- Rust Playground — https://play.rust-lang.org/\n\n"
                "## المستوى 1: الأساسيات\n"
                "- RFC 8446 — https://datatracker.ietf.org/doc/html/rfc8446\n"
                "- libsql — https://docs.rs/libsql/\n",
                encoding="utf-8",
            )
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "**المصادر:** [TLS 1.3](https://DATATRACKER.IETF.ORG/doc/html/rfc8446#section-5.5)، "
                "[libsql](https://docs.rs/libsql) | **السابق:** [الدرس السابق](./00-prev.md)\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_bibliography_parity(root, errors)
            self.assertEqual(errors, [])

    def test_detects_missing_lesson_citation_and_untrusted_mirrors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "مصادر.txt").write_text(
                "# مصادر دورة هندسة الأنظمة والأمن بلغة Rust (1 مستوى — 1 درسًا)\n\n"
                "## المصادر العامة والمرجعية\n"
                "- Rust By Practice — https://practice-rust.beatai.org/\n\n"
                "## المستوى 1: الأساسيات\n"
                "- The Book — https://doc.rust-lang.org/book/\n",
                encoding="utf-8",
            )
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "**المصادر:** [Uncited Spec](https://datatracker.ietf.org/doc/html/rfc9457)، "
                "[Mirror](https://practice-rust.beatai.org/variables.html)\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_bibliography_parity(root, errors)
            self.assertTrue(
                any("مصادر.txt:4" in e and "practice-rust.beatai.org" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("01-demo.md:1" in e and "practice-rust.beatai.org" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("01-demo.md:1" in e and "rfc9457" in e and "missing from مصادر.txt" in e for e in errors),
                errors,
            )

    def test_skips_parity_gracefully_when_sources_file_absent_but_still_rejects_mirror_in_lesson(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "**المصادر:** [The Book](https://doc.rust-lang.org/book/)\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_bibliography_parity(root, errors)
            self.assertEqual(errors, [])

            lesson.write_text(
                "**المصادر:** [Mirror](https://practice-rust.beatai.org/)\n",
                encoding="utf-8",
            )
            mirror_errors: list[str] = []
            verify_course.verify_bibliography_parity(root, mirror_errors)
            self.assertEqual(len(mirror_errors), 1)
            self.assertIn("practice-rust.beatai.org", mirror_errors[0])

if __name__ == "__main__":
    unittest.main()
