#!/usr/bin/env python3
"""Focused unit tests split from `test_markdown_checks.py` (part 12)."""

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


class TestLevel07RebuiltGuardrails(unittest.TestCase):
    def test_level07_rejects_table_or_diagram_before_opening_rust_program(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l7_dir = root / "level-07-unsafe-ffi-and-miri"
            l7_dir.mkdir(parents=True)
            lesson = l7_dir / "01-demo.md"

            table_first = (
                "# 7.1 عنوان تجريبي\n\n"
                "مقدمة عربية مختصرة.\n\n"
                "## مقارنة قبل الكود\n\n"
                "شرح تمهيدي للجدول.\n\n"
                "| العمود 1 | العمود 2 |\n"
                "| --- | --- |\n"
                "| أ | ب |\n\n"
                "## برنامج\n\n"
                "**المشكلة:** كيف نتحقّق من سلامة البداية؟\n\n"
                "**التشبيه:** مثل فحص قائمة السلامة قبل الإقلاع.\n\n"
                "شرح قبل الكود.\n\n"
                "```rust\n"
                "let x = 1;\n"
                'println!("{x}");\n'
                "// 1\n"
                "```\n\n"
                "## ملحق: تحصين\n\n"
                "تفاصيل متقدمة.\n"
            )
            lesson.write_text(table_first, encoding="utf-8")
            table_errors: list[str] = []
            verify_course.verify_curriculum_pedagogy(lesson, table_first, root, table_errors)
            self.assertTrue(
                any("working-opening lint" in e and "Markdown table" in e for e in table_errors),
                table_errors,
            )

            diagram_first = (
                "# 7.1 عنوان تجريبي\n\n"
                "مقدمة عربية مختصرة.\n\n"
                "## مخطط قبل الكود\n\n"
                "شرح للمخطط.\n\n"
                "```text\n"
                "[A] -> [B]\n"
                "```\n\n"
                "## برنامج\n\n"
                "شرح قبل الكود.\n\n"
                "```rust\n"
                "let x = 1;\n"
                'println!("{x}");\n'
                "// 1\n"
                "```\n\n"
                "## ملحق: تحصين\n\n"
                "تفاصيل متقدمة.\n"
            )
            lesson.write_text(diagram_first, encoding="utf-8")
            diagram_errors: list[str] = []
            verify_course.verify_curriculum_pedagogy(lesson, diagram_first, root, diagram_errors)
            self.assertTrue(
                any("working-opening lint" in e and "fenced `text`" in e for e in diagram_errors),
                diagram_errors,
            )

            # Untouched level (e.g. Level 4) is NOT forced into the rebuilt working-opening rule
            l4_dir = root / "level-04-concurrency-and-tokio"
            l4_dir.mkdir(parents=True)
            l4_lesson = l4_dir / "01-demo.md"
            l4_lesson.write_text(table_first, encoding="utf-8")
            l4_errors: list[str] = []
            verify_course.verify_curriculum_pedagogy(l4_lesson, table_first, root, l4_errors)
            self.assertEqual(l4_errors, [])

    def test_level07_requires_hardening_appendix_and_positive_opening_program(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l7_dir = root / "level-07-unsafe-ffi-and-miri"
            l7_dir.mkdir(parents=True)
            lesson = l7_dir / "02-demo.md"

            missing_appendix = (
                "# 7.2 عنوان تجريبي\n\n"
                "## برنامجك الأول\n\n"
                "**المشكلة:** كيف نتحقّق من سلامة المؤشرات؟\n\n"
                "**التشبيه:** مثل فحص العنوان قبل طرق الباب.\n\n"
                "شرح تمهيدي قبل البرنامج.\n\n"
                "```rust\n"
                "let x = 10;\n"
                'println!("x={x}");\n'
                "// x=10\n"
                "```\n"
            )
            lesson.write_text(missing_appendix, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_curriculum_pedagogy(lesson, missing_appendix, root, errors)
            self.assertTrue(
                any("hardening-appendix lint" in e for e in errors),
                errors,
            )

            good_lesson = missing_appendix + "\n## ملحق: التحصين المتقدّم\n\nتفاصيل متقدّمة.\n"
            lesson.write_text(good_lesson, encoding="utf-8")
            ok_errors: list[str] = []
            verify_course.verify_curriculum_pedagogy(lesson, good_lesson, root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_level07_enforces_100_char_limit_on_rust_code_and_safety_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l7_dir = root / "level-07-unsafe-ffi-and-miri"
            l7_dir.mkdir(parents=True)
            lesson = l7_dir / "04-demo.md"

            long_comment = "// SAFETY: " + ("أ" * 95)
            long_code = "let very_long_identifier_name = " + ("1 + " * 20) + "0;"
            md_body = (
                "# 7.4\n\n"
                "```rust\n"
                f"{long_comment}\n"
                f"{long_code}\n"
                "```\n"
            )
            lesson.write_text(md_body, encoding="utf-8")
            blocks = [
                b
                for b in verify_course.extract_fenced_blocks(lesson, md_body)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            errors: list[str] = []
            verify_course.verify_lesson_rust_line_lengths(lesson, blocks, root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(all("<= 100 chars" in e for e in errors), errors)

            # Level 8 is now also strictly enforced at <= 100 chars across all 12 levels
            l8_dir = root / "level-08-performance-profiling-simd"
            l8_dir.mkdir(parents=True)
            l8_lesson = l8_dir / "01-demo.md"
            l8_lesson.write_text(md_body, encoding="utf-8")
            l8_blocks = [
                b
                for b in verify_course.extract_fenced_blocks(l8_lesson, md_body)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            l8_errors: list[str] = []
            verify_course.verify_lesson_rust_line_lengths(l8_lesson, l8_blocks, root, l8_errors)
            self.assertEqual(len(l8_errors), 2, l8_errors)
            self.assertTrue(all("<= 100 chars" in e for e in l8_errors), l8_errors)

            # Non-lesson doc (README.md) keeps the 140-char default
            readme = root / "README.md"
            readme.write_text(md_body, encoding="utf-8")
            readme_blocks = [
                b
                for b in verify_course.extract_fenced_blocks(readme, md_body)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            readme_errors: list[str] = []
            verify_course.verify_lesson_rust_line_lengths(readme, readme_blocks, root, readme_errors)
            self.assertEqual(readme_errors, [])

    def test_real_level07_lessons_pass_all_rebuilt_guardrails(self) -> None:
        real_root = pathlib.Path(__file__).resolve().parents[2]
        l7_dir = real_root / "level-07-unsafe-ffi-and-miri"
        lessons = sorted(p for p in l7_dir.glob("0*.md"))
        self.assertEqual(len(lessons), 6)
        errors: list[str] = []
        for lesson in lessons:
            text = lesson.read_text(encoding="utf-8")
            verify_course.verify_curriculum_pedagogy(lesson, text, real_root, errors)
            rust_blocks = [
                b
                for b in verify_course.extract_fenced_blocks(lesson, text)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            verify_course.verify_lesson_rust_line_lengths(lesson, rust_blocks, real_root, errors)
        self.assertEqual(errors, [])

class TestLevel04Guardrails(unittest.TestCase):
    """Regression tests for Level 4 intra-level tokio gating and lesson line-count cap."""

    def test_intra_level_tokio_gating_rejects_lessons_01_to_04_and_allows_05_and_05b(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l4_dir = root / "level-04-concurrency-and-tokio"
            l4_dir.mkdir(parents=True)

            tokio_md = (
                "# درس\n\n"
                "```rust\n"
                "async fn run() {\n"
                "    tokio::task::yield_now().await;\n"
                "}\n"
                "```\n"
            )
            for fname in (
                "01-threads-send-sync-and-channels.md",
                "02-atomics-and-memory-ordering.md",
                "03-lock-free-patterns.md",
                "04-async-internals-pin-and-executors.md",
            ):
                lesson = l4_dir / fname
                lesson.write_text(tokio_md, encoding="utf-8")
                errs: list[str] = []
                verify_course.verify_pedagogical_ordering(lesson, tokio_md, root, errs)
                self.assertTrue(
                    any("pedagogical-ordering lint" in e and "`tokio::`" in e for e in errs),
                    (fname, errs),
                )

            for fname in (
                "05-tokio-runtime-patterns-and-pitfalls.md",
                "05b-durable-queues-and-graceful-workers.md",
                "06-distributed-consensus-and-dst.md",
            ):
                lesson = l4_dir / fname
                lesson.write_text(tokio_md, encoding="utf-8")
                errs = []
                verify_course.verify_pedagogical_ordering(lesson, tokio_md, root, errs)
                self.assertEqual(errs, [], (fname, errs))

        # Real Level 4 lessons must pass intra-level pedagogical ordering.
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        for md_file in sorted((real_root / "level-04-concurrency-and-tokio").glob("0*.md")):
            verify_course.verify_pedagogical_ordering(
                md_file, md_file.read_text(encoding="utf-8"), real_root, real_errors
            )
        self.assertEqual(real_errors, [])

    def test_lesson_line_count_cap_rejects_over_700_lines_and_allows_450_and_real_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l4_dir = root / "level-04-concurrency-and-tokio"
            l4_dir.mkdir(parents=True)
            lesson = l4_dir / "05-tokio-runtime-patterns-and-pitfalls.md"

            ok_text = "\n".join(f"سطر {i}" for i in range(450)) + "\n"
            lesson.write_text(ok_text, encoding="utf-8")
            ok_errors: list[str] = []
            verify_course.verify_lesson_line_count(lesson, ok_text, root, ok_errors)
            self.assertEqual(ok_errors, [])

            bad_text = "\n".join(f"سطر {i}" for i in range(701)) + "\n"
            lesson.write_text(bad_text, encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_lesson_line_count(lesson, bad_text, root, bad_errors)
            self.assertEqual(len(bad_errors), 1, bad_errors)
            self.assertIn("lesson-bloat lint", bad_errors[0])
            self.assertIn("701 lines", bad_errors[0])

        # Real repository lessons must all pass the lesson line count cap / ratchet.
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        for md_file in sorted(real_root.glob("level-*/*.md")):
            if md_file.name == "README.md":
                continue
            verify_course.verify_lesson_line_count(
                md_file, md_file.read_text(encoding="utf-8"), real_root, real_errors
            )
        self.assertEqual(real_errors, [])

class TestExpandedRebuiltLevels5To12Guardrails(unittest.TestCase):
    """Verify expanded REBUILT_*_LEVELS enforcement across Levels 5-12."""

    def test_rebuilt_sets_cover_all_levels_5_to_12(self) -> None:
        expected_applied = {
            "level-05-web-and-databases",
            "level-06-web-and-application-security",
            "level-07-unsafe-ffi-and-miri",
            "level-08-performance-profiling-simd",
            "level-09-networking-crypto-and-pqc",
            "level-10-os-nostd-and-ebpf",
            "level-11-reverse-engineering-and-hardening",
            "level-12-formal-verification-and-capstone",
            "level-20-network-edge-and-protocols",
        }
        self.assertEqual(
            set(verify_course.REBUILT_WORKING_OPENING_LEVELS),
            expected_applied | {"principal-judgment"},
        )
        self.assertEqual(set(verify_course.REBUILT_APPENDIX_LEVELS), expected_applied)
        expected_all_12 = {
            "level-01-foundations",
            "level-02-domain-and-abstractions",
            "level-03-tooling-errors-testing-macros",
            "level-04-concurrency-and-tokio",
            *expected_applied,
        }
        self.assertEqual(set(verify_course.ALL_COURSE_LEVELS), expected_all_12)
        self.assertEqual(
            set(verify_course.REBUILT_STRICT_RUST_LINE_LEVELS),
            expected_all_12 | {"principal-judgment"},
        )
        self.assertEqual(
            set(verify_course.REBUILT_STRICT_NON_RUST_LINE_LEVELS),
            expected_all_12 | {"principal-judgment"},
        )

    def test_working_opening_allows_protobuf_contract_and_rejects_diagram_across_l5_l12(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l5_dir = root / "level-05-web-and-databases"
            l5_dir.mkdir(parents=True)
            from tests._fixtures import build_l05_proto_opening_lesson

            proto_lesson = l5_dir / "01b-grpc-demo.md"
            proto_md = build_l05_proto_opening_lesson()
            proto_lesson.write_text(proto_md, encoding="utf-8")
            ok_errors: list[str] = []
            verify_course.verify_curriculum_pedagogy(proto_lesson, proto_md, root, ok_errors)
            self.assertEqual(ok_errors, [])

            l12_dir = root / "level-12-formal-verification-and-capstone"
            l12_dir.mkdir(parents=True)
            bad_lesson = l12_dir / "01-demo.md"
            bad_md = (
                "# 12.1 تحقق صوري\n\n"
                "## مخطط أولًا\n\n"
                "شرح للمخطط.\n\n"
                "```text\n"
                "A -> B\n"
                "```\n\n"
                "## برنامج\n\n"
                "شرح قبل الكود.\n\n"
                "```rust\n"
                "let x = 1;\n"
                "```\n\n"
                "## ملحق: تحصين\n\n"
                "تفاصيل.\n"
            )
            bad_lesson.write_text(bad_md, encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_curriculum_pedagogy(bad_lesson, bad_md, root, bad_errors)
            self.assertTrue(
                any("working-opening lint" in e and "fenced `text`" in e for e in bad_errors),
                bad_errors,
            )

    def test_appendix_accepts_l8_arabic_heading_and_rejects_missing_appendix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l8_dir = root / "level-08-performance-profiling-simd"
            l8_dir.mkdir(parents=True)
            lesson = l8_dir / "01-demo.md"
            base = (
                "# 8.1 ذاكرة\n\n"
                "## برنامج أول\n\n"
                "**المشكلة:** كيف نقيس أداء الذاكرة؟\n\n"
                "**التشبيه:** مثل قياس زمن استخراج ملف من الأرشيف.\n\n"
                "شرح قبل الكود.\n\n"
                "```rust\n"
                "let x = 1;\n"
                "```\n"
            )
            lesson.write_text(base, encoding="utf-8")
            missing_errs: list[str] = []
            verify_course.verify_curriculum_pedagogy(lesson, base, root, missing_errs)
            self.assertTrue(any("hardening-appendix lint" in e for e in missing_errs), missing_errs)

            with_l8_app = base + "\n## ملحق التحصين الإنتاجي: حدود الكاش\n\nتفاصيل.\n"
            lesson.write_text(with_l8_app, encoding="utf-8")
            ok_errs: list[str] = []
            verify_course.verify_curriculum_pedagogy(lesson, with_l8_app, root, ok_errs)
            self.assertEqual(ok_errs, [])

    def test_strict_non_rust_line_width_enforced_on_rebuilt_levels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l11_dir = root / "level-11-reverse-engineering-and-hardening"
            l11_dir.mkdir(parents=True)
            lesson = l11_dir / "01-demo.md"

            over_line = "a" * 111
            ok_line = "a" * 110
            bad_md = (
                "# 11.1 تحليل\n\n"
                "## برنامج\n\n"
                "شرح قبل الكود.\n\n"
                "```rust\n"
                "let x = 1;\n"
                "```\n\n"
                "## مخطط\n\n"
                "شرح للمخطط.\n\n"
                "```text\n"
                f"{over_line}\n"
                "```\n\n"
                "## ملحق: تحصين\n\n"
                "تفاصيل.\n"
            )
            lesson.write_text(bad_md, encoding="utf-8")
            bad_errs: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(lesson, bad_md, root, bad_errs)
            self.assertTrue(
                any("strict-non-rust-line lint" in e and "111 chars" in e for e in bad_errs),
                bad_errs,
            )

            good_md = bad_md.replace(over_line, ok_line)
            lesson.write_text(good_md, encoding="utf-8")
            ok_errs: list[str] = []
            verify_course.verify_rebuilt_level_guardrails(lesson, good_md, root, ok_errs)
            self.assertEqual(ok_errs, [])

    def test_real_levels_5_to_12_pass_all_rebuilt_guardrails(self) -> None:
        real_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        lesson_count = 0
        for lvl_name in sorted(verify_course.REBUILT_APPLIED_LEVELS):
            lvl_dir = real_root / lvl_name
            for md_file in sorted(lvl_dir.glob("*.md")):
                if md_file.name == "README.md":
                    continue
                lesson_count += 1
                text = md_file.read_text(encoding="utf-8")
                verify_course.verify_curriculum_pedagogy(md_file, text, real_root, errors)
                rust_blocks = [
                    b
                    for b in verify_course.extract_fenced_blocks(md_file, text)
                    if b.info_tokens and b.info_tokens[0] == "rust"
                ]
                verify_course.verify_lesson_rust_line_lengths(md_file, rust_blocks, real_root, errors)
        self.assertGreaterEqual(lesson_count, 49)
        self.assertEqual(errors, [])

    def test_strict_line_widths_enforced_across_all_12_levels_including_l1_l5_l7_l8(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rust_over = "let x = " + ("1" * 95) + ";"
            non_rust_over = "b" * 111
            for lvl_dir_name in (
                "level-01-foundations",
                "level-05-web-and-databases",
                "level-07-unsafe-ffi-and-miri",
                "level-08-performance-profiling-simd",
            ):
                lvl_dir = root / lvl_dir_name
                lvl_dir.mkdir(parents=True, exist_ok=True)
                lesson = lvl_dir / "01-demo.md"
                md = (
                    "# Demo\n\n"
                    "## برنامج\n\n"
                    "شرح قبل الكود.\n\n"
                    "```rust\n"
                    f"{rust_over}\n"
                    "```\n\n"
                    "```text\n"
                    f"{non_rust_over}\n"
                    "```\n\n"
                    "## ملحق: تحصين\n\n"
                    "تفاصيل.\n"
                )
                lesson.write_text(md, encoding="utf-8")
                rust_blocks = [
                    b
                    for b in verify_course.extract_fenced_blocks(lesson, md)
                    if b.info_tokens and b.info_tokens[0] == "rust"
                ]
                rust_errs: list[str] = []
                verify_course.verify_lesson_rust_line_lengths(lesson, rust_blocks, root, rust_errs)
                self.assertTrue(
                    any("strict rebuilt-level guardrail limit of 100 chars" in e for e in rust_errs),
                    (lvl_dir_name, rust_errs),
                )

                non_rust_errs: list[str] = []
                verify_course.verify_rebuilt_level_guardrails(lesson, md, root, non_rust_errs)
                self.assertTrue(
                    any("strict-non-rust-line lint" in e and "111 chars" in e for e in non_rust_errs),
                    (lvl_dir_name, non_rust_errs),
                )

    def test_compiled_opening_check_rejects_ignored_norun_and_uncompiled_skip_tags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l8_dir = root / "level-08-performance-profiling-simd"
            l8_dir.mkdir(parents=True)
            lesson = l8_dir / "01-demo.md"

            def _make_md(fence: str, body: str) -> str:
                return (
                    "# 8.1 Demo\n\n"
                    "## برنامج\n\n"
                    "شرح.\n\n"
                    f"```{fence}\n"
                    f"{body}\n"
                    "```\n\n"
                    "## ملحق: تحصين\n\n"
                    "تفاصيل.\n"
                )

            rejected_cases = [
                ("rust,ignore", "let x = 1;"),
                ("rust,no_run", "let x = 1;"),
                ("rust", "// [أداة: يتطلب cargo-asm]\nlet x = 1;"),
                ("rust", "// [ليلي: يتطلب nightly]\n#![feature(portable_simd)]\nfn main() {}"),
                ("rust", "// [no_std: مثال توضيحي]\nfn init() {}"),
                ("rust", "// فقط تعليق بلا شيفرة"),
                ("rust", "// [خارجي: يتطلب aya-ebpf]\nuse aya_ebpf::programs::XdpContext;\nfn broken( {"),
            ]
            for fence, body in rejected_cases:
                md = _make_md(fence, body)
                lesson.write_text(md, encoding="utf-8")
                errs: list[str] = []
                verify_course.verify_rebuilt_level_guardrails(lesson, md, root, errs)
                self.assertTrue(
                    any("working-opening lint" in e for e in errs),
                    f"Expected working-opening lint for ({fence!r}, {body!r}), got: {errs}",
                )

            accepted_cases = [
                ("rust", "let x = 42;\nprintln!(\"{x}\");\n// 42"),
                (
                    "rust",
                    '// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]\n'
                    "fn main() {}",
                ),
            ]
            for fence, body in accepted_cases:
                md = _make_md(fence, body)
                lesson.write_text(md, encoding="utf-8")
                errs = []
                verify_course.verify_rebuilt_level_guardrails(lesson, md, root, errs)
                self.assertEqual(errs, [], f"Unexpected errors for ({fence!r}, {body!r}): {errs}")

if __name__ == "__main__":
    unittest.main()
