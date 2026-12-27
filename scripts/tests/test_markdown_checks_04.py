#!/usr/bin/env python3
"""Focused unit tests split from `test_markdown_checks.py` (part 04)."""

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


class TestLenProseBulletTakeawayAndPostTableGuardrails(unittest.TestCase):
    def _minimal_lesson(self, body: str, closing: str = "- خلاصة قصيرة.\n") -> str:
        return (
            "# عنوان الدرس\n\n"
            "> **خريطة الدرس:** خريطة مختصرة.\n\n"
            f"{body}\n\n"
            "## مثال عملي\n\n"
            "**المشكلة:** كيف نجمع الخطوات داخل دالة واحدة؟\n\n"
            "**التشبيه:** فكّر في الدالة كعلبة مغلقة تجمع خطوات قابلة لإعادة الاستخدام، ويتوقف التشبيه عند التفاصيل الداخلية.\n\n"
            "```rust\n"
            "// [خارجي: مثال]\n"
            "fn demo() {\n"
            "}\n"
            "fn main() {\n"
            "    demo();\n"
            "}\n"
            "```\n\n"
            "**شرح خطوةً بخطوة:**\n"
            "1. نعرّف الدالة `demo` بلا وسائط.\n"
            "2. نترك جسم الدالة فارغًا كأبسط مثال قابل للترجمة.\n\n"
            "### خطأ قريب\n\n"
            "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
            "## خطأ شائع\n\n"
            "## توقّع النتيجة\n\n"
            "## تحدي\n\n"
            "<details>\n<summary>الحل</summary>\n\nالحل.\n\n</details>\n\n"
            "> **تطبيق عملي:** راجع [المثال](../examples/demo/README.md).\n\n"
            "---\n\n"
            f"{closing}\n"
            "**المصادر:** [Rust Reference](https://doc.rust-lang.org/reference/) | [الرئيسية](../README.md)\n"
        )

    def test_bullet_length_boundary_and_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-test.md"
            lesson.parent.mkdir(parents=True)

            exact_bullet = "- " + ("a" * 498)  # 500 chars
            over_bullet = "- " + ("b" * 499)   # 501 chars
            fenced_bullet = "```text\n- " + ("c" * 700) + "\n```"
            footer_line = "- **المصادر:** " + ("d" * 700)

            lesson.write_text(
                f"{exact_bullet}\n{fenced_bullet}\n{footer_line}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_lesson_bullet_length(lesson, lesson.read_text(encoding="utf-8"), root, errors)
            self.assertEqual(errors, [])

            lesson.write_text(f"{exact_bullet}\n{over_bullet}\n", encoding="utf-8")
            errors_over: list[str] = []
            verify_course.verify_lesson_bullet_length(
                lesson, lesson.read_text(encoding="utf-8"), root, errors_over
            )
            self.assertEqual(len(errors_over), 1)
            self.assertIn("level-01-foundations/01-test.md:2", errors_over[0])
            self.assertIn("501 chars", errors_over[0])

            # Disabled with max_chars=0
            errors_disabled: list[str] = []
            verify_course.verify_lesson_bullet_length(
                lesson, lesson.read_text(encoding="utf-8"), root, errors_disabled, max_chars=0
            )
            self.assertEqual(errors_disabled, [])

    def test_prose_length_boundary_and_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-02-domain" / "01-prose.md"
            lesson.parent.mkdir(parents=True)

            exact_prose = "x" * 450
            over_prose = "y" * 451
            short_blockquote = "> **خريطة الدرس:** " + ("q" * 100)
            long_table = "| " + ("t" * 500) + " |"
            long_heading = "## " + ("h" * 500)
            long_html = "<summary>" + ("s" * 500) + "</summary>"
            long_footer = "**المصادر:** [Doc](https://example.com/" + ("u" * 500) + ")"
            long_fenced = "```text\n" + ("f" * 600) + "\n```"

            lesson.write_text(
                "\n".join(
                    [
                        exact_prose,
                        short_blockquote,
                        long_table,
                        long_heading,
                        long_html,
                        long_footer,
                        long_fenced,
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_lesson_prose_length(lesson, lesson.read_text(encoding="utf-8"), root, errors)
            self.assertEqual(errors, [])

            lesson.write_text(f"{exact_prose}\n\n{over_prose}\n", encoding="utf-8")
            errors_over: list[str] = []
            verify_course.verify_lesson_prose_length(
                lesson, lesson.read_text(encoding="utf-8"), root, errors_over
            )
            self.assertEqual(len(errors_over), 1)
            self.assertIn("level-02-domain/01-prose.md:3", errors_over[0])
            self.assertIn("451 chars", errors_over[0])

    def test_wrapped_multiline_prose_paragraph_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-09-crypto" / "04-fuzzing.md"
            lesson.parent.mkdir(parents=True)

            # Two wrapped lines joining to exactly 450 chars (224 + 1 space + 225) -> OK
            ok_text = ("a" * 224) + "\n" + ("b" * 225) + "\n"
            errors_ok: list[str] = []
            verify_course.verify_lesson_prose_length(lesson, ok_text, root, errors_ok)
            self.assertEqual(errors_ok, [])

            # Two wrapped lines joining to 451 chars -> flagged with line range 1-2
            over_text = ("a" * 225) + "\n" + ("b" * 225) + "\n"
            errors_over: list[str] = []
            verify_course.verify_lesson_prose_length(lesson, over_text, root, errors_over)
            self.assertEqual(len(errors_over), 1)
            self.assertIn("level-09-crypto/04-fuzzing.md:1-2", errors_over[0])
            self.assertIn("451 chars", errors_over[0])

            # Separated by blank line or heading -> treated as separate paragraphs -> OK
            split_text = ("a" * 225) + "\n\n" + ("b" * 225) + "\n## Heading\n" + ("c" * 225) + "\n"
            errors_split: list[str] = []
            verify_course.verify_lesson_prose_length(lesson, split_text, root, errors_split)
            self.assertEqual(errors_split, [])

    def test_blockquote_line_bullet_block_caps_and_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-sec" / "01-auth.md"
            lesson.parent.mkdir(parents=True)

            # Boundary pass: 450-char blockquote line (2 prefix + 448 chars), excluded quoted fence/table/footer
            exact_bq_line = "> " + ("a" * 448)  # 450 raw chars, 448 inner chars
            quoted_fence = "> ```bash\n> " + ("f" * 700) + "\n> ```"
            quoted_table = "> | " + ("t" * 700) + " |"
            quoted_heading = "> ### " + ("h" * 700)
            quoted_html = "> <summary>" + ("s" * 700) + "</summary>"
            quoted_footer = "> **المصادر:** " + ("u" * 700)
            ok_text = "\n".join(
                [exact_bq_line, quoted_fence, quoted_table, quoted_heading, quoted_html, quoted_footer]
            ) + "\n"
            errors_ok: list[str] = []
            verify_course.verify_blockquote_length(lesson, ok_text, root, errors_ok)
            self.assertEqual(errors_ok, [])

            # Single blockquote line over 450 chars (451 raw chars, 449 inner chars -> only line error)
            over_bq_line = "> " + ("b" * 449) + "\n"
            errors_line: list[str] = []
            verify_course.verify_blockquote_length(lesson, over_bq_line, root, errors_line)
            self.assertEqual(len(errors_line), 1)
            self.assertIn("level-06-sec/01-auth.md:1", errors_line[0])
            self.assertIn("blockquote line has 451 chars", errors_line[0])

            # Quoted bullet boundary: 500 chars OK, 501 chars flagged
            exact_qbullet = "> - " + ("c" * 496) + "\n"  # 500 raw chars, 498 inner chars
            errors_qb_ok: list[str] = []
            verify_course.verify_blockquote_length(lesson, exact_qbullet, root, errors_qb_ok)
            self.assertEqual(errors_qb_ok, [])

            over_qbullet = "> - " + ("d" * 497) + "\n"  # 501 raw chars, 499 inner chars
            errors_qb_over: list[str] = []
            verify_course.verify_blockquote_length(lesson, over_qbullet, root, errors_qb_over)
            self.assertEqual(len(errors_qb_over), 1)
            self.assertIn("quoted bullet has 501 chars", errors_qb_over[0])

            # Contiguous blockquote block: two 301-char inner lines -> joined 603 chars -> block error only
            over_block = "> " + ("e" * 301) + "\n> " + ("f" * 301) + "\n"
            errors_block: list[str] = []
            verify_course.verify_blockquote_length(lesson, over_block, root, errors_block)
            self.assertEqual(len(errors_block), 1)
            self.assertIn("level-06-sec/01-auth.md:1-2", errors_block[0])
            self.assertIn("blockquote block has 603 chars", errors_block[0])

            # Zero disables individual caps independently
            errors_disabled: list[str] = []
            verify_course.verify_blockquote_length(
                lesson,
                over_bq_line + "\n" + over_qbullet + "\n" + over_block,
                root,
                errors_disabled,
                max_line_chars=0,
                max_bullet_chars=0,
                max_block_chars=0,
            )
            self.assertEqual(errors_disabled, [])

    def test_readme_prose_bullet_and_blockquote_enforcement_and_cli_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            root_readme = root / "README.md"
            level_readme = root / "level-01-foundations" / "README.md"
            level_readme.parent.mkdir(parents=True)

            root_readme.write_text(
                "# Course\n\n"
                + ("p" * 230)
                + "\n"
                + ("q" * 230)
                + "\n\n"
                + "- "
                + ("b" * 600)
                + "\n\n"
                + "> "
                + ("x" * 450)
                + "\n> "
                + ("y" * 200)
                + "\n",
                encoding="utf-8",
            )
            level_readme.write_text(
                "# Level 1\n\n> - " + ("z" * 598) + "\n",
                encoding="utf-8",
            )

            # Direct verifier checks on READMEs
            errors: list[str] = []
            root_text = root_readme.read_text(encoding="utf-8")
            verify_course.verify_lesson_prose_length(root_readme, root_text, root, errors)
            verify_course.verify_lesson_bullet_length(root_readme, root_text, root, errors)
            verify_course.verify_blockquote_length(root_readme, root_text, root, errors)
            verify_course.verify_blockquote_length(
                level_readme, level_readme.read_text(encoding="utf-8"), root, errors
            )
            self.assertTrue(any("README.md:3-4: README prose paragraph has 461 chars" in e for e in errors), errors)
            self.assertTrue(any("README.md:6: README bullet has 602 chars" in e for e in errors), errors)
            self.assertTrue(any("README.md:8: README blockquote line has 452 chars" in e for e in errors), errors)
            self.assertTrue(any("README.md:8-9: README blockquote block has 651 chars" in e for e in errors), errors)
            self.assertTrue(
                any("level-01-foundations/README.md:3: level README quoted bullet has 602 chars" in e for e in errors),
                errors,
            )

            # CLI flags --max-blockquote-line-chars=0 and --max-blockquote-block-chars=0 disable blockquote checks
            clean_root = root / "cli_check"
            clean_root.mkdir()
            (clean_root / "README.md").write_text(
                "# Clean\n\n> " + ("w" * 460) + "\n> " + ("v" * 200) + "\n",
                encoding="utf-8",
            )
            rc_fail = verify_course.main(["--root", str(clean_root)])
            self.assertEqual(rc_fail, 1)
            rc_pass = verify_course.main(
                [
                    "--root",
                    str(clean_root),
                    "--max-blockquote-line-chars",
                    "0",
                    "--max-blockquote-block-chars",
                    "0",
                ]
            )
            self.assertEqual(rc_pass, 0)

    def test_closing_takeaway_length_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "05-lifetimes.md"
            lesson.parent.mkdir(parents=True)

            body_bullet_500 = "- " + ("m" * 498)  # 500 chars above --- (allowed for body bullets)
            exact_takeaway = "- " + ("k" * 398)   # 400 chars below ---
            over_takeaway = "- " + ("z" * 399)    # 401 chars below ---

            text_ok = (
                f"{body_bullet_500}\n\n"
                "---\n\n"
                f"{exact_takeaway}\n\n"
                "**المصادر:** [Rust](https://doc.rust-lang.org/)\n"
            )
            errors_ok: list[str] = []
            verify_course.verify_closing_takeaway_length(lesson, text_ok, root, errors_ok)
            self.assertEqual(errors_ok, [])

            text_bad = (
                f"{body_bullet_500}\n\n"
                "---\n\n"
                f"{over_takeaway}\n\n"
                "**المصادر:** [Rust](https://doc.rust-lang.org/)\n"
            )
            errors_bad: list[str] = []
            verify_course.verify_closing_takeaway_length(lesson, text_bad, root, errors_bad)
            self.assertEqual(len(errors_bad), 1)
            self.assertIn("401 chars", errors_bad[0])

    def test_post_table_duplication_detection_and_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-sec" / "06-dos.md"
            lesson.parent.mkdir(parents=True)

            table = (
                "| الهجوم | الحماية |\n"
                "|---|---|\n"
                "| `AES-CBC` غير المصادَق وتفريغ `heapdump` | استبدال `AES-CBC` بـ `AEAD` (`AES-256-GCM`) وتعطيل `actuator` و `pprof` في الإنتاج |\n"
            )
            dup_bullet = (
                "- **حظر `AES-CBC` وتعطيل `heapdump`:** استبدل `AES-CBC` بـ `AEAD` (`AES-256-GCM`) "
                "وعطّل `actuator` و `pprof` في الإنتاج.\n"
            )
            non_dup_bullet = (
                "- **ملاحظة معمارية منفصلة:** راجع فصل مراقبة الأداء لاختيار أداة القياس المناسبة لبيئة الاختبار.\n"
            )

            # Duplicate within 4 lines below table -> flagged
            errors_dup: list[str] = []
            verify_course.verify_post_table_duplication(
                lesson, f"{table}\n{dup_bullet}", root, errors_dup
            )
            self.assertEqual(len(errors_dup), 1)
            self.assertIn("post-table bullet duplicates preceding table", errors_dup[0])

            # Non-duplicative bullet -> passes
            errors_clean: list[str] = []
            verify_course.verify_post_table_duplication(
                lesson, f"{table}\n{non_dup_bullet}", root, errors_clean
            )
            self.assertEqual(errors_clean, [])

            # Bullet separated by heading -> passes
            errors_heading: list[str] = []
            verify_course.verify_post_table_duplication(
                lesson, f"{table}\n### قسم جديد\n{dup_bullet}", root, errors_heading
            )
            self.assertEqual(errors_heading, [])

            # Bullet more than 4 lines below table -> passes
            errors_far: list[str] = []
            verify_course.verify_post_table_duplication(
                lesson, f"{table}\n\n\n\n\n{dup_bullet}", root, errors_far
            )
            self.assertEqual(errors_far, [])

            # Disabled -> passes
            errors_disabled: list[str] = []
            verify_course.verify_post_table_duplication(
                lesson, f"{table}\n{dup_bullet}", root, errors_disabled, enabled=False
            )
            self.assertEqual(errors_disabled, [])

    def test_cli_flags_enforce_by_default_and_disable_with_zero_or_no_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "README.md").write_text(
                "# Course\n\n- [عنوان الدرس](level-01-foundations/01-demo.md)\n",
                encoding="utf-8",
            )
            (root / "examples" / "demo").mkdir(parents=True)
            (root / "examples" / "demo" / "README.md").write_text("# Demo\n", encoding="utf-8")
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            body = (
                ("p" * 460) + "\n\n"
                "- " + ("b" * 610) + "\n\n"
                "| الهجوم | الحماية |\n"
                "|---|---|\n"
                "| `AES-CBC` غير المصادَق وتفريغ `heapdump` | استبدال `AES-CBC` بالتشفير المصادَق `AEAD` (`AES-256-GCM`) وتعطيل `actuator` و `pprof` في الإنتاج |\n\n"
                "- **حظر `AES-CBC` وتعطيل `heapdump`:** استبدل `AES-CBC` بـ `AEAD` (`AES-256-GCM`) وعطّل `actuator` و `pprof` في الإنتاج."
            )
            closing = "- " + ("t" * 410) + "\n- خلاصة ثانية قصيرة.\n"
            lesson.write_text(self._minimal_lesson(body, closing=closing), encoding="utf-8")

            stdout_def, stderr_def = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_def), contextlib.redirect_stderr(stderr_def):
                rc_def = verify_course.main(["--root", str(root)])
            self.assertEqual(rc_def, 1)
            err_text = stderr_def.getvalue()
            self.assertIn("lesson prose paragraph has 460 chars", err_text)
            self.assertIn("lesson bullet has 612 chars", err_text)
            self.assertIn("closing takeaway bullet has 412 chars", err_text)
            self.assertIn("post-table bullet duplicates preceding table", err_text)

            stdout_off, stderr_off = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_off), contextlib.redirect_stderr(stderr_off):
                rc_off = verify_course.main(
                    [
                        "--root",
                        str(root),
                        "--max-lesson-bullet-chars",
                        "0",
                        "--max-lesson-prose-chars",
                        "0",
                        "--max-closing-takeaway-chars",
                        "0",
                        "--no-check-post-table-duplication",
                    ]
                )
            self.assertEqual(rc_off, 0, f"Unexpected errors: {stderr_off.getvalue()}")

if __name__ == "__main__":
    unittest.main()
