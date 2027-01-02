#!/usr/bin/env python3
"""Focused unit tests split from `test_markdown_checks.py` (part 02)."""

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


class TestRustBlockLengthGuardrail(unittest.TestCase):
    def _make_block(self, root: pathlib.Path, lines: list[str], start_line: int = 10) -> verify_course.CodeBlock:
        lesson = root / "level-05-web-and-databases" / "01c-graphql-in-rust-and-security.md"
        lesson.parent.mkdir(parents=True, exist_ok=True)
        return verify_course.CodeBlock(
            file_path=lesson,
            line_no=start_line,
            fence_len=3,
            info="rust",
            body="\n".join(lines),
        )

    def test_block_at_exact_limit_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lines = [f"let x_{i} = {i};" for i in range(25)]
            block = self._make_block(root, lines)
            errors: list[str] = []
            self.assertEqual(verify_course.DEFAULT_MAX_RUST_BLOCK_LINES, 0)
            verify_course.verify_rust_block_length(block, root, errors)
            self.assertEqual(errors, [])

    def test_block_exceeding_explicit_limit_fails_with_file_and_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lines = [f"let x_{i} = {i};" for i in range(16)]
            block = self._make_block(root, lines, start_line=42)
            errors: list[str] = []
            verify_course.verify_rust_block_length(block, root, errors, max_lines=15)
            self.assertEqual(len(errors), 1)
            self.assertIn("level-05-web-and-databases/01c-graphql-in-rust-and-security.md:42", errors[0])
            self.assertIn("16 lines", errors[0])
            self.assertIn("15 lines", errors[0])

    def test_non_positive_max_lines_disables_cap_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lines = [f"let x_{i} = {i};" for i in range(24)]
            block = self._make_block(root, lines, start_line=20)
            for disabled_cap in (0, -5):
                errors: list[str] = []
                verify_course.verify_rust_block_length(block, root, errors, max_lines=disabled_cap)
                self.assertEqual(errors, [])

    def test_external_skipped_block_enforced_when_explicit_max_rust_block_lines_passed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "demo" / "src" / "lib.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")

            lesson = root / "level-05-web-and-databases" / "99-demo.md"
            lesson.parent.mkdir(parents=True)
            big_external = "\n".join(
                ["// [خارجي: يتطلب async-graphql]", "fn demo() {"]
                + [f"    let _v{i} = {i};" for i in range(16)]
                + ["}"]
            )
            lesson.write_text(
                "# 5.99\n\n"
                "> **خريطة الدرس:** خريطة موجزة.\n\n"
                "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
                "## مثال عملي\n\n"
                "يشرح هذا المثال كيف نتحقق من البنية الأساسية قبل الانتقال إلى الملحق.\n\n"
                "```rust\n"
                "fn main() {\n"
                "    let mut total = 0u64;\n"
                "    for step in 1..=5 {\n"
                "        total += step;\n"
                "    }\n"
                "    let header = \"content-type: application/json\";\n"
                "    let has_json = header.contains(\"json\");\n"
                "    let status = if has_json && total == 15 { 200 } else { 400 };\n"
                "    let summary = format!(\"status={status} total={total}\");\n"
                "    assert_eq!(status, 200);\n"
                "    println!(\"{summary}\");\n"
                "    // status=200 total=15\n"
                "}\n"
                "```\n\n"
                "يبقى المثال واضحًا ومباشرًا لتوضيح السلوك المطلوب.\n\n"
                "### خطأ قريب\n\n"
                "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
                "## خطأ شائع\n\n"
                "## توقّع النتيجة\n\n"
                "## تحدي\n\n"
                "<details><summary>الحل</summary>ok</details>\n\n"
                "## ملحق: تحصين\n\n"
                "فقرة أولى توضيحية.\n"
                "فقرة ثانية توضيحية.\n"
                "فقرة ثالثة توضيحية.\n\n"
                f"```rust\n{big_external}\n```\n\n"
                "شرح مختصر للمثال المطوّل.\n\n"
                "---\n\n"
                "- نقطة أولى.\n"
                "- نقطة ثانية.\n\n"
                "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n",
                encoding="utf-8",
            )
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_fail = verify_course.main(
                    ["--root", str(root), "--skip-compile", "--no-check-starter-fail", "--max-rust-block-lines", "15"]
                )
            self.assertEqual(rc_fail, 1)
            self.assertIn("19 lines", stderr_buf.getvalue())

            stderr_disabled = io.StringIO()
            with contextlib.redirect_stderr(stderr_disabled):
                rc_disabled = verify_course.main(
                    ["--root", str(root), "--skip-compile", "--no-check-starter-fail", "--max-rust-block-lines", "0"]
                )
            self.assertNotIn("cli-arg lint", stderr_disabled.getvalue())
            self.assertNotIn("rust-block-length lint", stderr_disabled.getvalue())
            self.assertEqual(rc_disabled, 0, stderr_disabled.getvalue())

class TestConsecutiveRustBlockWallsGuardrail(unittest.TestCase):
    def _rust_block_lines(self, count: int, prefix: str = "x") -> str:
        body = "\n".join(f"    let _{prefix}{i} = {i};" for i in range(max(count - 2, 1)))
        return f"```rust\nfn main() {{\n{body}\n}}\n```"

    def _wrap_lesson(self, body: str) -> str:
        return (
            "# 5.99\n\n"
            "> **خريطة الدرس:** خريطة موجزة.\n\n"
            "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
            "## مثال عملي\n\n"
            f"{body}\n\n"
            "### خطأ قريب\n\n"
            "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
            "## خطأ شائع\n\n"
            "## توقّع النتيجة\n\n"
            "## تحدي\n\n"
            "<details><summary>الحل</summary>ok</details>\n\n"
            "## ملحق: تحصين\n\n"
            "تفاصيل متقدّمة.\n\n"
            "---\n\n"
            "- نقطة أولى.\n"
            "- نقطة ثانية.\n\n"
            "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n"
        )

    def test_interleaved_substantive_prose_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "99-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._wrap_lesson(
                f"{self._rust_block_lines(60, 'a')}\n\n"
                "### نقطة فحص\n\n"
                "- **الثابت الأول:** يتحقق من الحد الأقصى قبل التخصيص.\n"
                "- **الثابت الثاني:** يرفض المدخلات الفارغة مبكرًا.\n"
                "- **متى يفشل؟** عند تجاوز الميزانية المحددة.\n\n"
                f"{self._rust_block_lines(60, 'b')}"
            )
            blocks = [
                b for b in verify_course.extract_fenced_blocks(lesson, text)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            errors: list[str] = []
            verify_course.verify_consecutive_rust_block_walls(lesson, text, blocks, root, errors)
            self.assertEqual(errors, [])

    def test_stacked_blocks_with_heading_and_short_prose_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "99-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._wrap_lesson(
                f"{self._rust_block_lines(60, 'a')}\n\n"
                "### الجزء الثاني\n\n"
                "جملة واحدة فقط لا تكفي لكسر جدار الكود.\n\n"
                f"{self._rust_block_lines(60, 'b')}"
            )
            blocks = [
                b for b in verify_course.extract_fenced_blocks(lesson, text)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            errors: list[str] = []
            verify_course.verify_consecutive_rust_block_walls(lesson, text, blocks, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("level-05-web-and-databases/99-demo.md:", errors[0])
            self.assertIn("2 blocks", errors[0])
            self.assertIn("120 lines", errors[0])
            self.assertIn("100 lines", errors[0])
            self.assertIn("3 substantive prose lines", errors[0])

    def test_non_rust_fence_and_table_separator_do_not_count_as_prose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "99-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._wrap_lesson(
                f"{self._rust_block_lines(55, 'a')}\n\n"
                "```text\nline 1\nline 2\nline 3\nline 4\n```\n\n"
                "| الحقل | القيمة |\n"
                "| --- | --- |\n"
                "| الحد | 100 |\n\n"
                f"{self._rust_block_lines(55, 'b')}"
            )
            blocks = [
                b for b in verify_course.extract_fenced_blocks(lesson, text)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            errors: list[str] = []
            verify_course.verify_consecutive_rust_block_walls(lesson, text, blocks, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("110 lines", errors[0])

    def test_stacked_blocks_at_exact_limit_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "99-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._wrap_lesson(
                f"{self._rust_block_lines(50, 'a')}\n\n"
                "### تابع\n\n"
                f"{self._rust_block_lines(50, 'b')}"
            )
            blocks = [
                b for b in verify_course.extract_fenced_blocks(lesson, text)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            errors: list[str] = []
            verify_course.verify_consecutive_rust_block_walls(lesson, text, blocks, root, errors)
            self.assertEqual(errors, [])

    def test_external_skipped_blocks_enforced_and_cli_disable_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "demo" / "src" / "lib.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")

            lesson = root / "level-05-web-and-databases" / "99-demo.md"
            lesson.parent.mkdir(parents=True)
            ext_a = "\n".join(
                ["// [خارجي: يتطلب axum]", "fn demo_a() {"]
                + [f"    let _a{i} = {i};" for i in range(53)]
                + ["}"]
            )
            ext_b = "\n".join(
                ["// [خارجي: يتطلب axum]", "fn demo_b() {"]
                + [f"    let _b{i} = {i};" for i in range(53)]
                + ["}"]
            )
            lesson.write_text(
                self._wrap_lesson(
                    "كيف ننظّم أمثلة الشيفرة الطويلة دون إرباك القارئ؟\n\n"
                    "يشبه هذا التنظيم تقسيم النص الطويل إلى فقرات واضحة بين أمثلة الكود.\n\n"
                    "```rust\n"
                    "fn main() {\n"
                    "    let mut total = 0u64;\n"
                    "    for step in 1..=5 {\n"
                    "        total += step;\n"
                    "    }\n"
                    "    let header = \"content-type: application/json\";\n"
                    "    let has_json = header.contains(\"json\");\n"
                    "    let status = if has_json && total == 15 { 200 } else { 400 };\n"
                    "    let summary = format!(\"status={status} total={total}\");\n"
                    "    assert_eq!(status, 200);\n"
                    "    println!(\"{summary}\");\n"
                    "    // status=200 total=15\n"
                    "}\n"
                    "```\n\n"
                    "يبيّن هذا السطر التهيئة الأساسية للمثال ويفصل المقدّمة بوضوح قبل الانتقال إلى الملحق.\n\n"
                    "## توقّع النتيجة\n\n"
                    "سطر تمهيدي أول.\n"
                    "سطر تمهيدي ثانٍ.\n"
                    "سطر تمهيدي ثالث.\n\n"
                    f"```rust\n{ext_a}\n```\n\n"
                    "شرح قصير لما ينفّذه الجزء الأول.\n\n"
                    "### متابعة\n\n"
                    "سطر واحد.\n\n"
                    f"```rust\n{ext_b}\n```\n\n"
                    "شرح قصير لما ينفّذه الجزء الثاني.\n\n"
                    "## ملحق: تحصين\n\n"
                    "تفاصيل متقدّمة."
                ),
                encoding="utf-8",
            )

            rc_zero_rejected = verify_course.main(["--root", str(root), "--max-rust-block-lines", "0"])
            self.assertEqual(rc_zero_rejected, 1)

            rc_fail = verify_course.main(["--root", str(root), "--max-rust-block-lines", "60"])
            self.assertEqual(rc_fail, 1)

            rc_disabled = verify_course.main(
                [
                    "--root",
                    str(root),
                    "--max-rust-block-lines",
                    "60",
                    "--max-consecutive-rust-lines",
                    "0",
                ]
            )
            self.assertEqual(rc_disabled, 0)

            rc_relaxed_prose = verify_course.main(
                [
                    "--root",
                    str(root),
                    "--max-rust-block-lines",
                    "60",
                    "--min-interleaved-prose-lines",
                    "1",
                ]
            )
            self.assertEqual(rc_relaxed_prose, 0)

class TestLenMetaAndTableRowGuardrails(unittest.TestCase):
    def _minimal_lesson(self, preamble: str, body_extra: str = "") -> str:
        return (
            f"# 1.1\n\n{preamble}\n"
            "**خريطة الدرس:** خريطة موجزة.\n\n"
            f"## مثال عملي\n\n{body_extra}\n"
            "### خطأ قريب\n\n"
            "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
            "## خطأ شائع\n\n"
            "## توقّع النتيجة\n\n"
            "## تحدي\n\n"
            "<details><summary>الحل</summary>ok</details>\n\n"
            "---\n\n"
            "- نقطة أولى.\n"
            "- نقطة ثانية.\n\n"
            "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n"
        )

    def test_opening_meta_announcement_before_roadmap_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._minimal_lesson("في هذا الدرس ستتعلّم كل شيء عن المتغيرات.\n")
            errors: list[str] = []
            verify_course.verify_len_structure(lesson, text, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("في هذا الدرس", errors[0])

    def test_direct_opening_and_body_phrase_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._minimal_lesson(
                "المتغير في Rust ثابت افتراضيًا.\n",
                body_extra="في هذا الدرس نستخدم هذا المثال فقط داخل المتن.\n",
            )
            errors: list[str] = []
            verify_course.verify_len_structure(lesson, text, root, errors)
            self.assertEqual(errors, [])

    def test_readme_table_row_length_enforced_only_on_target_readmes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel_str in ("README.md", "examples/README.md", "exercises/README.md"):
                path = root / rel_str
                path.parent.mkdir(parents=True, exist_ok=True)
                exact = "| " + ("a" * (verify_course.DEFAULT_MAX_README_TABLE_ROW_CHARS - 4)) + " |"
                over = "| " + ("a" * (verify_course.DEFAULT_MAX_README_TABLE_ROW_CHARS - 3)) + " |"
                errors_ok: list[str] = []
                verify_course.verify_readme_table_row_length(path, f"{exact}\n", root, errors_ok)
                self.assertEqual(errors_ok, [])
                errors_fail: list[str] = []
                verify_course.verify_readme_table_row_length(path, f"{over}\n", root, errors_fail)
                self.assertEqual(len(errors_fail), 1)
                self.assertIn(f"{rel_str}:1", errors_fail[0])
                self.assertIn("601 chars", errors_fail[0])

            other = root / "level-01-foundations" / "README.md"
            other.parent.mkdir(parents=True, exist_ok=True)
            errors_other: list[str] = []
            verify_course.verify_readme_table_row_length(other, "| " + ("x" * 700) + " |\n", root, errors_other)
            self.assertEqual(errors_other, [])

class TestMarkdownBoldDelimiters(unittest.TestCase):
    def _check(self, text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-09-networking-crypto-and-pqc" / "sample.md"
            md.parent.mkdir(parents=True, exist_ok=True)
            md.write_text(text, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_markdown_bold_delimiters(md, text, root, errors)
            return errors

    def test_glued_arabic_bold_before_backtick_quote_and_paren_fails(self) -> None:
        text = (
            "1. اعتمد **`sha2 0.11`** و**`hmac 0.13`**؛\n"
            '2. استخدم و**"قيمة"** هنا.\n'
            "3. تحقق من و**(شرط)** أيضًا.\n"
        )
        errors = self._check(text)
        self.assertEqual(len(errors), 3)
        self.assertIn(":1:", errors[0])
        self.assertIn("CommonMark 0.31.2 §6.2", errors[0])
        self.assertIn(":2:", errors[1])
        self.assertIn(":3:", errors[2])

    def test_valid_closing_bold_before_punctuation_passes(self) -> None:
        text = (
            "استخدم **نص**، ثم **foo**: وأيضًا **`code`**؛ و **\"مقتبس\"**.\n"
            "التحقق من **`sha2 0.11`** و **`hmac 0.13`**؛ و **`e_shstrndx < e_shnum`**.\n"
        )
        self.assertEqual(self._check(text), [])

    def test_inline_code_and_backslash_escapes_are_ignored(self) -> None:
        text = (
            "مثال داخل كود سطري: `و**foo**` وأيضًا ``و**`bar`**``.\n"
            "وهروب شرطة مائلة: و\\**`escaped`** و **`valid`**.\n"
        )
        self.assertEqual(self._check(text), [])

    def test_fenced_code_blocks_are_ignored(self) -> None:
        text = (
            "```markdown\n"
            "و**`hmac 0.13`**؛\n"
            "```\n"
            "نص عادي مع **`hmac 0.13`**؛\n"
        )
        self.assertEqual(self._check(text), [])

    def test_multiple_bold_spans_on_single_line_preserve_state(self) -> None:
        text = (
            "أولًا **`a`**؛ و**`b`**؛ و**`c`**، ثم **صحيح**: انتهى.\n"
        )
        errors = self._check(text)
        self.assertEqual(len(errors), 2)
        self.assertIn("`b`", errors[0])
        self.assertIn("`c`", errors[1])

    def test_main_enforces_glued_bold_lint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "demo" / "src" / "lib.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")

            lesson = root / "level-09-networking-crypto-and-pqc" / "99-bold.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "# 9.99\n\n"
                "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
                "## مثال عملي\n\n"
                "و**`hmac 0.13`**؛\n\n"
                "### خطأ قريب\n\n"
                "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
                "## خطأ شائع\n\n"
                "## توقّع النتيجة\n\n"
                "## تحدي\n\n"
                "<details><summary>الحل</summary>ok</details>\n\n"
                "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n",
                encoding="utf-8",
            )
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = verify_course.main(["--root", str(root)])
            self.assertEqual(rc, 1)
            self.assertIn("glued bold delimiter", stderr_buf.getvalue())

class TestDefaultAllLevelSourceUrls(unittest.TestCase):
    def test_verify_source_urls_defaults_to_all_12_levels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for level_num in range(1, 13):
                lesson = root / f"level-{level_num:02d}-topic" / "01-lesson.md"
                lesson.parent.mkdir(parents=True, exist_ok=True)
                text = "**المصادر:** Plain text without https link\n"
                lesson.write_text(text, encoding="utf-8")
                errors: list[str] = []
                verify_course.verify_source_urls(lesson, text, root, errors)
                self.assertEqual(
                    len(errors),
                    1,
                    f"expected default source URL enforcement for level-{level_num:02d}",
                )

    def test_main_enforces_level_12_source_urls_without_strict_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "demo" / "src" / "lib.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")

            lesson = root / "level-12-formal-verification-and-capstone" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "# 12.1\n\n"
                "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
                "## مثال عملي\n\n"
                "### خطأ قريب\n\n"
                "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
                "## خطأ شائع\n\n"
                "## توقّع النتيجة\n\n"
                "## تحدي\n\n"
                "<details><summary>الحل</summary>ok</details>\n\n"
                "**المصادر:** The Rust Book (plain text)\n",
                encoding="utf-8",
            )
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = verify_course.main(["--root", str(root)])
            self.assertEqual(rc, 1)
            self.assertIn("clickable https:// Markdown link", stderr_buf.getvalue())

class TestAdjacentFencedBlocksGuardrail(unittest.TestCase):
    def _wrap_lesson(self, body: str) -> str:
        return (
            "# 3.99\n\n"
            "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
            "## مثال عملي\n\n"
            f"{body}\n\n"
            "### خطأ قريب\n\n"
            "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
            "## خطأ شائع\n\n"
            "## توقّع النتيجة\n\n"
            "## تحدي\n\n"
            "<details><summary>الحل</summary>ok</details>\n\n"
            "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n"
        )

    def test_zero_prose_pairs_across_languages_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._wrap_lesson(
                "```rust\nfn main() {}\n```\n\n"
                "```rust\nfn main() {}\n```\n\n"
                "جملة فاصلة واضحة.\n\n"
                "```toml\n[package]\nname = \"a\"\n```\n\n"
                "```toml\n[dependencies]\n```\n\n"
                "جملة فاصلة أخرى.\n\n"
                "```rust\nfn main() {}\n```\n\n"
                "```bash\ncargo test\n```"
            )
            blocks = verify_course.extract_fenced_blocks(lesson, text)
            errors: list[str] = []
            verify_course.verify_adjacent_fenced_blocks(lesson, text, blocks, root, errors)
            self.assertEqual(len(errors), 3)
            self.assertIn("(rust -> rust)", errors[0])
            self.assertIn("(toml -> toml)", errors[1])
            self.assertIn("(rust -> bash)", errors[2])

    def test_prose_or_heading_between_fenced_blocks_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling" / "02-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._wrap_lesson(
                "```rust\nfn main() {}\n```\n\n"
                "يشرح المقطع التالي أمر التشغيل:\n\n"
                "```bash\ncargo test\n```\n\n"
                "### تهيئة الاعتماديات\n\n"
                "```toml\n[dependencies]\n```"
            )
            blocks = verify_course.extract_fenced_blocks(lesson, text)
            errors: list[str] = []
            verify_course.verify_adjacent_fenced_blocks(lesson, text, blocks, root, errors)
            self.assertEqual(errors, [])

    def test_hr_or_details_wrapper_only_still_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling" / "03-demo.md"
            lesson.parent.mkdir(parents=True)
            text = self._wrap_lesson(
                "```toml\n[workspace]\n```\n\n"
                "---\n\n"
                "```bash\ncargo check\n```"
            )
            blocks = verify_course.extract_fenced_blocks(lesson, text)
            errors: list[str] = []
            verify_course.verify_adjacent_fenced_blocks(lesson, text, blocks, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("(toml -> bash)", errors[0])

    def test_main_enforces_adjacent_fenced_blocks_on_lessons(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "demo" / "src" / "lib.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")

            lesson = root / "level-03-tooling" / "04-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                self._wrap_lesson("```toml\n[package]\n```\n\n```bash\ncargo check\n```"),
                encoding="utf-8",
            )
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = verify_course.main(["--root", str(root)])
            self.assertEqual(rc, 1)
            self.assertIn("adjacent fenced code blocks (toml -> bash)", stderr_buf.getvalue())

if __name__ == "__main__":
    unittest.main()
