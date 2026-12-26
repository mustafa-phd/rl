#!/usr/bin/env python3
"""Focused unit tests split from `test_markdown_checks.py` (part 03)."""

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


class TestLessonAndLevelReadmeTableRowGuardrail(unittest.TestCase):
    def test_lesson_and_level_readme_enforce_550_char_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel_str, expected_label in (
                ("level-06-web/01-auth.md", "lesson"),
                ("level-06-web/README.md", "level README"),
            ):
                path = root / rel_str
                path.parent.mkdir(parents=True, exist_ok=True)
                exact = "| " + ("a" * (verify_course.DEFAULT_MAX_LESSON_TABLE_ROW_CHARS - 4)) + " |"
                over = "| " + ("a" * (verify_course.DEFAULT_MAX_LESSON_TABLE_ROW_CHARS - 3)) + " |"

                errors_ok: list[str] = []
                verify_course.verify_lesson_table_row_length(path, f"{exact}\n", root, errors_ok)
                self.assertEqual(errors_ok, [])

                errors_fail: list[str] = []
                verify_course.verify_lesson_table_row_length(path, f"{over}\n", root, errors_fail)
                self.assertEqual(len(errors_fail), 1)
                self.assertIn(f"{rel_str}:1: {expected_label} table row has 551 chars", errors_fail[0])

    def test_fenced_pipe_lines_and_root_readme_ignored_by_lesson_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web" / "02-authz.md"
            lesson.parent.mkdir(parents=True)
            long_pipe = "| " + ("x" * 700) + " |"
            text = f"```markdown\n{long_pipe}\n```\n~~~\n{long_pipe}\n~~~\n"
            errors: list[str] = []
            verify_course.verify_lesson_table_row_length(lesson, text, root, errors)
            self.assertEqual(errors, [])

            root_readme = root / "README.md"
            verify_course.verify_lesson_table_row_length(root_readme, f"{long_pipe}\n", root, errors)
            self.assertEqual(errors, [])

    def test_closing_fence_with_trailing_whitespace_and_longer_fence_does_not_fail_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-06-web" / "03-fence.md"
            lesson.parent.mkdir(parents=True)
            over = "| " + ("x" * 600) + " |"
            text = (
                "```rust\n"
                "fn main() {}\n"
                "```   \t\n"
                f"{over}\n"
                "~~~\n"
                "ignored\n"
                "~~~~  \n"
                f"{over}\n"
            )
            errors: list[str] = []
            verify_course.verify_lesson_table_row_length(lesson, text, root, errors)
            self.assertEqual(len(errors), 2)
            self.assertIn(":4:", errors[0])
            self.assertIn(":8:", errors[1])

    def test_main_enforces_lesson_and_level_readme_table_limits_and_cli_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            level_readme = root / "level-06-web" / "README.md"
            level_readme.parent.mkdir(parents=True)
            over_row = "| " + ("a" * 548) + " |"
            level_readme.write_text(
                f"# Level 6\n\n| Col |\n| --- |\n{over_row}\n",
                encoding="utf-8",
            )
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc_fail = verify_course.main(["--root", str(root)])
            self.assertEqual(rc_fail, 1)
            self.assertIn("level-06-web/README.md:5: level README table row", stderr_buf.getvalue())

            stdout_ok, stderr_ok = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_ok), contextlib.redirect_stderr(stderr_ok):
                rc_relaxed = verify_course.main(
                    ["--root", str(root), "--max-lesson-table-row-chars", "600"]
                )
            self.assertEqual(rc_relaxed, 0)

            stdout_off, stderr_off = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_off), contextlib.redirect_stderr(stderr_off):
                rc_disabled = verify_course.main(
                    ["--root", str(root), "--max-lesson-table-row-chars", "0"]
                )
            self.assertEqual(rc_disabled, 0)

class TestHeadingTableSpacingGuardrail(unittest.TestCase):
    def test_heading_immediately_before_table_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-04-concurrency-and-tokio" / "05-demo.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "## المقارنة\n"
                "| العنصر | الوصف |\n"
                "| --- | --- |\n"
                "| A | B |\n"
            )
            errors: list[str] = []
            verify_course.verify_heading_table_spacing(lesson, text, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("level-04-concurrency-and-tokio/05-demo.md:1-2", errors[0])

    def test_blank_line_prose_and_fenced_blocks_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = root / "README.md"
            text = (
                "## جدول صحيح\n\n"
                "| العنصر | الوصف |\n"
                "| --- | --- |\n"
                "| A | B |\n\n"
                "```markdown\n"
                "## عنوان داخل كود\n"
                "| عمود |\n"
                "```\n\n"
                "~~~markdown\n"
                "### عنوان داخل tilde\n"
                "| عمود |\n"
                "~~~\n"
            )
            errors: list[str] = []
            verify_course.verify_heading_table_spacing(readme, text, root, errors)
            self.assertEqual(errors, [])

    def test_main_enforces_heading_table_spacing_across_markdown_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = root / "README.md"
            readme.write_text(
                "# Title\n\n"
                "## الجدول\n"
                "| عمود |\n"
                "| --- |\n"
                "| قيمة |\n",
                encoding="utf-8",
            )
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = verify_course.main(["--root", str(root)])
            self.assertEqual(rc, 1)
            self.assertIn("README.md:3-4: Markdown heading is immediately followed", stderr_buf.getvalue())

    def test_closing_fence_with_trailing_spaces_tabs_and_longer_fence_still_detects_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-04-concurrency-and-tokio" / "06-fence.md"
            lesson.parent.mkdir(parents=True)
            text = (
                "```rust\n"
                "fn main() {}\n"
                "```  \t \n"
                "## عنوان بعد السياج\n"
                "| عمود |\n"
                "~~~text\n"
                "## داخل سياج\n"
                "| صف |\n"
                "~~~~\t\n"
                "### عنوان ثانٍ\n"
                "| صف ثانٍ |\n"
            )
            errors: list[str] = []
            verify_course.verify_heading_table_spacing(lesson, text, root, errors)
            self.assertEqual(len(errors), 2)
            self.assertIn(":4-5:", errors[0])
            self.assertIn(":10-11:", errors[1])

class TestCommonMarkFenceAndCommentHelpers(unittest.TestCase):
    def test_parse_fence_open_and_close_commonmark_edge_cases(self) -> None:
        self.assertEqual(verify_course._parse_fence_open("   ```rust,no_run"), ("`", 3, "rust,no_run"))
        self.assertEqual(verify_course._parse_fence_open("~~~~markdown `ok`"), ("~", 4, "markdown `ok`"))
        # CommonMark forbids backticks in backtick fence info strings.
        self.assertIsNone(verify_course._parse_fence_open("```inline```"))
        self.assertTrue(verify_course._is_fence_close("```   \t", "`", 3))
        self.assertTrue(verify_course._is_fence_close("`````  ", "`", 3))
        self.assertFalse(verify_course._is_fence_close("``", "`", 3))
        self.assertFalse(verify_course._is_fence_close("``` extra", "`", 3))
        self.assertFalse(verify_course._is_fence_close("~~~", "`", 3))

    def test_strip_line_comments_preserves_strings_raw_strings_chars_lifetimes_and_strips_nested_blocks(self) -> None:
        code = (
            "fn demo<'a, 'static_like>(s: &'a str) {\n"
            '    let u1 = "https://example.com//path"; // real comment\n'
            '    let u2 = r#"https://raw.example.com/*not comment*/"#;\n'
            '    let u3 = br#"http://bytes//ok"#;\n'
            '    let u4 = cr#"http://cstr//ok"#;\n'
            '    let u5 = b"b//ok"; let u6 = c"c//ok";\n'
            "    let slash = '/'; let quote = '\\''; let bslash = b'/';\n"
            "    let x = 1 /* outer /* nested */ still comment */ + 2;\n"
            "}\n"
        )
        stripped = verify_course.strip_line_comments(code)
        self.assertIn('"https://example.com//path"', stripped)
        self.assertNotIn("real comment", stripped)
        self.assertIn('r#"https://raw.example.com/*not comment*/"#', stripped)
        self.assertIn('br#"http://bytes//ok"#', stripped)
        self.assertIn('cr#"http://cstr//ok"#', stripped)
        self.assertIn('b"b//ok"', stripped)
        self.assertIn('c"c//ok"', stripped)
        self.assertIn("'/'", stripped)
        self.assertIn("'\\''", stripped)
        self.assertIn("b'/'", stripped)
        self.assertIn("&'a str", stripped)
        self.assertNotIn("nested", stripped)
        self.assertNotIn("still comment", stripped)
        self.assertIn("let x = 1", stripped)
        self.assertIn("+ 2;", stripped)
        # Line count is preserved.
        self.assertEqual(len(stripped.splitlines()), len(code.splitlines()))

class TestCourseExclusionsAndStandaloneFraming(unittest.TestCase):
    def test_all_forbidden_policy_regexes_match_and_ignore_benign_words(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            forbidden_samples = [
                ("wasm-bindgen", "WebAssembly"),
                ("wasm32", "WebAssembly"),
                ("wasi", "WebAssembly"),
                ("WebAssembly", "WebAssembly"),
                ("wasm-pack", "WebAssembly"),
                ("wasmtime", "WebAssembly"),
                ("wasmer", "WebAssembly"),
                ("wasm-opt", "WebAssembly"),
                ("wasm-tools", "WebAssembly"),
                ("bevy", "Game Development"),
                ("wgpu", "Game Development"),
                ("ggez", "Game Development"),
                ("macroquad", "Game Development"),
                ("fyrox", "Game Development"),
                ("tauri", "Desktop GUI"),
                ("gtk4", "Desktop GUI"),
                ("relm4", "Desktop GUI"),
                ("iced", "Desktop GUI"),
                ("egui", "Desktop GUI"),
                ("eframe", "Desktop GUI"),
                ("slint", "Desktop GUI"),
                ("fltk", "Desktop GUI"),
                ("dioxus-desktop", "Desktop GUI"),
                ("rusqlite", "rusqlite"),
                ("Windows Internals", "Windows Internals"),
                ("ntdll", "Windows Internals"),
                ("ntoskrnl", "Windows Internals"),
                ("winapi", "Windows Internals"),
                ("windows-sys", "Windows Internals"),
                ("windows-rs", "Windows Internals"),
                ("macOS XNU", "macOS XNU"),
                ("xnu", "macOS XNU"),
                ("mach_msg", "macOS XNU"),
                ("iokit", "macOS XNU"),
                ("kext", "macOS XNU"),
            ]
            for term, expected_category in forbidden_samples:
                errors: list[str] = []
                verify_course.verify_course_exclusions(lesson, f"Use {term} here.\n", root, errors)
                self.assertEqual(len(errors), 1, f"expected 1 error for {term}, got {errors}")
                self.assertIn(expected_category, errors[0])

            benign = (
                "The sliced buffer noticed a splinter in wasit and linuxnu without fltk2.\n"
                "See The Rust Reference and The Rustonomicon for Linux syscalls.\n"
            )
            benign_errors: list[str] = []
            verify_course.verify_course_exclusions(lesson, benign, root, benign_errors)
            self.assertEqual(benign_errors, [])

    def test_root_readme_out_of_scope_disclaimer_exemption(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = root / "README.md"
            disclaimer = (
                "- **خارج النطاق (مستبعَد صراحةً):** تطوير الويب عبر `WebAssembly`، "
                "وداخليات أنظمة `Windows Internals` و`macOS XNU`.\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_course_exclusions(readme, disclaimer, root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Non-disclaimer line in root README must still fail.
            bad_errors: list[str] = []
            verify_course.verify_course_exclusions(readme, "We teach WebAssembly and wasmtime.\n", root, bad_errors)
            self.assertEqual(len(bad_errors), 2)

    def test_standalone_framing_rejects_roadmap_only_and_allows_reference_citations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = root / "README.md"
            ok_text = (
                "مرجع هندسي مستقل بالعربية؛ تُدرَج المراجع الأولية الرسمية "
                "(*The Rust Reference*، *The Rustonomicon*، *Rust Atomics and Locks*).\n"
                "- **خارطة طريق مطوّر Rust البصرية (دون إنترنت):** ملف [`rust.pdf`](rust.pdf).\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_standalone_framing(readme, ok_text, root, ok_errors)
            self.assertEqual(ok_errors, [])

            bad_text = (
                "This repo is roadmap-only and not a standalone course.\n"
                "هذا المستودع هو خارطة طريق فقط وليس كورسًا مستقلًا.\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_standalone_framing(readme, bad_text, root, bad_errors)
            self.assertEqual(len(bad_errors), 4)
            self.assertTrue(all("non-standalone roadmap framing" in e for e in bad_errors))

class TestIndexAndManifestParity(unittest.TestCase):
    def _create_valid_repo(self, root: pathlib.Path) -> None:
        (root / "level-01-foundations").mkdir(parents=True)
        (root / "level-01-foundations" / "01-intro.md").write_text("# 1.1\n", encoding="utf-8")
        (root / "level-01-foundations" / "README.md").write_text(
            "## المنهج المرتّب (1 درس)\n\n"
            "| 1.1 | [Intro](./01-intro.md) |\n",
            encoding="utf-8",
        )
        (root / "README.md").write_text(
            "مرجع في **1 درسًا**.\n"
            "1. [1.1](level-01-foundations/01-intro.md)\n",
            encoding="utf-8",
        )
        (root / "examples" / "demo-crate").mkdir(parents=True)
        (root / "examples" / "demo-crate" / "Cargo.toml").write_text(
            '[package]\nname = "demo-crate"\n', encoding="utf-8"
        )
        (root / "examples" / "Cargo.toml").write_text(
            '[workspace]\nmembers = [\n    "demo-crate",\n]\n', encoding="utf-8"
        )
        (root / "examples" / "README.md").write_text(
            "## محتوى مساحة العمل (1 حزمة)\n\n| **`demo-crate`** |\n", encoding="utf-8"
        )
        (root / "exercises" / "ex-01-demo").mkdir(parents=True)
        (root / "exercises" / "ex-01-demo" / "Cargo.toml").write_text(
            '[package]\nname = "ex-01-demo"\n', encoding="utf-8"
        )
        (root / "exercises" / "Cargo.toml").write_text(
            '[workspace]\nmembers = [\n    "ex-01-demo",\n]\n', encoding="utf-8"
        )
        (root / "exercises" / "README.md").write_text(
            "| **`ex-01-demo`** |\n", encoding="utf-8"
        )

    def test_valid_index_and_manifest_parity_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_repo(root)
            errors: list[str] = []
            verify_course.verify_index_and_manifest_parity(root, errors)
            self.assertEqual(errors, [])

    def test_detects_missing_lesson_links_and_count_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_repo(root)
            (root / "level-01-foundations" / "02-extra.md").write_text("# 1.2\n", encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_index_and_manifest_parity(root, errors)
            self.assertTrue(any("README.md: index-parity lint: missing link to lesson 'level-01-foundations/02-extra.md'" in e for e in errors))
            self.assertTrue(any("declared lesson count (1) does not match lessons on disk (2)" in e for e in errors))
            self.assertTrue(any("level-01-foundations/README.md: index-parity lint: missing link to lesson '02-extra.md'" in e for e in errors))
            self.assertTrue(any("declared level lesson count (1) does not match lessons on disk (2)" in e for e in errors))

    def test_detects_manifest_and_workspace_readme_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_repo(root)
            # Stray crate on disk not in examples/Cargo.toml
            (root / "examples" / "orphan-crate").mkdir(parents=True)
            (root / "examples" / "orphan-crate" / "Cargo.toml").write_text('[package]\nname = "orphan-crate"\n', encoding="utf-8")
            # Member in exercises/Cargo.toml missing from exercises/README.md
            (root / "exercises" / "ex-02-missing").mkdir(parents=True)
            (root / "exercises" / "ex-02-missing" / "Cargo.toml").write_text('[package]\nname = "ex-02-missing"\n', encoding="utf-8")
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nmembers = [\n    "ex-01-demo",\n    "ex-02-missing",\n]\n',
                encoding="utf-8",
            )
            # Wrong declared crate count in examples/README.md
            (root / "examples" / "README.md").write_text(
                "## محتوى مساحة العمل (99 حزمة)\n\n| **`demo-crate`** |\n", encoding="utf-8"
            )
            errors: list[str] = []
            verify_course.verify_index_and_manifest_parity(root, errors)
            self.assertTrue(any("orphan-crate" in e and "[workspace] members" in e for e in errors))
            self.assertTrue(any("ex-02-missing" in e and "exercises/README.md" in e for e in errors))
            self.assertTrue(any("declared crate count (99)" in e for e in errors))

    def test_index_parity_enforces_rl_snippet_externs_in_examples_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_repo(root)
            (root / "examples" / "rl-snippet-externs").mkdir(parents=True)
            (root / "examples" / "rl-snippet-externs" / "Cargo.toml").write_text(
                '[package]\nname = "rl-snippet-externs"\n',
                encoding="utf-8",
            )
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = [\n    "demo-crate",\n    "rl-snippet-externs",\n]\n',
                encoding="utf-8",
            )
            # Omitting `rl-snippet-externs` from examples/README.md must fail parity & count checks.
            (root / "examples" / "README.md").write_text(
                "## محتوى مساحة العمل (1 حزمة)\n\n| **`demo-crate`** |\n",
                encoding="utf-8",
            )
            missing_errors: list[str] = []
            verify_course.verify_index_and_manifest_parity(root, missing_errors)
            self.assertTrue(
                any("rl-snippet-externs" in e and "examples/README.md" in e for e in missing_errors),
                missing_errors,
            )
            self.assertTrue(
                any("declared crate count (1)" in e and "(2)" in e for e in missing_errors),
                missing_errors,
            )

            # Listing all members including `rl-snippet-externs` with count 2 passes cleanly.
            (root / "examples" / "README.md").write_text(
                "## محتوى مساحة العمل (2 حزمة)\n\n"
                "| **`demo-crate`** |\n"
                "| **`rl-snippet-externs`** |\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_index_and_manifest_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_valid_sources_txt_header_and_level_headings_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_repo(root)
            (root / "مصادر.txt").write_text(
                "# مصادر دورة هندسة الأنظمة والأمن بلغة Rust (1 مستوى — 1 درسًا)\n\n"
                "## المصادر العامة والمرجعية\n"
                "- The Rust Reference — https://doc.rust-lang.org/reference/\n\n"
                "## المستوى 1: الأساسيات\n"
                "- The Book — https://doc.rust-lang.org/book/\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_index_and_manifest_parity(root, errors)
            self.assertEqual(errors, [])

    def test_detects_sources_txt_header_and_level_heading_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self._create_valid_repo(root)
            (root / "level-02-domain").mkdir(parents=True)
            (root / "level-02-domain" / "01-types.md").write_text("# 2.1\n", encoding="utf-8")
            (root / "level-02-domain" / "README.md").write_text(
                "## المنهج المرتّب (1 درس)\n\n| 2.1 | [Types](./01-types.md) |\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text(
                "مرجع في **2 درسًا**.\n"
                "1. [1.1](level-01-foundations/01-intro.md)\n"
                "2. [2.1](level-02-domain/01-types.md)\n",
                encoding="utf-8",
            )
            (root / "مصادر.txt").write_text(
                "# مصادر دورة هندسة الأنظمة والأمن بلغة Rust (12 مستوى — 99 درسًا)\n\n"
                "## المستوى 1: الأساسيات\n"
                "## المستوى 1: مكرر\n"
                "## المستوى 9: غير موجود\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_index_and_manifest_parity(root, errors)
            self.assertTrue(any("مصادر.txt:1: index-parity lint: declared level count (12)" in e for e in errors))
            self.assertTrue(any("مصادر.txt:1: index-parity lint: declared lesson count (99)" in e for e in errors))
            self.assertTrue(any("duplicate heading for '## المستوى 1:'" in e for e in errors))
            self.assertTrue(any("missing level heading '## المستوى 2:'" in e for e in errors))
            self.assertTrue(any("unexpected level heading '## المستوى 9:'" in e for e in errors))

    def test_ex05_module_readme_parity_ignores_string_and_block_comment_pub_mod(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex05_lib = root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
            lvl5_readme = root / "level-05-web-and-databases" / "README.md"
            ex05_lib.parent.mkdir(parents=True, exist_ok=True)
            lvl5_readme.parent.mkdir(parents=True, exist_ok=True)
            ex05_lib.write_text(
                "pub mod real_mod;\n"
                "/* pub mod block_comment_mod; */\n"
                'const DECOY: &str = "pub mod string_literal_mod;";\n'
                'const RAW_DECOY: &str = r#"pub mod raw_string_mod;"#;\n',
                encoding="utf-8",
            )
            lvl5_readme.write_text("Module: `real_mod`\n", encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_ex05_module_readme_parity(root, errors)
            self.assertEqual(errors, [])

if __name__ == "__main__":
    unittest.main()
