"""Unit and repo-wide anti-regression tests for `verify_opening_fn_main_guard`."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.markdown_checks import (
    verify_opening_fn_main_guard,
    verify_short_fn_main_wrappers,
)
from verifier.snapshot import is_course_lesson_path


class OpeningFnMainGuardTests(unittest.TestCase):
    """Permanent anti-regression guard tests for opening `fn main()` programs."""

    def test_accepts_concise_opening_fn_main_and_rejects_mid_lesson_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-01-foundations" / "02-functions-and-control-flow.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            md = (
                "# 1.2 الدوال\n\n"
                "مقدمة تعليمية موجزة.\n\n"
                "```rust\n"
                "fn add(a: i32, b: i32) -> i32 { a + b }\n"
                "fn main() {\n"
                "    let sum = add(2, 3);\n"
                "    println!(\"{sum}\");\n"
                "    // 5\n"
                "}\n"
                "```\n\n"
                "## قسم لاحق\n\n"
                "شرح المفهوم.\n\n"
                "```rust\n"
                "let x = 10;\n"
                "println!(\"{x}\");\n"
                "// 10\n"
                "```\n"
            )
            lesson.write_text(md, encoding="utf-8")

            opening_errors: list[str] = []
            verify_opening_fn_main_guard(lesson, md, root, opening_errors)
            self.assertEqual(opening_errors, [])

            short_errors: list[str] = []
            verify_short_fn_main_wrappers(lesson, md, root, short_errors)
            self.assertEqual(short_errors, [])

            # Wrapping a mid-lesson snippet in `fn main()` must still be rejected.
            bad_mid = md.replace(
                "let x = 10;\nprintln!(\"{x}\");\n// 10",
                "fn main() {\n    let x = 10;\n    println!(\"{x}\");\n    // 10\n}",
            )
            mid_errors: list[str] = []
            verify_short_fn_main_wrappers(lesson, bad_mid, root, mid_errors)
            self.assertTrue(
                any("short-fn-main lint" in e for e in mid_errors),
                f"Expected short-fn-main lint on mid-lesson main, got: {mid_errors}",
            )

    def test_accepts_external_crate_opening_fn_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "01-web-apis-axum-hyper-reqwest.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            md = (
                "# 5.1 واجهات الويب\n\n"
                "```rust\n"
                "// [خارجي: يتطلب axum = \"0.8\"]\n"
                "async fn health() -> &'static str { \"ok\" }\n"
                "#[tokio::main]\n"
                "async fn main() {\n"
                "    let _ = health().await;\n"
                "}\n"
                "```\n"
            )
            lesson.write_text(md, encoding="utf-8")

            errors: list[str] = []
            verify_opening_fn_main_guard(lesson, md, root, errors)
            self.assertEqual(errors, [])

    def test_rejects_first_runnable_block_without_fn_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling-errors-testing-macros" / "02-error-engineering.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            md = (
                "# 3.2 هندسة الأخطاء\n\n"
                "```rust\n"
                "let parsed: Result<i32, _> = \"42\".parse();\n"
                "println!(\"{parsed:?}\");\n"
                "// Ok(42)\n"
                "```\n"
            )
            lesson.write_text(md, encoding="utf-8")

            errors: list[str] = []
            verify_opening_fn_main_guard(lesson, md, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("opening-fn-main lint", errors[0])

    def test_rejects_lesson_with_no_runnable_rust_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "principal-judgment" / "01-sample.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            md = (
                "# تمرين حكم هندسي\n\n"
                "```rust,compile_fail\n"
                "let x: u8 = \"oops\";\n"
                "```\n"
            )
            lesson.write_text(md, encoding="utf-8")

            errors: list[str] = []
            verify_opening_fn_main_guard(lesson, md, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("no runnable positive Rust opening block", errors[0])

    def test_rejects_opening_fn_main_over_15_non_empty_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-04-concurrency-and-tokio" / "01-threads.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            body_lines = "\n".join(f"    let v{i} = {i};" for i in range(15))
            md = f"# 4.1 الخيوط\n\n```rust\nfn main() {{\n{body_lines}\n}}\n```\n"
            lesson.write_text(md, encoding="utf-8")

            errors: list[str] = []
            verify_opening_fn_main_guard(lesson, md, root, errors)
            self.assertTrue(
                any("exceeds max <= 15" in e for e in errors),
                f"Expected >15 non-empty lines error, got: {errors}",
            )

    def test_skips_readme_and_exercises_and_exempt_leading_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            readme = root / "level-01-foundations" / "README.md"
            readme.parent.mkdir(parents=True, exist_ok=True)
            readme.write_text("# README\n\n```rust\nlet x = 1;\n```\n", encoding="utf-8")

            ex_doc = root / "exercises" / "ex-01-ownership" / "README.md"
            ex_doc.parent.mkdir(parents=True, exist_ok=True)
            ex_doc.write_text("# Ex\n\n```rust\nlet x = 1;\n```\n", encoding="utf-8")

            lesson = root / "level-02-domain-and-abstractions" / "01-structs.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            lesson_md = (
                "# 2.1 الهياكل\n\n"
                "```rust,compile_fail\n"
                "let bad: u8 = \"nope\";\n"
                "```\n\n"
                "```rust\n"
                "struct User { id: u32 }\n"
                "fn main() {\n"
                "    let u = User { id: 1 };\n"
                "    println!(\"{}\", u.id);\n"
                "    // 1\n"
                "}\n"
                "```\n"
            )
            lesson.write_text(lesson_md, encoding="utf-8")

            errors: list[str] = []
            verify_opening_fn_main_guard(readme, readme.read_text(encoding="utf-8"), root, errors)
            verify_opening_fn_main_guard(ex_doc, ex_doc.read_text(encoding="utf-8"), root, errors)
            verify_opening_fn_main_guard(lesson, lesson_md, root, errors)
            self.assertEqual(errors, [])

    def test_all_real_course_lessons_pass_opening_fn_main_guard(self) -> None:
        lesson_files = sorted(
            p
            for p in REPO_ROOT.rglob("*.md")
            if is_course_lesson_path(p.relative_to(REPO_ROOT))
        )
        self.assertGreaterEqual(len(lesson_files), 82)
        errors: list[str] = []
        for lesson in lesson_files:
            verify_opening_fn_main_guard(
                lesson, lesson.read_text(encoding="utf-8"), REPO_ROOT, errors
            )
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
