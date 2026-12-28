"""Unit and repo-wide anti-regression tests for `verify_opening_fn_main_guard` and shared resolver."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.core import REBUILT_WORKING_OPENING_LEVELS
from verifier.markdown_checks import (
    verify_opening_fn_main_guard,
    verify_pedagogical_ordering,
    verify_short_fn_main_wrappers,
)
from verifier.markdown_checks.short_fn_main import resolve_opening_runnable_rust_block
from verifier.snapshot import is_course_lesson_path


class OpeningFnMainGuardTests(unittest.TestCase):
    """Permanent anti-regression guard tests for opening `fn main()` programs."""

    def test_accepts_concise_opening_fn_main_and_rejects_mid_lesson_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "02-sample.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            md = (
                "# 5.2 مثال\n\n"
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

    def test_guard_scoped_strictly_to_applied_levels_and_allows_unwrapped_l1_to_l4(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel in (
                "level-01-foundations/01-cargo-variables-and-types.md",
                "level-02-domain-and-abstractions/01-structs.md",
                "level-03-tooling-errors-testing-macros/02-error-engineering.md",
                "level-04-concurrency-and-tokio/01-threads.md",
            ):
                lesson = root / rel
                lesson.parent.mkdir(parents=True, exist_ok=True)
                md = (
                    "# درس تأسيسي\n\n"
                    "```rust\n"
                    "println!(\"hello\");\n"
                    "// hello\n"
                    "```\n"
                )
                lesson.write_text(md, encoding="utf-8")
                errors: list[str] = []
                verify_opening_fn_main_guard(lesson, md, root, errors)
                self.assertEqual(errors, [], f"Foundational level {rel} should not require fn main()")

    def test_accepts_3_line_unit_and_4_line_result_openings_in_applied_levels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            unit_lesson = root / "level-06-web-and-application-security" / "01-demo.md"
            unit_lesson.parent.mkdir(parents=True, exist_ok=True)
            unit_md = (
                "# 6.1 مثال\n\n"
                "```rust\n"
                "fn main() {\n"
                "    println!(\"ok\");\n"
                "}\n"
                "```\n"
            )
            unit_lesson.write_text(unit_md, encoding="utf-8")

            res_lesson = root / "level-07-unsafe-ffi-and-miri" / "01-demo.md"
            res_lesson.parent.mkdir(parents=True, exist_ok=True)
            res_md = (
                "# 7.1 مثال\n\n"
                "```rust\n"
                "fn main() -> Result<(), &'static str> {\n"
                "    println!(\"ok\");\n"
                "    Ok(())\n"
                "}\n"
                "```\n"
            )
            res_lesson.write_text(res_md, encoding="utf-8")

            for lesson, md in ((unit_lesson, unit_md), (res_lesson, res_md)):
                opening_errs: list[str] = []
                short_errs: list[str] = []
                verify_opening_fn_main_guard(lesson, md, root, opening_errs)
                verify_short_fn_main_wrappers(lesson, md, root, short_errs)
                self.assertEqual(opening_errs, [], lesson.as_posix())
                self.assertEqual(short_errs, [], lesson.as_posix())

    def test_rejects_empty_fn_main_body_in_applied_levels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-08-performance-profiling-simd" / "01-demo.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            md = "# 8.1 مثال\n\n```rust\nfn main() {}\n```\n"
            lesson.write_text(md, encoding="utf-8")

            errors: list[str] = []
            verify_opening_fn_main_guard(lesson, md, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("empty body", errors[0])

    def test_ignores_details_and_appendix_blocks_in_shared_resolver(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            details_lesson = root / "level-09-networking-crypto-and-pqc" / "01-details.md"
            details_lesson.parent.mkdir(parents=True, exist_ok=True)
            details_md = (
                "# 9.1 مثال\n\n"
                "<details>\n"
                "<summary>مخفي</summary>\n\n"
                "```rust\n"
                "fn main() {\n"
                "    println!(\"hidden\");\n"
                "}\n"
                "```\n\n"
                "</details>\n"
            )
            details_lesson.write_text(details_md, encoding="utf-8")
            self.assertIsNone(resolve_opening_runnable_rust_block(details_lesson, details_md))
            d_errs: list[str] = []
            verify_opening_fn_main_guard(details_lesson, details_md, root, d_errs)
            self.assertEqual(len(d_errs), 1)
            self.assertIn("no runnable positive Rust opening block", d_errs[0])

            appendix_lesson = root / "level-10-os-nostd-and-ebpf" / "01-appendix.md"
            appendix_lesson.parent.mkdir(parents=True, exist_ok=True)
            appendix_md = (
                "# 10.1 مثال\n\n"
                "## قسم متقدم يمكن تخطيه: تفاصيل إضافية\n\n"
                "```rust\n"
                "fn main() {\n"
                "    println!(\"appendix\");\n"
                "}\n"
                "```\n"
            )
            appendix_lesson.write_text(appendix_md, encoding="utf-8")
            self.assertIsNone(resolve_opening_runnable_rust_block(appendix_lesson, appendix_md))
            a_errs: list[str] = []
            verify_opening_fn_main_guard(appendix_lesson, appendix_md, root, a_errs)
            self.assertEqual(len(a_errs), 1)
            self.assertIn("no runnable positive Rust opening block", a_errs[0])

    def test_rejects_fn_main_before_cargo_section_in_lesson_1_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l1 = root / "level-01-foundations" / "01-cargo-variables-and-types.md"
            l1.parent.mkdir(parents=True, exist_ok=True)
            bad_l1 = (
                "# 1.1 المتغيرات\n\n"
                "نطبع باستخدام `println!`.\n\n"
                "```rust\n"
                "fn main() {\n"
                "    println!(\"Hello, Rust!\");\n"
                "    // Hello, Rust!\n"
                "}\n"
                "```\n\n"
                "## كيف تشغّل برامجك على جهازك عبر Cargo؟\n\n"
                "```rust\n"
                "fn main() {\n"
                "    println!(\"Hello, Rust!\");\n"
                "    // Hello, Rust!\n"
                "}\n"
                "```\n"
            )
            l1.write_text(bad_l1, encoding="utf-8")

            short_errs: list[str] = []
            verify_short_fn_main_wrappers(l1, bad_l1, root, short_errs)
            self.assertTrue(
                any("short-fn-main lint" in e for e in short_errs),
                f"Expected short-fn-main lint on Lesson 1.1 pre-Cargo fn main(), got: {short_errs}",
            )

            ped_errs: list[str] = []
            verify_pedagogical_ordering(l1, bad_l1, root, ped_errs)
            self.assertTrue(
                any("fn main()" in e for e in ped_errs),
                f"Expected pedagogical-ordering lint on Lesson 1.1 pre-Cargo fn main(), got: {ped_errs}",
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

            self.assertIsNotNone(resolve_opening_runnable_rust_block(lesson, md))
            errors: list[str] = []
            verify_opening_fn_main_guard(lesson, md, root, errors)
            self.assertEqual(errors, [])

    def test_rejects_first_runnable_block_without_fn_main_in_applied_level(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "02-db.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            md = (
                "# 5.2 قواعد البيانات\n\n"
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
            lesson = root / "level-05-web-and-databases" / "01-sample.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            md = (
                "# درس عملي\n\n"
                "```rust,compile_fail\n"
                "let x: u8 = \"oops\";\n"
                "```\n"
            )
            lesson.write_text(md, encoding="utf-8")

            errors: list[str] = []
            verify_opening_fn_main_guard(lesson, md, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("no runnable positive Rust opening block", errors[0])

    def test_levels_1_to_4_and_principal_judgment_reject_wrapped_opening_fn_main(self) -> None:
        for rel_dir in ("level-02-domain-and-abstractions", "principal-judgment"):
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                lesson = root / rel_dir / "01-sample.md"
                lesson.parent.mkdir(parents=True, exist_ok=True)
                md = (
                    "# درس\n\n"
                    "```rust\n"
                    "fn main() {\n"
                    "    let x = 42;\n"
                    "    println!(\"{x}\");\n"
                    "    // 42\n"
                    "}\n"
                    "```\n"
                )
                lesson.write_text(md, encoding="utf-8")

                from verifier.markdown_checks import verify_short_fn_main_wrappers
                errors: list[str] = []
                verify_short_fn_main_wrappers(lesson, md, root, errors)
                self.assertTrue(
                    any("short-fn-main" in e for e in errors),
                    f"Expected short-fn-main rejection for {rel_dir}, got: {errors}",
                )

    def test_allows_readable_opening_fn_main_over_15_non_empty_lines_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-11-reverse-engineering-and-hardening" / "01-hardening.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            body_lines = "\n".join(f"    let v{i} = {i};" for i in range(20))
            md = f"# 11.1 التحصين\n\n```rust\nfn main() {{\n{body_lines}\n}}\n```\n"
            lesson.write_text(md, encoding="utf-8")

            default_errors: list[str] = []
            verify_opening_fn_main_guard(lesson, md, root, default_errors)
            self.assertEqual(default_errors, [])

            explicit_errors: list[str] = []
            verify_opening_fn_main_guard(lesson, md, root, explicit_errors, max_non_empty_lines=15)
            self.assertTrue(
                any("exceeds max <= 15" in e for e in explicit_errors),
                f"Expected explicit >15 non-empty lines error, got: {explicit_errors}",
            )

    def test_all_real_applied_course_lessons_pass_opening_fn_main_guard(self) -> None:
        lesson_files = sorted(
            p
            for p in REPO_ROOT.rglob("*.md")
            if is_course_lesson_path(p.relative_to(REPO_ROOT))
            and p.relative_to(REPO_ROOT).parts[0] in REBUILT_WORKING_OPENING_LEVELS
        )
        self.assertGreaterEqual(len(lesson_files), 50)
        errors: list[str] = []
        for lesson in lesson_files:
            verify_opening_fn_main_guard(
                lesson, lesson.read_text(encoding="utf-8"), REPO_ROOT, errors
            )
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
