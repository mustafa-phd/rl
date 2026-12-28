#!/usr/bin/env python3
"""Focused unit tests split from `test_markdown_checks.py` (part 08)."""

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


class TestShortFnMainAndCurriculumRatchet(unittest.TestCase):
    def _run_short_fn_main(self, rel_path: str, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_short_fn_main_wrappers(md_file, md_body, root, errors)
            return errors

    def _run_ratchet(
        self,
        rel_path: str,
        md_body: str,
        *,
        strict_all: bool = False,
        ratchet_table: dict[str, int] | None = None,
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_curriculum_pedagogy(
                md_file,
                md_body,
                root,
                errors,
                strict_all=strict_all,
                ratchet_table=ratchet_table,
            )
            return errors

    def test_flags_short_fn_main_across_levels_2_to_12_and_allows_long_blocks(self) -> None:
        rel_path = "level-08-performance-profiling-simd/02-profiling-and-benchmarking.md"
        short_md = (
            "# 8.2 التنميط\n\n"
            "## مثال\n\n"
            "شرح قبل الكود.\n\n"
            "```rust\n"
            "fn main() {\n"
            "    println!(\"opening\");\n"
            "}\n"
            "```\n\n"
            "## مفهوم\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let x = 1 + 2;\n"
            "    assert_eq!(x, 3);\n"
            "}\n"
            "```\n"
        )
        errors = self._run_short_fn_main(rel_path, short_md)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("short-fn-main lint", errors[0])

        mid_body = "\n".join(f"    let v{i} = {i};" for i in range(43))
        mid_md = (
            "# 8.2 التنميط\n\n"
            "## مثال\n\n"
            "شرح قبل الكود.\n\n"
            "```rust\n"
            "fn main() {\n"
            "    println!(\"opening\");\n"
            "}\n"
            "```\n\n"
            "## مثال ثانٍ\n\n"
            "شرح قبل الكود الثاني.\n\n"
            "```rust\n"
            "fn main() {\n"
            f"{mid_body}\n"
            "}\n"
            "```\n"
        )
        mid_errors = self._run_short_fn_main(rel_path, mid_md)
        self.assertEqual(len(mid_errors), 1, mid_errors)
        self.assertIn("short-fn-main lint", mid_errors[0])

        long_opening_md = (
            "# 8.2 التنميط\n\n"
            "## مثال\n\n"
            "شرح قبل الكود.\n\n"
            "```rust\n"
            "fn main() {\n"
            f"{mid_body}\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(self._run_short_fn_main(rel_path, long_opening_md), [])

        long_body = "\n".join(f"    let v{i} = {i};" for i in range(44))
        long_md = (
            "# 8.2 التنميط\n\n"
            "## مثال\n\n"
            "شرح قبل الكود.\n\n"
            "```rust\n"
            "fn main() {\n"
            f"{long_body}\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(self._run_short_fn_main(rel_path, long_md), [])

    def test_exempts_prepare_rust_block_source_modes_exit_code_and_l1_1_cargo_run(self) -> None:
        rel_l10 = "level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md"
        exempt_md = (
            "# 10.1\n\n"
            "## أمثلة معفاة\n\n"
            "شرح.\n\n"
            "```rust\n"
            "#[test]\n"
            "fn demo_test() { assert_eq!(1 + 1, 2); }\n"
            "fn main() {}\n"
            "```\n\n"
            "```rust,test\n"
            "fn main() { let x = 1; assert_eq!(x, 1); }\n"
            "```\n\n"
            "```rust\n"
            "#![no_std]\n"
            "fn main() {}\n"
            "```\n\n"
            "```rust,nostd_lib\n"
            "fn main() {}\n"
            "```\n\n"
            "```rust,lib\n"
            "pub fn main() {}\n"
            "```\n\n"
            "```rust,ignore\n"
            "fn main() { let x = 1; }\n"
            "```\n\n"
            "```rust\n"
            "use std::process::ExitCode;\n"
            "fn main() -> ExitCode { ExitCode::SUCCESS }\n"
            "```\n\n"
            "```rust\n"
            "// fn main() { let x = 1; }\n"
            "let s = \"fn main() {}\";\n"
            "assert!(!s.is_empty());\n"
            "```\n"
        )
        self.assertEqual(self._run_short_fn_main(rel_l10, exempt_md), [])

        # Lesson 1.1 closing cargo_run section is exempt, while earlier blocks are flagged.
        l1_1_rel = "level-01-foundations/01-cargo-variables-and-types.md"
        l1_1_good = (
            "# 1.1 المتغيرات\n\n"
            "## كيف تشغّل أول برنامج\n\n"
            "شغّل البرنامج الكامل:\n\n"
            "```rust\n"
            "fn main() {\n"
            "    println!(\"Hello\");\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(self._run_short_fn_main(l1_1_rel, l1_1_good), [])

        l1_1_bad = (
            "# 1.1 المتغيرات\n\n"
            "## البداية\n\n"
            "مثال مبكر:\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let x = 1;\n"
            "}\n"
            "```\n\n"
            "## كيف تشغّل أول برنامج\n\n"
            "```rust\n"
            "fn main() {\n"
            "    println!(\"Hello\");\n"
            "}\n"
            "```\n"
        )
        l1_1_errors = self._run_short_fn_main(l1_1_rel, l1_1_bad)
        self.assertEqual(len(l1_1_errors), 1, l1_1_errors)

    def test_infallible_result_main_flagged_and_fallible_or_special_returns_exempt(self) -> None:
        rel_path = "level-05-web-and-databases/04-templates-uploads-and-sessions.md"

        # 1) Plain infallible Result main (with `?` and `Err(` inside a helper function only)
        infallible_with_helper_md = (
            "# 5.4\n\n"
            "```rust\n"
            "fn main() {\n"
            "    println!(\"opening\");\n"
            "}\n"
            "```\n\n"
            "```rust\n"
            "fn helper(v: Option<u32>) -> Result<u32, &'static str> {\n"
            "    let n = v.ok_or(\"missing\")?;\n"
            "    if n == 0 { return Err(\"zero\"); }\n"
            "    Ok(n)\n"
            "}\n"
            "fn main() -> Result<(), &'static str> {\n"
            "    println!(\"{:?}\", helper(Some(7)));\n"
            "    // Ok(7)\n"
            "    Ok(())\n"
            "}\n"
            "```\n"
        )
        errs = self._run_short_fn_main(rel_path, infallible_with_helper_md)
        self.assertEqual(len(errs), 1, errs)
        self.assertIn("unconditional `Ok(())`", errs[0])

        # 2) Multi-line aliased std::io::Result<()> signature with `?` only in string/comment
        multiline_alias_md = (
            "# 5.4\n\n"
            "```rust\n"
            "fn main() {\n"
            "    println!(\"opening\");\n"
            "}\n"
            "```\n\n"
            "```rust\n"
            "fn main() -> std::io::Result<\n"
            "    (),\n"
            "> {\n"
            "    // Does this comment with ? or Err(1) exempt main? No!\n"
            "    let msg = \"what? Err(nope)\";\n"
            "    println!(\"{msg}\");\n"
            "    Ok(())\n"
            "}\n"
            "```\n"
        )
        alias_errs = self._run_short_fn_main(rel_path, multiline_alias_md)
        self.assertEqual(len(alias_errs), 1, alias_errs)
        self.assertIn("short-fn-main lint", alias_errs[0])

        # 3) Fallible Result main (`?`, `Err(...)`, `.ok_or(...)`) and `ExitCode` / `!` stay exempt
        exempt_md = (
            "# 5.4\n\n"
            "```rust\n"
            "fn parse(s: &str) -> Result<u32, &'static str> { s.parse().map_err(|_| \"bad\") }\n"
            "fn main() -> Result<(), &'static str> {\n"
            "    let n = parse(\"42\")?;\n"
            "    println!(\"{n}\");\n"
            "    Ok(())\n"
            "}\n"
            "```\n\n"
            "```rust\n"
            "fn main() -> Result<(), &'static str> {\n"
            "    if false { return Err(\"bad\"); }\n"
            "    Ok(())\n"
            "}\n"
            "```\n\n"
            "```rust\n"
            "fn main() -> Result<(), &'static str> {\n"
            "    let eq = true;\n"
            "    eq.then_some(()).ok_or(\"mac mismatch\")\n"
            "}\n"
            "```\n\n"
            "```rust\n"
            "use std::process::ExitCode;\n"
            "fn main() -> ExitCode { ExitCode::SUCCESS }\n"
            "```\n\n"
            "```rust\n"
            "fn main() -> ! { loop {} }\n"
            "```\n\n"
            "```rust\n"
            "fn check() -> bool { true }\n"
            "fn helper() -> Result<(), &'static str> { Err(\"boom\") }\n"
            "fn main() -> Result<(), &'static str> {\n"
            "    if check() { return helper(); }\n"
            "    Ok(())\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(self._run_short_fn_main(rel_path, exempt_md), [])

    def test_monotonic_ratchet_passes_exact_fails_growth_and_fails_stale_baseline(self) -> None:
        rel_path = "level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md"
        one_violation_md = (
            "# 9.4 التشويش\n\n"
            "## مثال\n\n"
            "**المشكلة:** كيف نحمي الشيفرة من مدخلات غير متوقّعة؟\n\n"
            "**التشبيه:** مثل بوابة فحص ترفض الطرود التالفة.\n\n"
            "شرح قبل الكود.\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let a = 1;\n"
            "    assert_eq!(a, 1);\n"
            "}\n"
            "```\n\n"
            "شرح إضافي قبل المقطع الثاني.\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let x = 1;\n"
            "    assert_eq!(x, 1);\n"
            "}\n"
            "```\n\n"
            "## ملحق: تحصين\n\n"
            "تفاصيل متقدّمة.\n"
        )
        two_violations_md = one_violation_md + "\n### تفكيك التواقيع\n"
        clean_md = (
            "# 9.4 التشويش\n\n"
            "## مثال\n\n"
            "**المشكلة:** كيف نحمي الشيفرة من مدخلات غير متوقّعة؟\n\n"
            "**التشبيه:** مثل بوابة فحص ترفض الطرود التالفة.\n\n"
            "شرح قبل الكود.\n\n"
            "```rust\n"
            "let x = 1;\n"
            "assert_eq!(x, 1);\n"
            "```\n\n"
            "## ملحق: تحصين\n\n"
            "تفاصيل متقدّمة.\n"
        )
        ratchet = {rel_path: 1}

        # Exact match passes.
        self.assertEqual(
            self._run_ratchet(rel_path, one_violation_md, ratchet_table=ratchet),
            [],
        )

        # Growth fails with both ratchet summary and underlying violations.
        growth_errors = self._run_ratchet(rel_path, two_violations_md, ratchet_table=ratchet)
        self.assertTrue(
            any("exceeds ratchet baseline of 1" in e for e in growth_errors),
            growth_errors,
        )
        self.assertTrue(any("short-fn-main lint" in e for e in growth_errors), growth_errors)
        self.assertTrue(
            any("post-code syntax breakdown" in e for e in growth_errors),
            growth_errors,
        )

        # Stale baseline fails prompting cleanup.
        stale_errors = self._run_ratchet(rel_path, clean_md, ratchet_table=ratchet)
        self.assertEqual(len(stale_errors), 1, stale_errors)
        self.assertIn("stale ratchet baseline", stale_errors[0])
        self.assertIn("remove its entry", stale_errors[0])

        # Partial improvement also fails prompting lowering the baseline.
        partial_stale = self._run_ratchet(
            rel_path, one_violation_md, ratchet_table={rel_path: 2}
        )
        self.assertEqual(len(partial_stale), 1, partial_stale)
        self.assertIn("stale ratchet baseline", partial_stale[0])
        self.assertIn("lower its baseline", partial_stale[0])

        # --strict-pedagogy-all bypasses ratchet and reports every violation.
        strict_errors = self._run_ratchet(
            rel_path, one_violation_md, strict_all=True, ratchet_table=ratchet
        )
        self.assertEqual(len(strict_errors), 1, strict_errors)
        self.assertIn("short-fn-main lint", strict_errors[0])

    def test_cli_strict_pedagogy_all_bypasses_ratchet_without_mutating_files(self) -> None:
        rel_path = "level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md"
        lesson_md = (
            "# 9.4 التشويش\n\n"
            "> **خريطة الدرس:** خريطة موجزة.\n\n"
            "راجع [`lib.rs`](../examples/demo/src/lib.rs).\n\n"
            "## 1. مثال عملي\n\n"
            "**المشكلة:** كيف نحمي الشيفرة من مدخلات غير متوقّعة؟\n\n"
            "**التشبيه:** فكّر في اختبار التشويش كمختبر آلي يضغط كل الأزرار الممكنة لكشف الأعطال الخفية، ويتوقف التشبيه عند الإثبات الرياضي.\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let x = 1;\n"
            "    assert_eq!(x, 1);\n"
            "}\n"
            "```\n\n"
            "**شرح خطوةً بخطوة:**\n"
            "1. نُهيّئ المتغيّر `x` بالقيمة `1`.\n"
            "2. نتحقّق بـ `assert_eq!` من تطابق قيمة `x` مباشرةً.\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let y = 2;\n"
            "    assert_eq!(y, 2);\n"
            "}\n"
            "```\n\n"
            "**شرح خطوةً بخطوة:**\n"
            "1. نُهيّئ المتغيّر `y` بالقيمة `2`.\n"
            "2. نتحقّق بـ `assert_eq!` من تطابق قيمة `y` مباشرةً.\n\n"
            "### خطأ قريب\n\n"
            "## لماذا يعمل هكذا ومتى يتوقف؟\n\n"
            "## خطأ شائع\n\n"
            "## توقّع النتيجة\n\n"
            "## تحدي\n\n"
            "<details><summary>الحل</summary>ok</details>\n\n"
            "## ملحق: تحصين\n\n"
            "تفاصيل متقدّمة.\n\n"
            "---\n\n"
            "- النقطة الأولى.\n"
            "- النقطة الثانية.\n"
            "- النقطة الثالثة.\n\n"
            "**المصادر:** [Rust Book](https://doc.rust-lang.org/book/)\n\n"
            "[العودة إلى فهرس المستوى](README.md)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "demo" / "src" / "lib.rs"
            target.parent.mkdir(parents=True)
            target.write_text("pub fn demo() {}\n", encoding="utf-8")
            lesson_file = root / rel_path
            lesson_file.parent.mkdir(parents=True)
            lesson_file.write_text(lesson_md, encoding="utf-8")
            (lesson_file.parent / "README.md").write_text(
                f"# المستوى 9\n\n- [9.4]({lesson_file.name})\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text(
                f"# الدورة\n\n- [9.4]({rel_path})\n",
                encoding="utf-8",
            )

            # With a simulated ratchet entry (rel_path baseline 1) and --no-strict-pedagogy-all, CLI passes.
            with mock.patch.dict(
                verify_course.CURRICULUM_PEDAGOGY_RATCHET, {rel_path: 1}, clear=True
            ):
                rc_ratcheted = verify_course.main(
                    [
                        "--root",
                        str(root),
                        "--skip-compile",
                        "--no-check-starter-fail",
                        "--no-strict-pedagogy-all",
                    ]
                )
                self.assertEqual(rc_ratcheted, 0)

                # With --strict-pedagogy-all, CLI fails on the ratcheted violation and leaves file intact.
                rc_strict = verify_course.main(
                    [
                        "--root",
                        str(root),
                        "--skip-compile",
                        "--no-check-starter-fail",
                        "--strict-pedagogy-all",
                    ]
                )
                self.assertEqual(rc_strict, 1)
                self.assertEqual(lesson_file.read_text(encoding="utf-8"), lesson_md)

    def test_curriculum_pedagogy_ratchet_is_empty_and_all_82_lessons_pass_strict(self) -> None:
        self.assertEqual(verify_course.CURRICULUM_PEDAGOGY_RATCHET, {})
        self.assertEqual(verify_course.LEGACY_MAX_LESSON_LINES_RATCHET, {})
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        lessons = sorted(
            p for p in repo_root.glob("level-*/*.md") if p.name != "README.md"
        )
        self.assertEqual(len(lessons), 90)
        errors: list[str] = []
        for lesson in lessons:
            text = lesson.read_text(encoding="utf-8")
            verify_course.verify_curriculum_pedagogy(
                lesson, text, repo_root, errors, strict_all=True
            )
            verify_course.verify_lesson_line_count(lesson, text, repo_root, errors)
        self.assertEqual(errors, [])

    def test_classify_block_ignores_markers_in_block_comments_and_strings(self) -> None:
        dummy_path = pathlib.Path("level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md")

        def make_block(body: str, info: str = "rust") -> verify_course.CodeBlock:
            return verify_course.CodeBlock(
                file_path=dummy_path,
                line_no=1,
                info=info,
                body=body,
                fence_len=3,
            )

        # `fn main(` inside block comments or strings must NOT suppress test / nostd_lib modes.
        self.assertEqual(
            verify_course.classify_block(
                make_block("/* fn main() {} */\n#[test]\nfn ok() {}\n")
            ),
            ("positive", "test"),
        )
        self.assertEqual(
            verify_course.classify_block(
                make_block('#[test]\nfn ok() { let _s = "fn main() {}"; }\n')
            ),
            ("positive", "test"),
        )
        self.assertEqual(
            verify_course.classify_block(
                make_block("/* fn main() {} */\n#![no_std]\npub fn ok() {}\n")
            ),
            ("positive_norun", "nostd_lib"),
        )
        self.assertEqual(
            verify_course.classify_block(
                make_block('#![no_std]\npub fn ok() -> &\'static str { r#"fn main() {}"# }\n')
            ),
            ("positive_norun", "nostd_lib"),
        )

        # `#[test]` and `#![no_std]` inside block comments or strings must be ignored.
        self.assertEqual(
            verify_course.classify_block(make_block("/* #[test] */\nlet x = 1;\n")),
            ("positive", "bin"),
        )
        self.assertEqual(
            verify_course.classify_block(make_block('let s = "#[test]";\nassert!(!s.is_empty());\n')),
            ("positive", "bin"),
        )
        self.assertEqual(
            verify_course.classify_block(make_block("/*\n#![no_std]\n*/\nlet x = 1;\n")),
            ("positive", "bin"),
        )
        self.assertEqual(
            verify_course.classify_block(make_block('let s = "\n#![no_std]\n";\nassert!(!s.is_empty());\n')),
            ("positive", "bin"),
        )

        # Genuine `fn main()`, `#[test]`, and `#![no_std]` blocks are classified accurately.
        self.assertEqual(
            verify_course.classify_block(make_block("fn main() { let _ = 1; }\n")),
            ("positive", "bin"),
        )
        self.assertEqual(
            verify_course.classify_block(make_block("#[test]\nfn real_test() { assert_eq!(1, 1); }\n")),
            ("positive", "test"),
        )
        self.assertEqual(
            verify_course.classify_block(make_block("#![no_std]\npub fn real_nostd() {}\n")),
            ("positive_norun", "nostd_lib"),
        )

    def test_l10_l12_bans_typestate_lint_allow_pragma_in_rust_blocks_only(self) -> None:
        for rel_path in (
            "level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md",
            "level-11-reverse-engineering-and-hardening/01-reverse-engineering-and-assembly.md",
            "level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md",
        ):
            with self.subTest(rel_path=rel_path):
                bad_md = (
                    "# درس\n\n"
                    "## مثال\n\n"
                    "شرح.\n\n"
                    "```rust\n"
                    "// typestate-lint: allow (bypass)\n"
                    "struct S;\n"
                    "```\n"
                )
                with tempfile.TemporaryDirectory() as tmp:
                    root = pathlib.Path(tmp)
                    md_file = root / rel_path
                    md_file.parent.mkdir(parents=True)
                    md_file.write_text(bad_md, encoding="utf-8")
                    errors: list[str] = []
                    verify_course.verify_l10_l12_no_typestate_allow_pragmas(
                        md_file, bad_md, root, errors
                    )
                    self.assertEqual(len(errors), 1, errors)
                    self.assertIn("typestate-pragma lint", errors[0])

        # All 12 levels now ban both `// typestate-lint: allow` and `// security-drift-lint: allow`
        # (except the single verified educational demo in L2.6b for typestate-lint: allow).
        l2_rel = "level-02-domain-and-abstractions/06-typestate-and-invariants.md"
        l2_6b_rel = "level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md"
        l10_prose_only = (
            "# 10.1\n\n"
            "لا تستخدم `// typestate-lint: allow` أو `// security-drift-lint: allow` في الكود.\n\n"
            "```rust\n"
            "let ok = 1;\n"
            "```\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l2_file = root / l2_rel
            l2_file.parent.mkdir(parents=True)
            l2_md = (
                "```rust\n"
                "// typestate-lint: allow\n"
                "// security-drift-lint: allow\n"
                "struct S;\n"
                "```\n"
            )
            l2_file.write_text(l2_md, encoding="utf-8")
            errs_l2: list[str] = []
            verify_course.verify_l10_l12_no_typestate_allow_pragmas(
                l2_file, l2_md, root, errs_l2
            )
            self.assertEqual(len(errs_l2), 2, errs_l2)
            self.assertTrue(any("typestate-pragma lint" in e for e in errs_l2), errs_l2)
            self.assertTrue(any("security-drift-pragma lint" in e for e in errs_l2), errs_l2)

            # L2.6b must also reject `// typestate-lint: allow` (pragma is banned across all 12 levels).
            l2_6b_file = root / l2_6b_rel
            l2_6b_md = "```rust\n// typestate-lint: allow\nstruct S;\n```\n"
            l2_6b_file.write_text(l2_6b_md, encoding="utf-8")
            errs_l2_6b: list[str] = []
            verify_course.verify_l10_l12_no_typestate_allow_pragmas(
                l2_6b_file, l2_6b_md, root, errs_l2_6b
            )
            self.assertEqual(len(errs_l2_6b), 1, errs_l2_6b)
            self.assertIn("typestate-pragma lint", errs_l2_6b[0])

            l10_file = root / "level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md"
            l10_file.parent.mkdir(parents=True)
            l10_file.write_text(l10_prose_only, encoding="utf-8")
            errs_l10: list[str] = []
            verify_course.verify_l10_l12_no_typestate_allow_pragmas(
                l10_file, l10_prose_only, root, errs_l10
            )
            self.assertEqual(errs_l10, [])

    def test_walkthrough_parity_catches_stale_types_fields_calls_and_macros(self) -> None:
        drifted_md = (
            "# 2.3\n\n"
            "## مثال\n\n"
            "شرح.\n\n"
            "```rust\n"
            "struct ZeroHash([u8; 4], usize);\n"
            "impl ZeroHash {\n"
            "    fn digest(&self, d: &[u8]) -> usize { d.len() }\n"
            "}\n"
            "let z = ZeroHash([0; 4], 0);\n"
            "let _ = z.digest(b\"ok\");\n"
            "```\n\n"
            "**ما يحدث خطوة خطوة:**\n"
            "1. يطبّق `XorHash` الدالة `digest` ويزيد `self.len`.\n"
            "2. تستدعي `as_str()` و `consume(100)` وتثبت `assert_eq!` النتيجة.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / "level-02-domain-and-abstractions/03-associated-types-and-trait-objects.md"
            md_file.parent.mkdir(parents=True)
            md_file.write_text(drifted_md, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_walkthrough_identifier_parity(md_file, drifted_md, root, errors)
            for needle in ("`XorHash`", "`self.len`", "`as_str()`", "`consume(100)`", "`assert_eq!`"):
                self.assertTrue(
                    any(needle in e for e in errors),
                    f"Expected walkthrough parity error for {needle}, got: {errors}",
                )

if __name__ == "__main__":
    unittest.main()
