#!/usr/bin/env python3
"""Focused unit tests split from `test_markdown_checks.py` (part 07)."""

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


class TestUnifiedLevel1PedagogicalOrdering(unittest.TestCase):
    def _run_check(
        self,
        md_body: str,
        rel_path: str = "level-01-foundations/01-cargo-variables-and-types.md",
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_pedagogical_ordering(md_file, md_body, root, errors)
            return errors

    def test_l1_1_accepts_minimal_absolute_zero_and_ignores_comments_and_strings(self) -> None:
        good_md = (
            "# 1.1\n\n"
            "نستخدم `println!` للطباعة.\n\n"
            "```rust\n"
            "let x = 5;\n"
            'println!("x = {x}");\n'
            "// x = 5\n"
            "```\n\n"
            "## الأنواع البدائية\n\n"
            "### 2. اللواحق النوعية (`Type Suffixes`)\n\n"
            "```rust\n"
            "let port = 300u16;\n"
            "let wide = port as u32;\n"
            "// struct/enum/Vec/Option/Result/!= in comment and string are ignored\n"
            'let _note = "struct Foo { x: Vec<u8> } Option Result != += -=";\n'
            'println!("{wide}");\n'
            "// 300\n"
            "```\n\n"
            "## توقّع النتيجة\n\n"
            "```rust\n"
            "let x = 10;\n"
            'println!("{x}");\n'
            "```\n\n"
            "### خطأ قريب\n\n"
            "```rust\n"
            "// ❌ خطأ متعمد\n"
            'println!("fail");\n'
            "```\n"
        )
        self.assertEqual(self._run_check(good_md), [])

    def test_l1_1_rejects_missing_suffix_heading_bypass(self) -> None:
        missing_suffix_heading = (
            "# 1.1\n\n"
            "نستخدم `println!` للطباعة.\n\n"
            "## الأنواع البدائية\n\n"
            "نستخدم `300u16` و `4_096` دون قسم للواحق.\n\n"
            "```rust\n"
            "let port = 300u16;\n"
            "let max_conn: u16 = 4_096;\n"
            'println!("{port} {max_conn}");\n'
            "// 300 4096\n"
            "```\n"
        )
        errors = self._run_check(missing_suffix_heading)
        self.assertTrue(any("300u16" in e and "Suffixes section" in e for e in errors), errors)
        self.assertTrue(any("4_096" in e and "Suffixes section" in e for e in errors), errors)

    def test_l1_1_rejects_missing_trailing_output_comment(self) -> None:
        missing_comment = (
            "# 1.1\n\n"
            "نستخدم `println!` للطباعة.\n\n"
            "```rust\n"
            "let x = 5;\n"
            'println!("x = {x}");\n'
            "```\n"
        )
        errors = self._run_check(missing_comment)
        self.assertTrue(any("trailing `// ...`" in e for e in errors), errors)

    def test_l1_1_rejects_option_result_try_from_checked_add_unwrap_or_and_neq(self) -> None:
        bad_md = (
            "# 1.1\n\n"
            "نستخدم `println!` للطباعة.\n\n"
            "## الأنواع البدائية\n\n"
            "لا تذكر `Option` أو `Result` أو `Some` أو `None` أو `Ok` أو `Err` أو `try_from` أو `checked_add` أو `unwrap_or` أو `NaN != NaN` هنا.\n\n"
            "### 2. اللواحق النوعية (`Type Suffixes`)\n\n"
            "```rust\n"
            "let _a: Option<u8> = Some(1);\n"
            "let _b: Option<u8> = None;\n"
            "let _c: Result<u8, u8> = Ok(1);\n"
            "let _d: Result<u8, u8> = Err(2);\n"
            "let _e = u8::try_from(300u16);\n"
            "let _f = 250u8.checked_add(10).unwrap_or(255);\n"
            "let _g = 1 != 2;\n"
            "```\n"
        )
        errors = self._run_check(bad_md)
        for token in (
            "`Option`",
            "`Result`",
            "`Some`",
            "`None`",
            "`Ok`",
            "`Err`",
            "`try_from`",
            "`checked_add`",
            "`unwrap_or`",
            "`!=`",
        ):
            self.assertTrue(
                any(token in e for e in errors),
                f"expected error mentioning {token}, got: {errors}",
            )

    def test_l1_1_allows_unwrapped_opening_and_rejects_pre_cargo_fn_main_and_as_cast(
        self,
    ) -> None:
        good_opening_md = (
            "# 1.1\n\n"
            "نستخدم `println!` للطباعة.\n\n"
            "```rust\n"
            'println!("Hello, Rust!");\n'
            "// Hello, Rust!\n"
            "```\n"
        )
        self.assertEqual(self._run_check(good_opening_md), [])

        bad_opening_main_md = (
            "# 1.1\n\n"
            "نستخدم `println!` للطباعة.\n\n"
            "```rust\n"
            "fn main() {\n"
            '    println!("Hello, Rust!");\n'
            "    // Hello, Rust!\n"
            "}\n"
            "```\n"
        )
        opening_main_errs = self._run_check(bad_opening_main_md)
        self.assertTrue(any("fn main()" in e for e in opening_main_errs), opening_main_errs)

        bad_first_md = (
            "# 1.1\n\n"
            "نستخدم `println!` للطباعة.\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let a = 300u16;\n"
            "    let b = a as u8;\n"
            "    let c = 1;\n"
            "    let d = 2;\n"
            "    let e = 3;\n"
            "    let f = 4;\n"
            "    let g = 5;\n"
            "    let h = 6;\n"
            '    println!("{b} {c} {d} {e} {f} {g} {h}");\n'
            "}\n"
            "// 44 1 2 3 4 5 6\n"
            "```\n\n"
            "## 2. مفهوم منتصف الدرس\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let x = 1;\n"
            '    println!("{x}");\n'
            "    // 1\n"
            "}\n"
            "```\n"
        )
        errors = self._run_check(bad_first_md)
        self.assertTrue(any("non-empty lines" in e for e in errors), errors)
        self.assertTrue(any("fn main()" in e for e in errors), errors)
        self.assertTrue(any("300u16" in e for e in errors), errors)
        self.assertTrue(any("uses `as` casting" in e for e in errors), errors)

    def test_l1_2_enforces_order_and_bans_lifetimes_borrows_deref_and_closures(self) -> None:
        good_l1_2 = (
            "# 1.2 الدوال\n\n"
            "## العوامل الأساسية\n\n"
            "```rust\n"
            "let mut x = 2u16;\n"
            "let prod = x * 3;\n"
            "let ok = (prod == 6) || (prod == 0);\n"
            "let bits = 0b01u8 | 0b10u8;\n"
            "x += 1;\n"
            'println!("{ok} {bits} {x}");\n'
            "// true 3 3\n"
            "```\n\n"
            "## مطابقة الأنماط بـ `match`\n\n"
            "```rust\n"
            "let p = 443u16;\n"
            "let ok = matches!(p, 80 | 443);\n"
            'let s = match p { 443 => "HTTPS", _ => "other" };\n'
            'println!("{ok} {s}");\n'
            "// true HTTPS\n"
            "```\n\n"
            "## الحلقات المُسمّاة والكتل المُسمّاة\n\n"
            "```rust\n"
            "let res: u8 = 'blk: { break 'blk 7; };\n"
            'println!("{res}");\n'
            "// 7\n"
            "```\n"
        )
        self.assertEqual(
            self._run_check(good_l1_2, "level-01-foundations/02-functions-and-control-flow.md"),
            [],
        )

        bad_l1_2 = (
            "# 1.2 الدوال\n\n"
            "## العوامل الأساسية\n\n"
            "## الحلقات المُسمّاة\n\n"
            "```rust\n"
            "let early: Option<u8> = Some(1);\n"
            "let _ = early.unwrap_or(0);\n"
            "let _ = early.ok_or(\"x\");\n"
            "let _ = match 1 { _ => 2 };\n"
            "```\n\n"
            "## `Option<T>` و `Result<T, E>`\n\n"
            "```rust\n"
            "fn f() -> &'static str { \"ok\" }\n"
            "fn g() {\n"
            "    let mut ports = [80u16, 443];\n"
            "    for p in &ports { if *p >= 443 {} }\n"
            "    for p in &mut ports { *p += 1; }\n"
            "    let _ = ports.iter().filter(|&&p| p > 80);\n"
            "}\n"
            "```\n\n"
            "## مطابقة الأنماط بـ `match`\n"
        )
        errors = self._run_check(
            bad_l1_2, "level-01-foundations/02-functions-and-control-flow.md"
        )
        self.assertTrue(any("Named blocks section must appear AFTER the `match`" in e for e in errors), errors)
        self.assertTrue(any("unintroduced `Option`/`Result` construct `Option`" in e for e in errors), errors)
        self.assertTrue(any("unintroduced `Option`/`Result` construct `.unwrap_or(`" in e for e in errors), errors)
        self.assertTrue(any("before the `match` section" in e for e in errors), errors)
        self.assertTrue(any("'static" in e for e in errors), errors)
        self.assertTrue(any("&mut" in e for e in errors), errors)
        self.assertTrue(any("reference loop" in e for e in errors), errors)
        self.assertTrue(any("unary dereference" in e for e in errors), errors)
        self.assertTrue(any("closure syntax" in e for e in errors), errors)

    def test_l1_3_through_l1_8_ban_premature_l2_l7_constructs_cheat_sheets_and_short_fn_main(
        self,
    ) -> None:
        bad_constructs = (
            "# 1.x\n\n"
            "## تمهيد ذاتي: مفاتيح الصياغة\n\n"
            "```rust\n"
            "#[derive(Debug)]\n"
            "struct Guard(String);\n"
            "enum Mode { A }\n"
            "trait Runner {}\n"
            "impl Runner for Guard {}\n"
            "fn f(x: &dyn Runner, p: *const u8, _c: UnsafeCell<u8>, _ph: PhantomData<u8>) {\n"
            "    let _b = Box::new(1);\n"
            "    let _r = RefCell::new(1);\n"
            "    let _ = [1, 2].iter().map(|v| v + 1);\n"
            "}\n"
            "```\n\n"
            "```rust\n"
            "fn main() {\n"
            "    println!(\"wrapped\");\n"
            "}\n"
            "```\n"
        )
        for rel in (
            "level-01-foundations/03-memory-model-and-ownership.md",
            "level-01-foundations/04-borrowing-and-slices.md",
            "level-01-foundations/05-lifetimes.md",
            "level-01-foundations/06-utf8-strings-and-os-paths.md",
            "level-01-foundations/07-day-one-tooling-and-debugging.md",
            "level-01-foundations/08-lifetime-variance.md",
        ):
            errors = self._run_check(bad_constructs, rel)
            for tok in (
                "upfront patch cheat-sheet",
                "#[derive",
                "struct Guard",
                "enum Mode",
                "trait Runner",
                "impl",
                "dyn Runner",
                "*const u8",
                "UnsafeCell",
                "PhantomData",
                "Box::",
                "RefCell",
                "closure syntax",
                "wraps code in `fn main()`",
            ):
                self.assertTrue(
                    any(tok in e for e in errors),
                    f"{rel}: expected error mentioning {tok}, got: {errors}",
                )

    def test_l1_7_and_l1_8_accept_clean_unwrapped_snippets_and_exit_code_main(self) -> None:
        good_l1_7 = (
            "# 1.7 أدوات اليوم الأول\n\n"
            "```rust\n"
            "let port = 8080u16;\n"
            'eprintln!("port={port}");\n'
            "```\n"
        )
        self.assertEqual(
            self._run_check(
                good_l1_7, "level-01-foundations/07-day-one-tooling-and-debugging.md"
            ),
            [],
        )

        good_l1_8 = (
            "# 1.8 التباين\n\n"
            "```rust\n"
            "fn call_on_local(f: for<'a> fn(&'a str) -> usize) -> usize {\n"
            "    let local = String::from(\"ok\");\n"
            "    f(&local)\n"
            "}\n"
            "fn byte_len(s: &str) -> usize {\n"
            "    s.len()\n"
            "}\n"
            'println!("{}", call_on_local(byte_len));\n'
            "// 2\n"
            "```\n"
        )
        self.assertEqual(
            self._run_check(
                good_l1_8, "level-01-foundations/08-lifetime-variance.md"
            ),
            [],
        )

    def test_l1_readme_bans_cheat_sheet_references(self) -> None:
        bad_readme = (
            "# المستوى 1\n\n"
            "مع تمهيد `struct`/`trait` في `1.5`.\n"
        )
        errors = self._run_check(bad_readme, "level-01-foundations/README.md")
        self.assertTrue(any("upfront syntax cheat sheets" in e for e in errors), errors)

    def test_ignores_lessons_outside_table(self) -> None:
        other_md = (
            "# 3.1 Cargo ومساحات العمل\n\n"
            "```rust\n"
            "#[derive(Debug)]\n"
            "enum Mode { A }\n"
            "```\n"
        )
        self.assertEqual(
            self._run_check(
                other_md,
                rel_path="level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md",
            ),
            [],
        )

class TestConceptFirstOpening(unittest.TestCase):
    def _run(self, rel_path: str, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_concept_first_opening(md_file, md_body, root, errors)
            return errors

    def test_accepts_concept_first_level_1_lesson(self) -> None:
        good_md = (
            "# 1.2 الدوال\n\n"
            "## مثال عملي\n\n"
            "**المشكلة:** كيف نكتب دالة بسيطة؟\n\n"
            "**التشبيه:** مثل وصفة قصيرة تُستدعى باسمها.\n\n"
            "شرح مبسّط للمفهوم قبل الكود.\n\n"
            "```rust\n"
            "fn main() { let x = 5; println!(\"{x}\"); }\n"
            "```\n"
        )
        self.assertEqual(
            self._run("level-01-foundations/02-functions-and-control-flow.md", good_md),
            [],
        )

    def test_rejects_zero_prose_and_post_code_breakdown(self) -> None:
        bad_md = (
            "# 1.2 الدوال\n\n"
            "## مثال عملي\n\n"
            "```rust\n"
            "fn main() {}\n"
            "```\n\n"
            "### تفكيك صياغة Rust من المبادئ الأولى\n"
        )
        errors = self._run("level-01-foundations/02-functions-and-control-flow.md", bad_md)
        self.assertTrue(any("zero preceding explanation" in e for e in errors), errors)
        self.assertTrue(any("post-code syntax breakdown" in e for e in errors), errors)

    def test_rejects_premature_cargo_and_pitfalls_before_cast_in_lesson_01(self) -> None:
        bad_l1_1 = (
            "# 1.1 المتغيرات\n\n"
            "## البدء\n\n"
            "ابدأ بتشغيل `cargo new hello` وتعديل `Cargo.toml`.\n\n"
            "```rust\n"
            "fn main() { let x = 5; println!(\"{x}\"); }\n"
            "```\n\n"
            "### فخاخ `as`\n\n"
            "### ما هو تحويل الأنواع\n"
        )
        errors = self._run("level-01-foundations/01-cargo-variables-and-types.md", bad_l1_1)
        self.assertTrue(any("cargo new" in e for e in errors), errors)
        self.assertTrue(any("casting pitfalls before teaching basic `as`" in e for e in errors), errors)

    def test_level_06_enforces_concept_first_tafkik_and_fnv1a_ban(self) -> None:
        bad_l6 = (
            "# 6.7 مصفوفة OWASP\n\n"
            "## مثال عملي\n\n"
            "```rust\n"
            "fn fnv1a_fingerprint(s: &str) -> u64 {\n"
            "    let mut h: u64 = 0xcbf29ce484222325;\n"
            "    for b in s.as_bytes() { h = (h ^ u64::from(*b)).wrapping_mul(0x100000001b3); }\n"
            "    h\n"
            "}\n"
            "assert!(fnv1a_fingerprint(\"a\") != 0);\n"
            "```\n\n"
            "### تفكيك صياغة Rust الأمنية\n"
        )
        errors = self._run(
            "level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md",
            bad_l6,
        )
        self.assertTrue(any("zero preceding explanation" in e for e in errors), errors)
        self.assertTrue(any("post-code syntax breakdown" in e for e in errors), errors)
        self.assertTrue(any("FNV-1a" in e for e in errors), errors)

    def test_level_06_accepts_concept_first_and_prose_fnv1a_warning(self) -> None:
        good_l6 = (
            "# 6.5ج الـ Webhooks\n\n"
            "## تشريح الهجوم\n\n"
            "**المشكلة:** كيف نمنع تزوير التوقيعات عند استقبال Webhooks من طرف خارجي؟\n\n"
            "**التشبيه:** مثل ختم شمعي لا يقبل التقليد السريع.\n\n"
            "لا تستخدم `FNV-1a` لتوقيع الـ Webhooks لأنها غير تشفيرية.\n\n"
            "```rust\n"
            "let ok = 1u64 + 1;\n"
            "assert_eq!(ok, 2);\n"
            "```\n"
        )
        self.assertEqual(
            self._run(
                "level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
                good_l6,
            ),
            [],
        )

    def test_levels_5_and_6_require_step1_problem_line_before_analogy(self) -> None:
        missing_problem = (
            "# 6.1 درس تجريبي\n\n"
            "## 0. الهجوم أولًا\n\n"
            "**التشبيه:** مثل باب خزنة مفتوح.\n\n"
            "```rust\n"
            "let ok = true;\n"
            "```\n"
        )
        errs = self._run(
            "level-06-web-and-application-security/01-authentication-identity-and-ato.md",
            missing_problem,
        )
        self.assertTrue(any("missing Step 1 problem line" in e for e in errs), errs)

        inverted_order = (
            "# 5.2 درس تجريبي\n\n"
            "## برنامجك الأول\n\n"
            "**التشبيه:** مثل أرشيف رقمي.\n\n"
            "**المشكلة:** كيف نحفظ الصفوف بأمان؟\n\n"
            "```rust\n"
            "let ok = true;\n"
            "```\n"
        )
        errs_inv = self._run(
            "level-05-web-and-databases/02-databases-sqlx-libsql-diesel.md",
            inverted_order,
        )
        self.assertTrue(any("must appear before the analogy" in e for e in errs_inv), errs_inv)

    def test_enforces_all_four_arabic_breakdown_headings_across_levels_2_to_12(self) -> None:
        cases = [
            (
                "level-02-domain-and-abstractions/01-structs-enums-and-adts.md",
                "### تفكيك صياغة Rust للتعدادات",
            ),
            (
                "level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md",
                "### تشريح تراكيب Rust في بيئة no_std",
            ),
            (
                "level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md",
                "### تشريح سمات embedded-hal",
            ),
            (
                "level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md",
                "## تفكيك التواقيع المعمارية",
            ),
        ]
        for rel_path, heading in cases:
            with self.subTest(rel_path=rel_path, heading=heading):
                bad_md = (
                    "# درس تجريبي\n\n"
                    "## المقدمة\n\n"
                    "شرح المفهوم قبل الكود.\n\n"
                    "```rust\n"
                    "let x = 42;\n"
                    "assert_eq!(x, 42);\n"
                    "```\n\n"
                    f"{heading}\n"
                )
                errors = self._run(rel_path, bad_md)
                self.assertTrue(
                    any("post-code syntax breakdown" in e for e in errors),
                    (rel_path, errors),
                )

    def test_enforces_zero_prose_and_opening_line_cap_across_levels_2_to_12(self) -> None:
        rel_path = "level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md"
        body_16 = "\n".join(f"let v{i} = {i};" for i in range(16))
        bad_md = (
            "# 10.1 البرمجة بدون std\n\n"
            "## مثال عملي\n\n"
            "```rust\n"
            f"{body_16}\n"
            "```\n"
        )
        errors = self._run(rel_path, bad_md)
        self.assertTrue(any("zero preceding explanation" in e for e in errors), errors)
        self.assertTrue(any("exceeds limit of 15" in e for e in errors), errors)

        body_15 = "\n".join(f"let v{i} = {i};" for i in range(15))
        good_md = (
            "# 10.1 البرمجة بدون std\n\n"
            "## مثال عملي\n\n"
            "**المشكلة:** كيف نكتب شيفرة بدون المكتبة القياسية؟\n\n"
            "**التشبيه:** مثل ورشة ميدانية تعتمد على الأدوات الأساسية فقط.\n\n"
            "شرح الفكرة أولاً قبل أي شيفرة.\n\n"
            "```rust\n"
            f"{body_15}\n"
            "```\n"
        )
        self.assertEqual(self._run(rel_path, good_md), [])

if __name__ == "__main__":
    unittest.main()
