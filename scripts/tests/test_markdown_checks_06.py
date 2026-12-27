#!/usr/bin/env python3
"""Focused unit tests split from `test_markdown_checks.py` (part 06)."""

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


class TestWaveBLessonGovernance(unittest.TestCase):
    def _run_governance(self, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / "level-07-unsafe-ffi-and-miri" / "01-demo.md"
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            blocks = verify_course.extract_fenced_blocks(md_file, md_body)
            rust_blocks = [b for b in blocks if b.info_tokens and b.info_tokens[0] == "rust"]
            errors: list[str] = []
            verify_course.verify_lesson_code_block_governance(
                md_file, md_body, rust_blocks, root, errors
            )
            return errors

    def test_unsafe_block_requires_preceding_safety_comment_and_ignores_decoys(self) -> None:
        bad_md = (
            "# Demo\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let x = 42u32;\n"
            "    let p = &x as *const u32;\n"
            '    let _decoy = "// SAFETY: decoy string literal";\n'
            "    let _v = unsafe { *p };\n"
            "}\n"
            "```\n"
        )
        errors = self._run_governance(bad_md)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("without a preceding '// SAFETY:' comment", errors[0])

        good_md = (
            "# Demo\n\n"
            "```rust\n"
            "fn main() {\n"
            "    let x = 42u32;\n"
            "    let p = &x as *const u32;\n"
            "    // SAFETY: `p` comes from a live aligned reference `x`.\n"
            "    let _v = unsafe { *p };\n"
            '    let _ignored_str = "unsafe { *p }";\n'
            "    // unsafe { *p }\n"
            "}\n"
            "```\n"
        )
        self.assertEqual(self._run_governance(good_md), [])

    def test_rust2024_rejects_legacy_addr_of_macros_and_allows_raw_borrows(self) -> None:
        bad_md = (
            "# Demo\n\n"
            "```rust\n"
            "use std::ptr::{addr_of, addr_of_mut};\n"
            "let mut x = 1u32;\n"
            "let _p1 = addr_of!(x);\n"
            "let _p2 = addr_of_mut!(x);\n"
            "```\n\n"
            "```rust\n"
            "// [no_std: bare-metal reset]\n"
            "// SAFETY: linker symbol address marker only.\n"
            "unsafe extern \"C\" { static mut _sdata: u8; }\n"
            "// SAFETY: address marker only.\n"
            "let _p = unsafe { core::ptr::addr_of_mut!(_sdata) };\n"
            "```\n"
        )
        errors = self._run_governance(bad_md)
        self.assertEqual(len(errors), 3, errors)
        self.assertTrue(any("`addr_of!`" in e for e in errors), errors)
        self.assertEqual(sum("`addr_of_mut!`" in e for e in errors), 2, errors)

        good_md = (
            "# Demo\n\n"
            "```rust\n"
            "let mut x = 1u32;\n"
            "let _p1 = &raw const x;\n"
            "let _p2 = &raw mut x;\n"
            "// addr_of!(x) and addr_of_mut!(x) in comments are ignored\n"
            'let _doc = "addr_of_mut!(x)";\n'
            "```\n"
        )
        self.assertEqual(self._run_governance(good_md), [])

    def test_rust_ignore_requires_approved_skip_tag(self) -> None:
        bad_md = (
            "# Demo\n\n"
            "```rust,ignore\n"
            "fn main() { println!(\"untagged\"); }\n"
            "```\n"
        )
        errors = self._run_governance(bad_md)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("untagged `rust,ignore`", errors[0])

        good_md = (
            "# Demo\n\n"
            "```rust,ignore\n"
            "// [أداة: يتطلب أداة خارجية]\n"
            "fn main() {}\n"
            "```\n"
        )
        self.assertEqual(self._run_governance(good_md), [])

    def test_compile_fail_fence_requires_pinned_error_code_or_verified_marker(self) -> None:
        bad_md = (
            "# Demo\n\n"
            "```rust,compile_fail\n"
            "fn main() { let x: u32 = \"oops\"; }\n"
            "```\n"
        )
        errors = self._run_governance(bad_md)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("must pin an explicit E#### error code", errors[0])

        pinned_md = (
            "# Demo\n\n"
            "```rust,compile_fail,E0308\n"
            "fn main() { let x: u32 = \"oops\"; }\n"
            "```\n"
        )
        self.assertEqual(self._run_governance(pinned_md), [])

        exempt_md = (
            "# Demo\n\n"
            "<!-- verify: uncoded-compile-fail -->\n"
            "```rust,compile_fail\n"
            "fn main() { compile_error!(\"intentional uncoded error\"); }\n"
            "```\n"
        )
        self.assertEqual(self._run_governance(exempt_md), [])

    def test_unsafe_snippet_parse_error_fails_closed_for_compiled_and_conceptual_nostd(self) -> None:
        compiled_malformed_md = (
            "# Demo\n\n"
            "```rust\n"
            "fn main() {\n"
            "    unsafe { let x = ; }\n"
            "}\n"
            "```\n"
        )
        compiled_errors = self._run_governance(compiled_malformed_md)
        self.assertEqual(len(compiled_errors), 1, compiled_errors)
        self.assertIn("parse_error", compiled_errors[0])

        conceptual_nostd_malformed_md = (
            "# Demo\n\n"
            "```rust\n"
            "// [no_std: يتطلب هدف مضمّن]\n"
            "fn mmio_write() {\n"
            "    unsafe { let reg = ; }\n"
            "}\n"
            "```\n"
        )
        nostd_errors = self._run_governance(conceptual_nostd_malformed_md)
        self.assertEqual(len(nostd_errors), 1, nostd_errors)
        self.assertIn("parse_error", nostd_errors[0])

class TestWave3MarkdownGuardrails(unittest.TestCase):
    def test_external_snippet_hygiene_accepts_valid_and_rejects_broken_snippets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling-errors-testing-macros" / "02-demo.md"
            lesson.parent.mkdir(parents=True)

            # Valid: balanced, items only, helper defined in labeled multi-part sibling chunk, plus pure ignore excerpt
            valid_md = (
                "# Demo\n\n"
                "```rust\n"
                "// [خارجي: يتطلب serde — الجزء 1/2]\n"
                "use serde::Deserialize;\n"
                "fn parse_helper(raw: &str) -> usize { raw.len() }\n"
                "```\n\n"
                "```rust\n"
                "// [خارجي: يتطلب serde — الجزء 2/2]\n"
                "pub fn run(input: &str) -> usize\n"
                "where\n"
                "    str: AsRef<str>,\n"
                "{\n"
                "    parse_helper(input)\n"
                "}\n"
                "```\n\n"
                "```rust,ignore\n"
                "// [خارجي: مقتطف من service.rs]\n"
                "let x = self.shared.notify();\n"
                "```\n"
            )
            blocks = [
                b
                for b in verify_course.extract_fenced_blocks(lesson, valid_md)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            errors: list[str] = []
            verify_course.verify_external_snippet_hygiene(lesson, blocks, root, errors)
            self.assertEqual(errors, [])

            # Negative 1: unbalanced brace
            unbalanced_md = (
                "```rust\n"
                "// [خارجي: يتطلب tokio]\n"
                "async fn broken() {\n"
                "    let x = 1;\n"
                "```\n"
            )
            blocks_unbal = verify_course.extract_fenced_blocks(lesson, unbalanced_md)
            errors = []
            verify_course.verify_external_snippet_hygiene(lesson, blocks_unbal, root, errors)
            self.assertTrue(any("unbalanced delimiters" in e for e in errors), errors)

            # Negative 2: bare top-level let statement outside fn
            toplevel_md = (
                "```rust\n"
                "// [خارجي: يتطلب serde]\n"
                "use serde::Deserialize;\n"
                "let cfg = load_cfg();\n"
                "```\n"
            )
            blocks_top = verify_course.extract_fenced_blocks(lesson, toplevel_md)
            errors = []
            verify_course.verify_external_snippet_hygiene(lesson, blocks_top, root, errors)
            self.assertTrue(
                any("bare executable top-level statement" in e for e in errors), errors
            )

            # Negative 3: undefined local snake_case helper call
            undef_md = (
                "```rust\n"
                "// [خارجي: يتطلب tokio]\n"
                "async fn handle(req: &str) {\n"
                "    let _ = missing_local_helper(req);\n"
                "}\n"
                "```\n"
            )
            blocks_undef = verify_course.extract_fenced_blocks(lesson, undef_md)
            errors = []
            verify_course.verify_external_snippet_hygiene(lesson, blocks_undef, root, errors)
            self.assertTrue(
                any("undefined local helper call(s)" in e and "missing_local_helper" in e for e in errors),
                errors,
            )

    def test_bincode_ban_markdown_allows_advisories_and_rejects_recommendations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling-errors-testing-macros" / "05-demo.md"
            lesson.parent.mkdir(parents=True)

            advisory_md = (
                "- تجنّب `bincode` (`RUSTSEC-2025-0141` — توقّف تطويره) واستخدم `postcard`.\n"
                "- Do not use `bincode` (archived/unmaintained); prefer `rkyv` or `borsh`.\n"
                "```toml\n"
                "# ❌ لا تستخدم هذه التبعية\n"
                'bincode = "1"\n'
                "```\n"
            )
            errors: list[str] = []
            verify_course.verify_bincode_ban_markdown(lesson, advisory_md, root, errors)
            self.assertEqual(errors, [])

            bad_md = (
                "- استخدم `bincode` للتسلسل الثنائي السريع.\n"
                "```toml\n"
                "[dependencies]\n"
                'bincode = "2"\n'
                "```\n"
            )
            errors = []
            verify_course.verify_bincode_ban_markdown(lesson, bad_md, root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(all("RUSTSEC-2025-0141" in e for e in errors))

            # Also enforced on README.md
            readme = root / "README.md"
            errors = []
            verify_course.verify_bincode_ban_markdown(
                readme, "We use `bincode` for serialization.\n", root, errors
            )
            self.assertEqual(len(errors), 1, errors)

    def test_clippy_lint_group_accuracy_allows_restriction_and_rejects_pedantic_misclassification(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-03-tooling-errors-testing-macros" / "01-demo.md"
            lesson.parent.mkdir(parents=True)

            good_md = (
                "- عند تفعيل `pedantic` مع `priority = -1`، تبقى قواعد مثل `unwrap_used` "
                "و `module_name_repetitions` ضمن `clippy::restriction`.\n"
                "- `unwrap_used` is not in `clippy::pedantic`; it belongs to `clippy::restriction`.\n"
            )
            errors: list[str] = []
            verify_course.verify_clippy_lint_group_accuracy(lesson, good_md, root, errors)
            self.assertEqual(errors, [])

            bad_md = (
                "- قاعدة `unwrap_used` تنتمي إلى مجموعة `clippy::pedantic`.\n"
                "- Enable `clippy::pedantic` to get `module_name_repetitions` automatically.\n"
            )
            errors = []
            verify_course.verify_clippy_lint_group_accuracy(lesson, bad_md, root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertIn("unwrap_used", errors[0])
            self.assertIn("module_name_repetitions", errors[1])

    def test_pedagogical_ordering_l1_1_and_l1_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l1_dir = root / "level-01-foundations"
            l1_dir.mkdir(parents=True)
            l1_1 = l1_dir / "01-cargo-variables-and-types.md"
            l1_2 = l1_dir / "02-functions-and-control-flow.md"

            good_l1_1 = (
                "# 1.1 المتغيرات، الثبات، والأنواع الأساسية\n\n"
                "## الطباعة (`println!`)\n\n"
                "نستخدم ماكرو `println!` للطباعة.\n\n"
                "```rust\n"
                "println!(\"Hello, Rust!\");\n"
                "// Hello, Rust!\n"
                "```\n\n"
                "## المتغيرات والثبات\n\n"
                "```rust\n"
                "let mut retries = 3;\n"
                "retries = 2;\n"
                "println!(\"{retries}\");\n"
                "// 2\n"
                "```\n\n"
                "## الأنواع البدائية\n\n"
                "```rust\n"
                "let port: u16 = 8080;\n"
                "println!(\"{port}\");\n"
                "// 8080\n"
                "```\n\n"
                "### 2. اللواحق النوعية (`Type Suffixes`)\n\n"
                "```rust\n"
                "let port = 300u16;\n"
                "let max_conn: u16 = 4_096;\n"
                "println!(\"{port} {max_conn}\");\n"
                "// 300 4096\n"
                "```\n\n"
                "## الثوابت (`const` ثم `static`)\n\n"
                "```rust\n"
                "const MAX_CONN: u16 = 4_096;\n"
                "static TAG: &str = \"rx\";\n"
                "println!(\"{MAX_CONN} {TAG}\");\n"
                "// 4096 rx\n"
                "```\n\n"
                "## المصفوفات (`Arrays`)\n\n"
                "```rust\n"
                "let bytes: [u8; 3] = [65, 66, 67];\n"
                "println!(\"{bytes:?}\");\n"
                "// [65, 66, 67]\n"
                "```\n\n"
                "## الصفوف (`Tuples`)\n\n"
                "```rust\n"
                "let endpoint: (u16, bool) = (8080, true);\n"
                "println!(\"{endpoint:?}\");\n"
                "// (8080, true)\n"
                "```\n\n"
                "## صيغة Turbofish (`::<T>`)\n\n"
                "```rust\n"
                "let _ = std::mem::size_of::<u64>();\n"
                "let _ = std::mem::size_of::<(u8, u64, u8)>();\n"
                "let _ = std::mem::size_of::<[u8; 3]>();\n"
                "```\n\n"
                "## كيف تشغّل أول برنامج؟\n\n"
                "```rust\n"
                "fn main() {\n"
                "    let x = 5;\n"
                "    println!(\"x = {x}\");\n"
                "    // x = 5\n"
                "}\n"
                "```\n"
            )
            errors: list[str] = []
            verify_course.verify_pedagogical_ordering(l1_1, good_l1_1, root, errors)
            self.assertEqual(errors, [])

            bad_order_l1_1 = (
                "# 1.1\n\n"
                "```rust\n"
                "println!(\"unexplained\");\n"
                "assert_eq!(1, 1);\n"
                "assert!(true);\n"
                "```\n\n"
                "## الصفوف (`Tuples`)\n"
                "## المصفوفات (`Arrays`)\n"
                "## الثوابت (`const` و `static`)\n"
            )
            errors = []
            verify_course.verify_pedagogical_ordering(l1_1, bad_order_l1_1, root, errors)
            self.assertTrue(any("`println!` used in code before" in e for e in errors), errors)
            self.assertTrue(any("trailing `// ...`" in e for e in errors), errors)
            self.assertTrue(any("`assert_eq!`" in e for e in errors), errors)
            self.assertTrue(any("`assert!`" in e for e in errors), errors)
            self.assertTrue(any("Arrays section must appear AFTER the const/static" in e for e in errors), errors)
            self.assertTrue(any("Tuples section must appear AFTER the Arrays" in e for e in errors), errors)

            bad_l1_1 = (
                "# 1.1 Cargo\n\n"
                "- القيم على Stack مثل `u16` و `[u8; 3]` و `300u16` و `4_096`.\n"
                "- للتزامن استخدم `AtomicUsize` أو `Mutex` أو `OnceLock` مع `*const u8`.\n\n"
                "```rust\n"
                "struct PacketMeta { a: u8 }\n"
                "const MAX_CONN: u16 = 4_096;\n"
                "mod net { pub const P: u16 = 80; }\n"
                "fn main() {\n"
                "    let mut retries = 3u8;\n"
                "    retries -= 1;\n"
                "    let _ = Vec::<u8>::new();\n"
                "    let _s = String::from(\"x\");\n"
                "}\n"
                "```\n\n"
                "## الأنواع البدائية\n"
                "```rust\n"
                "fn main() { let port = 300u16; let max_conn = 4_096; println!(\"{port} {max_conn}\"); }\n"
                "```\n"
                "### 2. اللواحق النوعية (`Type Suffixes`)\n"
                "## الثوابت (`const` و `static`)\n"
                "## صيغة Turbofish\n"
            )
            errors = []
            verify_course.verify_pedagogical_ordering(l1_1, bad_l1_1, root, errors)
            self.assertTrue(any("`u16`" in e for e in errors), errors)
            self.assertTrue(any("`300u16`" in e for e in errors), errors)
            self.assertTrue(any("`4_096`" in e for e in errors), errors)
            self.assertTrue(any("before the Suffixes section" in e for e in errors), errors)
            self.assertTrue(any("AtomicUsize" in e for e in errors), errors)
            self.assertTrue(any("struct PacketMeta" in e for e in errors), errors)
            self.assertTrue(any("`-=`" in e for e in errors), errors)
            self.assertTrue(any("mod net" in e for e in errors), errors)
            self.assertTrue(any("Vec::" in e for e in errors), errors)
            self.assertTrue(any("String" in e for e in errors), errors)
            self.assertTrue(any("`fn main()`" in e for e in errors), errors)

            bad_l1_2 = (
                "# 1.2 الدوال\n\n"
                "```rust\n"
                "enum Level { Info }\n"
                "fn main() {\n"
                "    let mut n = 1;\n"
                "    n += 2;\n"
                "    let _v = vec![1, 2];\n"
                "    let _ = [1, 2].iter().map(|x| x + 1);\n"
                "}\n"
                "```\n\n"
                "## العوامل الأساسية\n"
            )
            errors = []
            verify_course.verify_pedagogical_ordering(l1_2, bad_l1_2, root, errors)
            self.assertTrue(any("enum Level" in e for e in errors), errors)
            self.assertTrue(any("vec!" in e for e in errors), errors)
            self.assertTrue(any("`+=`" in e for e in errors), errors)
            self.assertTrue(any("closure syntax" in e for e in errors), errors)

if __name__ == "__main__":
    unittest.main()
