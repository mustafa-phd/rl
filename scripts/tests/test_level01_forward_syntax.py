#!/usr/bin/env python3
"""Unit tests for Wave 10A Level 1.2 loop gate and Level 1.3 pre-1.4 borrowing guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402
from verifier.markdown_checks.concept_first_opening import (  # noqa: E402
    verify_concept_first_opening,
)
from verifier.markdown_checks.pedagogical_ordering import (  # noqa: E402
    verify_pedagogical_ordering,
)
from verifier.markdown_checks.short_fn_main import (  # noqa: E402
    verify_level_quality_guardrails,
    verify_short_fn_main_wrappers,
)

REPO_ROOT = SCRIPTS_DIR.parent
L1_2_REL = "level-01-foundations/02-functions-and-control-flow.md"
L1_3_REL = "level-01-foundations/03-memory-model-and-ownership.md"


class TestLevel01ForwardSyntaxGuards(unittest.TestCase):
    """Verify Lesson 1.2 loop gating and Lesson 1.3 pre-1.4 borrowing bans."""

    def _run_pedagogy(self, rel_path: str, md_body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / rel_path
            md_file.parent.mkdir(parents=True)
            md_file.write_text(md_body, encoding="utf-8")
            errs: list[str] = []
            verify_pedagogical_ordering(md_file, md_body, root, errs)
            return errs

    def test_l1_2_rejects_loop_without_dedicated_heading(self) -> None:
        bad_md = (
            "# 1.2 الدوال\n\n"
            "## العوامل الأساسية\n\n"
            "شرح العوامل.\n\n"
            "## تحدي\n\n"
            "```rust\n"
            "let mut n = 1u8;\n"
            "let res = loop {\n"
            "    if n > 3 { break n; }\n"
            "    n += 1;\n"
            "};\n"
            "assert_eq!(res, 4);\n"
            "```\n"
        )
        errs = self._run_pedagogy(L1_2_REL, bad_md)
        self.assertTrue(
            any("`loop` used before the `loop` section" in e for e in errs),
            errs,
        )

    def test_l1_2_rejects_loop_before_its_heading_and_accepts_after(self) -> None:
        bad_order = (
            "# 1.2 الدوال\n\n"
            "## العوامل الأساسية\n\n"
            "```rust\n"
            "let x = loop { break 1u8; };\n"
            "assert_eq!(x, 1);\n"
            "```\n\n"
            "### ج. الحلقة المفتوحة (`loop` و`break value`)\n\n"
            "شرح الحلقة.\n"
        )
        errs = self._run_pedagogy(L1_2_REL, bad_order)
        self.assertTrue(
            any("`loop` used before the `loop` section" in e for e in errs),
            errs,
        )

        good_order = (
            "# 1.2 الدوال\n\n"
            "## العوامل الأساسية\n\n"
            "شرح العوامل.\n\n"
            "### ج. الحلقة المفتوحة (`loop` و`break value`)\n\n"
            "شرح الحلقة.\n\n"
            "```rust\n"
            "let x = loop { break 1u8; };\n"
            "assert_eq!(x, 1);\n"
            "```\n"
        )
        self.assertEqual(self._run_pedagogy(L1_2_REL, good_order), [])

    def test_l1_2_rejects_option_result_str_slice_and_try_op(self) -> None:
        bad_l1_2 = (
            "# 1.2 الدوال\n\n"
            "## العوامل الأساسية\n\n"
            "شرح العوامل.\n\n"
            "## مطابقة الأنماط بـ `match`\n\n"
            "```rust\n"
            "fn parse_port(raw: &str) -> Result<u16, &str> {\n"
            "    let opt: Option<u16> = Some(80);\n"
            "    let fallback: Option<u16> = None;\n"
            "    let _ = (opt, fallback, raw);\n"
            "    let v = Ok::<u16, &str>(443)?;\n"
            "    if v == 0 { return Err(\"bad\"); }\n"
            "    Ok(v)\n"
            "}\n"
            "```\n"
        )
        errs = self._run_pedagogy(L1_2_REL, bad_l1_2)
        for expected in (
            "`Option`",
            "`Some`",
            "`None`",
            "`Result`",
            "`Ok`",
            "`Err`",
            "`&str`",
            "`?`",
        ):
            self.assertTrue(
                any(expected in e for e in errs),
                f"Expected error containing {expected!r}, got: {errs}",
            )

        good_l1_2_debug_fmt = (
            "# 1.2 الدوال\n\n"
            "## العوامل الأساسية\n\n"
            "```rust\n"
            "let ports: [u16; 2] = [80, 443];\n"
            'println!("ports={ports:?}");\n'
            "// ports=[80, 443]\n"
            "```\n"
        )
        self.assertEqual(self._run_pedagogy(L1_2_REL, good_l1_2_debug_fmt), [])

    def test_l1_3_rejects_pre_1_4_borrowing_in_code_and_prose(self) -> None:
        bad_l1_3 = (
            "# 1.3 الملكية\n\n"
            "النوع `&mut T` غير `Copy` ويعيد البحث `Option<&V>`.\n\n"
            "```rust\n"
            "use std::collections::HashMap;\n"
            "let mut buf = String::from(\"session\");\n"
            "std::ops::Drop::drop(&mut buf);\n"
            "let items = vec![1u8, 2];\n"
            "for x in &items {\n"
            "    let _v: u8 = *x;\n"
            "}\n"
            "let mut m: HashMap<String, usize> = HashMap::new();\n"
            "let opt: Option<&usize> = m.get(buf.as_str());\n"
            "let _c = opt.copied();\n"
            "```\n"
        )
        errs = self._run_pedagogy(L1_3_REL, bad_l1_3)
        for expected in (
            "unintroduced mutable reference `&mut`",
            "unintroduced borrowed option `Option<&`",
            "unintroduced reference loop",
            "unintroduced unary dereference",
            "unintroduced borrow adapter `.as_str(`",
            "unintroduced borrow adapter `.copied(`",
            "unintroduced `use` import",
            "Lesson 1.3 prose must not reference unintroduced mutable reference",
            "Lesson 1.3 prose must not reference unintroduced borrowed option",
        ):
            self.assertTrue(
                any(expected in e for e in errs),
                f"Expected error containing {expected!r}, got: {errs}",
            )

    def test_l1_3_accepts_owned_heap_collections_and_mem_drop(self) -> None:
        good_l1_3 = (
            "# 1.3 الملكية\n\n"
            "الأنواع المالكة مثل `String` و`Vec<u8>` تُنقل بـ `Move` وتُحرّر بـ `Drop`.\n\n"
            "```rust\n"
            "let mut services = vec![String::from(\"auth\")];\n"
            "services.push(String::from(\"billing\"));\n"
            "let mut last = services.pop().unwrap_or(String::from(\"none\"));\n"
            "last.push_str(\"-v1\");\n"
            "std::mem::drop(last);\n"
            "println!(\"remaining={}\", services.len());\n"
            "// remaining=1\n"
            "```\n"
        )
        self.assertEqual(self._run_pedagogy(L1_3_REL, good_l1_3), [])

    def test_live_lessons_1_2_and_1_3_pass_all_guards_and_15_line_cap(self) -> None:
        for rel in (L1_2_REL, L1_3_REL):
            md_file = REPO_ROOT / rel
            text = md_file.read_text(encoding="utf-8")
            errs: list[str] = []
            verify_pedagogical_ordering(md_file, text, REPO_ROOT, errs)
            verify_concept_first_opening(md_file, text, REPO_ROOT, errs)
            verify_short_fn_main_wrappers(md_file, text, REPO_ROOT, errs)
            verify_level_quality_guardrails(md_file, text, REPO_ROOT, errs)
            verify_course.verify_len_structure(md_file, text, REPO_ROOT, errs)
            self.assertEqual(errs, [], f"{rel} failed checks: {errs}")

            blocks = verify_course.extract_fenced_blocks(md_file, text)
            rust_blocks = [b for b in blocks if b.info.strip().startswith("rust")]
            self.assertGreater(len(rust_blocks), 0, f"{rel} should have Rust blocks")
            for block in rust_blocks:
                non_blank = sum(1 for ln in block.body.splitlines() if ln.strip())
                self.assertLessEqual(
                    non_blank,
                    15,
                    f"{rel}:{block.line_no} has {non_blank} non-blank lines (> 15)",
                )


if __name__ == "__main__":
    unittest.main()
