#!/usr/bin/env python3
"""Wave 14 regression tests for unconditional AST/token anti-golfing verifier rules."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402


class TestWave14AntiGolfingGuardrail(unittest.TestCase):
    """Verify unconditional anti-golfing detection under 95 chars and zero false positives."""

    def _make_block(self, root: pathlib.Path, body: str) -> verify_course.CodeBlock:
        md = root / "level-02-domain-and-abstractions" / "99-demo.md"
        md.parent.mkdir(parents=True, exist_ok=True)
        return verify_course.CodeBlock(
            file_path=md,
            line_no=10,
            info="rust",
            body=body,
            fence_len=3,
            end_line=10 + len(body.splitlines()) + 1,
        )

    def test_95_char_length_gate_constant_is_removed(self) -> None:
        self.assertFalse(hasattr(verify_course, "DEFAULT_MAX_SINGLE_LINE_ITEM_CHARS"))
        self.assertEqual(verify_course.DEFAULT_MAX_RUST_BLOCK_LINES, 15)

    def test_flags_all_five_crammed_categories_under_95_chars(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cases = [
                (
                    "fn add(a: u32, b: u32) -> u32 { a + b }\n",
                    "single-line `fn` definition with body",
                ),
                (
                    "#[inline] pub const fn id(&self) -> u64 { self.0 }\n",
                    "single-line `fn` definition with body",
                ),
                (
                    "struct Point { x: i32, y: i32 }\n",
                    "single-line multi-field `struct` definition",
                ),
                (
                    "#[derive(Clone)] pub struct Pair<T> { a: T, b: T }\n",
                    "single-line multi-field `struct` definition",
                ),
                (
                    "impl Default for Quota { fn default() -> Self { Self(4096) } }\n",
                    "single-line `impl` block with non-empty body",
                ),
                (
                    "#[Object] impl Query { async fn ping(&self) -> bool { true } }\n",
                    "single-line `impl` block with non-empty body",
                ),
                (
                    "trait OutputPin { fn set_high(&mut self); }\n",
                    "single-line `trait` block with non-empty body",
                ),
                (
                    "let a = 1; let b = 2;\n",
                    "multi-statement semicolon line",
                ),
                (
                    "x += 1; return x;\n",
                    "multi-statement semicolon line",
                ),
            ]
            for line, expected_fragment in cases:
                self.assertLess(len(line.strip()), 95, line)
                block = self._make_block(root, line)
                errors: list[str] = []
                verify_course.verify_rust_block_line_length(block, root, errors)
                self.assertEqual(len(errors), 1, (line, errors))
                self.assertIn(expected_fragment, errors[0], (line, errors))

    def test_exempts_unit_structs_tuple_structs_empty_marker_traits_and_idioms(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            body = (
                "struct Marker;\n"
                "pub struct Quota(u64);\n"
                "pub struct SealedToken(());\n"
                "struct VerifiedProgram<'a>(&'a [u8]);\n"
                "struct DistinctPair(u32, bool);\n"
                "struct Empty {}\n"
                "mod sealed { pub trait Sealed {} }\n"
                "trait Seal {}\n"
                "pub trait State: Seal {}\n"
                "impl Seal for Quota {}\n"
                "trait OutputPin {\n"
                "    fn set_high(&mut self) -> Result<(), u8>;\n"
                "}\n"
                "let buf = [0u8; 32];\n"
                "let Some(x) = opt else { return None; };\n"
                "let (a, b) = (1u32, 2u32);\n"
                "(a, b) = (a + 1, b + 1);\n"
                "let ok = matches!(b, 1..=10);\n"
                'let msg = "fn f() { 1 } struct P { a: u8, b: u8 } let a = 1; let b = 2;";\n'
                "// fn g() { 2 } trait T { fn x(); } impl T for Quota { fn x() {} }\n"
            )
            block = self._make_block(root, body)
            errors: list[str] = []
            verify_course.verify_rust_block_line_length(block, root, errors)
            self.assertEqual(errors, [])

    def test_flags_multi_field_and_adjacent_same_type_tuple_structs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cases = [
                "struct HybridPolicy(u16, bool, bool, bool);\n",
                "pub struct KekHandle(u32, u32);\n",
                "struct GatewayConfig(&'static str, u16, String);\n",
                "struct MultiLineTuple(\n    u32,\n    u32,\n);\n",
            ]
            for snippet in cases:
                block = self._make_block(root, snippet)
                errors: list[str] = []
                verify_course.verify_rust_block_line_length(block, root, errors)
                self.assertEqual(len(errors), 1, (snippet, errors))
                self.assertIn("positional tuple `struct", errors[0], (snippet, errors))
                self.assertIn("sequential blocks", errors[0], (snippet, errors))

    def test_flags_tuple_expression_side_effect_golfing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cases = [
                (
                    "(self.0.clear(), self.2 = State::Poisoned, Err).2\n",
                    "tuple-expression indexing",
                ),
                (
                    "let c = (validate_eddsa_header(&d.header)?, d.claims).1;\n",
                    "tuple-expression indexing",
                ),
                (
                    "Ok((*stk.get_mut(*sp).ok_or(\"overflow\")? = 1, *sp += 1))\n",
                    "assignment inside a tuple expression",
                ),
                (
                    "(out.push(d), i += step);\n",
                    "assignment inside a tuple expression",
                ),
            ]
            for line, expected_fragment in cases:
                block = self._make_block(root, line)
                errors: list[str] = []
                verify_course.verify_rust_block_line_length(block, root, errors)
                self.assertEqual(len(errors), 1, (line, errors))
                self.assertIn(expected_fragment, errors[0], (line, errors))


if __name__ == "__main__":
    unittest.main()
