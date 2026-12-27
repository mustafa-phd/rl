"""Wave 21 regression tests for exercise_security_parity, exercise_structural_and, and rust_block_length."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.core import CodeBlock
from verifier.exercise_checks.exercise_structural_and import verify_exercise_api_guard_coverage
from verifier.markdown_checks.rust_block_length import (
    _detect_tuple_expression_golfing,
    verify_lesson_rust_line_lengths,
    verify_rust_block_line_length,
)
from verifier.security_checks.exercise_security_parity import (
    verify_examples_target_feature_safety,
    verify_no_contains_key_before_insert,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


class Wave21VerifierHardeningTests(unittest.TestCase):
    def test_target_feature_safety_catches_aliased_unsafe_fn_trampoline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "examples" / "demo" / "src" / "lib.rs"
            src.parent.mkdir(parents=True)
            src.write_text(
                "type Kernel = unsafe fn(*const u8);\n"
                "pub fn run_kernel(k: Kernel, p: *const u8) { let _ = (k, p); }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_examples_target_feature_safety(root, errors)
            self.assertTrue(
                any("target-feature-safety lint" in e for e in errors),
                f"expected aliased unsafe fn trampoline error, got: {errors}",
            )

    def test_contains_key_before_insert_ast_catches_or_chain_and_skips_cfg_test(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "exercises" / "ex-demo" / "src" / "lib.rs"
            src.parent.mkdir(parents=True)
            src.write_text(
                "use std::collections::HashMap;\n"
                "pub fn put(m: &mut HashMap<String, u8>, k: &str, v: u8) {\n"
                "    if v == 0 || (m).contains_key(&k.to_string()) { return; }\n"
                "    m.insert(k.to_owned(), v);\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use std::collections::HashMap;\n"
                "    fn ok(m: &mut HashMap<String, u8>, k: &str) {\n"
                "        if !m.contains_key(k) { m.insert(k.to_string(), 1); }\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_no_contains_key_before_insert(root, errors)
            self.assertEqual(len(errors), 1, f"expected 1 prod error, got: {errors}")
            self.assertIn("map-entry-lookup lint", errors[0])

    def test_api_guard_coverage_passes_real_repo_and_flags_unguarded_temp_types(self) -> None:
        real_errors: list[str] = []
        verify_exercise_api_guard_coverage(REPO_ROOT, real_errors)
        self.assertEqual(real_errors, [], f"real repo must have 100% API guard coverage: {real_errors}")

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "exercises" / "ex-99-demo" / "src" / "lib.rs"
            src.parent.mkdir(parents=True)
            src.write_text(
                "#[non_exhaustive]\n"
                "pub enum UncoveredErr { A }\n"
                "pub struct UncoveredWrap(String);\n"
                "pub struct UnitMarker(());\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_exercise_api_guard_coverage(root, errors)
            joined = "\n".join(errors)
            self.assertIn("UncoveredErr", joined)
            self.assertIn("UncoveredWrap", joined)
            self.assertNotIn("UnitMarker", joined)

    def test_rust_block_length_tuple_golfing_and_fail_closed_max_chars(self) -> None:
        self.assertIsNone(
            _detect_tuple_expression_golfing("let x: (Box<dyn Iterator<Item = u8>>, u8);")
        )
        self.assertIsNone(
            _detect_tuple_expression_golfing("let y = (if let Some(v) = opt { v } else { 0 }, 1);")
        )
        self.assertIsNotNone(_detect_tuple_expression_golfing("let z = (a = 1, b = 2);"))
        self.assertIsNotNone(_detect_tuple_expression_golfing("let z = (a, b).0;"))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-01-foundations" / "01-demo.md"
            md.parent.mkdir(parents=True)
            block = CodeBlock(
                file_path=md,
                line_no=10,
                fence_len=3,
                info="rust",
                body="let a = 1; let b = 2;\n",
                end_line=13,
            )
            errors: list[str] = []
            verify_rust_block_line_length(block, root, errors, max_chars=0)
            self.assertTrue(any("invalid max_chars=0" in e for e in errors), errors)
            self.assertTrue(len(errors) >= 2, f"expected fail-closed check to still lint block: {errors}")

            lesson_errors: list[str] = []
            verify_lesson_rust_line_lengths(md, [block], root, lesson_errors, max_chars=-5)
            self.assertTrue(any("invalid max_chars=-5" in e for e in lesson_errors), lesson_errors)
            self.assertTrue(len(lesson_errors) >= 2, lesson_errors)


if __name__ == "__main__":
    unittest.main()
