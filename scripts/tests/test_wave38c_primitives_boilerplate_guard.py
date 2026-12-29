"""Unit tests for Wave 38C `primitives_boilerplate_guard` anti-regression checks."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks import verify_primitives_boilerplate_guard


class PrimitivesBoilerplateGuardTests(unittest.TestCase):
    def _run_guard_on_files(self, files: dict[str, str]) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel, content in files.items():
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            errors: list[str] = []
            verify_primitives_boilerplate_guard(root, errors)
            return errors

    def test_allows_hex_tables_in_canonical_primitive_crates(self) -> None:
        errors = self._run_guard_on_files(
            {
                "examples/stack-buf-primitives/src/lib.rs": (
                    'pub const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";\n'
                    'pub const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";\n'
                ),
                "examples/token-primitives/src/encoding.rs": (
                    "pub fn sha256_hex(data: &[u8]) -> String { let _ = data; String::new() }\n"
                ),
            }
        )
        self.assertEqual(errors, [])

    def test_rejects_hand_rolled_hex_table_outside_primitives(self) -> None:
        errors = self._run_guard_on_files(
            {
                "examples/level-11-security/src/foo.rs": (
                    'fn encode() { const HEX: &[u8; 16] = b"0123456789abcdef"; let _ = HEX; }\n'
                ),
            }
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("primitives-boilerplate lint", errors[0])
        self.assertIn("const HEX", errors[0])

    def test_rejects_hand_rolled_hex_nibble_outside_primitives(self) -> None:
        errors = self._run_guard_on_files(
            {
                "capstones/mini-cms-reference/src/util.rs": (
                    "fn hex_nibble(b: u8) -> Option<u8> { let _ = b; None }\n"
                ),
            }
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("primitives-boilerplate lint", errors[0])
        self.assertIn("fn hex_nibble", errors[0])

    def test_allows_allocation_budget_suite_macro(self) -> None:
        errors = self._run_guard_on_files(
            {
                "examples/ttl-store/tests/allocation_budgets.rs": (
                    "rl_alloc_counter::allocation_budget_suite! {\n"
                    "    test ok_suite {}\n"
                    "}\n"
                ),
            }
        )
        self.assertEqual(errors, [])

    def test_rejects_raw_global_allocator_in_allocation_budgets(self) -> None:
        errors = self._run_guard_on_files(
            {
                "exercises/ex-01-ownership/tests/allocation_budgets.rs": (
                    "use rl_alloc_counter::CountingAllocator;\n"
                    "#[global_allocator]\n"
                    "static ALLOC: CountingAllocator = CountingAllocator::new();\n"
                    "#[test]\n"
                    "fn suite() {}\n"
                ),
            }
        )
        self.assertEqual(len(errors), 2)
        self.assertTrue(any("raw `#[global_allocator]`" in e for e in errors))
        self.assertTrue(any("must invoke `rl_alloc_counter::allocation_budget_suite!`" in e for e in errors))

    def test_ignores_commented_out_hex_and_allocator_mentions(self) -> None:
        errors = self._run_guard_on_files(
            {
                "examples/level-20-network-edge/tests/allocation_budgets.rs": (
                    "// const HEX: &[u8; 16] = b\"0123456789abcdef\";\n"
                    "// #[global_allocator]\n"
                    "rl_alloc_counter::allocation_budget_suite! {\n"
                    "    runner seq { check_one }\n"
                    "}\n"
                    "fn check_one() {}\n"
                ),
            }
        )
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
