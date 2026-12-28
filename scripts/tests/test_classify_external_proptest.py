#!/usr/bin/env python3
"""Unit tests for external-crate `proptest!` classification in `classify_external_rust.py`."""

from __future__ import annotations

import pathlib
import sys
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.cargo_checks.classify_external_rust import classify_external_rust_block
from verifier.core import CodeBlock


class TestClassifyExternalProptest(unittest.TestCase):
    """Verify `proptest!` blocks containing `#[test]` classify as `"test"`."""

    def test_proptest_macro_with_test_attr_classifies_as_test(self) -> None:
        body = (
            "// [خارجي: proptest]\n"
            "use proptest::prelude::*;\n"
            "proptest! {\n"
            "    #[test]\n"
            "    fn rev_involution(xs in prop::collection::vec(any::<i32>(), 0..16)) {\n"
            "        let mut ys = xs.clone();\n"
            "        ys.reverse();\n"
            "        ys.reverse();\n"
            "        prop_assert_eq!(xs, ys);\n"
            "    }\n"
            "}\n"
        )
        block = CodeBlock(
            file_path=pathlib.Path("level-12-formal-verification-and-capstone/01-property-based-testing-proptest.md"),
            line_no=42,
            info="rust",
            body=body,
            fence_len=3,
        )
        mode = classify_external_rust_block(block, available_externs={"proptest"})
        self.assertEqual(mode, "test")

    def test_proptest_strategy_without_test_attr_stays_lib(self) -> None:
        body = (
            "// [خارجي: proptest]\n"
            "use proptest::prelude::*;\n"
            "pub fn port_strategy() -> impl Strategy<Value = u16> {\n"
            "    1024u16..=65535\n"
            "}\n"
        )
        block = CodeBlock(
            file_path=pathlib.Path("level-12-formal-verification-and-capstone/01-property-based-testing-proptest.md"),
            line_no=80,
            info="rust",
            body=body,
            fence_len=3,
        )
        mode = classify_external_rust_block(block, available_externs={"proptest"})
        self.assertEqual(mode, "lib")


if __name__ == "__main__":
    unittest.main()
