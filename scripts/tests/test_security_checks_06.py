#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 06)."""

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


class TestSecurityDriftGuardrailsPart4(unittest.TestCase):
    def _make_block(
        self,
        root: pathlib.Path,
        body: str,
        info: str = "rust,ignore",
        rel_path: str = "level-06-web-and-application-security/01-auth.md",
        start_line: int = 20,
    ) -> verify_course.CodeBlock:
        lesson = root / rel_path
        lesson.parent.mkdir(parents=True, exist_ok=True)
        return verify_course.CodeBlock(
            file_path=lesson,
            line_no=start_line,
            fence_len=3,
            info=info,
            body=body,
        )

    def test_bare_xor_constant_time_helpers_fail_and_near_miss_exempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_cases = [
                (
                    "ct_eq",
                    """
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }
    diff == 0
}
""",
                ),
                (
                    "ct_eq_32",
                    """
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b.iter()).fold(0u8, |d, (&x, &y)| d | (x ^ y)) == 0
}
""",
                ),
                (
                    "ct_eq_u64",
                    """
use std::hint::black_box;
fn ct_eq_u64(a: u64, b: u64) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.to_le_bytes().iter().zip(b.to_le_bytes().iter()) { diff |= x ^ y; }
    diff == 0
}
fn main() { black_box(ct_eq_u64(1, 1)); }
""",
                ),
                (
                    "constant_time_eq",
                    """
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).fold(0u8, |d, (&x, &y)| d | (x ^ y)) == 0
}
""",
                ),
            ]
            for fn_name, code in bad_cases:
                with self.subTest(fn_name=fn_name):
                    errors: list[str] = []
                    verify_course.verify_security_drift_guardrails(
                        self._make_block(root, code), root, errors
                    )
                    self.assertEqual(len(errors), 1, f"expected 1 error for {fn_name}, got: {errors}")
                    self.assertIn(f"fn {fn_name}", errors[0])
                    self.assertIn("std::hint::black_box", errors[0])

            near_miss = self._make_block(
                root,
                """
// ❌ bare XOR without black_box
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).fold(0u8, |d, (&x, &y)| d | (x ^ y)) == 0
}
""",
            )
            compile_fail = self._make_block(
                root,
                """
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).fold(0u8, |d, (&x, &y)| d | (x ^ y)) == 0
}
""",
                info="rust,compile_fail",
            )
            exempt_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(near_miss, root, exempt_errors)
            verify_course.verify_security_drift_guardrails(compile_fail, root, exempt_errors)
            self.assertEqual(exempt_errors, [])

    def test_constant_time_helper_enforced_on_rs_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_rs = root / "examples" / "demo" / "src" / "lib.rs"
            bad_rs.parent.mkdir(parents=True, exist_ok=True)
            bad_text = (
                "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() { return false; }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }\n"
                "    diff == 0\n"
                "}\n"
            )
            bad_rs.write_text(bad_text, encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(bad_rs, bad_text, root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("examples/demo/src/lib.rs", bad_errors[0])
            self.assertIn("fn constant_time_eq", bad_errors[0])

            good_text = (
                "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() { return false; }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= std::hint::black_box(x ^ y); }\n"
                "    std::hint::black_box(diff) == 0\n"
                "}\n"
            )
            good_rs = root / "examples" / "demo" / "src" / "good.rs"
            good_rs.write_text(good_text, encoding="utf-8")
            good_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(good_rs, good_text, root, good_errors)
            self.assertEqual(good_errors, [])

    def test_constant_time_helper_masks_nested_fn_bodies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "demo" / "src" / "nested.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            text = (
                "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    fn decoy(x: u8) -> u8 { std::hint::black_box(x) }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }\n"
                "    let _ = decoy;\n"
                "    diff == 0\n"
                "}\n"
            )
            rs_file.write_text(text, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, text, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("fn constant_time_eq", errors[0])

    def test_constant_time_helper_test_and_stub_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-09" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            exempt_text = (
                'pub fn ct_eq(_a: &[u8], _b: &[u8]) -> bool { todo!("implement") }\n'
                'pub fn ct_eq_alt(_a: &[u8], _b: &[u8]) -> bool { unimplemented!("later") }\n'
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                '    #[should_panic(expected = "bad [0]")]\n'
                "    fn ct_eq_matches_standard_equality() {\n"
                "        assert!(super::ct_eq(b\"a\", b\"a\"));\n"
                "    }\n"
                "}\n"
            )
            rs_file.write_text(exempt_text, encoding="utf-8")
            exempt_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, exempt_text, root, exempt_errors)
            self.assertEqual(exempt_errors, [])

            # String literal or comment mentioning `todo!(` / `unimplemented!(` must NOT exempt a bare-XOR helper.
            string_literal_text = (
                "fn ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                '    let _hint = "todo!() unimplemented!()";\n'
                "    // todo!()\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }\n"
                "    diff == 0\n"
                "}\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, string_literal_text, root, bad_errors
            )
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("fn ct_eq", bad_errors[0])

            # A prior `#[test]` function must NOT exempt a subsequent non-test helper in workspace `.rs` files.
            after_test_text = (
                "#[test]\n"
                "fn unrelated_test() {}\n"
                "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }\n"
                "    diff == 0\n"
                "}\n"
            )
            after_test_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, after_test_text, root, after_test_errors
            )
            self.assertEqual(len(after_test_errors), 1)
            self.assertIn("fn constant_time_eq", after_test_errors[0])

            # Workspace `.rs` callers pass `skip_cfg_test=True` (matching snapshot prewarms),
            # while direct/Markdown callers default to `skip_cfg_test=False`.
            cfg_test_text = (
                "#[test]\n"
                "fn unrelated_test() {}\n"
                "#[cfg(test)]\n"
                "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }\n"
                "    diff == 0\n"
                "}\n"
            )
            cfg_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, cfg_test_text, root, cfg_errors
            )
            self.assertEqual(cfg_errors, [])

            from verifier.security_checks import verify_constant_time_helper_guardrails

            direct_cfg_errors: list[str] = []
            verify_constant_time_helper_guardrails(
                cfg_test_text, "demo.md:1", direct_cfg_errors
            )
            self.assertEqual(len(direct_cfg_errors), 1)
            self.assertIn("fn constant_time_eq", direct_cfg_errors[0])

    def test_prefixed_constant_time_helper_requires_black_box_or_subtle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-06-web-security" / "src" / "modern_auth.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            unhardened_prefixed = (
                "fn lab_ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() {\n"
                "        return false;\n"
                "    }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) {\n"
                "        diff |= x ^ y;\n"
                "    }\n"
                "    diff == 0\n"
                "}\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, unhardened_prefixed, root, bad_errors
            )
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("fn lab_ct_eq", bad_errors[0])

            hardened_and_test = (
                "fn lab_ct_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    if a.len() != b.len() {\n"
                "        return false;\n"
                "    }\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) {\n"
                "        diff |= std::hint::black_box(x ^ y);\n"
                "    }\n"
                "    std::hint::black_box(diff) == 0\n"
                "}\n"
                "#[test]\n"
                "fn test_lab_ct_eq() {\n"
                "    assert!(lab_ct_eq(b\"ok\", b\"ok\"));\n"
                "}\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, hardened_and_test, root, ok_errors
            )
            self.assertEqual(ok_errors, [])

    def test_level11_hardening_helpers_require_black_box_or_subtle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            # Unhardened verify_pinned_fingerprint, array_index_mask_nospec, and ct_lookup must fail
            unhardened = (
                "pub fn verify_pinned_fingerprint(a: &[u8], b: &[u8]) -> bool {\n"
                "    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0\n"
                "}\n"
                "pub fn array_index_mask_nospec(index: usize, size: usize) -> usize {\n"
                "    !((index | size.wrapping_sub(1).wrapping_sub(index)) as isize >> (usize::BITS - 1)) as usize\n"
                "}\n"
                "pub fn ct_lookup(table: &[u8; 4], secret_idx: usize) -> u8 {\n"
                "    table[secret_idx & 3]\n"
                "}\n"
            )
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, unhardened, root, bad_errors
            )
            self.assertEqual(len(bad_errors), 3)
            self.assertTrue(any("fn verify_pinned_fingerprint" in e for e in bad_errors))
            self.assertTrue(any("fn array_index_mask_nospec" in e for e in bad_errors))
            self.assertTrue(any("fn ct_lookup" in e for e in bad_errors))

            # Hardened implementations with black_box or subtle pass; verify_pinned_key stays unaffected
            hardened = (
                "use std::hint::black_box;\n"
                "use subtle::{ConditionallySelectable, ConstantTimeEq};\n"
                "pub fn verify_pinned_fingerprint(a: &[u8; 32], b: &[u8; 32]) -> bool {\n"
                "    bool::from(a.ct_eq(b))\n"
                "}\n"
                "pub fn array_index_mask_nospec(index: usize, size: usize) -> usize {\n"
                "    let index = black_box(index);\n"
                "    let size = black_box(size);\n"
                "    !((index | size.wrapping_sub(1).wrapping_sub(index)) as isize >> (usize::BITS - 1)) as usize\n"
                "}\n"
                "pub fn ct_lookup(table: &[u8; 4], secret_idx: usize) -> u8 {\n"
                "    let mut out = 0u8;\n"
                "    for (i, &v) in table.iter().enumerate() {\n"
                "        out = u8::conditional_select(&out, &v, (i as u64).ct_eq(&(secret_idx as u64)));\n"
                "    }\n"
                "    out\n"
                "}\n"
                "fn verify_pinned_key(expected: &[u8; 4], received: &[u8; 4]) -> bool {\n"
                "    expected.iter().zip(received).fold(0u8, |acc, (&a, &b)| acc | (a ^ b)) == 0\n"
                "}\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, hardened, root, ok_errors
            )
            self.assertEqual(ok_errors, [])

            # Starter todo!() stubs remain exempt
            starter_stubs = (
                'pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!("implement") }\n'
                'pub fn array_index_mask_nospec(_i: usize, _s: usize) -> usize { todo!("implement") }\n'
                'pub fn ct_lookup(_t: &[u8; 4], _idx: usize) -> u8 { todo!("implement") }\n'
            )
            stub_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, starter_stubs, root, stub_errors
            )
            self.assertEqual(stub_errors, [])

    def test_constant_time_helper_thin_wrapper_delegation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "exercises" / "ex-09" / "src" / "wrap.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            valid_wrapper = (
                'pub fn ct_eq(_a: &[u8], _b: &[u8]) -> bool { todo!("implement") }\n'
                "pub struct SecretBuf([u8; 4]);\n"
                "impl SecretBuf {\n"
                "    pub fn constant_time_eq(&self, other: &Self) -> bool {\n"
                "        ct_eq(&self.0, &other.0)\n"
                "    }\n"
                "}\n"
            )
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, valid_wrapper, root, ok_errors
            )
            self.assertEqual(ok_errors, [])

            # Missing in-file target helper must fail.
            missing_target = (
                "pub struct SecretBuf([u8; 4]);\n"
                "impl SecretBuf {\n"
                "    pub fn constant_time_eq(&self, other: &Self) -> bool {\n"
                "        ct_eq(&self.0, &other.0)\n"
                "    }\n"
                "}\n"
            )
            missing_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, missing_target, root, missing_errors
            )
            self.assertEqual(len(missing_errors), 1)
            self.assertIn("fn constant_time_eq", missing_errors[0])

            # Wrapper containing a raw XOR loop must fail even if it also calls an in-file helper.
            xor_wrapper = (
                'pub fn ct_eq(_a: &[u8], _b: &[u8]) -> bool { todo!("implement") }\n'
                "pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    let _ = ct_eq(&[], &[]);\n"
                "    let mut diff = 0u8;\n"
                "    for (&x, &y) in a.iter().zip(b.iter()) { diff |= x ^ y; }\n"
                "    diff == 0\n"
                "}\n"
            )
            xor_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, xor_wrapper, root, xor_errors
            )
            self.assertEqual(len(xor_errors), 1)
            self.assertIn("fn constant_time_eq", xor_errors[0])

            # Lone self-recursive function must not self-exempt.
            self_rec = (
                "pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {\n"
                "    constant_time_eq(a, b)\n"
                "}\n"
            )
            self_rec_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, self_rec, root, self_rec_errors
            )
            self.assertEqual(len(self_rec_errors), 1)
            self.assertIn("fn constant_time_eq", self_rec_errors[0])

    def test_ct_select_and_ct_swap_with_black_box_or_subtle_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            canonical_select = self._make_block(
                root,
                """
fn ct_select(cond: bool, a: u32, b: u32) -> u32 {
    let mask = 0u32.wrapping_sub(std::hint::black_box(cond as u32));
    (a & mask) | (b & !mask)
}
""",
            )
            imported_swap = self._make_block(
                root,
                """
use std::hint;
fn ct_swap_u64(cond: bool, a: &mut u64, b: &mut u64) {
    let diff = (*a ^ *b) & 0u64.wrapping_sub(hint::black_box(cond as u64));
    *a ^= diff;
    *b ^= diff;
}
""",
            )
            subtle_select_and_swap = self._make_block(
                root,
                """
// [خارجي: يتطلب subtle]
use subtle::{Choice, ConditionallySelectable};
fn ct_select_u32(cond: u8, a: u32, b: u32) -> u32 {
    u32::conditional_select(&b, &a, Choice::from(cond & 1))
}
fn ct_swap(cond: u8, a: &mut u64, b: &mut u64) {
    u64::conditional_swap(a, b, Choice::from(cond & 1));
}
""",
            )
            errors: list[str] = []
            for blk in (canonical_select, imported_swap, subtle_select_and_swap):
                verify_course.verify_security_drift_guardrails(blk, root, errors)
            self.assertEqual(errors, [])

    def test_bare_ct_select_and_ct_swap_fail_and_near_miss_exempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_cases = [
                (
                    "ct_select",
                    """
fn ct_select(cond: bool, a: u32, b: u32) -> u32 {
    let mask = 0u32.wrapping_sub(cond as u32);
    (a & mask) | (b & !mask)
}
""",
                ),
                (
                    "ct_select_u8",
                    """
fn ct_select_u8(choice: u8, a: u8, b: u8) -> u8 {
    let mask = 0u8.wrapping_sub(choice & 1);
    (a & mask) | (b & !mask)
}
""",
                ),
                (
                    "ct_swap",
                    """
fn ct_swap(cond: bool, a: &mut u64, b: &mut u64) {
    let diff = (*a ^ *b) & 0u64.wrapping_sub(cond as u64);
    *a ^= diff;
    *b ^= diff;
}
""",
                ),
                (
                    "ct_swap_u32",
                    """
use std::hint::black_box;
fn ct_swap_u32(cond: bool, a: &mut u32, b: &mut u32) {
    let diff = (*a ^ *b) & 0u32.wrapping_sub(cond as u32);
    *a ^= diff;
    *b ^= diff;
}
fn main() { let (mut x, mut y) = (1, 2); ct_swap_u32(black_box(true), &mut x, &mut y); }
""",
                ),
            ]
            for fn_name, code in bad_cases:
                with self.subTest(fn_name=fn_name):
                    errors: list[str] = []
                    verify_course.verify_security_drift_guardrails(
                        self._make_block(root, code), root, errors
                    )
                    self.assertEqual(len(errors), 1, f"expected 1 error for {fn_name}, got: {errors}")
                    self.assertIn(f"fn {fn_name}", errors[0])
                    self.assertIn("subtle::ConditionallySelectable", errors[0])

            near_miss = self._make_block(
                root,
                """
// ❌ bare ct_select without black_box
fn ct_select(cond: bool, a: u32, b: u32) -> u32 {
    let mask = 0u32.wrapping_sub(cond as u32);
    (a & mask) | (b & !mask)
}
""",
            )
            compile_fail = self._make_block(
                root,
                """
fn ct_swap(cond: bool, a: &mut u64, b: &mut u64) {
    let diff = (*a ^ *b) & 0u64.wrapping_sub(cond as u64);
    *a ^= diff;
    *b ^= diff;
}
""",
                info="rust,compile_fail",
            )
            exempt_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(near_miss, root, exempt_errors)
            verify_course.verify_security_drift_guardrails(compile_fail, root, exempt_errors)
            self.assertEqual(exempt_errors, [])

if __name__ == "__main__":
    unittest.main()
