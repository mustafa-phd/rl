"""Regression tests for hardened `ffi_audit` (panicking math, clamp bounds, NPO aliases, NonNull)."""

from __future__ import annotations

import pathlib
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier import rust_audit  # noqa: E402


class TestFfiAuditHardening(unittest.TestCase):
    """End-to-end `ex-guard-audit` checks for closed-world infallibility, NPO aliases, and NonNull."""

    def test_rejects_panicking_math_and_inverted_clamp(self) -> None:
        cases = [
            ("wrapping_div", 'pub extern "C" fn f(a: i32, b: i32) -> i32 { a.wrapping_div(b) }\n'),
            ("overflowing_rem", 'pub extern "C" fn f(a: i32, b: i32) -> i32 { a.overflowing_rem(b).0 }\n'),
            ("saturating_div", 'pub extern "C" fn f(a: i32, b: i32) -> i32 { a.saturating_div(b) }\n'),
            ("clamp_inverted", 'pub extern "C" fn f(x: i32) -> i32 { x.clamp(10, 5) }\n'),
        ]
        for label, src in cases:
            with self.subTest(case=label):
                findings = rust_audit.audit_ast_checks_via_audit(
                    src, ["ffi_audit"], repo_root=REPO_ROOT
                )
                kinds = [f.get("kind") for f in findings]
                self.assertIn("ffi_missing_catch_unwind", kinds, findings)

    def test_rejects_non_npo_option_aliases_and_wide_nonnull(self) -> None:
        cases = [
            (
                "option_my_int",
                'type MyInt = i32;\npub extern "C" fn f(x: Option<MyInt>) -> i32 { let _ = x; 0 }\n',
            ),
            (
                "option_nested_alias",
                'type A = B;\ntype B = i32;\npub extern "C" fn f(x: Option<A>) -> i32 { let _ = x; 0 }\n',
            ),
            (
                "nonnull_slice",
                'pub extern "C" fn f(p: core::ptr::NonNull<[u8]>) -> i32 { let _ = p; 0 }\n',
            ),
            (
                "nonnull_str",
                'use core::ptr::NonNull;\npub extern "C" fn f(p: NonNull<str>) -> i32 { let _ = p; 0 }\n',
            ),
            (
                "nonnull_dyn_send",
                'use core::ptr::NonNull;\npub extern "C" fn f(p: NonNull<dyn Send>) -> i32 { let _ = p; 0 }\n',
            ),
        ]
        for label, src in cases:
            with self.subTest(case=label):
                findings = rust_audit.audit_ast_checks_via_audit(
                    src, ["ffi_audit"], repo_root=REPO_ROOT
                )
                kinds = [f.get("kind") for f in findings]
                self.assertIn("ffi_non_repr_c_type", kinds, findings)

    def test_accepts_positive_controls_and_level07_ffi_fixture(self) -> None:
        cases = [
            ("wrapping_add", 'pub extern "C" fn f(a: i32, b: i32) -> i32 { a.wrapping_add(b) }\n'),
            (
                "checked_div",
                'pub extern "C" fn f(a: i32, b: i32) -> i32 { a.checked_div(b).unwrap_or(0) }\n',
            ),
            ("clamp_ordered", 'pub extern "C" fn f(x: i32) -> i32 { x.clamp(0, 10) }\n'),
            (
                "option_my_cb",
                'type MyCb = extern "C" fn();\npub extern "C" fn f(cb: Option<MyCb>) -> i32 { let _ = cb; 0 }\n',
            ),
            (
                "nonnull_u8",
                'use core::ptr::NonNull;\npub extern "C" fn f(p: NonNull<u8>) -> i32 { let _ = p; 0 }\n',
            ),
        ]
        for label, src in cases:
            with self.subTest(case=label):
                findings = rust_audit.audit_ast_checks_via_audit(
                    src, ["ffi_audit"], repo_root=REPO_ROOT
                )
                self.assertEqual(findings, [], f"{label}: {findings}")

        ffi_fixture = (REPO_ROOT / "examples" / "level-07-unsafe-miri" / "src" / "ffi.rs").read_text(
            encoding="utf-8"
        )
        fixture_findings = rust_audit.audit_ast_checks_via_audit(
            ffi_fixture, ["ffi_audit"], repo_root=REPO_ROOT
        )
        self.assertEqual(fixture_findings, [], fixture_findings)


if __name__ == "__main__":
    unittest.main()
