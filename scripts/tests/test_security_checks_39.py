"""Consolidated security_checks verifier tests (test_security_checks_39.py).

Consolidated from: test_wave38c_primitives_boilerplate_guard.py, test_wave45_level20_capability_guard.py
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.security_checks import verify_primitives_boilerplate_guard
from verifier.security_checks.typestate_compliance import (  # noqa: E402
    verify_rust_file_typestate_compliance,
)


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

_VIRTUAL_ROOT = pathlib.Path("/virtual-repo")

class TestWave45Level20CapabilityGuard(unittest.TestCase):
    def test_rejects_copy_and_clone_derives_on_zero_trust_access_token(self) -> None:
        code = """
        use std::marker::PhantomData;
        mod sealed { pub trait Sealed {} }
        pub trait AccessAuthState: sealed::Sealed {}
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct ZeroTrustAccessToken<'a, S: AccessAuthState> {
            principal: &'a str,
            _state: PhantomData<fn() -> S>,
        }
        """
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _VIRTUAL_ROOT / "examples/level-20-network-edge/src/zero_trust_security/gateway.rs",
            code,
            _VIRTUAL_ROOT,
            errors,
            rel_posix="examples/level-20-network-edge/src/zero_trust_security/gateway.rs",
        )
        self.assertTrue(
            any("ZeroTrustAccessToken" in e and "`Copy`" in e for e in errors),
            f"expected Copy derive error, got: {errors}",
        )
        self.assertTrue(
            any("ZeroTrustAccessToken" in e and "`Clone`" in e for e in errors),
            f"expected Clone derive error, got: {errors}",
        )

    def test_rejects_copy_and_clone_derives_on_s3_presigned_envelope(self) -> None:
        code = """
        use std::marker::PhantomData;
        mod sealed { pub trait Sealed {} }
        pub trait SigV4State: sealed::Sealed {}
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct S3PresignedEnvelope<'a, S: SigV4State> {
            key: &'a str,
            _state: PhantomData<fn() -> S>,
        }
        """
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _VIRTUAL_ROOT / "examples/level-20-network-edge/src/cloud_primitives/sigv4.rs",
            code,
            _VIRTUAL_ROOT,
            errors,
            rel_posix="examples/level-20-network-edge/src/cloud_primitives/sigv4.rs",
        )
        self.assertTrue(
            any("S3PresignedEnvelope" in e and "`Copy`" in e for e in errors),
            f"expected Copy derive error, got: {errors}",
        )
        self.assertTrue(
            any("S3PresignedEnvelope" in e and "`Clone`" in e for e in errors),
            f"expected Clone derive error, got: {errors}",
        )

    def test_rejects_manual_clone_impl_on_capabilities(self) -> None:
        code = """
        use std::marker::PhantomData;
        mod sealed { pub trait Sealed {} }
        pub trait SigV4State: sealed::Sealed {}
        #[derive(Debug, PartialEq, Eq)]
        pub struct S3PresignedEnvelope<'a, S: SigV4State> {
            key: &'a str,
            _state: PhantomData<fn() -> S>,
        }
        impl<'a, S: SigV4State> Clone for S3PresignedEnvelope<'a, S> {
            fn clone(&self) -> Self {
                Self { key: self.key, _state: PhantomData }
            }
        }
        """
        errors: list[str] = []
        verify_rust_file_typestate_compliance(
            _VIRTUAL_ROOT / "examples/level-20-network-edge/src/cloud_primitives/sigv4.rs",
            code,
            _VIRTUAL_ROOT,
            errors,
            rel_posix="examples/level-20-network-edge/src/cloud_primitives/sigv4.rs",
        )
        self.assertTrue(
            any("S3PresignedEnvelope" in e and "implement `Clone`" in e for e in errors),
            f"expected manual Clone impl error, got: {errors}",
        )


if __name__ == "__main__":
    unittest.main()
