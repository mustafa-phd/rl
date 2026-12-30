"""Unit tests for Wave 45 Level 20 affine capability (!Copy/!Clone) anti-regression guard."""

from __future__ import annotations

import pathlib
import sys
import unittest

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_SCRIPTS_DIR = _REPO_ROOT / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks.typestate_compliance import (  # noqa: E402
    verify_rust_file_typestate_compliance,
)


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
            _REPO_ROOT / "examples/level-20-network-edge/src/zero_trust_security/gateway.rs",
            code,
            _REPO_ROOT,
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
            _REPO_ROOT / "examples/level-20-network-edge/src/cloud_primitives/sigv4.rs",
            code,
            _REPO_ROOT,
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
            _REPO_ROOT / "examples/level-20-network-edge/src/cloud_primitives/sigv4.rs",
            code,
            _REPO_ROOT,
            errors,
            rel_posix="examples/level-20-network-edge/src/cloud_primitives/sigv4.rs",
        )
        self.assertTrue(
            any("S3PresignedEnvelope" in e and "implement `Clone`" in e for e in errors),
            f"expected manual Clone impl error, got: {errors}",
        )

    def test_accepts_move_only_capabilities_in_real_repo_files(self) -> None:
        for rel in (
            "examples/level-20-network-edge/src/zero_trust_security/gateway.rs",
            "examples/level-20-network-edge/src/cloud_primitives/sigv4.rs",
        ):
            path = _REPO_ROOT / rel
            errors: list[str] = []
            verify_rust_file_typestate_compliance(
                path,
                path.read_text(encoding="utf-8"),
                _REPO_ROOT,
                errors,
                rel_posix=rel,
            )
            self.assertEqual(errors, [], f"unexpected errors in {rel}: {errors}")


if __name__ == "__main__":
    unittest.main()
