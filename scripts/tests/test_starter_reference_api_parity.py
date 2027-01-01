"""Unit and live-repo tests for starter-to-reference API and witness-visibility parity."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.exercise_checks.companion_api_parity import (  # noqa: E402
    STARTER_REFERENCE_LEGACY_SIG_ALLOWLIST,
    STARTER_REFERENCE_LEGACY_WITNESS_ALLOWLIST,
    check_starter_to_reference_api_parity,
)


def _write(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class StarterReferenceApiParityTests(unittest.TestCase):
    def _run_synthetic(self, ref_code: str, ex_code: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write(root / "examples/level-99-demo/src/lib.rs", ref_code)
            _write(root / "exercises/ex-99-demo/src/lib.rs", ex_code)
            errors: list[str] = []
            check_starter_to_reference_api_parity(
                "level-99-demo",
                "exercises/ex-99-demo/src",
                ["examples/level-99-demo/src"],
                root,
                errors,
            )
            return errors

    def test_aligned_signatures_and_private_witnesses_pass(self) -> None:
        ref = """
        pub struct PolicyAuthority { key: [u8; 32] }
        pub struct PolicyDecision { allowed: bool }
        impl PolicyAuthority {
            pub fn try_new(issuer: &'static str) -> Result<Self, ()> { let _ = issuer; Ok(Self { key: [0; 32] }) }
            pub fn issuer(&self) -> &'static str { "a" }
        }
        pub fn verify_pinned_fingerprint(a: &[u8; 32], b: &[u8; 32]) -> bool { a == b }
        """
        ex = """
        pub struct PolicyAuthority { key: [u8; 32] }
        pub struct PolicyDecision { allowed: bool }
        impl PolicyAuthority {
            pub fn try_new(_issuer: &'static str) -> Result<Self, ()> { todo!() }
            pub fn issuer(&self) -> &'static str { todo!() }
        }
        pub fn verify_pinned_fingerprint(_a: &[u8; 32], _b: &[u8; 32]) -> bool { todo!() }
        """
        self.assertEqual(self._run_synthetic(ref, ex), [])

    def test_detects_free_fn_signature_drift(self) -> None:
        ref = "pub fn verify_pinned_fingerprint(a: &[u8; 32], b: &[u8; 32]) -> bool { a == b }\n"
        ex = "pub fn verify_pinned_fingerprint(_a: &[u8], _b: &[u8]) -> bool { todo!() }\n"
        errs = self._run_synthetic(ref, ex)
        self.assertEqual(len(errs), 1)
        self.assertIn("starter-reference-signature-parity", errs[0])
        self.assertIn("verify_pinned_fingerprint", errs[0])

    def test_detects_associated_fn_signature_drift(self) -> None:
        ref = """
        pub struct Artifact { name: String }
        impl Artifact {
            pub fn new(name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self { todo!() }
        }
        """
        ex = """
        pub struct Artifact { name: String }
        impl Artifact {
            pub fn new(_name: &'static str, _bytes: &'static [u8]) -> Self { todo!() }
        }
        """
        errs = self._run_synthetic(ref, ex)
        self.assertEqual(len(errs), 1)
        self.assertIn("Artifact::new", errs[0])

    def test_detects_method_error_type_drift(self) -> None:
        ref = """
        pub struct Session;
        pub enum SessionError { Bad }
        impl Session {
            pub fn verify(&self, tok: &str) -> Result<(), SessionError> { let _ = tok; Ok(()) }
        }
        """
        ex = """
        pub struct Session;
        pub enum AuthError { Bad }
        impl Session {
            pub fn verify(&self, _tok: &str) -> Result<(), AuthError> { todo!() }
        }
        """
        errs = self._run_synthetic(ref, ex)
        self.assertEqual(len(errs), 1)
        self.assertIn("Session::verify", errs[0])

    def test_detects_public_field_witness_downgrade(self) -> None:
        ref = "pub struct SubjectAttributes { user_id: u64, mac: [u8; 32] }\n"
        ex = "pub struct SubjectAttributes { pub user_id: u64 }\n"
        errs = self._run_synthetic(ref, ex)
        self.assertEqual(len(errs), 1)
        self.assertIn("starter-witness-visibility-parity", errs[0])
        self.assertIn("SubjectAttributes", errs[0])

    def test_detects_struct_to_enum_witness_downgrade(self) -> None:
        ref = "pub struct PolicyDecision { allowed: bool }\n"
        ex = "pub enum PolicyDecision { Allow, Deny }\n"
        errs = self._run_synthetic(ref, ex)
        self.assertEqual(len(errs), 1)
        self.assertIn("starter-witness-visibility-parity", errs[0])
        self.assertIn("PolicyDecision", errs[0])

    def test_detects_clone_or_copy_on_policy_authority(self) -> None:
        ref = "pub struct PolicyAuthority { key: [u8; 32] }\n"
        ex = "#[derive(Clone)]\npub struct PolicyAuthority { key: [u8; 32] }\n"
        errs = self._run_synthetic(ref, ex)
        self.assertEqual(len(errs), 1)
        self.assertIn("starter-witness-visibility-parity", errs[0])
        self.assertIn("PolicyAuthority", errs[0])

    def test_live_repo_levels_04_06_11_20_have_zero_drift_and_no_allowlist(self) -> None:
        for prefix in ("level-04", "level-06", "level-11", "level-20"):
            self.assertFalse(
                any(p == prefix for p, _, _ in STARTER_REFERENCE_LEGACY_SIG_ALLOWLIST),
                f"{prefix} must not have signature allowlist entries",
            )
            self.assertFalse(
                any(p == prefix for p, _ in STARTER_REFERENCE_LEGACY_WITNESS_ALLOWLIST),
                f"{prefix} must not have witness allowlist entries",
            )

        pairs = [
            (
                "level-04-concurrency-and-tokio",
                "exercises/ex-04-atomics/src",
                ["examples/level-04-loom/src", "examples/level-04-tokio/src"],
            ),
            (
                "level-06-web-and-application-security",
                "exercises/ex-06-web-security/src",
                ["examples/level-06-web-security/src"],
            ),
            (
                "level-11-reverse-engineering-and-hardening",
                "exercises/ex-11-hardening/src",
                ["examples/level-11-security/src"],
            ),
            (
                "level-20-network-edge-and-protocols",
                "exercises/ex-20-network-edge/src",
                ["examples/level-20-network-edge/src"],
            ),
        ]
        for level_rel, ex_src, ref_srcs in pairs:
            errs: list[str] = []
            check_starter_to_reference_api_parity(
                level_rel, ex_src, ref_srcs, REPO_ROOT, errs
            )
            self.assertEqual(errs, [], f"Unexpected parity drift in {level_rel}: {errs}")


if __name__ == "__main__":
    unittest.main()
