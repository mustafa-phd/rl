"""Regression tests for Secret Auditor Hardening (Drop zeroization & Serialize/Display/Hash)."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import verifier.security_checks as security_checks  # noqa: E402
from verifier.security_checks.json_redaction_validity import (  # noqa: E402
    verify_verifier_sealing_and_secret_derives,
)


def _run_verifier_audit_on_source(rust_source: str) -> list[dict]:
    with tempfile.TemporaryDirectory(prefix="secret_auditor_test_") as tmp_dir:
        rs_path = pathlib.Path(tmp_dir) / "sample.rs"
        rs_path.write_text(rust_source, encoding="utf-8")
        payload = security_checks.run_ex_guard_audit(
            REPO_ROOT, [rs_path], mode="verifier"
        )
        return list(payload.get("findings", []))


class SecretAuditorHardeningTests(unittest.TestCase):
    def test_rejects_noop_clear_fill_and_panicking_drop_bypasses(self) -> None:
        src = """
            pub struct ClearDrop { secret: String }
            impl Drop for ClearDrop {
                fn drop(&mut self) { self.secret.clear(); }
            }

            pub struct NoopDrop { raw_key: String }
            impl Drop for NoopDrop {
                fn drop(&mut self) { let _ = 1; }
            }

            pub struct BareFillDrop { hmac_key: [u8; 32] }
            impl Drop for BareFillDrop {
                fn drop(&mut self) {
                    self.hmac_key.fill(0);
                    std::hint::black_box(&self.hmac_key);
                }
            }

            pub struct PanickingDrop { password: String }
            impl Drop for PanickingDrop {
                fn drop(&mut self) {
                    if !std::thread::panicking() {
                        self.password.zeroize();
                    }
                }
            }
        """
        findings = _run_verifier_audit_on_source(src)
        flagged = {
            (f["item_name"], f["kind"])
            for f in findings
        }
        for name in ("ClearDrop", "NoopDrop", "BareFillDrop", "PanickingDrop"):
            self.assertIn(
                (name, "missing_secret_drop_scrubbing"),
                flagged,
                f"Expected missing_secret_drop_scrubbing for {name}, got {findings}",
            )

    def test_rejects_serialize_hash_derives_and_leaky_manual_traits(self) -> None:
        src = """
            #[derive(Serialize, Hash, ZeroizeOnDrop)]
            pub struct LeakyDerive { raw_key: String }

            #[derive(ZeroizeOnDrop)]
            pub struct LeakyManual { secret: String }

            impl std::fmt::Display for LeakyManual {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    write!(f, "{}", self.secret)
                }
            }

            impl Serialize for LeakyManual {
                fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                    s.serialize_str(&self.secret)
                }
            }

            impl std::hash::Hash for LeakyManual {
                fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                    self.secret.hash(state);
                }
            }
        """
        findings = _run_verifier_audit_on_source(src)
        derive_findings = [
            f
            for f in findings
            if f["item_name"] == "LeakyDerive" and f["kind"] == "forbidden_secret_derive"
        ]
        self.assertEqual(len(derive_findings), 1, findings)
        self.assertIn("Serialize", derive_findings[0]["forbidden_derives"])
        self.assertIn("Hash", derive_findings[0]["forbidden_derives"])

        manual_traits = {
            tuple(f.get("forbidden_derives") or [])
            for f in findings
            if f["item_name"] == "LeakyManual"
            and f["kind"] == "forbidden_secret_trait_impl"
        }
        self.assertIn(("Display",), manual_traits)
        self.assertIn(("Serialize",), manual_traits)
        self.assertIn(("Hash",), manual_traits)

    def test_accepts_zeroized_drops_and_redacted_manual_traits(self) -> None:
        src = """
            use core::sync::atomic::{Ordering, compiler_fence};

            pub struct SafeZeroize { raw_key: String }
            impl Drop for SafeZeroize {
                fn drop(&mut self) { self.raw_key.zeroize(); }
            }

            pub struct SafeVolatile { hmac_key: [u8; 32] }
            impl Drop for SafeVolatile {
                fn drop(&mut self) {
                    for b in self.hmac_key.iter_mut() {
                        unsafe { core::ptr::write_volatile(b, 0); }
                    }
                    compiler_fence(Ordering::SeqCst);
                }
            }

            pub struct SafeRedacted { id: u64, secret: SecretString }
            impl std::fmt::Display for SafeRedacted {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    write!(f, "SafeRedacted(id={}, secret=[REDACTED])", self.id)
                }
            }
            impl Serialize for SafeRedacted {
                fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                    s.serialize_str("[REDACTED]")
                }
            }
            impl std::hash::Hash for SafeRedacted {
                fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                    self.id.hash(state);
                }
            }
        """
        findings = _run_verifier_audit_on_source(src)
        self.assertEqual(findings, [], f"Unexpected findings: {findings}")

    def test_repo_wide_verifier_audit_has_zero_errors(self) -> None:
        errors: list[str] = []
        verify_verifier_sealing_and_secret_derives(REPO_ROOT, errors)
        self.assertEqual(errors, [], f"Repo-wide verifier audit errors: {errors}")


if __name__ == "__main__":
    unittest.main()
