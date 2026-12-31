"""Fast-tier unit tests for non-Clone ZeroizeOnDrop, fail-closed try_new, and ex-05-web-db API key parity."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.security_checks.plaintext_secret_guard import (
    _verify_ex05_api_keys_parity,
    verify_plaintext_secret_and_forgeable_fingerprint_guardrails,
)


class NonCloneSecretsAndFailClosedTests(unittest.TestCase):
    def test_rejects_derive_clone_combined_with_derive_zeroize_on_drop(self) -> None:
        errors: list[str] = []
        src = (
            "#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]\n"
            "pub struct LeakySecret { bytes: [u8; 32] }\n"
        )
        verify_plaintext_secret_and_forgeable_fingerprint_guardrails(src, "leaky.rs", errors)
        self.assertTrue(
            any("non-clone-secret lint" in err and "LeakySecret" in err for err in errors),
            f"Expected non-clone-secret lint error, got: {errors}",
        )

    def test_rejects_derive_clone_with_manual_zeroize_on_drop_impl(self) -> None:
        errors: list[str] = []
        src = (
            "#[derive(Debug, Clone)]\n"
            "pub struct ApiKeyRecord { digest: [u8; 32] }\n"
            "impl ZeroizeOnDrop for ApiKeyRecord {}\n"
        )
        verify_plaintext_secret_and_forgeable_fingerprint_guardrails(src, "record.rs", errors)
        self.assertTrue(
            any("non-clone-secret lint" in err and "ApiKeyRecord" in err for err in errors),
            f"Expected non-clone-secret lint error for manual ZeroizeOnDrop, got: {errors}",
        )

    def test_allows_non_clone_zeroize_on_drop_and_explicit_arc_clone(self) -> None:
        errors: list[str] = []
        src = (
            "#[derive(Debug, Zeroize, ZeroizeOnDrop)]\n"
            "pub struct SafeSecret { bytes: [u8; 32] }\n"
            "#[derive(Debug, PartialEq, Eq)]\n"
            "pub struct CachedResponse { body: Arc<[u8]> }\n"
            "impl Clone for CachedResponse { fn clone(&self) -> Self { Self { body: Arc::clone(&self.body) } } }\n"
            "impl ZeroizeOnDrop for CachedResponse {}\n"
        )
        verify_plaintext_secret_and_forgeable_fingerprint_guardrails(src, "safe.rs", errors)
        self.assertEqual(errors, [])

    def test_rejects_try_new_unwrap_or_default_fallback(self) -> None:
        errors: list[str] = []
        src = (
            "pub fn new_store(max: usize, ttl: u64) -> Store {\n"
            "    let cfg = IdempotencyConfig::try_new(max.max(1), ttl.max(1)).unwrap_or_default();\n"
            "    Store::from_cfg(cfg)\n"
            "}\n"
        )
        verify_plaintext_secret_and_forgeable_fingerprint_guardrails(src, "rest.rs", errors)
        self.assertTrue(
            any("fail-closed-config lint" in err and "IdempotencyConfig" in err for err in errors),
            f"Expected fail-closed-config lint error, got: {errors}",
        )

    def test_allows_fail_closed_try_new_propagation(self) -> None:
        errors: list[str] = []
        src = (
            "pub fn new_store(max: usize, ttl: u64) -> Result<Store, Err> {\n"
            "    let cfg = IdempotencyConfig::try_new(max, ttl)?;\n"
            "    Ok(Store::from_cfg(cfg))\n"
            "}\n"
        )
        verify_plaintext_secret_and_forgeable_fingerprint_guardrails(src, "rest.rs", errors)
        self.assertEqual(errors, [])

    def test_ex05_api_keys_parity_accepts_zero_copy_and_zeroize_on_drop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "exercises" / "ex-05-web-db" / "src"
            src_dir.mkdir(parents=True)
            (src_dir / "api_keys.rs").write_text(
                "pub struct ApiKeyRecord { digest: CtDigest32, owner_id: String }\n"
                "impl Drop for ApiKeyRecord { fn drop(&mut self) {} }\n"
                "impl ZeroizeOnDrop for ApiKeyRecord {}\n"
                "#[derive(Debug, PartialEq, Eq)]\n"
                "pub struct VerifiedApiKey<'a> {\n"
                "    key_id: &'a str,\n"
                "    owner_id: &'a str,\n"
                "    scopes: &'a HashSet<ApiKeyScope>,\n"
                "}\n"
                "impl ApiKeyStore {\n"
                "    pub fn verify(&self, _raw: &str, _scope: &str, _now: u64) -> Result<VerifiedApiKey<'_>, ApiKeyError> {\n"
                "        todo!()\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            _verify_ex05_api_keys_parity(src_dir, root, errors)
            self.assertEqual(errors, [])

    def test_ex05_api_keys_parity_rejects_missing_zeroize_and_owned_verified_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "exercises" / "ex-05-web-db" / "src"
            src_dir.mkdir(parents=True)
            (src_dir / "api_keys.rs").write_text(
                "#[derive(Clone)]\n"
                "pub struct ApiKeyRecord { digest: CtDigest32, owner_id: String }\n"
                "#[derive(Debug, Clone, PartialEq, Eq)]\n"
                "pub struct VerifiedApiKey {\n"
                "    key_id: String,\n"
                "    owner_id: String,\n"
                "    scopes: HashSet<ApiKeyScope>,\n"
                "}\n"
                "impl ApiKeyStore {\n"
                "    pub fn verify(&self, _raw: &str, _scope: &str, _now: u64) -> Result<VerifiedApiKey, ApiKeyError> {\n"
                "        todo!()\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            _verify_ex05_api_keys_parity(src_dir, root, errors)
            joined = "\n".join(errors)
            self.assertIn("implement `Drop`", joined)
            self.assertIn("implement `ZeroizeOnDrop`", joined)
            self.assertIn("`ApiKeyRecord` in `ex-05-web-db` must not derive `Clone`", joined)
            self.assertIn("`VerifiedApiKey` in `ex-05-web-db` must not derive `Clone`", joined)
            self.assertIn("borrow zero-copy references", joined)
            self.assertIn("Result<VerifiedApiKey<'_>, ApiKeyError>", joined)


if __name__ == "__main__":
    unittest.main()
