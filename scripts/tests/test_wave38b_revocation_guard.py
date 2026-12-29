"""Unit tests for Wave 38B revocation tombstone and denylist clock-rollback verifier guards."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.security_checks.monotonic_replay_guard import (
    verify_monotonic_replay_watermark_guard,
    verify_revocation_tombstone_and_denylist_clock_guard,
)

_REPO_ROOT = _SCRIPTS_DIR.parent

_GOOD_API_KEYS_RS = """\
use ttl_store::MonotonicWatermark;

impl ApiKeyStore {
    pub fn revoke(&mut self, key_id: &str) -> Result<(), ApiKeyError> {
        let mut occ = self.records.occupied_entry(key_id).ok_or(ApiKeyError::UnknownKeyId)?;
        occ.get_mut().status = ApiKeyStatus::Revoked;
        occ.update_expiry(None);
        Ok(())
    }
}
"""

_GOOD_REVOCATION_RS = """\
use ttl_store::BoundedTtlStore;

pub struct RevocationList;

impl RevocationList {
    pub fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool {
        let guard = self.read_state();
        guard.is_saturated() || guard.store.get_live(&blinded, now_unix).is_some()
    }
}
"""


class Wave38BRevocationGuardTests(unittest.TestCase):
    def test_guards_pass_on_real_repo(self) -> None:
        errors: list[str] = []
        verify_monotonic_replay_watermark_guard(_REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_flags_api_keys_revoke_missing_update_expiry_none(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            api_keys = root / "examples" / "level-05-web-db" / "src" / "api_keys.rs"
            api_keys.parent.mkdir(parents=True)
            api_keys.write_text(
                "use ttl_store::MonotonicWatermark;\n"
                "impl ApiKeyStore {\n"
                "    pub fn revoke(&mut self, key_id: &str) -> Result<(), ApiKeyError> {\n"
                "        let rec = self.records.get_mut(key_id).ok_or(ApiKeyError::UnknownKeyId)?;\n"
                "        rec.status = ApiKeyStatus::Revoked;\n"
                "        Ok(())\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            rev = root / "examples" / "level-05-web-db" / "src" / "auth" / "revocation.rs"
            rev.parent.mkdir(parents=True)
            rev.write_text(_GOOD_REVOCATION_RS, encoding="utf-8")

            errors: list[str] = []
            verify_revocation_tombstone_and_denylist_clock_guard(root, errors)
            self.assertTrue(
                any("revocation-tombstone-guard" in e and "update_expiry(None)" in e for e in errors),
                f"expected tombstone detachment error, got: {errors}",
            )

    def test_flags_revocation_list_reintroducing_monotonic_watermark(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            api_keys = root / "examples" / "level-05-web-db" / "src" / "api_keys.rs"
            api_keys.parent.mkdir(parents=True)
            api_keys.write_text(_GOOD_API_KEYS_RS, encoding="utf-8")

            rev = root / "examples" / "level-05-web-db" / "src" / "auth" / "revocation.rs"
            rev.parent.mkdir(parents=True)
            rev.write_text(
                "use ttl_store::{BoundedTtlStore, MonotonicWatermark};\n"
                "pub struct RevocationList;\n"
                "impl RevocationList {\n"
                "    pub fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool {\n"
                "        let effective_now = guard.effective_now(now_unix);\n"
                "        guard.store.get_live(&blinded, effective_now).is_some()\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_revocation_tombstone_and_denylist_clock_guard(root, errors)
            self.assertTrue(
                any(
                    "revocation-denylist-clock-guard" in e and "MonotonicWatermark" in e
                    for e in errors
                ),
                f"expected denylist non-clamping error, got: {errors}",
            )

    def test_allows_valid_tombstone_and_non_clamping_denylist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            api_keys = root / "examples" / "level-05-web-db" / "src" / "api_keys.rs"
            api_keys.parent.mkdir(parents=True)
            api_keys.write_text(_GOOD_API_KEYS_RS, encoding="utf-8")

            rev = root / "examples" / "level-05-web-db" / "src" / "auth" / "revocation.rs"
            rev.parent.mkdir(parents=True)
            rev.write_text(_GOOD_REVOCATION_RS, encoding="utf-8")

            errors: list[str] = []
            verify_revocation_tombstone_and_denylist_clock_guard(root, errors)
            self.assertEqual(errors, [])

    def test_allowlist_monotonic_watermark_enforcement_remains_active(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            sessions = root / "examples" / "level-05-web-db" / "src" / "sessions.rs"
            sessions.parent.mkdir(parents=True)
            sessions.write_text("pub struct SessionStore;\n", encoding="utf-8")

            api_keys = root / "examples" / "level-05-web-db" / "src" / "api_keys.rs"
            api_keys.write_text(
                "impl ApiKeyStore {\n"
                "    pub fn revoke(&mut self, key_id: &str) -> Result<(), ApiKeyError> {\n"
                "        let mut occ = self.records.occupied_entry(key_id).ok_or(ApiKeyError::UnknownKeyId)?;\n"
                "        occ.get_mut().status = ApiKeyStatus::Revoked;\n"
                "        occ.update_expiry(None);\n"
                "        Ok(())\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            rev = root / "examples" / "level-05-web-db" / "src" / "auth" / "revocation.rs"
            rev.parent.mkdir(parents=True)
            rev.write_text(_GOOD_REVOCATION_RS, encoding="utf-8")

            errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, errors)
            self.assertTrue(
                any(
                    "api_keys.rs" in e
                    and "monotonic-replay-guard" in e
                    and "MonotonicWatermark" in e
                    for e in errors
                ),
                f"expected api_keys.rs monotonic watermark error, got: {errors}",
            )
            self.assertTrue(
                any(
                    "sessions.rs" in e
                    and "monotonic-replay-guard" in e
                    and "BlindedSessionRegistry" in e
                    for e in errors
                ),
                f"expected sessions.rs BlindedSessionRegistry error, got: {errors}",
            )

    def test_rejects_non_atomic_watermark_on_self_verify_and_api_key_store(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            api_keys = root / "examples" / "level-05-web-db" / "src" / "api_keys.rs"
            api_keys.parent.mkdir(parents=True)
            api_keys.write_text(
                "use ttl_store::MonotonicWatermark;\n"
                "pub struct ApiKeyStore { clock_watermark: MonotonicWatermark }\n"
                "impl ApiKeyStore {\n"
                "    pub fn verify(&self, raw: &str, now_unix: u64) -> bool {\n"
                "        let _eff = self.clock_watermark.current().map_or(now_unix, |p| p.max(now_unix));\n"
                "        true\n"
                "    }\n"
                "    pub fn rotate_with_grace(&mut self, now_unix: u64) -> bool {\n"
                "        let _eff = self.clock_watermark.current().map_or(now_unix, |p| p.max(now_unix));\n"
                "        true\n"
                "    }\n"
                "    pub fn revoke(&mut self, key_id: &str) -> Result<(), ApiKeyError> {\n"
                "        let mut occ = self.records.occupied_entry(key_id).ok_or(ApiKeyError::UnknownKeyId)?;\n"
                "        occ.get_mut().status = ApiKeyStatus::Revoked;\n"
                "        occ.update_expiry(None);\n"
                "        Ok(())\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            webhook = root / "examples" / "level-06-web-security" / "src" / "protocol" / "webhook.rs"
            webhook.parent.mkdir(parents=True)
            webhook.write_text(
                "use ttl_store::{MonotonicReplayStore, MonotonicWatermark};\n"
                "pub struct WebhookNonceState { replay: MonotonicReplayStore, clock_watermark: MonotonicWatermark }\n"
                "impl WebhookNonceState {\n"
                "    pub fn verify_token(&self, now_unix: u64) -> bool {\n"
                "        let _eff = self.clock_watermark.current().unwrap_or(now_unix);\n"
                "        true\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            rev = root / "examples" / "level-05-web-db" / "src" / "auth" / "revocation.rs"
            rev.parent.mkdir(parents=True)
            rev.write_text(_GOOD_REVOCATION_RS, encoding="utf-8")

            errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, errors)
            self.assertTrue(
                any("api_keys.rs" in e and "AtomicMonotonicWatermark" in e for e in errors),
                f"expected AtomicMonotonicWatermark requirement error, got: {errors}",
            )
            self.assertTrue(
                any("ApiKeyStore::verify" in e and "clock_watermark.observe" in e for e in errors),
                f"expected ApiKeyStore::verify observe error, got: {errors}",
            )
            self.assertTrue(
                any("ApiKeyStore::rotate_with_grace" in e and "clock_watermark.observe" in e for e in errors),
                f"expected ApiKeyStore::rotate_with_grace observe error, got: {errors}",
            )
            self.assertTrue(
                any("webhook.rs" in e and "non-atomic" in e and "`&self`" in e for e in errors),
                f"expected non-atomic &self verify error on webhook.rs, got: {errors}",
            )
            self.assertTrue(
                any("webhook.rs" in e and ".observe(...)" in e for e in errors),
                f"expected read-only .current() error on webhook.rs, got: {errors}",
            )
            self.assertFalse(
                any("revocation.rs" in e for e in errors),
                f"denylist revocation.rs must remain excluded from upward clamping, got: {errors}",
            )


if __name__ == "__main__":
    unittest.main()
