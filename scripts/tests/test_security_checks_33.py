"""Consolidated security_checks verifier tests (test_security_checks_33.py).

Consolidated from: test_wave10d_primitives_and_guard_budgets.py, test_wave38b_revocation_guard.py, test_wave38c_stack_ident_buf.py
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
_REPO_ROOT = REPO_ROOT
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402
from verifier.security_checks.shared_primitive_deduplication import (  # noqa: E402
    verify_shared_primitive_deduplication,
)
from verifier.security_checks.monotonic_replay_guard import (
    verify_monotonic_replay_watermark_guard,
    verify_revocation_tombstone_and_denylist_clock_guard,
)
from verifier.security_checks.guard_stack_hygiene import verify_guard_stack_hygiene


class TestWave10DPrimitivesAndGuardBudgets(unittest.TestCase):
    """Verify all 4 primitive bypass groups and <=150-line Rust guard function budgets."""

    def test_ssrf_ip_classifier_dedup_rejects_duplicates_outside_authority_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            dup_file = root / "examples" / "level-06-web-security" / "src" / "protocol" / "ssrf.rs"
            dup_file.parent.mkdir(parents=True)
            bad_code = (
                "use std::net::Ipv4Addr;\n"
                "fn is_safe_ipv4(v: Ipv4Addr) -> bool {\n"
                "    !(v.is_private() || v.is_loopback() || v.is_link_local())\n"
                "}\n"
            )
            dup_file.write_text(bad_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(dup_file, bad_code, root, errors)
            hits = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(len(hits), 1, hits)
            self.assertIn("authority_primitives::is_safe_ssrf_ip", hits[0])

            # Inline SSRF predicates without matching function name are also caught
            inline_bad = (
                "use std::net::Ipv4Addr;\n"
                "fn custom_check(v: Ipv4Addr) -> bool {\n"
                "    !(v.is_private() || v.is_loopback() || v.is_link_local())\n"
                "}\n"
            )
            dup_file.write_text(inline_bad, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(dup_file, inline_bad, root, errors)
            hits = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(len(hits), 1, hits)
            self.assertIn("authority_primitives::is_safe_ssrf_ip", hits[0])

            # Canonical implementation inside examples/authority-primitives/ is allowed
            canon_file = root / "examples" / "authority-primitives" / "src" / "ssrf.rs"
            canon_file.parent.mkdir(parents=True)
            canon_file.write_text(bad_code, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(canon_file, bad_code, root, errors)
            self.assertEqual([e for e in errors if "shared-primitive-dedup lint" in e], [])

    def test_local_ct_eq_dedup_rejects_free_fn_outside_secret_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            test_file = (
                root
                / "examples"
                / "level-06-web-security"
                / "tests"
                / "lesson_snippets"
                / "sample.rs"
            )
            test_file.parent.mkdir(parents=True)
            bad_code = (
                "#[test]\n"
                "fn t() {\n"
                "    fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.len() == b.len() }\n"
                "    assert!(ct_eq(b\"a\", b\"a\"));\n"
                "}\n"
            )
            test_file.write_text(bad_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(test_file, bad_code, root, errors)
            hits = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(len(hits), 1, hits)
            self.assertIn("secret_primitives::constant_time_eq", hits[0])

            # Delegating to secret_primitives::constant_time_eq passes
            good_code = (
                "#[test]\n"
                "fn t() {\n"
                "    assert!(secret_primitives::constant_time_eq(b\"a\", b\"a\"));\n"
                "}\n"
            )
            test_file.write_text(good_code, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(test_file, good_code, root, errors)
            self.assertEqual([e for e in errors if "shared-primitive-dedup lint" in e], [])

    def test_trait_assertion_helpers_dedup_outside_rl_test_utils(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_file = root / "examples" / "level-08-performance" / "tests" / "arena_tests.rs"
            bad_file.parent.mkdir(parents=True)
            bad_code = (
                "#[test]\n"
                "fn check() {\n"
                "    fn assert_send<T: Send>() {}\n"
                "    fn assert_sync<T: Sync>() {}\n"
                "    fn assert_unpin<T: Unpin>() {}\n"
                "    assert_send::<u8>();\n"
                "    assert_sync::<u8>();\n"
                "    assert_unpin::<u8>();\n"
                "}\n"
            )
            bad_file.write_text(bad_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(bad_file, bad_code, root, errors)
            hits = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(len(hits), 3, hits)
            self.assertTrue(any("rl_test_utils::assert_send" in h for h in hits))
            self.assertTrue(any("rl_test_utils::assert_sync" in h for h in hits))
            self.assertTrue(any("rl_test_utils::assert_unpin" in h for h in hits))

            # Canonical definitions in examples/rl-test-utils/src/lib.rs pass
            canon = root / "examples" / "rl-test-utils" / "src" / "lib.rs"
            canon.parent.mkdir(parents=True)
            canon_code = (
                "pub const fn assert_send<T: Send>() {}\n"
                "pub const fn assert_sync<T: Sync>() {}\n"
                "pub const fn assert_unpin<T: Unpin>() {}\n"
            )
            canon.write_text(canon_code, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(canon, canon_code, root, errors)
            self.assertEqual([e for e in errors if "shared-primitive-dedup lint" in e], [])

    def test_level01_basics_redaction_must_delegate_to_redact_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            basics = root / "examples" / "level-01-basics" / "src" / "lib.rs"
            basics.parent.mkdir(parents=True)
            bad_code = (
                "use std::borrow::Cow;\n"
                "pub fn simple_redact_kv<'a>(line: &'a str) -> Cow<'a, str> {\n"
                "    if line.starts_with(\"token=\") { Cow::Owned(\"token=[REDACTED]\".into()) }\n"
                "    else { Cow::Borrowed(line) }\n"
                "}\n"
            )
            basics.write_text(bad_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(basics, bad_code, root, errors)
            hits = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(len(hits), 1, hits)
            self.assertIn("redact_primitives::redact_secrets", hits[0])

            good_code = (
                "use std::borrow::Cow;\n"
                "pub fn simple_redact_kv<'a>(line: &'a str) -> Cow<'a, str> {\n"
                "    redact_primitives::redact_secrets(line)\n"
                "}\n"
            )
            basics.write_text(good_code, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(basics, good_code, root, errors)
            self.assertEqual([e for e in errors if "shared-primitive-dedup lint" in e], [])

    def test_rust_guard_function_length_budget_enforces_150_line_limit(self) -> None:
        # 152 lines total (> 150)
        body_lines = "\n".join(f"    let _v{i} = {i};" for i in range(150))
        long_fn = f"pub fn too_long() {{\n{body_lines}\n}}\n"

        direct_errors: list[str] = []
        verify_shared_primitive_deduplication(
            long_fn, long_fn, "exercises/ex-guard-audit/src/monolith.rs", direct_errors
        )
        self.assertEqual(len(direct_errors), 1, direct_errors)
        self.assertIn("guard-fn-length-budget lint", direct_errors[0])
        self.assertIn("too_long", direct_errors[0])

        # Short function (<= 150 lines) passes
        short_fn = "pub fn focused_helper() -> usize { 42 }\n"
        errors: list[str] = []
        verify_shared_primitive_deduplication(
            short_fn, short_fn, "exercises/ex-guard-audit/src/monolith.rs", errors
        )
        self.assertEqual(errors, [])

    def test_escape_html_and_safe_utf8_prefix_dedup_outside_redact_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            dup = root / "examples" / "level-05-web-db" / "src" / "templates.rs"
            dup.parent.mkdir(parents=True)
            bad_code = (
                "pub fn escape_html(s: &str) -> String { s.to_string() }\n"
                "pub fn escape_html_text(s: &str) -> String { s.to_string() }\n"
                "pub fn safe_utf8_prefix(s: &str, max: usize) -> &str { &s[..max.min(s.len())] }\n"
            )
            dup.write_text(bad_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(dup, bad_code, root, errors)
            hits = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(len(hits), 3, hits)
            self.assertTrue(any("escape_html" in h for h in hits))
            self.assertTrue(any("escape_html_text" in h for h in hits))
            self.assertTrue(any("safe_utf8_prefix" in h for h in hits))

            # Re-exporting from redact_primitives passes cleanly
            good_code = (
                "pub use redact_primitives::escape_html;\n"
                "pub use redact_primitives::safe_utf8_prefix;\n"
            )
            dup.write_text(good_code, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(dup, good_code, root, errors)
            self.assertEqual([e for e in errors if "shared-primitive-dedup lint" in e], [])

            # Canonical definitions inside examples/redact-primitives/ pass cleanly
            canon = root / "examples" / "redact-primitives" / "src" / "html.rs"
            canon.parent.mkdir(parents=True)
            canon.write_text(bad_code, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(canon, bad_code, root, errors)
            self.assertEqual([e for e in errors if "shared-primitive-dedup lint" in e], [])

    def test_token_primitives_passthrough_wrapper_lint_flags_only_identical_forwards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            auth_rs = root / "examples" / "level-05-web-db" / "src" / "auth" / "jwt.rs"
            auth_rs.parent.mkdir(parents=True)
            bad_code = (
                "pub fn verify_jwt_hs256(token: &str, key: &u8, policy: &u8) -> bool {\n"
                "    token_primitives::verify_jwt_hs256(token, key, policy)\n"
                "}\n"
            )
            auth_rs.write_text(bad_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(auth_rs, bad_code, root, errors)
            hits = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(len(hits), 1, hits)
            self.assertIn("pass-through wrapper", hits[0])

            # Non-trivial adapter binding default arguments passes cleanly
            adapter_code = (
                "pub fn sign_jwt_hs256(key: &u8, claims: &u8) -> bool {\n"
                "    token_primitives::sign_jwt_hs256(key, None, Some(\"JWT\"), claims)\n"
                "}\n"
            )
            auth_rs.write_text(adapter_code, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(
                auth_rs, adapter_code, root, errors
            )
            self.assertEqual([e for e in errors if "shared-primitive-dedup lint" in e], [])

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

class StackIdentBufHygieneTests(unittest.TestCase):
    def test_rejects_ident_to_string_in_ast_core_and_guard_audit_src(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            allowed_ident = root / "exercises" / "ex-ast-core" / "src" / "shared" / "ident.rs"
            bad_core = root / "exercises" / "ex-ast-core" / "src" / "bad_core.rs"
            bad_scope = root / "exercises" / "ex-ast-core" / "src" / "ast" / "scope.rs"
            bad_audit = root / "exercises" / "ex-guard-audit" / "src" / "bad_audit.rs"
            allowed_test = root / "exercises" / "ex-ast-core" / "tests" / "ok_ident_test.rs"
            for p in (allowed_ident, bad_core, bad_scope, bad_audit, allowed_test):
                p.parent.mkdir(parents=True, exist_ok=True)

            allowed_ident.write_text(
                "pub fn ident_to_owned(x: &syn::Field) -> String { x.ident.to_string() }\n",
                encoding="utf-8",
            )
            bad_core.write_text(
                "fn check(f: &syn::ItemFn) -> String {\n"
                "    f.sig.ident.to_string()\n"
                "}\n",
                encoding="utf-8",
            )
            bad_scope.write_text(
                "fn enter_scope(&mut self) -> usize { 0 }\n"
                "fn bad(s: &syn::PathSegment) -> String { s.ident.to_string() }\n",
                encoding="utf-8",
            )
            bad_audit.write_text(
                "fn audit(st: &syn::ItemStruct) -> String {\n"
                "    st.ident.to_string()\n"
                "}\n",
                encoding="utf-8",
            )
            allowed_test.write_text(
                "#[test]\nfn t(st: &syn::ItemStruct) { let _ = st.ident.to_string(); }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_guard_stack_hygiene(root, errors)
            self.assertEqual(len(errors), 3, errors)
            self.assertTrue(
                any("bad_core.rs:2:" in e and ".ident.to_string()" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("ast/scope.rs:2:" in e and ".ident.to_string()" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("bad_audit.rs:2:" in e and ".ident.to_string()" in e for e in errors),
                errors,
            )
            self.assertFalse(
                any(e.startswith("exercises/ex-ast-core/src/shared/ident.rs:") for e in errors),
                errors,
            )
            self.assertFalse(
                any("ok_ident_test.rs" in e for e in errors),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
