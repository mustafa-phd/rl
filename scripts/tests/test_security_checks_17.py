#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 17)."""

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


class TestLevel05PedagogicalSecurityParity(unittest.TestCase):
    def test_real_repository_passes_level05_parity(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_level05_pedagogical_security_parity(repo_root, errors)
        self.assertEqual(errors, [])

    def test_catches_missing_foundations_in_each_level05_lesson(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l5 = root / "level-05-web-and-databases"
            l5.mkdir(parents=True, exist_ok=True)
            (l5 / "01-web-apis-axum-hyper-reqwest.md").write_text("# Empty\n", encoding="utf-8")
            (l5 / "01b-grpc-tonic-and-tower-middleware.md").write_text("# Empty\n", encoding="utf-8")
            (l5 / "01c-graphql-in-rust-and-security.md").write_text("# Empty\n", encoding="utf-8")
            (l5 / "02-databases-sqlx-libsql-diesel.md").write_text("# Empty\n", encoding="utf-8")
            (l5 / "03-auth-oauth2-oidc-jwt-paseto.md").write_text(
                "let now = 1_700_000_000;\n", encoding="utf-8"
            )
            errors: list[str] = []
            verify_course.verify_level05_pedagogical_security_parity(root, errors)
            joined = "\n".join(errors)
            self.assertIn("complete `fn main` Axum server", joined)
            self.assertIn("`reqwest` HTTP client", joined)
            self.assertIn('`syntax = "proto3"`', joined)
            self.assertIn("`tower::Layer` / `PrefixLayer`", joined)
            self.assertIn("server-wide `ServiceBuilder::new()", joined)
            self.assertIn("GraphQL `fragment", joined)
            self.assertIn("Circular Fragments", joined)
            self.assertIn("SQL `JOIN`", joined)
            self.assertIn("`EXPLAIN QUERY PLAN`", joined)
            self.assertIn("Read Committed", joined)
            self.assertIn("`SystemTime::now()`", joined)
            self.assertIn("zero hardcoded 2023", joined)
            self.assertIn("TokenEnvelope", joined)

class TestAntiRegressionGatesRulesAToD(unittest.TestCase):
    def _make_block(
        self,
        root: pathlib.Path,
        code: str,
        *,
        rel_path: str = "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
        info: str = "rust",
        line_no: int = 20,
    ) -> verify_course.CodeBlock:
        lesson = root / rel_path
        lesson.parent.mkdir(parents=True, exist_ok=True)
        return verify_course.CodeBlock(
            file_path=lesson,
            line_no=line_no,
            fence_len=3,
            info=info,
            body=code,
        )

    # --- Rule A: Raw-Boolean Auth/MFA Elevation ---

    def test_rule_a_catches_raw_bool_auth_mfa_transitions_in_markdown_and_examples(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for method in (
                "pub fn pass_primary(self, ok: bool) -> Result<Self, &'static str> { if ok { Ok(self) } else { Err(\"no\") } }",
                "pub fn elevate(self, ok: bool) -> Result<Self, &'static str> { if ok { Ok(self) } else { Err(\"no\") } }",
                "pub fn verify_mfa(&self, ok: bool) -> bool { ok }",
                "pub fn grant_admin(&mut self, is_admin: bool) { let _ = is_admin; }",
                "pub fn authenticate(self, ok: bool) -> Result<Self, &'static str> { if ok { Ok(self) } else { Err(\"no\") } }",
            ):
                code = f"pub struct Session;\nimpl Session {{\n    {method}\n}}\n"
                md_errors: list[str] = []
                verify_course.verify_security_drift_guardrails(
                    self._make_block(root, code), root, md_errors
                )
                self.assertTrue(
                    any("must not accept raw `bool` parameter" in e for e in md_errors),
                    (method, md_errors),
                )

                rs_file = root / "examples" / "demo" / "src" / "auth.rs"
                rs_file.parent.mkdir(parents=True, exist_ok=True)
                rs_errors: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    rs_file, code, root, rs_errors
                )
                self.assertTrue(
                    any("must not accept raw `bool` parameter" in e for e in rs_errors),
                    (method, rs_errors),
                )

    def test_rule_a_allows_verifier_tokens_and_vulnerable_demo_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            safe_code = (
                "pub struct Session;\n"
                "pub struct VerifiedOtp;\n"
                "impl Session {\n"
                "    pub fn pass_primary(self, _cred: &str) -> Result<Self, &'static str> { Ok(self) }\n"
                "    pub fn elevate(self, _otp: VerifiedOtp) -> Result<Self, &'static str> { Ok(self) }\n"
                "    pub fn verify_mfa(&self, _code: &str) -> bool { true }\n"
                "}\n"
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(
                self._make_block(root, safe_code), root, errors
            )
            self.assertEqual(errors, [])

            for exempted_code, info in (
                (
                    "// [vulnerable]\n"
                    "pub struct Session;\n"
                    "impl Session { pub fn pass_primary(self, ok: bool) -> bool { ok } }\n",
                    "rust",
                ),
                (
                    "// ❌ Near-Miss: raw bool bypass\n"
                    "pub struct Session;\n"
                    "impl Session { pub fn elevate(self, ok: bool) -> bool { ok } }\n",
                    "rust",
                ),
                (
                    "pub struct Session;\n"
                    "impl Session { pub fn elevate(self, ok: bool) -> bool { ok } }\n",
                    "rust,compile_fail",
                ),
            ):
                ex_errors: list[str] = []
                verify_course.verify_security_drift_guardrails(
                    self._make_block(root, exempted_code, info=info), root, ex_errors
                )
                self.assertEqual(ex_errors, [], (exempted_code, ex_errors))

    # --- Rule B: `pub` Fields on Security-Critical Gates/Tokens/Issuers ---

    def test_rule_b_catches_pub_fields_on_security_critical_structs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_structs = [
                "pub struct HardenedRelease { pub uid: u32 }",
                "pub struct LaunchGate { pub approved: bool }",
                "pub struct NonRootContainer(pub u32);",
                "pub struct AuthIssuer { pub secret: [u8; 32] }",
                "pub struct SessionIssuer { pub(crate) key: [u8; 32] }",
                "pub struct VerifiedToken { pub subject: String }",
                "pub struct ElevatedSession { pub tier: u8 }",
                "pub struct AuthenticatedUser { pub id: u64 }",
                "pub struct MfaSession { pub verified: bool }",
            ]
            for decl in bad_structs:
                md_errors: list[str] = []
                verify_course.verify_security_drift_guardrails(
                    self._make_block(root, decl), root, md_errors
                )
                self.assertTrue(
                    any("must not expose `pub` fields" in e for e in md_errors),
                    (decl, md_errors),
                )

                rs_file = root / "examples" / "demo" / "src" / "gates.rs"
                rs_file.parent.mkdir(parents=True, exist_ok=True)
                rs_errors: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    rs_file, decl, root, rs_errors
                )
                self.assertTrue(
                    any("must not expose `pub` fields" in e for e in rs_errors),
                    (decl, rs_errors),
                )

    def test_rule_b_allows_private_fields_and_vulnerable_demos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_code = (
                "pub struct HardenedRelease { uid: u32 }\n"
                "pub struct LaunchGate { approved: bool }\n"
                "pub struct NonRootContainer(u32);\n"
                "pub struct AuthIssuer { secret: [u8; 32] }\n"
                "pub struct SessionIssuer { key: [u8; 32] }\n"
                "pub struct VerifiedToken { subject: String }\n"
                "pub struct ElevatedSession { tier: u8 }\n"
                "pub struct AuthenticatedUser { id: u64 }\n"
                "pub struct MfaSession { verified: bool }\n"
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(
                self._make_block(root, good_code), root, errors
            )
            self.assertEqual(errors, [])

            vuln_code = "// [vulnerable]\npub struct HardenedRelease { pub uid: u32 }\n"
            vuln_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(
                self._make_block(root, vuln_code), root, vuln_errors
            )
            self.assertEqual(vuln_errors, [])

    # --- Rule C: SSRF Numeric-IP Literal Pinning Guard ---

    def test_rule_c_catches_ssrf_resolve_without_numeric_ip_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_ssrf = (
                "use reqwest::{redirect::Policy, Client};\n"
                "use std::net::{Ipv6Addr, SocketAddr};\n"
                "async fn fetch_webhook_safely(host: &str, pinned: SocketAddr) -> Result<String, ()> {\n"
                "    let _client = Client::builder()\n"
                "        .resolve(host, pinned)\n"
                "        .redirect(Policy::none())\n"
                "        .build()\n"
                "        .map_err(|_| ())?;\n"
                "    Ok(String::new())\n"
                "}\n"
            )
            md_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(
                self._make_block(root, bad_ssrf), root, md_errors
            )
            self.assertTrue(
                any("numeric IP literal" in e for e in md_errors),
                md_errors,
            )

            rs_file = root / "examples" / "demo" / "src" / "webhook.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            rs_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, bad_ssrf, root, rs_errors
            )
            self.assertTrue(
                any("numeric IP literal" in e for e in rs_errors),
                rs_errors,
            )

    def test_rule_c_allows_validated_ip_literals_and_non_ssrf_resolve_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_ssrf = (
                "use reqwest::{redirect::Policy, Client};\n"
                "use std::net::{IpAddr, SocketAddr};\n"
                "async fn fetch_webhook_safely(host: &str, pinned: SocketAddr) -> Result<String, ()> {\n"
                "    if host.trim_matches(&['[', ']'][..]).parse::<IpAddr>().is_ok() {\n"
                "        return Err(());\n"
                "    }\n"
                "    let _client = Client::builder()\n"
                "        .resolve(host, pinned)\n"
                "        .redirect(Policy::none())\n"
                "        .build()\n"
                "        .map_err(|_| ())?;\n"
                "    Ok(String::new())\n"
                "}\n"
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(
                self._make_block(root, good_ssrf), root, errors
            )
            self.assertEqual(errors, [])

            non_ssrf = (
                "fn resolve_incident(store: &mut Store, id: u64) {\n"
                "    let _ = store.resolve(id, \"mitigated\");\n"
                "}\n"
            )
            non_ssrf_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(
                self._make_block(root, non_ssrf), root, non_ssrf_errors
            )
            self.assertEqual(non_ssrf_errors, [])

    # --- Rule D: CVE Factual Guard ---

    def test_rule_d_catches_known_false_cve_descriptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson_a = root / "level-09-networking-crypto-and-pqc" / "01-test.md"
            lesson_a.parent.mkdir(parents=True, exist_ok=True)
            errors_a: list[str] = []
            verify_course.verify_cve_factual_guardrails(
                lesson_a,
                "See [NVD CVE-2026-28363 (`ClawJacked`)](https://nvd.nist.gov/vuln/detail/CVE-2026-28363).\n",
                root,
                errors_a,
            )
            self.assertTrue(
                any("CVE-2026-28363" in e and "ClawJacked" in e for e in errors_a),
                errors_a,
            )

            lesson_b = root / "level-05-web-and-databases" / "03-test.md"
            lesson_b.parent.mkdir(parents=True, exist_ok=True)
            errors_b: list[str] = []
            verify_course.verify_cve_factual_guardrails(
                lesson_b,
                "CVE-2026-55075 is caused by permissive type conversion of string \"false\" as truthy.\n",
                root,
                errors_b,
            )
            self.assertTrue(
                any("CVE-2026-55075" in e for e in errors_b),
                errors_b,
            )

    def test_rule_d_allows_accurate_cve_descriptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "03-accurate.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            errors: list[str] = []
            verify_course.verify_cve_factual_guardrails(
                lesson,
                (
                    "CVE-2026-55075 involves missing or non-boolean `email_verified` claims "
                    "combined with email-based account linking.\n"
                    "See also CVE-2026-28363 for the actual advisory.\n"
                ),
                root,
                errors,
            )
            self.assertEqual(errors, [])

    def test_rule_a_catches_raw_bool_auth_verifier_bypass(self) -> None:
        bad_code = (
            "pub fn verify_password(_user: &str, ok: bool) -> bool {\n"
            "    ok\n"
            "}\n"
            "pub fn verify_totp(_code: &str, valid: bool) -> bool {\n"
            "    valid\n"
            "}\n"
        )
        errors: list[str] = []
        verify_course.verify_session_auth_security_drift_guardrails(
            bad_code, "exercises/ex-06-web-security/src/auth.rs", errors
        )
        self.assertTrue(
            any("verify_password" in e and "raw `bool`" in e for e in errors),
            errors,
        )
        self.assertTrue(
            any("verify_totp" in e and "raw `bool`" in e for e in errors),
            errors,
        )

        # Replacing with real credential inputs passes cleanly.
        good_code = (
            "pub fn verify_password(_hash: &str, _password: &str) -> bool {\n"
            "    false\n"
            "}\n"
        )
        ok_errors: list[str] = []
        verify_course.verify_session_auth_security_drift_guardrails(
            good_code, "exercises/ex-06-web-security/src/auth.rs", ok_errors
        )
        self.assertEqual(ok_errors, [])

    def test_rule_b_rejects_pinned_ip_only_ssrf_and_accepts_host_literal_check(self) -> None:
        bad_code = (
            "pub fn fetch_webhook_safely(raw: &str, pinned: std::net::SocketAddr) -> Result<(), ()> {\n"
            "    if !raw.starts_with(\"https://\") || raw.contains('@') {\n"
            "        return Err(());\n"
            "    }\n"
            "    if !is_public_ip(pinned.ip()) {\n"
            "        return Err(());\n"
            "    }\n"
            "    Ok(())\n"
            "}\n"
        )
        errors: list[str] = []
        verify_course.verify_ssrf_numeric_ip_pinning_guardrails(
            bad_code, "exercises/ex-06-web-security/src/ssrf.rs", errors
        )
        self.assertTrue(
            any("numeric IP literal" in e for e in errors),
            errors,
        )

        # Adding explicit host-literal IP parsing passes cleanly.
        good_code = (
            "use std::net::IpAddr;\n"
            "pub fn fetch_webhook_safely(raw: &str) -> Result<(), ()> {\n"
            "    if !raw.starts_with(\"https://\") || raw.contains('@') {\n"
            "        return Err(());\n"
            "    }\n"
            "    if raw.parse::<IpAddr>().is_ok() {\n"
            "        return Err(());\n"
            "    }\n"
            "    Ok(())\n"
            "}\n"
        )
        ok_errors: list[str] = []
        verify_course.verify_ssrf_numeric_ip_pinning_guardrails(
            good_code, "exercises/ex-06-web-security/src/ssrf.rs", ok_errors
        )
        self.assertEqual(ok_errors, [])

    def test_rule_c_catches_pub_fields_on_added_security_structs(self) -> None:
        struct_names = (
            "AuthSession",
            "PinnedWebhookTarget",
            "ScopedToken",
            "StoredPasskey",
            "TenantScoped",
        )
        bad_code = (
            "\n".join(
                f"pub struct {name} {{ pub raw: String }}" for name in struct_names
            )
            + "\n"
        )
        errors: list[str] = []
        verify_course.verify_auth_extractor_encapsulation_guardrails(
            bad_code, "exercises/ex-06-web-security/src/models.rs", errors
        )
        for name in struct_names:
            self.assertTrue(
                any(name in e and "pub` fields" in e for e in errors),
                f"expected pub-field error for {name}, got {errors}",
            )

        # Private fields pass cleanly.
        good_code = (
            "\n".join(
                f"pub struct {name} {{ raw: String }}" for name in struct_names
            )
            + "\n"
        )
        ok_errors: list[str] = []
        verify_course.verify_auth_extractor_encapsulation_guardrails(
            good_code, "exercises/ex-06-web-security/src/models.rs", ok_errors
        )
        self.assertEqual(ok_errors, [])

class TestPreAuthErrorZeroAllocGuardrails(unittest.TestCase):
    def test_rejects_string_payloads_in_preauth_error_enums(self) -> None:
        cases = (
            (
                "examples/token-primitives/src/jwt/mod.rs",
                "JwtError",
                "pub enum JwtError {\n    AlgNoneForbidden(String),\n}\n",
            ),
            (
                "examples/token-primitives/src/jwt/mod.rs",
                "JwtError",
                "pub enum JwtError {\n    UnsupportedCriticalHeader(Vec<String>),\n}\n",
            ),
            (
                "examples/token-primitives/src/jwt/mod.rs",
                "JwtError",
                "pub enum JwtError {\n    InvalidTokenType { expected: InlineLabel, actual: Option<std::string::String> },\n}\n",
            ),
            (
                "examples/level-05-web-db/src/auth/jwks.rs",
                "JwksError",
                "pub enum JwksError {\n    UnknownKeyId(String),\n}\n",
            ),
            (
                "examples/level-05-web-db/src/auth/revocation.rs",
                "RevocationError",
                "pub enum RevocationError {\n    TokenRevoked(String),\n}\n",
            ),
            (
                "examples/level-05-web-db/src/grpc_web.rs",
                "GrpcWebError",
                "pub enum GrpcWebError {\n    MalformedTrailerLine(String),\n}\n",
            ),
            (
                "examples/graphql-guard-primitives/src/policy.rs",
                "GraphQlGuardError",
                "pub enum GraphQlGuardError {\n    CyclicFragment(String),\n}\n",
            ),
            (
                "examples/level-06-web-security/src/auth.rs",
                "CookieAuthError",
                "pub enum CookieAuthError {\n    InvalidCookie { reason: String },\n}\n",
            ),
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel_path, enum_name, code in cases:
                rs_file = root / rel_path
                rs_file.parent.mkdir(parents=True, exist_ok=True)
                rs_file.write_text(code, encoding="utf-8")
                errors: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    rs_file, code, root, errors
                )
                self.assertTrue(
                    any(
                        "preauth-error-zero-alloc lint" in e and f"`{enum_name}`" in e
                        for e in errors
                    ),
                    f"expected preauth-error-zero-alloc lint for {rel_path} ({enum_name}), got {errors}",
                )

    def test_allows_inline_label_comments_attributes_and_cfg_test_enums(self) -> None:
        good_code = (
            "use stack_buf_primitives::InlineLabel;\n"
            "/// Never allocates a `String` on untrusted input.\n"
            "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n"
            "pub enum JwtError {\n"
            '    #[error("JWT algorithm String forbidden: {0}")]\n'
            "    AlgNoneForbidden(InlineLabel),\n"
            "    // String in comment must not trigger\n"
            "    InvalidTokenType {\n"
            "        expected: InlineLabel,\n"
            "        actual: Option<InlineLabel>,\n"
            "    },\n"
            "    ExcessiveLeeway { leeway_secs: u64 },\n"
            "    InvalidSignature,\n"
            "}\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    enum TestHelperError {\n"
            "        Message(String),\n"
            "    }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "token-primitives" / "src" / "jwt" / "mod.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            rs_file.write_text(good_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, good_code, root, errors
            )
            self.assertEqual(errors, [])

    def test_real_workspace_preauth_error_crates_pass(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        crate_dirs = (
            repo_root / "examples" / "token-primitives" / "src",
            repo_root / "examples" / "graphql-guard-primitives" / "src",
            repo_root / "examples" / "level-05-web-db" / "src",
            repo_root / "examples" / "level-06-web-security" / "src",
        )
        errors: list[str] = []
        for src_dir in crate_dirs:
            for rs_file in sorted(src_dir.rglob("*.rs")):
                rel_posix = rs_file.relative_to(repo_root).as_posix()
                text = rs_file.read_text(encoding="utf-8")
                verify_course.verify_preauth_error_zero_alloc_guardrails(
                    text, rel_posix, errors
                )
        self.assertEqual(errors, [])

if __name__ == "__main__":
    unittest.main()
