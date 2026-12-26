#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 08)."""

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


class TestRustFileSecurityDriftGuardrailsPart1(unittest.TestCase):
    def test_rs_file_detects_non_jwt_and_jwt_security_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_rs = root / "examples" / "level-06-web-security" / "src" / "bad.rs"
            bad_rs.parent.mkdir(parents=True, exist_ok=True)
            text = """
use pasetors::ImplicitAssertion;
pub fn check(header_typ: Option<&str>, len: usize, limit: usize) {
    let mut v = Validation::new(Algorithm::RS256);
    v.leeway = 60;
    if header.typ.as_deref() != Some("at+jwt") {}
    let _ = len.checked_mul(8) <= Some(limit);
}
fn validate_fragment_graph() {
    fn dfs() {}
    dfs();
}
trait RevocationStore {
    fn is_revoked_at(&self, jti: &str, now: u64) -> bool;
}
struct Claims {
    sub: String,
    aud: String,
    exp: usize,
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(bad_rs, text, root, errors)
            self.assertTrue(any("leeway = 60" in e for e in errors))
            self.assertTrue(any("validate_nbf" in e for e in errors))
            self.assertTrue(any("nbf >= exp" in e for e in errors))
            self.assertTrue(any("bounded token lifetime" in e for e in errors))
            self.assertTrue(any("header.typ" in e for e in errors))
            self.assertTrue(any("validate_fragment_graph" in e for e in errors))
            self.assertTrue(any("checked_mul" in e for e in errors))
            self.assertTrue(any("pasetors::ImplicitAssertion" in e for e in errors))
            self.assertTrue(any("retention_leeway_secs" in e for e in errors))
            self.assertTrue(any("Audience" in e for e in errors))
            self.assertTrue(any("u64" in e for e in errors))

    def test_rs_file_exempts_compile_fail_doctests_and_tagged_lines_without_masking_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-06-web-security" / "src" / "auth.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            exempt_only = """
/// ```compile_fail
/// // ❌ intentional compile_fail doctest
/// let _v = Validation::new(Algorithm::RS256);
/// let _ = len.checked_mul(8) <= Some(limit);
/// ```
pub fn safe_fn(len: usize, limit: usize) -> bool {
    let _neg_test = len.checked_add(1) < Some(limit); // security-drift-lint: allow
    let _neg_test2 = header.typ.as_deref() == Some("at+jwt"); // ❌ intentional negative vector
    len.checked_mul(8).is_some_and(|v| v <= limit)
}
"""
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, exempt_only, root, ok_errors
            )
            self.assertEqual(ok_errors, [])

            # A compile_fail doctest with `// ❌` must NOT mask a real regression elsewhere in the file.
            mixed = exempt_only + '\npub fn real_bug() { if header.typ.as_deref() != Some("at+jwt") {} }\n'
            mixed_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, mixed, root, mixed_errors
            )
            self.assertEqual(len(mixed_errors), 1)
            self.assertIn("header.typ", mixed_errors[0])

            # Trybuild tests/ui compile-fail fixtures are exempt.
            ui_fixture = root / "examples" / "level-03-derive" / "tests" / "ui" / "bad.rs"
            ui_fixture.parent.mkdir(parents=True, exist_ok=True)
            ui_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                ui_fixture, 'fn main() { let _ = Validation::new(Algorithm::RS256); }\n', root, ui_errors
            )
            self.assertEqual(ui_errors, [])

    def test_rs_file_scopes_jwt_validation_per_function_without_sibling_masking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-05-web-db" / "src" / "auth.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            text = """
pub fn compliant_verify(now: u64, nbf: u64, exp: u64) {
    let mut v = Validation::new(Algorithm::RS256);
    v.leeway = 30;
    v.validate_nbf = true;
    if nbf >= exp || exp.saturating_sub(now) > 3600 {
        return;
    }
}

pub fn insecure_sibling() {
    let _v = Validation::new(Algorithm::RS256);
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, text, root, errors)
            self.assertEqual(len(errors), 4)
            self.assertTrue(all("insecure_sibling" in e for e in errors))
            self.assertTrue(any("leeway" in e for e in errors))
            self.assertTrue(any("validate_nbf" in e for e in errors))
            self.assertTrue(any("nbf >= exp" in e for e in errors))
            self.assertTrue(any("bounded token lifetime" in e for e in errors))

    def test_rs_file_url_literals_before_validation_new_are_not_truncated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-05-web-db" / "src" / "urls.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            text = (
                'pub fn bad_std_str() { let _iss = "https://auth.example.com"; let _v = Validation::new(Algorithm::RS256); }\n'
                'pub fn bad_raw_str() { let _iss = r#"https://auth.example.com"#; let _v = Validation::new(Algorithm::RS256); }\n'
            )
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, text, root, errors)
            self.assertTrue(any("bad_std_str" in e and "leeway" in e for e in errors))
            self.assertTrue(any("bad_raw_str" in e and "leeway" in e for e in errors))

    def test_bare_top_level_snippet_without_fn_still_enforces_jwt_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "03-auth.md"
            lesson.parent.mkdir(parents=True, exist_ok=True)
            block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=10,
                fence_len=3,
                info="rust",
                body='let _iss = "https://issuer.example"; let _v = Validation::new(Algorithm::RS256);\n',
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 4)
            self.assertTrue(any("leeway" in e for e in errors))
            self.assertTrue(any("validate_nbf" in e for e in errors))

    def test_rs_file_compliant_nested_fn_does_not_mask_unhardened_outer_fn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-05-web-db" / "src" / "nested_auth.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            text = """
pub fn outer_unhardened() {
    fn inner_compliant(now: u64, nbf: u64, exp: u64) {
        let mut v = Validation::new(Algorithm::RS256);
        v.leeway = 30;
        v.validate_nbf = true;
        if nbf >= exp || exp.saturating_sub(now) > 3600 {
            return;
        }
    }
    let _v = Validation::new(Algorithm::RS256);
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, text, root, errors)
            self.assertEqual(len(errors), 4)
            self.assertTrue(all("outer_unhardened" in e for e in errors))
            self.assertFalse(any("inner_compliant" in e for e in errors))
            self.assertTrue(any("leeway" in e for e in errors))
            self.assertTrue(any("validate_nbf" in e for e in errors))
            self.assertTrue(any("nbf >= exp" in e for e in errors))
            self.assertTrue(any("bounded token lifetime" in e for e in errors))

    def test_rs_file_rejects_pub_fields_on_from_request_parts_and_security_tuple_structs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-05-web-db" / "src" / "extractors.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            bad_text = """
pub struct AuthenticatedUser(pub JwtClaims);

impl FromRequestParts<Arc<AppState>> for AuthenticatedUser {
    type Rejection = StatusCode;
}

pub struct SessionActor {
    pub user_id: u64,
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for SessionActor {
    type Rejection = StatusCode;
}

pub struct VerifiedToken(pub String);
pub struct ValidatedOrigin(pub String);
pub struct AuthorizedScope(pub String);
"""
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, bad_text, root, errors)
            self.assertEqual(len(errors), 5)
            self.assertTrue(any("`AuthenticatedUser`" in e and "FromRequestParts" in e for e in errors))
            self.assertTrue(any("`SessionActor`" in e and "FromRequestParts" in e for e in errors))
            self.assertTrue(any("`VerifiedToken`" in e and "public security struct" in e for e in errors))
            self.assertTrue(any("`ValidatedOrigin`" in e and "public security struct" in e for e in errors))
            self.assertTrue(any("`AuthorizedScope`" in e and "public security struct" in e for e in errors))

            bad_named_text = """
pub struct VerifiedApiKey<'a> {
    pub key_id: &'a str,
    pub scopes: Vec<String>,
}

pub struct VerifiedGatewayRequest<'a> {
    pub tenant: &'a str,
}
"""
            named_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, bad_named_text, root, named_errors
            )
            self.assertEqual(len(named_errors), 2)
            self.assertTrue(any("`VerifiedApiKey`" in e and "public security struct" in e for e in named_errors))
            self.assertTrue(any("`VerifiedGatewayRequest`" in e and "public security struct" in e for e in named_errors))

    def test_rs_file_allows_private_extractors_non_extractor_results_and_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-05-web-db" / "src" / "safe_extractors.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            good_text = """
/// ```compile_fail,E0451
/// pub struct AuthenticatedForged(pub String);
/// ```
pub struct AuthenticatedUser(JwtClaims);

impl FromRequestParts<Arc<AppState>> for AuthenticatedUser {
    type Rejection = StatusCode;
}

struct LocalActor {
    user_id: u64,
}

impl<S: Send + Sync> FromRequestParts<S> for LocalActor {
    type Rejection = StatusCode;
}

pub struct Verified(());
pub struct VerifiedOrigin(String);

pub struct VerifiedApiKey<'a> {
    key_id: &'a str,
    scopes: Vec<String>,
}

pub struct VerifiedGatewayRequest<'a> {
    tenant: &'a str,
}

pub struct VerifiedExemptTuple(pub String); // security-drift-lint: allow

pub struct ExemptExtractor {
    pub claims: JwtClaims, // security-drift-lint: allow
}

impl FromRequestParts<Arc<AppState>> for ExemptExtractor {
    type Rejection = StatusCode;
}
"""
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, good_text, root, errors)
            self.assertEqual(errors, [])

    def test_rs_file_security_drift_rejects_expected_secret_unauth_role_and_session_refcell_audit(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-02-auth-fsm" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            bad_text = """
use std::cell::RefCell;
use std::marker::PhantomData;

pub struct Session<S> {
    user_id: u64,
    audit_log: RefCell<Vec<String>>,
    _state: PhantomData<fn() -> S>,
}

impl Session<Unauthenticated> {
    pub fn new(user_id: u64, role: Role) -> Self {
        todo!()
    }

    pub fn authenticate(self, token: &str, expected_token: &str) -> Result<Session<Authenticated>, ()> {
        todo!()
    }
}

pub fn verify_api_key(presented: &[u8], expected_secret: &[u8]) -> bool {
    false
}
"""
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, bad_text, root, bad_errors)
            self.assertTrue(any("expected_token" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("expected_secret" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("Session::new" in e and "Role" in e for e in bad_errors), bad_errors)
            self.assertTrue(any("RefCell<Vec<String>>" in e and "Session" in e for e in bad_errors), bad_errors)

            good_text = """
use std::cell::RefCell;
use std::marker::PhantomData;

pub struct AuditLog {
    entries: RefCell<Vec<String>>,
}

pub struct Session<S> {
    user_id: u64,
    _state: PhantomData<fn() -> S>,
}

impl Session<Unauthenticated> {
    pub fn new(user_id: u64, audit: &dyn AuditSink) -> Self {
        todo!()
    }

    pub fn authenticate(self, verifier: &impl CredentialVerifier, token: &[u8], audit: &dyn AuditSink) -> Result<Session<Authenticated>, ()> {
        todo!()
    }
}

pub fn verify_demo(token: &str, expected_token: &str) -> bool { // security-drift-lint: allow
    false
}
"""
            good_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(rs_file, good_text, root, good_errors)
            self.assertEqual(good_errors, [])

    def test_rs_file_rejects_public_actor_fields_and_unauthenticated_role_constructors(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-06-web-security" / "src" / "access.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)

            bad_text = """
pub struct Actor {
    pub tenant_id: u64,
    pub role: Role,
}

impl Actor {
    pub fn new(tenant_id: u64, role: Role) -> Self {
        Self { tenant_id, role }
    }
}

pub struct ActorContext<'a> {
    pub actor_id: Option<&'a str>,
    pub role: ActorRole,
}

impl<'a> ActorContext<'a> {
    pub fn try_new(actor_id: &'a str, role: ActorRole) -> Result<Self, ()> {
        Ok(Self { actor_id: Some(actor_id), role })
    }

    pub fn member(actor_id: &'a str) -> Result<Self, ()> {
        Self::try_new(actor_id, ActorRole::Member)
    }

    pub fn admin(actor_id: &'a str) -> Result<Self, ()> {
        Self::try_new(actor_id, ActorRole::Admin)
    }
}
"""
            bad_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, bad_text, root, bad_errors
            )
            self.assertTrue(
                any("`Actor`" in e and "public security struct" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("`ActorContext`" in e and "public security struct" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("Actor::new" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ActorContext::try_new" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ActorContext::member" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ActorContext::admin" in e for e in bad_errors),
                bad_errors,
            )

            good_text = """
/// ```compile_fail,E0451
/// pub struct Actor { pub role: Role }
/// ```
pub struct Actor {
    tenant_id: u64,
    user_id: u64,
    role: Role,
}

impl Actor {
    pub fn authenticate(session_token: &str, verifier: &impl SessionVerifier) -> Result<Self, ()> {
        verifier.verify_session(session_token)
    }

    pub const fn role(&self) -> Role {
        self.role
    }
}

pub struct ActorContext<'a> {
    actor_id: Option<&'a str>,
    role: ActorRole,
}

impl<'a> ActorContext<'a> {
    pub const fn anonymous() -> Self {
        Self { actor_id: None, role: ActorRole::Anonymous }
    }

    pub fn authenticate(session_token: &str, verifier: &'a impl SessionVerifier) -> Result<Self, ()> {
        verifier.verify_actor(session_token)
    }

    pub const fn role(&self) -> ActorRole {
        self.role
    }

    pub const fn is_admin(&self) -> bool {
        matches!(self.role, ActorRole::Admin)
    }
}
"""
            good_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, good_text, root, good_errors
            )
            self.assertEqual(good_errors, [])

if __name__ == "__main__":
    unittest.main()
