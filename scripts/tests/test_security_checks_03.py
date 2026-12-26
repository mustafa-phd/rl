#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 03)."""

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


class TestSecurityDriftGuardrailsPart1(unittest.TestCase):
    def _make_block(
        self,
        root: pathlib.Path,
        body: str,
        info: str = "rust,ignore",
        rel_path: str = "level-06-web-and-application-security/01-auth.md",
        start_line: int = 20,
    ) -> verify_course.CodeBlock:
        lesson = root / rel_path
        lesson.parent.mkdir(parents=True, exist_ok=True)
        return verify_course.CodeBlock(
            file_path=lesson,
            line_no=start_line,
            fence_len=3,
            info=info,
            body=body,
        )

    def test_hardened_jwt_and_iterative_graphql_blocks_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            jwt_block = self._make_block(
                root,
                """
let header = decode_header(token)?;
let norm = header.typ.as_deref().and_then(|t| t.strip_prefix("application/").or(Some(t)));
if !norm.is_some_and(|t| t.eq_ignore_ascii_case("at+jwt")) { return Err(err); }
let mut val = Validation::new(Algorithm::RS256);
val.leeway = 30;
val.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
""",
            )
            gql_block = self._make_block(
                root,
                """
fn validate_fragment_graph<'a>(root: &'a str) -> Result<usize, &'static str> {
    enum Frame<'a> { Enter(&'a str), Exit(&'a str) }
    let mut stack = vec![Frame::Enter(root)];
    let _ = stack.pop();
    Ok(1)
}
""",
                info="rust",
                rel_path="level-06-web-and-application-security/05b-graphql.md",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(jwt_block, root, errors)
            verify_course.verify_security_drift_guardrails(gql_block, root, errors)
            self.assertEqual(errors, [])

    def test_missing_leeway_and_validate_nbf_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
let mut validation = Validation::new(Algorithm::RS256);
validation.validate_exp = true;
""",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 4)
            self.assertTrue(any("leeway" in e for e in errors))
            self.assertTrue(any("validate_nbf" in e for e in errors))
            self.assertTrue(any("nbf >= exp" in e for e in errors))
            self.assertTrue(any("bounded token lifetime" in e for e in errors))

    def test_excessive_leeway_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
let mut validation = Validation::new(Algorithm::RS256);
validation.leeway = 60;
validation.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
""",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("60", errors[0])
            self.assertIn("30s", errors[0])

    def test_missing_nbf_exp_window_guard_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            missing_guard = self._make_block(
                root,
                """
let mut validation = Validation::new(Algorithm::RS256);
validation.leeway = 30;
validation.validate_nbf = true;
let data = decode::<Claims>(token, &key, &validation)?;
if data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
Ok(data.claims)
""",
            )
            strict_gt_only = self._make_block(
                root,
                """
let mut validation = Validation::new(Algorithm::RS256);
validation.leeway = 30;
validation.validate_nbf = true;
if data.claims.nbf > data.claims.exp || data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
""",
            )
            for block in (missing_guard, strict_gt_only):
                errors: list[str] = []
                verify_course.verify_security_drift_guardrails(block, root, errors)
                self.assertEqual(len(errors), 1)
                self.assertIn("nbf >= exp", errors[0])

    def test_nbf_exp_window_guard_variants_and_nearmiss_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            variants = [
                """
let mut val = Validation::new(Algorithm::RS256);
val.leeway = 30;
val.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
""",
                """
let mut val = Validation::new(Algorithm::EdDSA);
val.leeway = 30;
val.validate_nbf = true;
if data.claims.exp <= data.claims.nbf || data.claims.exp - data.claims.iat > 900 { return Err(err); }
""",
                """
let mut val = Validation::new(Algorithm::EdDSA);
val.leeway = 30;
val.validate_nbf = true;
if nbf >= exp || exp.saturating_sub(now) > 3_600 { return Err(err); }
""",
                """
let mut val = Validation::new(Algorithm::EdDSA);
val.leeway = 30;
val.validate_nbf = true;
if exp <= nbf || exp.saturating_sub(iat) > max_token_age_secs { return Err(err); }
""",
                """
let mut val = Validation::new(Algorithm::EdDSA);
val.leeway = 30;
val.validate_nbf = true;
token_primitives::validate_jwt_temporal_claims(temporal, policy)?;
""",
                """
// ❌ intentionally omits nbf >= exp check
let mut val = Validation::new(Algorithm::EdDSA);
val.leeway = 30;
val.validate_nbf = true;
""",
            ]
            for body in variants:
                block = self._make_block(root, body)
                errors: list[str] = []
                verify_course.verify_security_drift_guardrails(block, root, errors)
                self.assertEqual(errors, [], f"unexpected errors for variant:\n{body}")

    def test_missing_token_lifetime_bound_fails_and_variants_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            missing_lifetime = self._make_block(
                root,
                """
let mut validation = Validation::new(Algorithm::EdDSA);
validation.leeway = 30;
validation.validate_nbf = true;
let data = decode::<Claims>(token, &key, &validation)?;
if data.claims.nbf >= data.claims.exp { return Err(err); }
Ok(data.claims)
""",
            )
            bad_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(missing_lifetime, root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("bounded token lifetime", bad_errors[0])

            good_variants = [
                """
let mut validation = Validation::new(Algorithm::EdDSA);
validation.leeway = 30;
validation.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp.saturating_sub(data.claims.iat) > 3_600 { return Err(err); }
""",
                """
let mut validation = Validation::new(Algorithm::RS256);
validation.leeway = 30;
validation.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp.saturating_sub(now) > 3_600 { return Err(err); }
""",
                """
let mut validation = Validation::new(Algorithm::EdDSA);
validation.leeway = 30;
validation.validate_nbf = true;
if data.claims.nbf >= data.claims.exp || data.claims.exp - data.claims.iat > 900 { return Err(err); }
""",
                """
let mut validation = Validation::new(Algorithm::EdDSA);
validation.leeway = 30;
validation.validate_nbf = true;
token_primitives::validate_jwt_temporal_claims(&temporal, &policy)?;
""",
            ]
            for body in good_variants:
                block = self._make_block(root, body)
                ok_errors: list[str] = []
                verify_course.verify_security_drift_guardrails(block, root, ok_errors)
                self.assertEqual(ok_errors, [], f"unexpected errors for variant:\n{body}")

    def test_case_sensitive_header_typ_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
if header.typ.as_deref() != Some("at+jwt") {
    return Err(StatusCode::UNAUTHORIZED);
}
""",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("header.typ", errors[0])

    def test_recursive_dfs_inside_validate_fragment_graph_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
fn validate_fragment_graph<'a>(root: &'a str) -> Result<usize, &'static str> {
    fn dfs<'a>(name: &'a str) -> Result<usize, &'static str> {
        dfs(name)
    }
    dfs(root)
}
""",
                info="rust",
                rel_path="level-06-web-and-application-security/05b-graphql.md",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("validate_fragment_graph", errors[0])
            self.assertIn("fn dfs", errors[0])

    def test_checked_arith_is_some_and_passes_in_code_and_doc_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
/// # Safety
/// - `len.checked_mul(size_of::<T>()).is_some_and(|bytes| bytes <= isize::MAX as usize)`
fn ok(len: usize) -> bool {
    let a = len.checked_mul(8).is_some_and(|b| b <= isize::MAX as usize);
    let b = len.checked_add(1).is_some_and(|v| v < 1024);
    let c = len.checked_sub(1).is_some_and(|v| v <= 512);
    a && b && c
}
""",
                info="rust",
                rel_path="level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(errors, [])

    def test_checked_arith_option_ord_in_doc_comment_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            block = self._make_block(
                root,
                """
/// # Safety
/// - `len.checked_mul(size_of::<T>()) <= Some(isize::MAX as usize)`
unsafe fn slice_from_c(ptr: *const u8, len: usize) -> *const u8 {
    let _ = len;
    ptr
}
""",
                info="rust",
                rel_path="level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md",
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertEqual(len(errors), 1)
            self.assertIn("checked_mul", errors[0])
            self.assertIn("is_some_and", errors[0])

    def test_checked_add_and_sub_option_ord_in_code_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for expr in (
                "let _ = a.checked_mul(size_of::<u64>()) < Some(limit);",
                "let _ = a.checked_add(b) <= Some(limit);",
                "let _ = a.checked_sub(b) < Some(limit);",
            ):
                block = self._make_block(
                    root,
                    f"fn bad(a: usize, b: usize, limit: usize) {{\n    {expr}\n}}\n",
                    info="rust",
                    rel_path="level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md",
                )
                errors: list[str] = []
                verify_course.verify_security_drift_guardrails(block, root, errors)
                self.assertEqual(len(errors), 1, f"expected 1 error for {expr!r}, got {errors}")
                self.assertIn("is_some_and", errors[0])

    def test_revocation_store_requires_retention_leeway_secs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_block = self._make_block(
                root,
                """
trait RevocationStore: Send + Sync {
    fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool;
    fn retention_leeway_secs(&self) -> u64;
}
""",
            )
            bad_block = self._make_block(
                root,
                """
trait RevocationStore: Send + Sync {
    fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool;
}
""",
            )
            ok_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(good_block, root, ok_errors)
            self.assertEqual(ok_errors, [])

            bad_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(bad_block, root, bad_errors)
            self.assertEqual(len(bad_errors), 1)
            self.assertIn("retention_leeway_secs", bad_errors[0])

    def test_jwt_claims_rejects_string_aud_and_usize_timestamps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            good_block = self._make_block(
                root,
                """
#[serde(untagged)]
enum Audience { One(String), Many(Vec<String>) }
struct Claims {
    sub: String,
    iss: String,
    aud: Audience,
    iat: u64,
    exp: u64,
    nbf: u64,
}
""",
                rel_path="level-09-networking-crypto-and-pqc/02b-tokens.md",
            )
            bad_block = self._make_block(
                root,
                """
struct Claims {
    sub: String,
    iss: String,
    aud: String,
    iat: usize,
    exp: usize,
    nbf: usize,
}
""",
                rel_path="level-09-networking-crypto-and-pqc/02b-tokens.md",
            )
            ok_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(good_block, root, ok_errors)
            self.assertEqual(ok_errors, [])

            bad_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(bad_block, root, bad_errors)
            self.assertEqual(len(bad_errors), 2)
            self.assertTrue(any("Audience" in e for e in bad_errors))
            self.assertTrue(any("u64" in e for e in bad_errors))

            borrowed_aud_block = self._make_block(
                root,
                """
struct JwtClaimsView<'a> {
    iss: &'a str,
    aud: &'a str,
    exp: u64,
}
""",
                rel_path="level-09-networking-crypto-and-pqc/02b-tokens.md",
            )
            borrowed_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(borrowed_aud_block, root, borrowed_errors)
            self.assertEqual(len(borrowed_errors), 1)
            self.assertIn("Audience", borrowed_errors[0])

    def test_rust_file_jwt_claims_guardrails_scans_examples_and_exercises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ok_rs = root / "examples" / "level-09-crypto-pqc" / "src" / "tokens.rs"
            ok_rs.parent.mkdir(parents=True, exist_ok=True)
            ok_text = """
pub struct JwtClaims {
    pub sub: String,
    pub iss: String,
    pub aud: JwtAudience,
    pub exp: u64,
}
"""
            ok_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(ok_rs, ok_text, root, ok_errors)
            self.assertEqual(ok_errors, [])

            ok_ex_rs = root / "exercises" / "ex-09-constant-time" / "src" / "tokens.rs"
            ok_ex_rs.parent.mkdir(parents=True, exist_ok=True)
            ok_ex_text = """
pub struct JwtClaimsView<'a> {
    pub iss: &'a str,
    pub aud: JwtAudienceView<'a>,
    pub exp: u64,
}
"""
            ok_ex_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                ok_ex_rs, ok_ex_text, root, ok_ex_errors
            )
            self.assertEqual(ok_ex_errors, [])

            for label, bad_text in [
                (
                    "owned String",
                    """
pub struct JwtClaims {
    pub sub: String,
    pub iss: String,
    pub aud: String,
    pub exp: u64,
}
""",
                ),
                (
                    "borrowed &'a str",
                    """
pub struct JwtClaimsView<'a> {
    pub iss: &'a str,
    pub aud: &'a str,
    pub exp: u64,
}
""",
                ),
                (
                    "borrowed &str",
                    """
pub struct JwtClaimsView {
    pub iss: &str,
    pub aud: &str,
    pub exp: u64,
}
""",
                ),
            ]:
                bad_errors: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    ok_rs, bad_text, root, bad_errors
                )
                self.assertEqual(len(bad_errors), 1, f"expected 1 error for {label}")
                self.assertIn("Audience", bad_errors[0])
            self.assertFalse(hasattr(verify_course, "verify_rust_file_jwt_claims_guardrails"))

if __name__ == "__main__":
    unittest.main()
