#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 14)."""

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


class TestWave3BlockingInAsyncExamplesGuardrailPart1(unittest.TestCase):
    def test_examples_rs_rejects_blocking_fs_and_sleep_in_async_fn_and_exempts_cfg_test(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "demo-async" / "src" / "lib.rs"
            rs_file.parent.mkdir(parents=True)

            # Negative 1: direct std::fs and std::thread::sleep inside async fn
            bad_code = (
                "pub async fn load_cfg() -> String {\n"
                "    std::thread::sleep(std::time::Duration::from_millis(5));\n"
                '    std::fs::read_to_string("cfg.toml").unwrap_or_default()\n'
                "}\n"
            )
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, bad_code, root, errors
            )
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(any("std::fs::*" in e for e in errors))
            self.assertTrue(any("std::thread::sleep" in e for e in errors))

            # Negative 2: imported `use std::fs;` and `use std::thread;`
            bad_imported = (
                "use std::fs;\n"
                "use std::thread;\n"
                "pub async fn handle() {\n"
                "    thread::sleep(std::time::Duration::from_millis(1));\n"
                '    let _ = fs::read("a.bin");\n'
                "}\n"
            )
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, bad_imported, root, errors
            )
            self.assertEqual(len(errors), 2, errors)

            # Positive: spawn_blocking + #[cfg(test)] helper
            ok_code = (
                "pub async fn load_cfg() -> String {\n"
                "    tokio::task::spawn_blocking(|| {\n"
                '        std::fs::read_to_string("cfg.toml").unwrap_or_default()\n'
                "    }).await.unwrap_or_default()\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    async fn helper() {\n"
                '        let _ = std::fs::read_to_string("fixture.txt");\n'
                "        std::thread::sleep(std::time::Duration::from_millis(1));\n"
                "    }\n"
                "}\n"
            )
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, ok_code, root, errors
            )
            self.assertEqual(errors, [])

    def test_no_verifier_wildcard_imports_passes_real_repo_and_catches_reintroduction(
        self,
    ) -> None:
        # Positive: real repo has zero wildcard imports under scripts/verifier/
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        verify_course.verify_verifier_meta_lint(real_root, real_errors)
        self.assertEqual([e for e in real_errors if "wildcard-import lint" in e], [])

        # Negative & positive synthetic repos
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            vdir = root / "scripts" / "verifier"
            vdir.mkdir(parents=True)
            (vdir / "good.py").write_text(
                "from verifier.core import Stats, CodeBlock\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_verifier_meta_lint(root, errors)
            self.assertEqual([e for e in errors if "wildcard-import lint" in e], [])

            (vdir / "bad.py").write_text(
                "from verifier.core import *\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_verifier_meta_lint(root, errors)
            wc_errors = [e for e in errors if "wildcard-import lint" in e]
            self.assertEqual(len(wc_errors), 1, wc_errors)
            self.assertIn("scripts/verifier/bad.py:1", wc_errors[0])

    def test_stack_buf_and_zeroization_guardrails_catch_non_volatile_fill_and_utf8_panics(
        self,
    ) -> None:
        # Positive: real repo passes
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        verify_course.verify_stack_buf_and_zeroization_guardrails(real_root, real_errors)
        self.assertEqual(real_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            nostd_src = root / "examples" / "level-10-nostd" / "src"
            nostd_src.mkdir(parents=True)
            sec_src = root / "examples" / "level-11-security" / "src"
            sec_src.mkdir(parents=True)
            nostd_tests = root / "examples" / "level-10-nostd" / "tests"
            nostd_tests.mkdir(parents=True)

            # Negative: non-volatile .fill(0) in *zeroize* prod fn + from_utf8().expect()/unwrap()
            (nostd_src / "buf.rs").write_text(
                "pub fn clear_zeroize(buf: &mut [u8]) {\n"
                "    buf.fill(0);\n"
                "}\n"
                "pub fn as_str(b: &[u8]) -> &str {\n"
                '    core::str::from_utf8(b).expect("utf8")\n'
                "}\n",
                encoding="utf-8",
            )
            (sec_src / "telemetry.rs").write_text(
                "pub fn decode(b: &[u8]) -> &str {\n"
                "    std::str::from_utf8(b).unwrap()\n"
                "}\n",
                encoding="utf-8",
            )
            # Allowed: tests/ directory and #[cfg(test)] blocks
            (nostd_tests / "integration.rs").write_text(
                "pub fn test_zeroize(buf: &mut [u8]) { buf.fill(0); }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_stack_buf_and_zeroization_guardrails(root, errors)
            self.assertEqual(len(errors), 3, errors)
            self.assertTrue(any("stack-buf-zeroize lint" in e and "clear_zeroize" in e for e in errors))
            self.assertTrue(any("nostd-utf8-panic lint" in e and "level-10-nostd" in e for e in errors))
            self.assertTrue(any("nostd-utf8-panic lint" in e and "level-11-security" in e for e in errors))

            # Positive: volatile_zeroize + Result-returning from_utf8 + #[cfg(test)] exemptions
            (nostd_src / "buf.rs").write_text(
                "pub fn clear_zeroize(buf: &mut [u8]) {\n"
                "    volatile_zeroize(buf);\n"
                "}\n"
                "pub fn try_as_str(b: &[u8]) -> Result<&str, core::str::Utf8Error> {\n"
                "    core::str::from_utf8(b)\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn helper_zeroize(b: &mut [u8]) { b.fill(0); }\n"
                "    fn parse(b: &[u8]) -> &str { core::str::from_utf8(b).unwrap() }\n"
                "}\n",
                encoding="utf-8",
            )
            (sec_src / "telemetry.rs").write_text(
                "pub fn decode(b: &[u8]) -> Result<&str, core::str::Utf8Error> {\n"
                "    std::str::from_utf8(b)\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                '    fn ok(b: &[u8]) -> &str { std::str::from_utf8(b).expect("test utf8") }\n'
                "}\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_stack_buf_and_zeroization_guardrails(root, errors)
            self.assertEqual(errors, [])

    def test_stack_buf_guardrails_reject_duplicate_struct_stack_buf_outside_primitives(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            sec_src = root / "examples" / "level-11-security" / "src"
            sec_src.mkdir(parents=True)
            ex_src = root / "exercises" / "ex-11-hardening" / "src"
            ex_src.mkdir(parents=True)
            prim_src = root / "examples" / "stack-buf-primitives" / "src"
            prim_src.mkdir(parents=True)

            # Negative: duplicate `struct StackBuf` in examples/ and exercises/
            (sec_src / "provenance.rs").write_text(
                "struct StackBuf<const N: usize> { buf: [u8; N], len: usize }\n",
                encoding="utf-8",
            )
            (ex_src / "helper.rs").write_text(
                "pub struct StackBuf { data: [u8; 64] }\n",
                encoding="utf-8",
            )
            # Allowed: inside stack-buf-primitives itself
            (prim_src / "lib.rs").write_text(
                "pub struct StackBuf<const N: usize> { buf: [u8; N] }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_stack_buf_and_zeroization_guardrails(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(
                any("stack-buf-duplication lint" in e and "level-11-security" in e for e in errors)
            )
            self.assertTrue(
                any("stack-buf-duplication lint" in e and "ex-11-hardening" in e for e in errors)
            )

            # Positive: reusing stack_buf_primitives::FixedBuf (and #[cfg(test)] mentions) passes
            (sec_src / "provenance.rs").write_text(
                "use stack_buf_primitives::FixedBuf;\n"
                "pub fn build() -> FixedBuf<64> { FixedBuf::new() }\n"
                "#[cfg(test)]\n"
                "mod tests { struct StackBuf { _x: u8 } }\n",
                encoding="utf-8",
            )
            (ex_src / "helper.rs").write_text(
                "use stack_buf_primitives::volatile_zeroize;\n"
                "pub fn wipe(b: &mut [u8]) { volatile_zeroize(b); }\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_stack_buf_and_zeroization_guardrails(root, errors)
            self.assertEqual(errors, [])

    def test_exercises_zeroization_guardrail_enforced_unless_forbid_unsafe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            ex_src.mkdir(parents=True)

            # `lib.rs` marks `fixed_buf` with `#[forbid(unsafe_code)]`, but NOT `mmio`.
            (ex_src / "lib.rs").write_text(
                "#[forbid(unsafe_code)]\npub mod fixed_buf;\npub mod mmio;\n",
                encoding="utf-8",
            )
            # Safe module protected by `#[forbid(unsafe_code)]` on `mod fixed_buf;`: exempted
            (ex_src / "fixed_buf.rs").write_text(
                "pub fn clear_zeroize(b: &mut [u8]) { b.fill(0); }\n",
                encoding="utf-8",
            )
            # Module without `forbid(unsafe_code)`: MUST be flagged for non-volatile `.fill(0)`
            (ex_src / "mmio.rs").write_text(
                "pub fn clear_zeroize(b: &mut [u8]) { b.fill(0); }\n",
                encoding="utf-8",
            )
            # Another crate with `#![forbid(unsafe_code)]` at file level: exempted
            ex_safe = root / "exercises" / "ex-11-hardening" / "src"
            ex_safe.mkdir(parents=True)
            (ex_safe / "lib.rs").write_text(
                "#![forbid(unsafe_code)]\npub fn wipe_zeroize(b: &mut [u8]) { b.fill(0); }\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_stack_buf_and_zeroization_guardrails(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("exercises/ex-10-nostd-mmio/src/mmio.rs", errors[0])
            self.assertIn("stack-buf-zeroize lint", errors[0])

    def test_from_request_parts_rejects_raw_identity_headers_and_permits_negative_tests(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            snippet_file = (
                root / "examples" / "level-06-web-security" / "tests" / "lesson_snippets.rs"
            )
            snippet_file.parent.mkdir(parents=True)

            # Negative: impl FromRequestParts trusting raw x-user-id / x-tenant-id / x-role
            bad_code = (
                "struct AuthenticatedUser { user_id: u64, tenant_id: u64 }\n"
                "impl FromRequestParts<Arc<AppState>> for AuthenticatedUser {\n"
                "    type Rejection = StatusCode;\n"
                "    async fn from_request_parts(parts: &mut Parts, _state: &Arc<AppState>) -> Result<Self, Self::Rejection> {\n"
                '        let uid = parts.headers.get("x-user-id").ok_or(StatusCode::UNAUTHORIZED)?;\n'
                '        let tid = parts.headers.get("x-tenant-id").ok_or(StatusCode::UNAUTHORIZED)?;\n'
                '        let _role = parts.headers.get("x-role");\n'
                "        Ok(Self { user_id: 1, tenant_id: 2 })\n"
                "    }\n"
                "}\n"
            )
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                snippet_file, bad_code, root, errors
            )
            self.assertTrue(
                any("trusts raw identity header(s)" in e and "x-user-id" in e for e in errors),
                errors,
            )

            # Positive: impl FromRequestParts calls Actor::authenticate AND negative test sends raw headers
            ok_code = (
                "struct AuthenticatedUser { actor: Actor }\n"
                "impl FromRequestParts<Arc<AuthIssuer>> for AuthenticatedUser {\n"
                "    type Rejection = StatusCode;\n"
                "    async fn from_request_parts(parts: &mut Parts, state: &Arc<AuthIssuer>) -> Result<Self, Self::Rejection> {\n"
                '        let token = parts.headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).ok_or(StatusCode::UNAUTHORIZED)?;\n'
                "        let actor = Actor::authenticate(token, state.as_ref()).map_err(|_| StatusCode::UNAUTHORIZED)?;\n"
                "        Ok(Self { actor })\n"
                "    }\n"
                "}\n"
                "#[tokio::test]\n"
                "async fn rejects_raw_headers_with_401() {\n"
                '    let req = Request::builder().header("x-user-id", "42").header("x-tenant-id", "7").header("x-role", "admin");\n'
                "    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);\n"
                "}\n"
            )
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(
                snippet_file, ok_code, root, errors
            )
            self.assertEqual(errors, [])

    def test_canonical_encoder_no_panics_passes_real_repo_and_catches_prod_unwraps(
        self,
    ) -> None:
        # Positive: real repo L9/L11 canonical encoders have zero prod .expect()/.unwrap()
        real_root = pathlib.Path(__file__).resolve().parents[2]
        real_errors: list[str] = []
        verify_course.verify_canonical_encoder_no_panics(real_root, real_errors)
        self.assertEqual(real_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            from verifier.security_checks.from_request_parts import (
                _CANONICAL_NO_PANIC_CRATE_SRC_DIRS,
            )

            for rel_dir in _CANONICAL_NO_PANIC_CRATE_SRC_DIRS:
                lib_rs = root / rel_dir / "lib.rs"
                lib_rs.parent.mkdir(parents=True, exist_ok=True)
                lib_rs.write_text("pub fn ok() {}\n", encoding="utf-8")
            for rel_posix in verify_course._security_checks._CANONICAL_ENCODER_FILES:
                f = root / rel_posix
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text("pub fn ok() {}\n", encoding="utf-8")
            prov = root / "examples" / "level-11-security" / "src" / "policy" / "provenance" / "pae.rs"

            # Negative: production .expect() and .unwrap()
            prov.write_text(
                "fn encode_dsse_pae(payload: &[u8]) -> Vec<u8> {\n"
                '    let mut out = Vec::new();\n'
                '    write_len(&mut out, payload).expect("write");\n'
                "    write_len(&mut out, payload).unwrap();\n"
                "    out\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_canonical_encoder_no_panics(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(all("canonical-encoder-no-panic lint" in e for e in errors))

            # Positive: Result propagation in prod, expect/unwrap only inside #[cfg(test)]
            prov.write_text(
                "fn encode_dsse_pae<S: ByteSink>(sink: &mut S, payload: &[u8]) -> Result<(), S::Error> {\n"
                "    write_len(sink, payload)?;\n"
                "    Ok(())\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn roundtrip() {\n"
                '        let _ = serde_json::to_string(&1).expect("ok");\n'
                "        let _ = Some(1).unwrap();\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors = []
            verify_course.verify_canonical_encoder_no_panics(root, errors)
            self.assertEqual(errors, [])

    def test_typestate_aliased_phantom_data_triggers_all_four_violations(self) -> None:
        code = (
            "use std::marker::PhantomData as Pd;\n"
            "pub struct Active;\n"
            "pub struct Session<S> {\n"
            "    pub token: String,\n"
            "    _state: Pd<S>,\n"
            "}\n"
            "impl Session<Active> {\n"
            "    pub fn new(token: String) -> Self {\n"
            "        Self { token, _state: Pd }\n"
            "    }\n"
            "}\n"
        )
        errors: list[str] = []
        verify_course._security_checks._verify_typestate_code(code, "aliased_phantom.rs", errors)
        joined = "\n".join(errors)
        self.assertIn("encapsulated inside a `mod` boundary", joined, errors)
        self.assertIn("must not expose `pub` fields", joined, errors)
        self.assertIn("PhantomData<fn() -> ...>", joined, errors)
        self.assertIn("bind its state parameter to a `mod sealed` state trait", joined, errors)

    def test_jwt_claims_rejects_qualified_std_string_and_usize_exp(self) -> None:
        code = (
            "pub struct Claims {\n"
            "    pub sub: std::string::String,\n"
            "    pub iss: std::string::String,\n"
            "    pub aud: std::string::String,\n"
            "    pub exp: usize,\n"
            "    pub iat: u64,\n"
            "}\n"
        )
        errors: list[str] = []
        verify_course.verify_jwt_claims_guardrails(code, "jwt.rs", errors)
        joined = "\n".join(errors)
        self.assertIn("`aud`", joined, errors)
        self.assertIn("`exp: usize`", joined, errors)

    def test_level04_tokio_no_production_panics_guardrail(self) -> None:
        repo_root = SCRIPTS_DIR.parent
        # 1) Real examples/level-04-tokio/src/ files must pass with zero panic violations
        src_root = repo_root / "examples" / "level-04-tokio" / "src"
        real_errors: list[str] = []
        for rs_file in sorted(src_root.rglob("*.rs")):
            text = rs_file.read_text(encoding="utf-8")
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, text, repo_root, real_errors
            )
        panic_errors = [e for e in real_errors if "level04-tokio-no-panic lint" in e]
        self.assertEqual(panic_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "level-04-tokio" / "src" / "sample.rs"
            target.parent.mkdir(parents=True)

            # 2) Negative: production .expect() and assert_eq! must be rejected
            bad_code = (
                "pub fn bad_fn(x: Option<u32>, a: u32, b: u32) -> u32 {\n"
                '    assert_eq!(a, b, "conflict");\n'
                '    x.expect("must exist")\n'
                "}\n"
            )
            target.write_text(bad_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                target, bad_code, root, errors
            )
            panic_hits = [e for e in errors if "level04-tokio-no-panic lint" in e]
            self.assertEqual(len(panic_hits), 2, panic_hits)
            self.assertTrue(any("assert_eq!(...)" in e for e in panic_hits))
            self.assertTrue(any(".expect(...)" in e for e in panic_hits))

            # 3) Positive: Result propagation in production, expect/assert_eq! only inside #[cfg(test)]
            good_code = (
                "pub fn good_fn(x: Option<u32>) -> Result<u32, &'static str> {\n"
                '    x.ok_or("missing")\n'
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    #[test]\n"
                "    fn test_good() {\n"
                '        assert_eq!(good_fn(Some(7)).expect("ok"), 7);\n'
                "    }\n"
                "}\n"
            )
            target.write_text(good_code, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(
                target, good_code, root, errors
            )
            panic_hits = [e for e in errors if "level04-tokio-no-panic lint" in e]
            self.assertEqual(panic_hits, [])

    def test_level12_verification_no_production_expect_guardrail(self) -> None:
        repo_root = SCRIPTS_DIR.parent
        # 1) Real examples/level-12-verification/src/ files must pass with zero production .expect() calls
        src_root = repo_root / "examples" / "level-12-verification" / "src"
        real_errors: list[str] = []
        for rs_file in sorted(src_root.rglob("*.rs")):
            text = rs_file.read_text(encoding="utf-8")
            verify_course.verify_rust_file_security_drift_guardrails(
                rs_file, text, repo_root, real_errors
            )
        expect_errors = [
            e for e in real_errors if "level12-verification-no-expect lint" in e
        ]
        self.assertEqual(expect_errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "level-12-verification" / "src" / "sample.rs"
            target.parent.mkdir(parents=True)

            # 2) Negative: production .expect() must be rejected
            bad_code = (
                "pub fn bad_decode(x: Option<usize>) -> usize {\n"
                '    x.expect("overflow")\n'
                "}\n"
            )
            target.write_text(bad_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                target, bad_code, root, errors
            )
            expect_hits = [
                e for e in errors if "level12-verification-no-expect lint" in e
            ]
            self.assertEqual(len(expect_hits), 1, expect_hits)
            self.assertTrue(any(".expect(...)" in e for e in expect_hits))

            # 3) Positive: typed Result in production, .expect() only inside #[cfg(test)]
            good_code = (
                "pub fn good_decode(x: Option<usize>) -> Result<usize, &'static str> {\n"
                '    x.ok_or("overflow")\n'
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    #[test]\n"
                "    fn test_good() {\n"
                '        assert_eq!(good_decode(Some(5)).expect("ok"), 5);\n'
                "    }\n"
                "}\n"
            )
            target.write_text(good_code, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(
                target, good_code, root, errors
            )
            expect_hits = [
                e for e in errors if "level12-verification-no-expect lint" in e
            ]
            self.assertEqual(expect_hits, [])

if __name__ == "__main__":
    unittest.main()
