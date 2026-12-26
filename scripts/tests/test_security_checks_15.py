#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 15)."""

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


class TestWave3BlockingInAsyncExamplesGuardrailPart2(unittest.TestCase):
    def test_shared_primitive_deduplication_guardrails(self) -> None:
        repo_root = SCRIPTS_DIR.parent
        # 1) Real workspace files must pass with zero deduplication lint errors
        for rel in (
            "examples/level-03-cli/src/main.rs",
            "examples/ttl-store/src/keyed.rs",
        ):
            path = repo_root / rel
            text = path.read_text(encoding="utf-8")
            real_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                path, text, repo_root, real_errors
            )
            dedup_errors = [e for e in real_errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(dedup_errors, [], f"Unexpected errors in {rel}: {dedup_errors}")

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            # 2) Negative: local `fn filter_lines_bounded` in level-03-cli/src/main.rs is rejected
            cli_main = root / "examples" / "level-03-cli" / "src" / "main.rs"
            cli_main.parent.mkdir(parents=True)
            bad_cli = "fn filter_lines_bounded() -> usize { 0 }\n"
            cli_main.write_text(bad_cli, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                cli_main, bad_cli, root, errors
            )
            dedup_hits = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(len(dedup_hits), 1, dedup_hits)
            self.assertIn("filter_lines_bounded", dedup_hits[0])

            # 3) Positive: delegating in level-03-cli/src/main.rs passes
            good_cli = (
                "use level_03_core_lib::filter_lines_bounded;\n"
                "fn run() { let _ = filter_lines_bounded; }\n"
            )
            cli_main.write_text(good_cli, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(
                cli_main, good_cli, root, errors
            )
            self.assertEqual(
                [e for e in errors if "shared-primitive-dedup lint" in e], []
            )

            # 4) Negative: duplicated HMAC framing helpers in ttl-store/src/keyed.rs are rejected
            ttl_keyed = root / "examples" / "ttl-store" / "src" / "keyed.rs"
            ttl_keyed.parent.mkdir(parents=True)
            bad_ttl = (
                "fn init_hmac_sha256(_key: &[u8]) {}\n"
                "fn compute_hs256_mac_framed(_key: &[u8], _p: &[u8], _parts: &[&[u8]]) {}\n"
            )
            ttl_keyed.write_text(bad_ttl, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(
                ttl_keyed, bad_ttl, root, errors
            )
            dedup_hits = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(len(dedup_hits), 2, dedup_hits)
            self.assertTrue(any("init_hmac_sha256" in e for e in dedup_hits))
            self.assertTrue(any("compute_hs256_mac_framed" in e for e in dedup_hits))

            # 5) Positive: delegating to secret_primitives::hmac_framing passes
            good_ttl = (
                "use secret_primitives::hmac_framing::compute_hs256_mac_framed;\n"
                "fn derive() { let _ = compute_hs256_mac_framed; }\n"
            )
            ttl_keyed.write_text(good_ttl, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(
                ttl_keyed, good_ttl, root, errors
            )
            self.assertEqual(
                [e for e in errors if "shared-primitive-dedup lint" in e], []
            )

    def test_ed25519_dedup_l6_drift_stack_buf_utf8_and_secret_trait_impl_guardrails(
        self,
    ) -> None:
        repo_root = SCRIPTS_DIR.parent

        # (a) Duplicate is_canonical_ed25519_y rejected outside examples/token-primitives/, allowed inside
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            dup_rs = root / "examples" / "level-05-web-db" / "src" / "auth" / "jwks.rs"
            dup_rs.parent.mkdir(parents=True)
            dup_code = "fn is_canonical_ed25519_y(b: &[u8; 32]) -> bool { b[0] < 0xed }\n"
            dup_rs.write_text(dup_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                dup_rs, dup_code, root, errors
            )
            ed_hits = [e for e in errors if "is_canonical_ed25519_y" in e]
            self.assertEqual(len(ed_hits), 1, errors)
            self.assertIn("CanonicalEd25519Key", ed_hits[0])

            canon_rs = root / "examples" / "token-primitives" / "src" / "ed25519.rs"
            canon_rs.parent.mkdir(parents=True)
            canon_rs.write_text(dup_code, encoding="utf-8")
            canon_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                canon_rs, dup_code, root, canon_errors
            )
            self.assertEqual(
                [e for e in canon_errors if "is_canonical_ed25519_y" in e], []
            )

            # (b) Drifted AuthIssuer::new() and StoredPasskey { ... } rejected in Level 6 lessons
            l6_lesson = (
                root
                / "level-06-web-and-application-security"
                / "01b-passkeys-argon2id-and-mfa-hardening.md"
            )
            l6_lesson.parent.mkdir(parents=True)
            drifted_block = verify_course.CodeBlock(
                file_path=l6_lesson,
                line_no=100,
                fence_len=3,
                info="rust,ignore",
                body=(
                    "let issuer = AuthIssuer::new();\n"
                    "let pk = StoredPasskey { owner_user_id: 1, frozen: false };\n"
                ),
            )
            l6_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(drifted_block, root, l6_errors)
            self.assertTrue(
                any("AuthIssuer::new()" in e and "AuthIssuer::try_new()" in e for e in l6_errors),
                l6_errors,
            )
            self.assertTrue(
                any("StoredPasskey" in e and "StoredPasskey::try_new" in e for e in l6_errors),
                l6_errors,
            )

            clean_block = verify_course.CodeBlock(
                file_path=l6_lesson,
                line_no=120,
                fence_len=3,
                info="rust,ignore",
                body=(
                    "let issuer = AuthIssuer::try_new()?;\n"
                    "let pk = StoredPasskey::try_new(1, key_bytes, 0, false)?;\n"
                ),
            )
            clean_errors: list[str] = []
            verify_course.verify_security_drift_guardrails(clean_block, root, clean_errors)
            self.assertEqual(clean_errors, [])

            # (c) stack-buf-primitives in _UTF8_NO_PANIC_CRATES rejects from_utf8(...).unwrap()
            sb_rs = root / "examples" / "stack-buf-primitives" / "src" / "lib.rs"
            sb_rs.parent.mkdir(parents=True)
            sb_code = 'pub fn bad_str(b: &[u8]) -> &str { core::str::from_utf8(b).unwrap() }\n'
            sb_rs.write_text(sb_code, encoding="utf-8")
            sb_errors: list[str] = []
            verify_course.verify_stack_buf_and_zeroization_guardrails(root, sb_errors)
            self.assertTrue(
                any("nostd-utf8-panic lint" in e and "stack-buf-primitives" in e for e in sb_errors),
                sb_errors,
            )

            # (d) forbidden_secret_trait_impl diagnostic formatting in verify_verifier_sealing_and_secret_derives
            mock_rs = root / "examples" / "level-06-web-security" / "src" / "secret.rs"
            mock_rs.parent.mkdir(parents=True)
            mock_rs.write_text("pub struct ApiSecret;\n", encoding="utf-8")
            fake_payload = {
                "findings": [
                    {
                        "audit": "verifier",
                        "file": "examples/level-06-web-security/src/secret.rs",
                        "line": 12,
                        "kind": "forbidden_secret_trait_impl",
                        "item_name": "ApiSecret",
                        "forbidden_derives": ["Serialize", "PartialEq"],
                    }
                ]
            }
            trait_errors: list[str] = []
            with mock.patch(
                "verifier.security_checks.run_ex_guard_audit",
                return_value=fake_payload,
            ):
                verify_course.verify_verifier_sealing_and_secret_derives(root, trait_errors)
            self.assertEqual(len(trait_errors), 1, trait_errors)
            self.assertIn("secret-derive lint", trait_errors[0])
            self.assertIn("ApiSecret", trait_errors[0])
            self.assertIn("manually implement Serialize, PartialEq", trait_errors[0])

        # Verify real workspace stack-buf-primitives passes UTF-8 no-panic guardrail
        real_sb_errors: list[str] = []
        verify_course.verify_stack_buf_and_zeroization_guardrails(repo_root, real_sb_errors)
        self.assertEqual(
            [e for e in real_sb_errors if "stack-buf-primitives" in e], []
        )

    def test_app_state_pub_auth_key_and_order_by_format_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            web_rs = root / "examples" / "level-05-web-db" / "src" / "web.rs"
            web_rs.parent.mkdir(parents=True, exist_ok=True)

            # 1) `pub auth_key` and `pub(crate) auth_key` on `struct AppState` must fail.
            for visibility in ("pub", "pub(crate)"):
                bad_state = (
                    "pub struct AppState {\n"
                    "    db: LibsqlStore,\n"
                    f"    {visibility} auth_key: Hs256Key,\n"
                    "}\n"
                )
                errs: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    web_rs, bad_state, root, errs
                )
                self.assertTrue(
                    any("pub auth_key" in e and "struct AppState" in e for e in errs),
                    f"expected pub auth_key failure for `{visibility}`, got {errs}",
                )

            # 2) Private `auth_key` on `struct AppState` passes.
            good_state = (
                "pub struct AppState {\n"
                "    db: LibsqlStore,\n"
                "    auth_key: Hs256Key,\n"
                "}\n"
            )
            ok_errs: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                web_rs, good_state, root, ok_errs
            )
            self.assertEqual(ok_errs, [])

            # 3) `format!("ORDER BY ..."` (single-line and multiline) in security modules must fail.
            inj_rs = root / "examples" / "level-06-web-security" / "src" / "injection.rs"
            inj_rs.parent.mkdir(parents=True, exist_ok=True)
            for bad_order in (
                'pub fn to_sql(col: &str) -> String { format!("ORDER BY {} ASC", col) }\n',
                'pub fn to_sql(col: &str) -> String {\n    format!(\n        "ORDER BY {} DESC",\n        col\n    )\n}\n',
            ):
                fmt_errs: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    inj_rs, bad_order, root, fmt_errs
                )
                self.assertTrue(
                    any('format!("ORDER BY ..."' in e for e in fmt_errs),
                    f"expected ORDER BY format! failure, got {fmt_errs}",
                )

            # 4) Zero-allocation `const fn to_sql -> &'static str` passes, and `#[cfg(test)]` / comments are exempt.
            good_order = (
                "// Do not use format!(\"ORDER BY {}\") here\n"
                "pub const fn to_sql(desc: bool) -> &'static str {\n"
                '    if desc { "ORDER BY id DESC" } else { "ORDER BY id ASC" }\n'
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn test_helper() {\n"
                '        let _ = format!("ORDER BY {} ASC", "id");\n'
                "    }\n"
                "}\n"
            )
            good_order_errs: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                inj_rs, good_order, root, good_order_errs
            )
            self.assertEqual(good_order_errs, [])

        # 5) Verify real workspace files pass the new guardrails.
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        for rel in (
            "examples/level-05-web-db/src/web.rs",
            "examples/level-06-web-security/src/injection.rs",
        ):
            target = repo_root / rel
            real_errs: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                target, target.read_text(encoding="utf-8"), repo_root, real_errs
            )
            self.assertEqual(real_errs, [], f"unexpected errors on {rel}: {real_errs}")

    def test_primitive_security_policy_enums_and_https_issuer_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            # 1) Negative: raw bool on all 5 targeted APIs must fail.
            token_policy_rs = root / "examples" / "token-primitives" / "src" / "jwt" / "policy.rs"
            token_policy_rs.parent.mkdir(parents=True, exist_ok=True)
            errs: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                token_policy_rs,
                "pub struct JwtHeaderPolicy<'a> { pub validate_kid_chars: bool, pub expected_typ: Option<&'a str> }\n",
                root,
                errs,
            )
            self.assertTrue(
                any("JwtHeaderPolicy" in e and "KidValidationMode" in e for e in errs),
                errs,
            )

            token_verify_rs = root / "examples" / "token-primitives" / "src" / "jwt" / "verify.rs"
            errs = []
            verify_course.verify_rust_file_security_drift_guardrails(
                token_verify_rs,
                "pub fn split_jwt_parts(token: &str, require_non_empty_sig: bool) -> Result<(), ()> { Ok(()) }\n",
                root,
                errs,
            )
            self.assertTrue(
                any("split_jwt_parts" in e and "SignatureRequirement" in e for e in errs),
                errs,
            )

            cors_rs = root / "examples" / "authority-primitives" / "src" / "cors.rs"
            cors_rs.parent.mkdir(parents=True, exist_ok=True)
            for fn_name in ("validate_with_credentials", "parse_with_credentials"):
                errs = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    cors_rs,
                    f"impl CorsAllowOrigin {{\n    pub fn {fn_name}(raw: &str, allow_credentials: bool) {{}}\n}}\n",
                    root,
                    errs,
                )
                self.assertTrue(
                    any(f"CorsAllowOrigin::{fn_name}" in e and "CorsCredentialsMode" in e for e in errs),
                    f"expected failure for {fn_name}, got {errs}",
                )

            gql_policy_rs = root / "examples" / "graphql-guard-primitives" / "src" / "policy.rs"
            gql_policy_rs.parent.mkdir(parents=True, exist_ok=True)
            errs = []
            verify_course.verify_rust_file_security_drift_guardrails(
                gql_policy_rs,
                "pub struct GraphQlGuardPolicy { pub allow_introspection: bool }\n",
                root,
                errs,
            )
            self.assertTrue(
                any("GraphQlGuardPolicy" in e and "IntrospectionPolicy" in e for e in errs),
                errs,
            )

            gql_doc_rs = root / "examples" / "graphql-guard-primitives" / "src" / "document.rs"
            errs = []
            verify_course.verify_rust_file_security_drift_guardrails(
                gql_doc_rs,
                "pub fn sanitize_graphql_error(message: &str, allow_field_suggestions: bool) -> &str { message }\n",
                root,
                errs,
            )
            self.assertTrue(
                any("sanitize_graphql_error" in e and "FieldSuggestionPolicy" in e for e in errs),
                errs,
            )

            # 2) Negative: `.expect(` inside `impl HttpsIssuer` must fail.
            issuer_rs = root / "examples" / "authority-primitives" / "src" / "issuer.rs"
            errs = []
            verify_course.verify_rust_file_security_drift_guardrails(
                issuer_rs,
                "impl HttpsIssuer {\n    pub fn authority(&self) -> &str { self.raw.split_once(\"://\").expect(\"valid\").1 }\n}\n",
                root,
                errs,
            )
            self.assertTrue(
                any("impl HttpsIssuer" in e and ".expect(" in e for e in errs),
                errs,
            )

            # 3) Positive + comment/string/#[cfg(test)] exclusions must pass with 0 errors.
            ok_issuer = (
                "// Previously used .expect(\"validated\") before caching offsets.\n"
                "impl HttpsIssuer {\n"
                "    pub fn authority(&self) -> &str { let _doc = \".expect(\"; &self.raw[8..] }\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn test_issuer() {\n"
                "        let _ = Some(1).expect(\"allowed in cfg(test)\");\n"
                "    }\n"
                "}\n"
            )
            errs = []
            verify_course.verify_rust_file_security_drift_guardrails(issuer_rs, ok_issuer, root, errs)
            self.assertEqual(errs, [])

            ok_token = (
                "// validate_kid_chars: bool replaced by KidValidationMode\n"
                "pub struct JwtHeaderPolicy<'a> { pub kid_validation: KidValidationMode, pub expected_typ: Option<&'a str> }\n"
                "pub fn split_jwt_parts(token: &str, signature_requirement: SignatureRequirement) -> Result<(), ()> { Ok(()) }\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    pub struct JwtHeaderPolicy { pub flag: bool }\n"
                "    fn split_jwt_parts(_t: &str, _req: bool) {}\n"
                "}\n"
            )
            errs = []
            verify_course.verify_rust_file_security_drift_guardrails(token_policy_rs, ok_token, root, errs)
            self.assertEqual(errs, [])

        # 4) Verify all real workspace `.rs` files under the 3 primitive crates pass with 0 errors.
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        for crate in ("token-primitives", "authority-primitives", "graphql-guard-primitives"):
            src_dir = repo_root / "examples" / crate / "src"
            rs_files = sorted(src_dir.rglob("*.rs"))
            self.assertTrue(rs_files, f"expected .rs files under {src_dir}")
            for rs_file in rs_files:
                real_errs: list[str] = []
                verify_course.verify_rust_file_security_drift_guardrails(
                    rs_file, rs_file.read_text(encoding="utf-8"), repo_root, real_errs
                )
                self.assertEqual(
                    real_errs,
                    [],
                    f"unexpected guardrail errors on {rs_file.relative_to(repo_root)}: {real_errs}",
                )

    def test_crate_aware_typestate_and_security_parity_fixes(self) -> None:
        from verifier.snapshot import RepoSnapshot, use_snapshot

        # 1) Real examples/authority-primitives/src/{authority,owned}.rs pass with 0 typestate errors
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        for fname in ("authority.rs", "owned.rs"):
            rs_path = repo_root / "examples" / "authority-primitives" / "src" / fname
            errs: list[str] = []
            verify_course.verify_rust_file_typestate_compliance(
                rs_path, rs_path.read_text(encoding="utf-8"), repo_root, errs
            )
            self.assertEqual(errs, [], f"unexpected typestate errors on {fname}: {errs}")

        # 2) Multi-file crate typestate: valid cross-file sealed trait passes, sibling bad marker fails
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "examples" / "demo-authority" / "src"
            src_dir.mkdir(parents=True)
            (root / "examples" / "demo-authority" / "Cargo.toml").write_text(
                '[package]\nname = "demo-authority"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            policy_rs = src_dir / "policy.rs"
            authority_rs = src_dir / "authority.rs"
            bad_marker_rs = src_dir / "bad_marker.rs"
            policy_rs.write_text(
                "mod sealed { pub trait Sealed {} }\n"
                "pub trait PolicyState: sealed::Sealed {}\n"
                "pub struct SafeState(());\n"
                "impl sealed::Sealed for SafeState {}\n"
                "impl PolicyState for SafeState {}\n",
                encoding="utf-8",
            )
            authority_rs.write_text(
                "use std::marker::PhantomData;\n"
                "use crate::policy::PolicyState;\n"
                "pub struct VerifiedAuthority<S: PolicyState> { _state: PhantomData<fn() -> S> }\n",
                encoding="utf-8",
            )
            bad_marker_rs.write_text(
                "pub struct BadMarker;\n"
                "impl crate::policy::sealed::Sealed for BadMarker {}\n",
                encoding="utf-8",
            )

            snap = RepoSnapshot.build(root)
            with use_snapshot(snap):
                ok_errs: list[str] = []
                verify_course.verify_rust_file_typestate_compliance(
                    authority_rs, authority_rs.read_text(encoding="utf-8"), root, ok_errs
                )
                self.assertEqual(ok_errs, [], ok_errs)

                bad_errs: list[str] = []
                verify_course.verify_rust_file_typestate_compliance(
                    bad_marker_rs, bad_marker_rs.read_text(encoding="utf-8"), root, bad_errs
                )
                self.assertTrue(
                    any("BadMarker" in e for e in bad_errs),
                    f"expected BadMarker violation, got: {bad_errs}",
                )

            # 3) pub(crate) token issuer returning raw String is caught (no longer skipped by `"pub "`)
            issuer_rs = root / "examples" / "demo-issuer" / "src" / "lib.rs"
            issuer_rs.parent.mkdir(parents=True)
            issuer_rs.write_text(
                "pub(crate) fn issue_session_token() -> String { String::new() }\n",
                encoding="utf-8",
            )
            issuer_errs: list[str] = []
            verify_course.verify_token_issuer_secret_string_returns(root, issuer_errs)
            self.assertTrue(
                any("issue_session_token" in e for e in issuer_errs),
                f"expected pub(crate) issuer violation, got: {issuer_errs}",
            )

            # 4) exercises/*/src is scanned by verify_invariant_secret_zeroize_guard
            ex_rs = root / "exercises" / "ex-demo-sec" / "src" / "lib.rs"
            ex_rs.parent.mkdir(parents=True)
            ex_rs.write_text(
                "#[derive(Zeroize)]\n"
                "pub struct MinLenSecret(Vec<u8>);\n",
                encoding="utf-8",
            )
            zeroize_errs: list[str] = []
            verify_course.verify_invariant_secret_zeroize_guard(root, zeroize_errs)
            self.assertTrue(
                any("MinLenSecret" in e for e in zeroize_errs),
                f"expected exercises zeroize violation, got: {zeroize_errs}",
            )

if __name__ == "__main__":
    unittest.main()
