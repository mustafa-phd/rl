"""Negative verifier tests for Wave 9D workspace-wide policy & newtype privacy AST checks."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import verify_course  # noqa: E402


class TestSecurityPolicyEncapsulationWave9D(unittest.TestCase):
    """Verify workspace-wide `*Policy`, `*Limits`, `*Handle`, and `newtype_privacy` enforcement."""

    def test_rejects_pub_fields_on_policy_limits_handle_in_any_example_crate(self) -> None:
        cases = [
            (
                "examples/level-04-tokio/src/durable_queue/types.rs",
                "CompactionPolicy",
                "pub struct CompactionPolicy {\n    pub max_wal_entries: usize,\n}\n",
            ),
            (
                "examples/level-05-web-db/src/grpc_web.rs",
                "GrpcWebDecodeLimits",
                "pub struct GrpcWebDecodeLimits {\n    pub max_frame_bytes: usize,\n}\n",
            ),
            (
                "examples/level-05-web-db/src/auth/oidc.rs",
                "OidcValidationPolicy",
                "pub struct OidcValidationPolicy<'a> {\n    pub expected_iss: &'a str,\n}\n",
            ),
            (
                "examples/level-09-crypto-pqc/src/aead/envelope.rs",
                "KekHandle",
                "pub struct KekHandle {\n    pub slot_id: u32,\n}\n",
            ),
            (
                "examples/level-01-basics/src/custom.rs",
                "CustomSessionHandle",
                "pub struct CustomSessionHandle {\n    pub token_id: u64,\n}\n",
            ),
            (
                "examples/level-08-perf/src/quota.rs",
                "ArenaLimits",
                "pub struct ArenaLimits {\n    pub max_bytes: usize,\n}\n",
            ),
        ]
        for rel_posix, struct_name, code in cases:
            with self.subTest(rel_posix=rel_posix, struct_name=struct_name):
                errors: list[str] = []
                verify_course.verify_policy_struct_encapsulation_guardrails(
                    code, rel_posix, errors
                )
                self.assertTrue(
                    any(
                        struct_name in err and "policy-struct-encapsulation lint" in err
                        for err in errors
                    ),
                    f"expected policy-struct-encapsulation error for {struct_name}, got: {errors}",
                )

    def test_rejects_new_pub_policy_struct_in_exercise_crate_outside_narrow_allowlist(
        self,
    ) -> None:
        code = "pub struct UnlistedRetryPolicy {\n    pub max_retries: u32,\n}\n"
        errors: list[str] = []
        verify_course.verify_policy_struct_encapsulation_guardrails(
            code, "exercises/ex-05-web-db/src/grpc_web.rs", errors
        )
        self.assertTrue(
            any(
                "UnlistedRetryPolicy" in err and "policy-struct-encapsulation lint" in err
                for err in errors
            ),
            errors,
        )

    def test_accepts_encapsulated_policy_limits_and_handle_structs(self) -> None:
        code = (
            "pub struct EncapsulatedPolicy {\n"
            "    max_entries: usize,\n"
            "}\n"
            "pub struct EncapsulatedLimits {\n"
            "    max_bytes: usize,\n"
            "}\n"
            "pub struct EncapsulatedHandle {\n"
            "    slot_id: u32,\n"
            "}\n"
        )
        errors: list[str] = []
        verify_course.verify_policy_struct_encapsulation_guardrails(
            code, "examples/level-09-crypto-pqc/src/aead/envelope.rs", errors
        )
        self.assertEqual(errors, [])

    def test_newtype_privacy_rejects_public_tuple_field_in_examples_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_dir = root / "examples" / "level-05-web-db" / "src"
            src_dir.mkdir(parents=True)
            (src_dir / "lib.rs").write_text(
                "pub struct ExposedKeyId(pub String);\n"
                "pub struct SealedKeyId(String);\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_exercise_newtype_privacy(root, errors)
            self.assertTrue(
                any("ExposedKeyId" in err and "newtype-privacy lint" in err for err in errors),
                errors,
            )
            self.assertFalse(any("SealedKeyId" in err for err in errors), errors)

    def test_repo_target_production_files_pass_policy_encapsulation(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        targets = (
            "examples/level-04-tokio/src/durable_queue/types.rs",
            "examples/level-05-web-db/src/grpc_web.rs",
            "examples/level-05-web-db/src/auth/oidc.rs",
            "examples/level-09-crypto-pqc/src/aead/envelope.rs",
        )
        errors: list[str] = []
        for rel_posix in targets:
            text = (repo_root / rel_posix).read_text(encoding="utf-8")
            verify_course.verify_policy_struct_encapsulation_guardrails(
                text, rel_posix, errors
            )
        self.assertEqual(errors, [])

    def test_rejects_public_fields_on_tuple_policy_limits_handle_structs(self) -> None:
        bad = (
            "pub struct TupleRatePolicy(pub usize);\n"
            "pub struct TupleDecodeLimits(pub(crate) u64);\n"
            "pub struct TupleSessionHandle(u32, pub u64);\n"
        )
        errors: list[str] = []
        verify_course.verify_policy_struct_encapsulation_guardrails(
            bad, "examples/level-06-web-security/src/policy.rs", errors
        )
        for name in ("TupleRatePolicy", "TupleDecodeLimits", "TupleSessionHandle"):
            self.assertTrue(
                any(name in err and "policy-struct-encapsulation lint" in err for err in errors),
                f"expected tuple policy encapsulation error for {name}, got: {errors}",
            )

        good = (
            "pub struct TupleRatePolicy(usize);\n"
            "pub struct TupleDecodeLimits(u64);\n"
            "pub struct TupleSessionHandle(u32, u64);\n"
        )
        good_errors: list[str] = []
        verify_course.verify_policy_struct_encapsulation_guardrails(
            good, "examples/level-06-web-security/src/policy.rs", good_errors
        )
        self.assertEqual(good_errors, [])

    def test_preauth_error_zero_alloc_inspects_error_structs_with_exact_identifiers(self) -> None:
        bad_braced = "pub struct HeaderParseError {\n    pub msg: String,\n}\n"
        errs_braced: list[str] = []
        verify_course.verify_preauth_error_zero_alloc_guardrails(
            bad_braced, "examples/level-06-web-security/src/parser.rs", errs_braced
        )
        self.assertTrue(
            any("HeaderParseError" in e and "`String`" in e for e in errs_braced),
            errs_braced,
        )

        bad_tuple = "pub struct FrameViolation(Vec<u8>);\n"
        errs_tuple: list[str] = []
        verify_course.verify_preauth_error_zero_alloc_guardrails(
            bad_tuple, "examples/level-06-web-security/src/parser.rs", errs_tuple
        )
        self.assertTrue(
            any("FrameViolation" in e and "`Vec<u8>`" in e for e in errs_tuple),
            errs_tuple,
        )

        # Exact-identifier matching must not false-positive on `BoxError` (e.g. level-05 grpc.rs).
        ok_box_error = "pub struct GrpcStatusError {\n    source: Option<BoxError>,\n}\n"
        errs_ok: list[str] = []
        verify_course.verify_preauth_error_zero_alloc_guardrails(
            ok_box_error, "examples/level-05-web-db/src/grpc.rs", errs_ok
        )
        self.assertEqual(errs_ok, [])

    def test_rust_file_drift_guardrails_enforce_h2_downgrade_on_non_test_src(self) -> None:
        bad_h2 = (
            "pub fn validate_h2_downgrade(hdrs: &[(&str, &str)]) -> Result<(), &'static str> {\n"
            "    for &(k, v) in hdrs {\n"
            "        if k == \":method\" && v.is_empty() { return Err(\"m\"); }\n"
            "        if k == \":authority\" && v.is_empty() { return Err(\"a\"); }\n"
            "    }\n"
            "    Ok(())\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src_rs = root / "examples" / "level-06-web-security" / "src" / "h2_bad.rs"
            src_rs.parent.mkdir(parents=True)
            src_rs.write_text(bad_h2, encoding="utf-8")

            errs_src: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(src_rs, bad_h2, root, errs_src)
            self.assertTrue(any("HTTP/2 downgrade validator" in e for e in errs_src), errs_src)

            # Test files under tests/ must be skipped so fixtures do not false-positive.
            test_rs = root / "examples" / "level-06-web-security" / "tests" / "h2_fixture.rs"
            test_rs.parent.mkdir(parents=True)
            test_rs.write_text(bad_h2, encoding="utf-8")
            errs_test: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(test_rs, bad_h2, root, errs_test)
            self.assertEqual(errs_test, [])

            # Rule-scoped allow(h2_downgrade) must exempt the annotated item.
            allowed_h2 = "// security-drift-lint: allow(h2_downgrade)\n" + bad_h2
            errs_allowed: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                src_rs, allowed_h2, root, errs_allowed
            )
            self.assertEqual(errs_allowed, [])

    def test_starter_policy_allowlist_contains_no_learner_exercise_policy_structs(self) -> None:
        from verifier.security_checks.auth_extractor_encapsulation import (
            _STARTER_POLICY_STRUCT_ALLOWLIST,
        )

        # Only audited non-security simulator/verifier config structs may remain.
        audited_non_security = {
            ("examples/level-04-tokio/src/raft_dst/sim_kernel.rs", "FaultConfig"),
            ("examples/level-12-verification/src/service.rs", "ServiceConfig"),
        }
        unexpected_exercise_entries = sorted(
            entry
            for entry in _STARTER_POLICY_STRUCT_ALLOWLIST
            if entry[0].startswith("exercises/ex-") and entry not in audited_non_security
        )
        self.assertEqual(
            unexpected_exercise_entries,
            [],
            f"unexpected exercises/ex-* entries in _STARTER_POLICY_STRUCT_ALLOWLIST: "
            f"{unexpected_exercise_entries}",
        )
        self.assertNotIn(
            ("exercises/ex-guard-kit/src/ast/taint/value_taint.rs", "TaintQueryConfig"),
            _STARTER_POLICY_STRUCT_ALLOWLIST,
        )

    def test_repo_exercise_policy_files_pass_policy_encapsulation(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        targets = (
            "exercises/ex-05-web-db/src/grpc_web.rs",
            "exercises/ex-05-web-db/src/graphql_guard.rs",
            "exercises/ex-05-web-db/src/milestone.rs",
            "exercises/ex-05-web-db/src/pkce_oidc.rs",
            "exercises/ex-09-constant-time/src/milestone.rs",
            "exercises/ex-09-constant-time/src/tokens.rs",
        )
        errors: list[str] = []
        for rel_posix in targets:
            text = (repo_root / rel_posix).read_text(encoding="utf-8")
            verify_course.verify_policy_struct_encapsulation_guardrails(
                text, rel_posix, errors
            )
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
