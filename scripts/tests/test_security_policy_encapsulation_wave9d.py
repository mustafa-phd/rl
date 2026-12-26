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


if __name__ == "__main__":
    unittest.main()
