#!/usr/bin/env python3
"""Focused unit tests split from `test_cargo_checks.py` (part 06)."""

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


class TestVerifierRemediationBundleRegressions(unittest.TestCase):
    def test_parse_rust_type_param_bounds_strips_default_type_arguments(self) -> None:
        for param_decl, expect_unsealed in (
            ("S = Active", True),
            ("S = crate::Active", True),
            ("S: sealed::Sealed = Active", False),
            ("'a, const N: usize, S: sealed::Sealed + Copy = Active", False),
        ):
            code = (
                "pub mod sealer {\n"
                "    use std::marker::PhantomData;\n"
                "    mod sealed { pub trait Sealed {} }\n"
                "    #[derive(Copy, Clone)]\n"
                "    pub struct Active;\n"
                "    impl sealed::Sealed for Active {}\n"
                f"    pub struct AeadSealer<{param_decl}> {{\n"
                "        _state: PhantomData<fn() -> S>,\n"
                "    }\n"
                "    impl AeadSealer<Active> {}\n"
                "}\n"
            )
            errors: list[str] = []
            verify_course._security_checks._verify_typestate_code(code, "default_param.rs", errors)
            has_unsealed = any("mod sealed" in e for e in errors)
            self.assertEqual(has_unsealed, expect_unsealed, (param_decl, errors))

    def test_verify_typestate_code_rejects_default_param_and_decoy_copy_bound(self) -> None:
        # Unsealed typestate with default type argument `S = Active`
        unsealed_default = """
        use std::marker::PhantomData;
        pub mod sealer {
            use super::PhantomData;
            mod sealed { pub trait Sealed {} }
            pub struct Active(());
            pub struct AeadSealer<S = Active> {
                _state: PhantomData<fn() -> S>,
            }
            impl AeadSealer<Active> {}
        }
        """
        errors_default: list[str] = []
        verify_course._security_checks._verify_typestate_code(unsealed_default, "lesson.md:10", errors_default)
        self.assertTrue(
            any("AeadSealer" in e and "mod sealed" in e for e in errors_default),
            errors_default,
        )

        # Decoy `S: Copy` next to an unused `mod sealed`
        decoy_bound = """
        use std::marker::PhantomData;
        pub mod sealer {
            use super::PhantomData;
            mod sealed { pub trait Sealed {} }
            #[derive(Copy, Clone)]
            pub struct Active(());
            pub struct AeadSealer<S: Copy = Active> {
                _state: PhantomData<fn() -> S>,
            }
            impl AeadSealer<Active> {}
        }
        """
        errors_decoy: list[str] = []
        verify_course._security_checks._verify_typestate_code(decoy_bound, "lesson.md:20", errors_decoy)
        self.assertTrue(
            any("AeadSealer" in e and "mod sealed" in e for e in errors_decoy),
            errors_decoy,
        )

        # Properly sealed `S: SessionState = Active` passes
        sealed_ok = """
        use std::marker::PhantomData;
        pub mod sealer {
            use super::PhantomData;
            mod sealed { pub trait Sealed {} }
            pub trait SessionState: sealed::Sealed {}
            pub struct Active(());
            impl sealed::Sealed for Active {}
            impl SessionState for Active {}
            pub struct AeadSealer<S: SessionState = Active> {
                _state: PhantomData<fn() -> S>,
            }
            impl AeadSealer<Active> {}
        }
        """
        errors_ok: list[str] = []
        verify_course._security_checks._verify_typestate_code(sealed_ok, "lesson.md:30", errors_ok)
        self.assertEqual(errors_ok, [])

    def test_verifier_sealing_and_secret_derives_scans_production_items_after_cfg_test(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "examples" / "demo-cfg" / "src"
            src.mkdir(parents=True)
            (src / "lib.rs").write_text(
                "#[cfg(test)]\n"
                "use std::collections::HashMap;\n\n"
                "#[cfg(test)]\n"
                "mod early_tests {\n"
                "    #[derive(Debug, Clone)]\n"
                "    pub struct TestOnlySecret { secret_key: [u8; 32] }\n"
                "}\n\n"
                "pub trait OpenLateVerifier { fn verify(&self) -> bool; }\n\n"
                "#[derive(Debug)]\n"
                "pub struct LateRawSecret {\n"
                "    secret_key: [u8; 32],\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_verifier_sealing_and_secret_derives(root, errors)
            self.assertTrue(
                any(
                    "examples/demo-cfg/src/lib.rs:10:" in e and "OpenLateVerifier" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "examples/demo-cfg/src/lib.rs:13:" in e and "LateRawSecret" in e
                    for e in errors
                ),
                errors,
            )
            self.assertFalse(
                any("TestOnlySecret" in e for e in errors),
                errors,
            )

    def test_security_drift_guardrails_catches_session_and_extractor_drift_in_markdown(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-05-web-and-databases" / "01-demo.md"
            lesson.parent.mkdir(parents=True)
            body = (
                "pub struct AuthenticatedUser { pub user_id: String }\n"
                "impl<S> FromRequestParts<S> for AuthenticatedUser {}\n"
                "fn verify_token(provided: &str, expected_token: &str) -> bool { provided == expected_token }\n"
                "impl Session<Unauthenticated> {\n"
                "    pub fn new(role: Role) -> Self { todo!() }\n"
                "}\n"
            )
            block = verify_course.CodeBlock(
                file_path=lesson,
                line_no=12,
                info="rust",
                body=body,
                fence_len=3,
            )
            errors: list[str] = []
            verify_course.verify_security_drift_guardrails(block, root, errors)
            self.assertTrue(
                any("FromRequestParts" in e and "AuthenticatedUser" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("expected_token" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("Session::new" in e and "Role" in e for e in errors),
                errors,
            )

    def test_stale_pending_exemptions_removed(self) -> None:
        self.assertFalse(hasattr(verify_course, "SCIENTIFIC_CLAIMS_LEVEL2_PENDING_EXEMPTIONS"))
        self.assertFalse(hasattr(verify_course, "JSON_REDACTION_LEVEL1_PENDING_EXEMPTIONS"))

    def test_ci_shared_crate_parity_enforces_prefetch_drill_stub_clippy_doctest_and_featured_exercises(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["demo-ex"]\n', encoding="utf-8"
            )
            (root / "examples" / "demo-ex" / "src").mkdir(parents=True)
            (root / "examples" / "demo-ex" / "Cargo.toml").write_text(
                '[package]\nname = "demo-ex"\nversion = "0.1.0"\nedition = "2024"\n',
                encoding="utf-8",
            )
            (root / "examples" / "demo-ex" / "src" / "lib.rs").write_text(
                "pub fn ok() {}\n", encoding="utf-8"
            )

            (root / "exercises").mkdir(parents=True)
            (root / "exercises" / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["ex-03-errors-and-macros"]\n', encoding="utf-8"
            )
            ex_dir = root / "exercises" / "ex-03-errors-and-macros"
            (ex_dir / "src").mkdir(parents=True)
            (ex_dir / "Cargo.toml").write_text(
                '[package]\nname = "ex-03-errors-and-macros"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[features]\ndefault = []\naudit-tags = []\n",
                encoding="utf-8",
            )
            (ex_dir / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")

            wf = root / ".github" / "workflows" / "verify-lessons.yml"
            wf.parent.mkdir(parents=True)

            # Missing prefetch before unittest, missing --check-drill-stub-rejection,
            # missing default-feature Clippy/doctests, and missing featured exercise checks.
            wf.write_text(
                "on:\n  workflow_dispatch:\njobs:\n  verify:\n    steps:\n"
                "      - run: python3 -m unittest discover -s scripts -p 'test_*.py'\n"
                "      - run: cargo fetch --locked --manifest-path examples/Cargo.toml\n"
                "      - run: cargo fetch --locked --manifest-path exercises/Cargo.toml\n"
                "      - run: python3 scripts/verify_course.py --strict-source-urls\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features\n"
                "      - run: cargo clippy --locked --manifest-path examples/Cargo.toml --workspace --all-targets --all-features -- -D warnings\n"
                "      - run: cargo test --locked --manifest-path exercises/Cargo.toml --workspace --all-features --doc\n"
                "      - run: cargo clippy --locked --manifest-path exercises/Cargo.toml --workspace --all-targets --all-features -- -D warnings\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, bad_errors)
            self.assertTrue(
                any("cargo fetch --locked --manifest-path examples/Cargo.toml" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("cargo fetch --locked --manifest-path exercises/Cargo.toml" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("--check-drill-stub-rejection" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("examples/Cargo.toml --workspace --all-targets" in e and "Clippy" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("exercises/Cargo.toml --workspace --all-targets" in e and "Clippy" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("exercises/Cargo.toml --workspace --doc" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ex-03-errors-and-macros --no-default-features --no-run" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ex-03-errors-and-macros --no-default-features --doc" in e for e in bad_errors),
                bad_errors,
            )
            self.assertTrue(
                any("ex-03-errors-and-macros --no-default-features --all-targets" in e for e in bad_errors),
                bad_errors,
            )

            # Complete workflow passes cleanly
            wf.write_text(
                "on:\n  workflow_dispatch:\njobs:\n  verify:\n    steps:\n"
                "      - run: cargo fetch --locked --manifest-path examples/Cargo.toml\n"
                "      - run: cargo fetch --locked --manifest-path exercises/Cargo.toml\n"
                "      - run: python3 -m unittest discover -s scripts -p 'test_*.py'\n"
                "      - run: python3 scripts/verify_course.py --strict-source-urls --check-drill-stub-rejection\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace\n"
                "      - run: cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features\n"
                "      - run: cargo clippy --locked --manifest-path examples/Cargo.toml --workspace --all-targets -- -D warnings\n"
                "      - run: cargo test --locked --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros --no-default-features --no-run\n"
                "      - run: cargo test --locked --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros --no-default-features --doc\n"
                "      - run: cargo clippy --locked --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros --no-default-features --all-targets -- -D warnings\n"
                "      - run: cargo test --locked --manifest-path exercises/Cargo.toml --workspace --doc\n"
                "      - run: cargo clippy --locked --manifest-path exercises/Cargo.toml --workspace --all-targets -- -D warnings\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_course.verify_ci_shared_crate_parity(root, ok_errors)
            self.assertEqual(ok_errors, [])

    def test_lesson_governance_rejects_unpinned_plain_fence_nearmiss_and_nostd_unsafe(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_file = root / "level-10-os-nostd-and-ebpf" / "01-demo.md"
            md_file.parent.mkdir(parents=True)
            md_text = (
                "# Demo\n\n"
                "```rust\n"
                "fn main() {\n"
                "    let x: u32 = \"bad\"; // ❌ type mismatch\n"
                "}\n"
                "```\n\n"
                "```rust\n"
                "// [no_std: conceptual bare-metal snippet]\n"
                "fn write_reg(ptr: *mut u32, val: u32) {\n"
                "    unsafe { core::ptr::write_volatile(ptr, val); }\n"
                "}\n"
                "```\n"
            )
            md_file.write_text(md_text, encoding="utf-8")
            blocks = [
                b
                for b in verify_course.extract_fenced_blocks(md_file, md_text)
                if b.info_tokens and b.info_tokens[0] == "rust"
            ]
            errors: list[str] = []
            verify_course.verify_lesson_code_block_governance(
                md_file, md_text, blocks, root, errors
            )
            self.assertTrue(
                any("E####" in e and "lesson-governance lint" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("no_std" in e and "// SAFETY:" in e for e in errors),
                errors,
            )

    def test_cross_lesson_near_duplicate_positive_block_detector(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l1 = root / "level-05-web-and-databases" / "03b-demo.md"
            l2 = root / "level-06-web-and-application-security" / "05c-demo.md"
            l1.parent.mkdir(parents=True)
            l2.parent.mkdir(parents=True)

            shared_body = (
                "fn webhook_mac(secret: &[u8], ts: u64, nonce: &str, payload: &[u8]) -> u64 {\n"
                "    let mut h: u64 = 0xcbf29ce484222325;\n"
                "    for &b in secret { h ^= u64::from(b); h = h.wrapping_mul(0x100000001b3); }\n"
                "    for b in ts.to_be_bytes() { h ^= u64::from(b); h = h.wrapping_mul(0x100000001b3); }\n"
                "    for &b in nonce.as_bytes() { h ^= u64::from(b); h = h.wrapping_mul(0x100000001b3); }\n"
                "    for &b in payload { h ^= u64::from(b); h = h.wrapping_mul(0x100000001b3); }\n"
                "    h\n"
                "}\n"
                "fn main() {\n"
                "    let mac = webhook_mac(b\"k\", 1, \"n\", b\"p\");\n"
                "    assert_ne!(mac, 0);\n"
                "}\n"
            )
            l1.write_text(f"# L1\n\n```rust\n{shared_body}```\n", encoding="utf-8")
            l2.write_text(
                f"# L2\n\n```rust\n// slightly different comment\n{shared_body}```\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_no_near_duplicate_positive_blocks(
                root, errors, lesson_files=[l1, l2]
            )
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("near-duplicate-positive lint", errors[0])

    def test_invariant_secret_zeroize_guard_checks_markdown_fences_and_allows_compile_fail(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "level-09-networking-crypto-and-pqc" / "02-demo.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text(
                "# Demo\n\n"
                "```rust\n"
                "// [خارجي: يتطلب zeroize]\n"
                "#[derive(Zeroize, ZeroizeOnDrop)]\n"
                "struct OutboundNonce([u8; 12]);\n"
                "```\n\n"
                "```rust,compile_fail,E0599\n"
                "#[derive(Zeroize)]\n"
                "struct OutboundNonce([u8; 12]);\n"
                "```\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_invariant_secret_zeroize_guard(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("OutboundNonce", errors[0])
            self.assertIn("invariant-zeroize-guard lint", errors[0])

    def test_formal_file_prose_symbol_check_catches_channel_lease_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            formal_file = root / "examples" / "level-12-verification" / "formal" / "verus_ring_buffer.rs"
            formal_file.parent.mkdir(parents=True)
            formal_file.write_text(
                "pub mod ring_buffer {\n"
                "    pub tracked struct WritePermit { token: u64 }\n"
                "    pub struct BoundedRingBuffer { cap: usize }\n"
                "}\n",
                encoding="utf-8",
            )
            lesson = root / "level-12-formal-verification-and-capstone" / "03-demo.md"
            lesson.parent.mkdir(parents=True)
            bad_text = (
                "# Verus\n\n"
                "We define `ChannelLease` (`pub tracked struct ChannelLease { token: u64 }`) "
                "in [`formal/verus_ring_buffer.rs`](../examples/level-12-verification/formal/verus_ring_buffer.rs).\n\n"
                "```rust\n"
                "// [أداة: يتطلب مدقّق Verus — الملف الكامل في examples/level-12-verification/formal/verus_ring_buffer.rs]\n"
                "pub tracked struct ChannelLease { token: u64 }\n"
                "```\n"
            )
            lesson.write_text(bad_text, encoding="utf-8")
            bad_errors: list[str] = []
            verify_course.verify_example_link_symbol_parity(lesson, bad_text, root, bad_errors)
            self.assertTrue(
                any("ChannelLease" in e and "verus_ring_buffer.rs" in e for e in bad_errors),
                bad_errors,
            )

            good_text = bad_text.replace("ChannelLease", "WritePermit")
            lesson.write_text(good_text, encoding="utf-8")
            good_errors: list[str] = []
            verify_course.verify_example_link_symbol_parity(lesson, good_text, root, good_errors)
            self.assertEqual(good_errors, [])

    def test_self_attesting_provenance_struct_guardrail_in_examples(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            policy_rs = root / "examples" / "level-11-security" / "src" / "policy.rs"
            policy_rs.parent.mkdir(parents=True)

            bad_cases = [
                (
                    "direct_deserialize",
                    "#[derive(Debug, Clone, Deserialize)]\n"
                    "pub struct SlsaProvenance {\n"
                    "    pub artifact_name: String,\n"
                    "    pub trusted_builder: String,\n"
                    "}\n",
                ),
                (
                    "qualified_serde_deserialize_with_intermediate_attr",
                    "#[derive(Debug)]\n"
                    "#[derive(serde::Deserialize)]\n"
                    "#[serde(deny_unknown_fields)]\n"
                    "pub struct AttestationPayload {\n"
                    "    #[serde(rename = \"builder\")]\n"
                    "    pub trusted_builder: String,\n"
                    "}\n",
                ),
            ]
            for label, code in bad_cases:
                with self.subTest(case=label):
                    policy_rs.write_text(code, encoding="utf-8")
                    errors: list[str] = []
                    verify_course.verify_rust_file_security_drift_guardrails(
                        policy_rs, code, root, errors
                    )
                    self.assertEqual(len(errors), 1, errors)
                    self.assertIn("trusted_builder", errors[0])
                    self.assertIn("security-drift lint", errors[0])

            good_code = (
                "#[derive(Debug, Clone, PartialEq, Eq)]\n"
                "pub struct TrustedRootPolicy {\n"
                "    pub trusted_builder: String,\n"
                "}\n\n"
                "#[derive(Debug, Clone, Serialize, Deserialize)]\n"
                "pub struct SlsaProvenance {\n"
                "    pub artifact_name: String,\n"
                "    pub builder_id: String,\n"
                "    // trusted_builder: String,\n"
                "}\n"
            )
            policy_rs.write_text(good_code, encoding="utf-8")
            good_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                policy_rs, good_code, root, good_errors
            )
            self.assertEqual(good_errors, [])

            # Guardrail scopes to `examples/` (does not reject `exercises/`)
            ex_rs = root / "exercises" / "ex-11-hardening" / "src" / "lib.rs"
            ex_rs.parent.mkdir(parents=True)
            ex_code = (
                "#[derive(Deserialize)]\n"
                "pub struct SlsaProvenance {\n"
                "    pub trusted_builder: String,\n"
                "}\n"
            )
            ex_rs.write_text(ex_code, encoding="utf-8")
            ex_errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(
                ex_rs, ex_code, root, ex_errors
            )
            self.assertEqual(ex_errors, [])

if __name__ == "__main__":
    unittest.main()
