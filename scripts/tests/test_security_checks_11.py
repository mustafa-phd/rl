#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 11)."""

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


class TestUnsafeCodeGovernancePart2(unittest.TestCase):
    def test_canonical_auth_ownership_enforces_boundaries_budgets_and_constant_parity(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            jwt_dir = root / "examples" / "token-primitives" / "src" / "jwt"
            jwt_dir.mkdir(parents=True)
            (jwt_dir / "mod.rs").write_text(
                "pub const DEFAULT_JWT_MAX_LEEWAY_SECS: u64 = 30;\n"
                "pub const DEFAULT_JWT_MAX_TOKEN_AGE_SECS: u64 = 3_600;\n",
                encoding="utf-8",
            )

            l53 = root / "level-05-web-and-databases" / "03-auth-oauth2-oidc-jwt-paseto.md"
            l61 = (
                root
                / "level-06-web-and-application-security"
                / "01-authentication-identity-and-ato.md"
            )
            l92b = (
                root
                / "level-09-networking-crypto-and-pqc"
                / "02b-cryptographic-token-security-jwt-paseto-oauth.md"
            )
            for p in (l53, l61, l92b):
                p.parent.mkdir(parents=True, exist_ok=True)

            valid_l53 = (
                "# 5.3\n\n"
                "See [9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md) "
                "and [6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md).\n\n"
                "PAE anchor and JWKS Single-Flight + Cancel-Safety runtime spec.\n"
                "Constants: `DEFAULT_JWT_MAX_LEEWAY_SECS = 30` and `DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600`.\n"
            )
            valid_l61 = (
                "# 6.1\n\n"
                "See [5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) "
                "and [9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).\n\n"
                "| Attack | Mechanism | Defense |\n"
                "| --- | --- | --- |\n"
                "| **`alg: none`** | Strip signature | Pin algorithm |\n"
                "| **`kid` injection** | Path traversal | Validate kid |\n"
                "| **`jku` / `x5u`** | SSRF key fetch | Reject untrusted URLs |\n"
            )
            valid_l92b = (
                "# 9.2b\n\n"
                "See [5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) "
                "and [6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md).\n\n"
                "JWKS summary.\n\n"
                "```rust\nfn encode_kv_transcript(entries: &[(&[u8], &[u8])]) -> Option<Vec<u8>> { Some(Vec::new()) }\nfn main() {}\n```\n\n"
                "| Dimension | JWT | PASETO v4 |\n"
                "| --- | --- | --- |\n"
                "| Agility | Header `alg: none` risk | Fixed |\n"
                "| Header | `jku`, `x5u`, `kid` surface | Footer only |\n"
                "| Framing | Dot-delimited | PAE |\n"
            )
            l53.write_text(valid_l53, encoding="utf-8")
            l61.write_text(valid_l61, encoding="utf-8")
            l92b.write_text(valid_l92b, encoding="utf-8")

            ok_errors: list[str] = []
            verify_course.verify_canonical_auth_ownership(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Inject violations: duplicated PAE + table + JWT attack matrix + drifted constant
            # + >70-line block in L5.3, missing JWT attack matrix in L6.1, and duplicated
            # 3-layer JWKS + JWT attack matrix + 4-stage JWKS rotation + OAuth2 state/nonce
            # + >=550 lines in L9.2b.
            dup_jwt_matrix = (
                "\n| Attack | Exploit | Defense |\n"
                "| --- | --- | --- |\n"
                "| `alg: none` | Unsigned | Pin alg |\n"
                "| `kid` injection | Traversal | Allowlist |\n"
                "| `jku` / `x5u` | SSRF | Reject |\n"
            )
            big_block = "```rust\n" + ("let _x = 1;\n" * 71) + "```\n"
            l53.write_text(
                valid_l53
                + "\n```rust\nfn pae(p: &[&[u8]]) -> Vec<u8> { Vec::new() }\n```\n"
                + "| Dim | JWT | PASETO v4 |\n| --- | --- | --- |\n| A | B | C |\n"
                + dup_jwt_matrix
                + "Drifted `DEFAULT_JWT_MAX_LEEWAY_SECS = 60`.\n"
                + big_block,
                encoding="utf-8",
            )
            l61.write_text(
                "# 6.1\n\n"
                "See [5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md) "
                "and [9.2b](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).\n",
                encoding="utf-8",
            )
            l92b.write_text(
                valid_l92b
                + "\nCancel-Safety with send_replace duplicated here.\n"
                + dup_jwt_matrix
                + "\n1. Publish\n2. Wait Cache TTL\n3. Switch Signing\n4. Retire\n"
                + "\n- `state` مقابل `nonce`: ضد CSRF و Replay.\n"
                + ("\n" * 550),
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_canonical_auth_ownership(root, bad_errors)
            self.assertTrue(any("runnable PAE framing code" in e for e in bad_errors))
            self.assertTrue(any("JWT vs PASETO v4" in e for e in bad_errors))
            self.assertTrue(
                any("03-auth-oauth2-oidc-jwt-paseto.md" in e and "multi-row JWT attack matrix" in e for e in bad_errors)
            )
            self.assertTrue(
                any("02b-cryptographic-token-security-jwt-paseto-oauth.md" in e and "multi-row JWT attack matrix" in e for e in bad_errors)
            )
            self.assertTrue(
                any("01-authentication-identity-and-ato.md" in e and "must contain the multi-row JWT attack matrix" in e for e in bad_errors)
            )
            self.assertTrue(any("Cancel-Safety + Single-Flight" in e for e in bad_errors))
            self.assertTrue(any("4-stage JWKS rotation walkthrough" in e for e in bad_errors))
            self.assertTrue(any("OAuth2 state/nonce walkthrough" in e for e in bad_errors))
            self.assertTrue(any("Lesson 9.2b has" in e and "< 550 lines" in e for e in bad_errors))
            self.assertTrue(any("DEFAULT_JWT_MAX_LEEWAY_SECS = 60" in e for e in bad_errors))
            self.assertTrue(any("auth lesson budget is <= 70 lines" in e for e in bad_errors))

    def test_canonical_transport_hsm_ownership_passes_and_catches_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l91 = root / "level-09-networking-crypto-and-pqc" / "01-binary-protocols-and-zero-copy.md"
            l92 = (
                root
                / "level-09-networking-crypto-and-pqc"
                / "02-classical-crypto-constant-time-and-zeroize.md"
            )
            l113 = (
                root
                / "level-11-reverse-engineering-and-hardening"
                / "03-secure-transport-and-hardware-keys.md"
            )
            for p in (l91, l92, l113):
                p.parent.mkdir(parents=True, exist_ok=True)

            valid_l91 = (
                "# 9.1\n\n"
                "| Layer | Role | Impact |\n"
                "| --- | --- | --- |\n"
                "| **IP** | L3 | MTU |\n"
                "| **TLS 1.3 / QUIC / Noise** | Transport | Protects wire |\n"
                "| **Frame** | Framing | BE |\n\n"
                "Bridge: TLS 1.3, QUIC, and Noise belong in "
                "[11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).\n"
            )
            valid_l92 = (
                "# 9.2\n\n"
                "Opaque handle bridge for HSM and TPM; see "
                "[11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).\n"
                "Wrap-Before-Encrypt with `SealedEnvelope`.\n"
            )
            valid_l113 = (
                "# 11.3\n\n"
                "See [9.1](../level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md) "
                "and [9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md).\n\n"
                "| Tech | Role | Use |\n"
                "| --- | --- | --- |\n"
                "| **`rustls`** (**TLS 1.3**) | TCP | HTTPS |\n"
                "| **`quinn`** (**QUIC**) | UDP | HTTP/3 |\n"
                "| **`snow`** (**Noise Protocol**) | P2P | VPN |\n\n"
                "CKA_EXTRACTABLE, CKA_SENSITIVE, PCR Sealing, TPM2_Quote, Signing Oracle.\n\n"
                "---\n\n"
                "- Replace `Arc<Mutex<Session>>` with `Session Pool` in production and avoid `fork()`.\n\n"
                "**المصادر:** [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446)\n"
            )
            l91.write_text(valid_l91, encoding="utf-8")
            l92.write_text(valid_l92, encoding="utf-8")
            l113.write_text(valid_l113, encoding="utf-8")

            ok_errors: list[str] = []
            verify_course.verify_canonical_transport_hsm_ownership(root, ok_errors)
            self.assertEqual(ok_errors, [])

            # Inject violations across L9.1, L9.2, and L11.3
            l91.write_text(
                "# 9.1\n\n"
                "CertificateVerify and Strike Registers duplicated here.\n\n"
                "| Protocol | Layer | Cost |\n"
                "| --- | --- | --- |\n"
                "| `TLS 1.3` | TCP | 1-RTT |\n"
                "| `QUIC` | UDP | 1-RTT |\n"
                "| `Noise` | Neutral | 1.5-RTT |\n",
                encoding="utf-8",
            )
            l92.write_text(
                "# 9.2\n\n"
                "CKA_EXTRACTABLE, CKA_SENSITIVE, PCR Sealing, TPM2_Quote, Signing Oracle.\n",
                encoding="utf-8",
            )
            l113.write_text(
                "# 11.3\n\n"
                "Missing cross-links, table, HSM internals, and Session Pool caveat.\n\n"
                "---\n\n"
                "- Use `Arc<Mutex<Session>>`.\n\n"
                "**المصادر:** [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446)\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_course.verify_canonical_transport_hsm_ownership(root, bad_errors)
            self.assertTrue(any("TLS 1.3/QUIC/Noise comparison table" in e for e in bad_errors))
            self.assertTrue(any("duplicated transport deep-dive details" in e for e in bad_errors))
            self.assertTrue(any("Lesson 9.1 must keep a standalone" in e for e in bad_errors))
            self.assertTrue(any("duplicated HSM/TPM/PKCS#11 internals" in e for e in bad_errors))
            self.assertTrue(any("Lesson 9.2 must keep a standalone" in e for e in bad_errors))
            self.assertTrue(any("Lesson 9.2 must preserve AEAD" in e for e in bad_errors))
            self.assertTrue(any("Lesson 11.3 must contain the TLS 1.3/QUIC/Noise comparison table" in e for e in bad_errors))
            self.assertTrue(any("is missing HSM/TPM/PKCS#11 internals" in e for e in bad_errors))
            self.assertTrue(any("Lesson 11.3 must cross-link" in e for e in bad_errors))
            self.assertTrue(any("Session Pool and fork() caveat" in e for e in bad_errors))

class TestExamplesTargetFeatureSafety(unittest.TestCase):
    def test_rejects_unsafe_fn_with_target_feature_and_allows_safe_fn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ex_src = root / "examples" / "demo-simd" / "src"
            ex_src.mkdir(parents=True)
            (ex_src / "lib.rs").write_text(
                "// #[target_feature(enable = \"avx2\")] unsafe fn commented_out() {}\n"
                '#[target_feature(enable = "avx2")]\n'
                "#[inline]\n"
                "pub(crate) fn safe_kernel() {\n"
                "    // SAFETY: guarded by token\n"
                "    unsafe {}\n"
                "}\n"
                '#[target_feature(enable = "avx2")]\n'
                "#[inline]\n"
                "pub(crate) unsafe fn legacy_unsafe_kernel() {}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_course.verify_examples_target_feature_safety(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("`legacy_unsafe_kernel`", errors[0])
            self.assertNotIn("`safe_kernel`", errors[0])
            self.assertNotIn("`commented_out`", errors[0])

class TestSingleGlobalAllocHarness(unittest.TestCase):
    def test_rl_alloc_counter_passes_unsafe_governance_and_global_alloc_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            harness_src = root / "examples" / "rl-alloc-counter" / "src"
            harness_src.mkdir(parents=True)
            (harness_src / "lib.rs").write_text(
                "#![deny(unsafe_op_in_unsafe_fn)]\n"
                "use std::alloc::{GlobalAlloc, Layout, System};\n"
                "pub struct CountingAllocator;\n"
                "// SAFETY: delegates all allocations and deallocations directly to std::alloc::System.\n"
                "unsafe impl GlobalAlloc for CountingAllocator {\n"
                "    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {\n"
                "        // SAFETY: delegated to System.\n"
                "        unsafe { System.alloc(layout) }\n"
                "    }\n"
                "    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {\n"
                "        // SAFETY: delegated to System.\n"
                "        unsafe { System.dealloc(ptr, layout) }\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "examples" / "Cargo.toml").write_text(
                '[workspace]\nresolver = "3"\nmembers = ["rl-alloc-counter"]\n',
                encoding="utf-8",
            )

            self.assertIn("examples/rl-alloc-counter", verify_course.ALLOWED_UNSAFE_CRATES)
            errors: list[str] = []
            verify_course.verify_unsafe_code_governance(root, errors)
            verify_course.verify_single_global_alloc_harness(root, errors)
            self.assertEqual(errors, [])

    def test_rejects_duplicate_global_alloc_in_src_tests_and_examples_but_ignores_comments(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # 1. Duplicate in another crate's src/ (unqualified GlobalAlloc)
            other_src = root / "examples" / "level-07-unsafe-miri" / "src"
            other_src.mkdir(parents=True)
            (other_src / "lib.rs").write_text(
                "// unsafe impl GlobalAlloc for CommentedOut {}\n"
                "/* unsafe impl std::alloc::GlobalAlloc for BlockCommented {} */\n"
                'const DOC: &str = "unsafe impl core::alloc::GlobalAlloc for InString {}";\n'
                "unsafe impl GlobalAlloc for DupInSrc {}\n",
                encoding="utf-8",
            )
            # 2. Duplicate in another crate's tests/ (std::alloc::GlobalAlloc)
            other_tests = root / "examples" / "level-05-web-db" / "tests"
            other_tests.mkdir(parents=True)
            (other_tests / "allocation_budgets.rs").write_text(
                "unsafe impl std::alloc::GlobalAlloc for DupInTests {}\n",
                encoding="utf-8",
            )
            # 3. Duplicate in another crate's examples/ (core::alloc::GlobalAlloc + generics)
            other_examples = root / "examples" / "level-06-web-security" / "examples"
            other_examples.mkdir(parents=True)
            (other_examples / "custom_alloc.rs").write_text(
                "unsafe impl<T> core::alloc::GlobalAlloc for DupInExamples<T> {}\n",
                encoding="utf-8",
            )
            # 4. Comment-only / usage-only file using rl_alloc_counter must pass
            clean_tests = root / "examples" / "level-06-web-security" / "tests"
            clean_tests.mkdir(parents=True)
            (clean_tests / "allocation_budgets.rs").write_text(
                "/// Reuses rl_alloc_counter instead of `unsafe impl GlobalAlloc`.\n"
                "use rl_alloc_counter::CountingAllocator;\n"
                "#[global_allocator]\n"
                "static ALLOC: CountingAllocator = CountingAllocator::new();\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_single_global_alloc_harness(root, errors)
            self.assertEqual(len(errors), 3, errors)
            self.assertTrue(
                any("examples/level-07-unsafe-miri/src/lib.rs:4:" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("examples/level-05-web-db/tests/allocation_budgets.rs:1:" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("examples/level-06-web-security/examples/custom_alloc.rs:1:" in e for e in errors),
                errors,
            )
            self.assertFalse(
                any("level-06-web-security/tests/allocation_budgets.rs" in e for e in errors),
                errors,
            )

    def test_rejects_multi_test_and_path_imported_global_alloc_integration_tests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # 1. Multi-test #[global_allocator] binary + #[path] import must both fail
            bad_tests = root / "examples" / "level-02-auth-fsm" / "tests"
            bad_tests.mkdir(parents=True)
            (bad_tests / "allocation_budgets.rs").write_text(
                '#[path = "../../rl-alloc-counter/src/lib.rs"]\n'
                "mod rl_alloc_counter;\n"
                "#[global_allocator]\n"
                "static ALLOC: rl_alloc_counter::CountingAllocator = rl_alloc_counter::CountingAllocator::new();\n"
                "#[test]\n"
                "fn first_budget() {}\n"
                "#[test]\n"
                "fn second_budget() {}\n",
                encoding="utf-8",
            )
            # 2. Single-test #[global_allocator] binary with commented/string attributes must pass
            good_tests = root / "examples" / "level-01-log-scanner" / "tests"
            good_tests.mkdir(parents=True)
            (good_tests / "allocation_budgets.rs").write_text(
                '// #[path = "../../rl-alloc-counter/src/lib.rs"]\n'
                'const NOTE: &str = "#[test] #[path = \\"../../rl-alloc-counter/src/lib.rs\\"]";\n'
                "use rl_alloc_counter::CountingAllocator;\n"
                "#[global_allocator]\n"
                "static ALLOC: CountingAllocator = CountingAllocator::new();\n"
                "/* #[test] fn commented_out() {} */\n"
                "#[test]\n"
                "fn single_sequential_budget() {}\n",
                encoding="utf-8",
            )

            errors: list[str] = []
            verify_course.verify_single_global_alloc_harness(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(
                any(
                    "examples/level-02-auth-fsm/tests/allocation_budgets.rs:7:" in e
                    and "defines 2 `#[test]` functions" in e
                    for e in errors
                ),
                errors,
            )
            self.assertTrue(
                any(
                    "examples/level-02-auth-fsm/tests/allocation_budgets.rs:1:" in e
                    and "`#[path = ...]`" in e
                    for e in errors
                ),
                errors,
            )
            self.assertFalse(
                any("level-01-log-scanner/tests/allocation_budgets.rs" in e for e in errors),
                errors,
            )

    def test_real_repo_passes_single_global_alloc_harness(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_single_global_alloc_harness(repo_root, errors)
        self.assertEqual(errors, [])

if __name__ == "__main__":
    unittest.main()
