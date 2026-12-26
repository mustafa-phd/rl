#!/usr/bin/env python3
"""Focused unit tests split from `test_security_checks.py` (part 18)."""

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


class TestBftNoHardcodedSafetyPreservedGuardrail(unittest.TestCase):
    def test_rejects_hardcoded_safety_preserved_true_in_production_simulator(self) -> None:
        bad_code = (
            "pub struct ViewOutcome {\n"
            "    pub safety_preserved: bool,\n"
            "}\n"
            "pub struct BftCluster;\n"
            "impl BftCluster {\n"
            "    pub fn run_honest_view(&mut self) -> ViewOutcome {\n"
            "        ViewOutcome {\n"
            "            safety_preserved: true,\n"
            "        }\n"
            "    }\n"
            "    pub fn run_other_view(&mut self) -> ViewOutcome {\n"
            "        let safety_preserved = true;\n"
            "        ViewOutcome { safety_preserved }\n"
            "    }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / "examples" / "level-04-tokio" / "src" / "bft_dst.rs"
            rs_file.parent.mkdir(parents=True, exist_ok=True)
            rs_file.write_text(bad_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_bft_no_hardcoded_safety_preserved(root, errors)
            self.assertEqual(len(errors), 2, errors)
            self.assertTrue(all("bft-safety-honesty lint" in e for e in errors), errors)

    def test_allows_computed_safety_check_and_ignores_tests_and_comments(self) -> None:
        good_code = (
            "pub struct ViewOutcome {\n"
            "    pub safety_preserved: bool,\n"
            "}\n"
            "pub struct BftCluster;\n"
            "impl BftCluster {\n"
            "    fn check_safety(&self, _qcs: &[u64]) -> bool { true }\n"
            "    pub fn run_honest_view(&mut self, commit_qcs: &[u64]) -> ViewOutcome {\n"
            "        // Do NOT hardcode safety_preserved: true here.\n"
            "        let _note = \"safety_preserved: true\";\n"
            "        let safety_preserved = self.check_safety(commit_qcs);\n"
            "        ViewOutcome {\n"
            "            safety_preserved,\n"
            "        }\n"
            "    }\n"
            "    pub fn run_inline_check(&mut self, commit_qcs: &[u64]) -> ViewOutcome {\n"
            "        ViewOutcome {\n"
            "            safety_preserved: self.check_safety(commit_qcs),\n"
            "        }\n"
            "    }\n"
            "    pub fn run_loop_check(&mut self, flags: &[bool]) -> ViewOutcome {\n"
            "        let mut safety_preserved = true;\n"
            "        for &ok in flags {\n"
            "            if !ok { safety_preserved = false; }\n"
            "        }\n"
            "        ViewOutcome { safety_preserved }\n"
            "    }\n"
            "}\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::ViewOutcome;\n"
            "    #[test]\n"
            "    fn fixture_allows_literal_true() {\n"
            "        let expected = ViewOutcome { safety_preserved: true };\n"
            "        assert!(expected.safety_preserved);\n"
            "    }\n"
            "}\n"
        )
        test_fixture_code = (
            "pub fn make_expected() -> bool {\n"
            "    struct O { safety_preserved: bool }\n"
            "    O { safety_preserved: true }.safety_preserved\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            prod_file = root / "examples" / "level-04-tokio" / "src" / "bft_dst.rs"
            prod_file.parent.mkdir(parents=True, exist_ok=True)
            prod_file.write_text(good_code, encoding="utf-8")

            unit_tests_file = root / "examples" / "level-04-tokio" / "src" / "bft_dst_tests.rs"
            unit_tests_file.write_text(test_fixture_code, encoding="utf-8")

            integ_tests_file = root / "exercises" / "ex-04-atomics" / "tests" / "bft_sim.rs"
            integ_tests_file.parent.mkdir(parents=True, exist_ok=True)
            integ_tests_file.write_text(test_fixture_code, encoding="utf-8")

            errors: list[str] = []
            verify_course.verify_bft_no_hardcoded_safety_preserved(root, errors)
            self.assertEqual(errors, [])

    def test_real_repo_passes_bft_no_hardcoded_safety_preserved(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_course.verify_bft_no_hardcoded_safety_preserved(repo_root, errors)
        self.assertEqual(errors, [])

class TestWave2B1SecurityGuardrails(unittest.TestCase):
    def test_cache_key_policy_rejects_raw_bool_field(self) -> None:
        code = (
            "pub struct CacheKeyPolicy {\n"
            "    pub trust_proxy: bool,\n"
            "}\n"
        )
        errors: list[str] = []
        verify_course.verify_primitive_security_policy_enums_and_issuer_guardrails(
            code, "examples/level-06-web-security/src/cache_poisoning.rs", errors
        )
        self.assertTrue(
            any("CacheKeyPolicy" in e and "ProxyTrust" in e for e in errors),
            errors,
        )

    def test_preauth_zero_alloc_rejects_oidc_string_and_expanded_crates(self) -> None:
        samples = [
            (
                "examples/level-06-web-security/src/oidc.rs",
                "pub enum OidcError { BadIssuer(String) }\n",
            ),
            (
                "examples/authority-primitives/src/lib.rs",
                "pub enum HostRejection { Bad(Box<str>) }\n",
            ),
            (
                "examples/ttl-store/src/lib.rs",
                "pub enum QuotaViolation { Full(Vec<u8>) }\n",
            ),
        ]
        errors: list[str] = []
        for rel_posix, code in samples:
            verify_course.verify_preauth_error_zero_alloc_guardrails(
                code, rel_posix, errors
            )
        self.assertTrue(any("OidcError" in e for e in errors), errors)
        self.assertTrue(any("HostRejection" in e for e in errors), errors)
        self.assertTrue(any("QuotaViolation" in e for e in errors), errors)

    def test_ssrf_validate_pinned_webhook_target_requires_legacy_numeric_ipv4_check(self) -> None:
        code = (
            "pub fn validate_pinned_webhook_target(url: &str) -> Result<(), ()> {\n"
            "    let _ = url;\n"
            "    Ok(())\n"
            "}\n"
        )
        errors: list[str] = []
        verify_course.verify_ssrf_numeric_ip_pinning_guardrails(
            code, "examples/level-06-web-security/src/ssrf.rs", errors
        )
        self.assertTrue(
            any(
                "validate_pinned_webhook_target" in e
                and "looks_like_legacy_numeric_ipv4" in e
                for e in errors
            ),
            errors,
        )

class TestWave3BSeat2SecurityHardening(unittest.TestCase):
    def test_preauth_zero_alloc_covers_ex06_and_expanded_heap_containers(self) -> None:
        from verifier.security_checks import _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES

        self.assertIn(
            "exercises/ex-06-web-security/src/",
            _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES,
        )
        containers = (
            "Box<str>",
            "Vec<u8>",
            "Arc<str>",
            "Rc<str>",
            "CString",
            "OsString",
            "PathBuf",
            "HashMap<u8, u8>",
            "BTreeMap<u8, u8>",
        )
        for ty in containers:
            with self.subTest(container=ty):
                code = f"pub enum AuthError {{ Bad({ty}) }}\n"
                errs: list[str] = []
                verify_course.verify_preauth_error_zero_alloc_guardrails(
                    code, "exercises/ex-06-web-security/src/auth.rs", errs
                )
                self.assertTrue(
                    any("AuthError" in e for e in errs),
                    f"Expected heap payload error for {ty}, got {errs}",
                )

    def test_policy_struct_encapsulation_rejects_pub_fields_and_ignores_cfg_test_and_data_structs(
        self,
    ) -> None:
        bad_code = (
            "pub struct RateLimits {\n"
            "    pub max_rpm: u32,\n"
            "}\n"
            "pub struct CorsPolicy {\n"
            "    max_age: u32,\n"
            "}\n"
            "pub struct JwtTemporalClaims {\n"
            "    pub exp: u64,\n"
            "}\n"
            "pub struct GraphQlStats {\n"
            "    pub depth: usize,\n"
            "}\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    pub struct TestPolicy {\n"
            "        pub allow_all: bool,\n"
            "    }\n"
            "}\n"
        )
        errs: list[str] = []
        verify_course.verify_policy_struct_encapsulation_guardrails(
            bad_code, "exercises/ex-06-web-security/src/policy.rs", errs
        )
        self.assertEqual(len(errs), 1, errs)
        self.assertIn("RateLimits", errs[0])
        self.assertIn("policy-struct-encapsulation lint", errs[0])

if __name__ == "__main__":
    unittest.main()
