#!/usr/bin/env python3
"""Unit tests for Wave 10D Seat 2: shared primitive deduplication & Rust guard function budgets."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402
from verifier.security_checks.shared_primitive_deduplication import (  # noqa: E402
    verify_rust_guard_function_lengths,
    verify_shared_primitive_deduplication,
)


class TestWave10DPrimitivesAndGuardBudgets(unittest.TestCase):
    """Verify all 4 primitive bypass groups and <=150-line Rust guard function budgets."""

    def test_ssrf_ip_classifier_dedup_rejects_duplicates_outside_authority_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            dup_file = root / "examples" / "level-06-web-security" / "src" / "protocol" / "ssrf.rs"
            dup_file.parent.mkdir(parents=True)
            bad_code = (
                "use std::net::Ipv4Addr;\n"
                "fn is_safe_ipv4(v: Ipv4Addr) -> bool {\n"
                "    !(v.is_private() || v.is_loopback() || v.is_link_local())\n"
                "}\n"
            )
            dup_file.write_text(bad_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(dup_file, bad_code, root, errors)
            hits = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(len(hits), 1, hits)
            self.assertIn("authority_primitives::is_safe_ssrf_ip", hits[0])

            # Inline SSRF predicates without matching function name are also caught
            inline_bad = (
                "use std::net::Ipv4Addr;\n"
                "fn custom_check(v: Ipv4Addr) -> bool {\n"
                "    !(v.is_private() || v.is_loopback() || v.is_link_local())\n"
                "}\n"
            )
            dup_file.write_text(inline_bad, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(dup_file, inline_bad, root, errors)
            hits = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(len(hits), 1, hits)
            self.assertIn("authority_primitives::is_safe_ssrf_ip", hits[0])

            # Canonical implementation inside examples/authority-primitives/ is allowed
            canon_file = root / "examples" / "authority-primitives" / "src" / "ssrf.rs"
            canon_file.parent.mkdir(parents=True)
            canon_file.write_text(bad_code, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(canon_file, bad_code, root, errors)
            self.assertEqual([e for e in errors if "shared-primitive-dedup lint" in e], [])

    def test_local_ct_eq_dedup_rejects_free_fn_outside_secret_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            test_file = (
                root
                / "examples"
                / "level-06-web-security"
                / "tests"
                / "lesson_snippets"
                / "sample.rs"
            )
            test_file.parent.mkdir(parents=True)
            bad_code = (
                "#[test]\n"
                "fn t() {\n"
                "    fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.len() == b.len() }\n"
                "    assert!(ct_eq(b\"a\", b\"a\"));\n"
                "}\n"
            )
            test_file.write_text(bad_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(test_file, bad_code, root, errors)
            hits = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(len(hits), 1, hits)
            self.assertIn("secret_primitives::constant_time_eq", hits[0])

            # Delegating to secret_primitives::constant_time_eq passes
            good_code = (
                "#[test]\n"
                "fn t() {\n"
                "    assert!(secret_primitives::constant_time_eq(b\"a\", b\"a\"));\n"
                "}\n"
            )
            test_file.write_text(good_code, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(test_file, good_code, root, errors)
            self.assertEqual([e for e in errors if "shared-primitive-dedup lint" in e], [])

    def test_trait_assertion_helpers_dedup_outside_rl_test_utils(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bad_file = root / "examples" / "level-08-performance" / "tests" / "arena_tests.rs"
            bad_file.parent.mkdir(parents=True)
            bad_code = (
                "#[test]\n"
                "fn check() {\n"
                "    fn assert_send<T: Send>() {}\n"
                "    fn assert_sync<T: Sync>() {}\n"
                "    fn assert_unpin<T: Unpin>() {}\n"
                "    assert_send::<u8>();\n"
                "    assert_sync::<u8>();\n"
                "    assert_unpin::<u8>();\n"
                "}\n"
            )
            bad_file.write_text(bad_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(bad_file, bad_code, root, errors)
            hits = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(len(hits), 3, hits)
            self.assertTrue(any("rl_test_utils::assert_send" in h for h in hits))
            self.assertTrue(any("rl_test_utils::assert_sync" in h for h in hits))
            self.assertTrue(any("rl_test_utils::assert_unpin" in h for h in hits))

            # Canonical definitions in examples/rl-test-utils/src/lib.rs pass
            canon = root / "examples" / "rl-test-utils" / "src" / "lib.rs"
            canon.parent.mkdir(parents=True)
            canon_code = (
                "pub const fn assert_send<T: Send>() {}\n"
                "pub const fn assert_sync<T: Sync>() {}\n"
                "pub const fn assert_unpin<T: Unpin>() {}\n"
            )
            canon.write_text(canon_code, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(canon, canon_code, root, errors)
            self.assertEqual([e for e in errors if "shared-primitive-dedup lint" in e], [])

    def test_level01_basics_redaction_must_delegate_to_redact_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            basics = root / "examples" / "level-01-basics" / "src" / "lib.rs"
            basics.parent.mkdir(parents=True)
            bad_code = (
                "use std::borrow::Cow;\n"
                "pub fn simple_redact_kv<'a>(line: &'a str) -> Cow<'a, str> {\n"
                "    if line.starts_with(\"token=\") { Cow::Owned(\"token=[REDACTED]\".into()) }\n"
                "    else { Cow::Borrowed(line) }\n"
                "}\n"
            )
            basics.write_text(bad_code, encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(basics, bad_code, root, errors)
            hits = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(len(hits), 1, hits)
            self.assertIn("redact_primitives::redact_secrets", hits[0])

            good_code = (
                "use std::borrow::Cow;\n"
                "pub fn simple_redact_kv<'a>(line: &'a str) -> Cow<'a, str> {\n"
                "    redact_primitives::redact_secrets(line)\n"
                "}\n"
            )
            basics.write_text(good_code, encoding="utf-8")
            errors = []
            verify_course.verify_rust_file_security_drift_guardrails(basics, good_code, root, errors)
            self.assertEqual([e for e in errors if "shared-primitive-dedup lint" in e], [])

    def test_rust_guard_function_length_budget_enforces_150_line_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            guard_rs = root / "exercises" / "ex-guard-audit" / "src" / "monolith.rs"
            guard_rs.parent.mkdir(parents=True)
            # 152 lines total (> 150)
            body_lines = "\n".join(f"    let _v{i} = {i};" for i in range(150))
            long_fn = f"pub fn too_long() {{\n{body_lines}\n}}\n"
            guard_rs.write_text(long_fn, encoding="utf-8")

            errors: list[str] = []
            verify_rust_guard_function_lengths(root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("guard-fn-length-budget lint", errors[0])
            self.assertIn("too_long", errors[0])

            # Direct call via verify_shared_primitive_deduplication also catches it
            direct_errors: list[str] = []
            verify_shared_primitive_deduplication(
                long_fn, long_fn, "exercises/ex-guard-audit/src/monolith.rs", direct_errors
            )
            self.assertEqual(len(direct_errors), 1, direct_errors)
            self.assertIn("guard-fn-length-budget lint", direct_errors[0])

            # Short function (<= 150 lines) passes
            short_fn = "pub fn focused_helper() -> usize { 42 }\n"
            guard_rs.write_text(short_fn, encoding="utf-8")
            errors = []
            verify_rust_guard_function_lengths(root, errors)
            self.assertEqual(errors, [])

    def test_real_repo_passes_wave10d_primitives_and_guard_budgets(self) -> None:
        repo_root = SCRIPTS_DIR.parent
        # 1) All guard crates and exercise test harnesses must be <= 150 lines per fn
        budget_errors: list[str] = []
        verify_rust_guard_function_lengths(repo_root, budget_errors)
        self.assertEqual(budget_errors, [], f"Guard fn budget errors: {budget_errors}")

        # 2) All migrated example files must pass shared-primitive-dedup lint
        for rel in (
            "examples/authority-primitives/src/ssrf.rs",
            "examples/rl-test-utils/src/lib.rs",
            "examples/level-01-basics/src/lib.rs",
            "examples/level-01-borrow-lab/src/lib_tests.rs",
            "examples/level-06-web-security/src/protocol/ssrf.rs",
            "examples/level-06-web-security/tests/lesson_snippets/h2_and_webhook_parity.rs",
            "examples/level-06-web-security/tests/lesson_snippets/hardening_guards.rs",
            "examples/level-06-web-security/tests/lesson_snippets/redteam_l65_parity.rs",
            "examples/level-06-web-security/tests/lesson_snippets/wave5_invariants.rs",
            "examples/level-06-web-security/tests/lesson_snippets/seven_bypass_guards.rs",
            "examples/level-07-unsafe-miri/src/raw_box_tests.rs",
            "examples/level-08-performance/tests/arena_tests.rs",
        ):
            path = repo_root / rel
            text = path.read_text(encoding="utf-8")
            errors: list[str] = []
            verify_course.verify_rust_file_security_drift_guardrails(path, text, repo_root, errors)
            dedup_errors = [e for e in errors if "shared-primitive-dedup lint" in e]
            self.assertEqual(dedup_errors, [], f"Unexpected dedup errors in {rel}: {dedup_errors}")


if __name__ == "__main__":
    unittest.main()
