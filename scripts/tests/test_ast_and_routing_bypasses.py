"""Isolated fast-tier regression tests for Level 6 AST, fail-closed parse, replacement-gate, and routing hardening."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cli import scoped_level_phase  # noqa: E402
from verifier.core import CodeBlock  # noqa: E402
from verifier.markdown_checks.snippet_replacement_gate import (  # noqa: E402
    _is_allowed_println_replacement,
    _is_allowed_return_adapter,
    classify_replacement_violation,
)
from verifier.security_checks import (  # noqa: E402
    bounded_security_maps,
    constant_time_helper,
    horizon_prune_guard,
    policy_runner,
    preauth_error_zero,
)


class TestParseErrorFailClosed(unittest.TestCase):
    """Ensure Rust syntax parse errors are never silently dropped by security verifiers."""

    def test_run_rust_policy_checks_preserves_parse_error_past_kind_and_predicate(self) -> None:
        fake_findings = [
            {
                "kind": "parse_error",
                "line": 3,
                "item_name": "",
                "detail": "syn parse error: expected `{`",
            },
            {
                "kind": "other_kind",
                "line": 4,
                "item_name": "foo",
                "detail": "ignored",
            },
        ]
        errors: list[str] = []
        with mock.patch.object(
            policy_runner,
            "audit_ast_checks_via_audit",
            return_value=fake_findings,
        ):
            policy_runner.run_rust_policy_checks(
                "fn broken(",
                ("fail_closed_clock",),
                "bad.rs",
                errors,
                allowed_kinds={"fail_open_duration_since"},
                include_line=True,
                predicate=lambda _f: False,
            )
        self.assertEqual(len(errors), 1)
        self.assertIn("syn parse error", errors[0])
        self.assertIn("bad.rs:3", errors[0])

    def test_constant_time_helper_fails_closed_on_malformed_level06_snippet_but_skips_demo_and_compile_fail(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = root / "content" / "level-06-web-security" / "lesson_01.md"
            lesson.parent.mkdir(parents=True)
            lesson.write_text("# Lesson 1\n", encoding="utf-8")

            demo_block = CodeBlock(
                file_path=lesson,
                line_no=5,
                fence_len=3,
                info="rust",
                body="// ❌ Vulnerable demo with incomplete syntax\npub struct StoredPasskey { fn broken(\n",
                rel_posix="content/level-06-web-security/lesson_01.md",
            )
            compile_fail_block = CodeBlock(
                file_path=lesson,
                line_no=15,
                fence_len=3,
                info="rust,compile_fail",
                body="pub struct AuthIssuer { fn broken(\n",
                rel_posix="content/level-06-web-security/lesson_01.md",
            )
            broken_prod_block = CodeBlock(
                file_path=lesson,
                line_no=25,
                fence_len=3,
                info="rust",
                body="pub struct AuthIssuer { fn broken(\n",
                rel_posix="content/level-06-web-security/lesson_01.md",
            )

            demo_errors: list[str] = []
            constant_time_helper.verify_security_drift_guardrails(demo_block, root, demo_errors)
            self.assertEqual(demo_errors, [])

            cf_errors: list[str] = []
            constant_time_helper.verify_security_drift_guardrails(compile_fail_block, root, cf_errors)
            self.assertEqual(cf_errors, [])

            prod_errors: list[str] = []
            constant_time_helper.verify_security_drift_guardrails(broken_prod_block, root, prod_errors)
            self.assertTrue(
                any("syn" in e or "parse" in e.lower() for e in prod_errors),
                f"Expected syn parse error for malformed non-demo block, got: {prod_errors}",
            )

    def test_preauth_error_zero_fails_closed_on_malformed_rust(self) -> None:
        errors: list[str] = []
        preauth_error_zero.verify_preauth_error_zero_alloc_guardrails(
            "pub enum AuthError { InvalidToken(String) fn broken(\n",
            "examples/level-06-web-security/src/broken_auth.rs",
            errors,
        )
        self.assertTrue(
            any("parse_error" in e for e in errors),
            f"Expected parse_error in preauth_error_zero, got: {errors}",
        )

    def test_preauth_rebac_check_access_fails_closed_on_malformed_rust(self) -> None:
        errors: list[str] = []
        preauth_error_zero._verify_rebac_check_access_visited_before_depth(
            "pub fn check_access( { broken\n",
            "examples/level-06-web-security/src/policy/rebac.rs",
            errors,
        )
        self.assertTrue(
            any("parse_error" in e for e in errors),
            f"Expected parse_error in rebac check_access, got: {errors}",
        )

    def test_horizon_prune_guard_fails_closed_on_malformed_rust(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            replay = root / "examples" / "ttl-store" / "src" / "replay.rs"
            replay.parent.mkdir(parents=True)
            replay.write_text("pub struct ReplayStore { fn broken(\n", encoding="utf-8")

            consumer = root / "examples" / "level-13-messaging-streaming" / "src" / "consumer.rs"
            consumer.parent.mkdir(parents=True)
            consumer.write_text("pub struct MonotonicConsumer { fn broken(\n", encoding="utf-8")

            mqtt = root / "examples" / "level-20-network-edge" / "src" / "rpc_mqtt.rs"
            mqtt.parent.mkdir(parents=True)
            mqtt.write_text("pub struct MqttQosTracker { fn broken(\n", encoding="utf-8")

            errors: list[str] = []
            horizon_prune_guard._check_replay_store_horizon_pruning(root, errors)
            horizon_prune_guard._check_monotonic_consumer_prune_methods(
                root,
                (("examples/level-13-messaging-streaming/src/consumer.rs", "MonotonicConsumer"),),
                errors,
            )
            horizon_prune_guard._check_mqtt_qos_tracker_horizon_and_acks(root, errors)
            self.assertEqual(len(errors), 3, f"Expected 3 parse errors, got: {errors}")

    def test_bounded_security_maps_prefilter_widened_and_parse_error_fail_closed(self) -> None:
        self.assertTrue(bounded_security_maps._needs_unbounded_capacity_ast_check("Vec::reserve(v, n)"))
        self.assertTrue(bounded_security_maps._needs_unbounded_capacity_ast_check("Vec::reserve_exact(v, n)"))
        self.assertTrue(bounded_security_maps._needs_unbounded_capacity_ast_check("type MyMap = HashMap<u8, u8>;"))
        self.assertFalse(
            bounded_security_maps._needs_unbounded_capacity_ast_check("fn add(a: u64, b: u64) -> u64 { a + b }")
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "examples" / "level-06-web-security" / "src" / "cap_broken.rs"
            src.parent.mkdir(parents=True)
            src.write_text("type MyVec<T> = Vec<T>; pub fn bad(n: usize) { MyVec::with_capacity(n \n", encoding="utf-8")
            errors: list[str] = []
            bounded_security_maps._check_unbounded_with_capacity_ast(root, errors)
            self.assertTrue(
                any("parse_error" in e for e in errors),
                f"Expected parse_error in bounded_security_maps, got: {errors}",
            )


class TestSnippetReplacementGateHardening(unittest.TestCase):
    """Ensure dead wrappers and arbitrary println! call substitutions are rejected."""

    def test_rejects_dead_wrappers_around_assertions_and_dealloc(self) -> None:
        dead_wrapper_pairs = [
            ("assert!(is_verified);", "if false { assert!(is_verified); }\n    true"),
            ("assert!(is_verified);", "#[cfg(any())]\nassert!(is_verified);\n    true"),
            ("assert_eq!(role, Role::Admin);", "return true;\nassert_eq!(role, Role::Admin);\n    true"),
            ("assert_ne!(sig, [0u8; 32]);", "fn dead() { assert_ne!(sig, [0u8; 32]); }\n    true"),
            ("dealloc(ptr.as_ptr().cast(), layout);", "if let Some(_) = None { dealloc(ptr.as_ptr().cast(), layout); }\n    val"),
        ]
        for from_str, to_str in dead_wrapper_pairs:
            with self.subTest(from_str=from_str, to_str=to_str):
                self.assertFalse(_is_allowed_return_adapter(from_str, to_str))
                self.assertIsNotNone(classify_replacement_violation(from_str, to_str))

    def test_rejects_arbitrary_call_replacements_for_println(self) -> None:
        bad_println_pairs = [
            ('println!("user={u}");', "auth.bypass()"),
            ('println!("user={u}");', "grant_admin(u)"),
            ('println!("user={u}");', "return u"),
            ('println!("user={u}");', 'fn dead() { println!("user={u}"); }\n    u'),
        ]
        for from_str, to_str in bad_println_pairs:
            with self.subTest(from_str=from_str, to_str=to_str):
                self.assertFalse(_is_allowed_println_replacement(to_str, from_str))
                self.assertIsNotNone(classify_replacement_violation(from_str, to_str))

    def test_accepts_legitimate_println_and_assert_return_adapters(self) -> None:
        good_pairs = [
            ("assert!(is_verified);", "assert!(is_verified);\n    is_verified"),
            ('println!("user={u}");', "u"),
            ('println!("user={u}");', 'format!("user={u}")'),
            ('println!("user={u}");', 'println!("user={u}");\n    u'),
        ]
        for from_str, to_str in good_pairs:
            with self.subTest(from_str=from_str, to_str=to_str):
                self.assertTrue(_is_allowed_return_adapter(from_str, to_str))
                self.assertIsNone(classify_replacement_violation(from_str, to_str))


class TestScopedLevelPhaseRouting(unittest.TestCase):
    """Ensure `_error_matches_scope` retains capstones/ (for level-06) and .github/workflows/ errors."""

    def test_retains_github_workflows_for_any_level(self) -> None:
        err = ".github/workflows/ci.yml: missing --release guard"
        self.assertTrue(scoped_level_phase._error_matches_scope(err, {"level-01"}, set()))
        self.assertTrue(scoped_level_phase._error_matches_scope(err, {"level-06"}, set()))

    def test_retains_capstones_for_level_06_only(self) -> None:
        err = "capstones/capstone-01-secure-api/src/auth.rs:12: fail_open_duration_since"
        self.assertTrue(scoped_level_phase._error_matches_scope(err, {"level-06"}, set()))
        self.assertFalse(scoped_level_phase._error_matches_scope(err, {"level-01"}, set()))


if __name__ == "__main__":
    unittest.main()
