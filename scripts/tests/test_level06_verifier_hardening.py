"""Isolated fast-tier regression tests for Level 6 verifier and scoped-check hardening."""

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
from verifier.markdown_checks.snippet_replacement_gate import (  # noqa: E402
    _is_allowed_return_adapter,
    classify_replacement_violation,
)
from verifier.rust_audit.ast_cache import canonical_ast_cache_key_for_check  # noqa: E402
from verifier.security_checks.fail_closed_clock_guard import (  # noqa: E402
    verify_fail_closed_clock_and_instant_guard,
)
from verifier.security_checks.level06_crate_hygiene import (  # noqa: E402
    verify_level06_crate_hygiene,
)
from verifier.security_checks.monotonic_replay_guard import (  # noqa: E402
    verify_monotonic_replay_watermark_guard,
)


class TestSnippetReturnAdapterHardening(unittest.TestCase):
    """Ensure `_is_allowed_return_adapter` blocks destructive assertion/dealloc/multi-stmt bypasses."""

    def test_rejects_security_assert_and_noop_replacements(self) -> None:
        forbidden_pairs = [
            ("assert!(is_verified);", "()"),
            ("assert_eq!(role, Role::Admin);", "()"),
            ("assert_ne!(sig, [0u8; 32]);", "();"),
            ("dealloc(ptr.as_ptr().cast(), layout);", "()"),
            ('println!("debug");', "()"),
            ('println!("debug");', "{ () }"),
            ('println!("a");\nassert!(is_verified);', "()"),
            ('println!("a");\nassert!(is_verified);', 'println!("a");\n42'),
            ("assert!(is_verified);", "true"),
            ("assert_eq!(a, b);", "assert_eq!(a, b);"),
            ("assert_eq!(a, b);", "assert_eq!(a, b);\n()"),
        ]
        for from_str, to_str in forbidden_pairs:
            with self.subTest(from_str=from_str, to_str=to_str):
                self.assertFalse(_is_allowed_return_adapter(from_str, to_str))
                self.assertIsNotNone(classify_replacement_violation(from_str, to_str))

    def test_accepts_legitimate_single_statement_return_adapters(self) -> None:
        allowed_pairs = [
            ("assert!(high.valve.is_open);", "assert!(high.valve.is_open);\n    high.valve.is_open"),
            ("assert_eq!(timer.0, 10);", "assert_eq!(timer.0, 10);\n    timer.0"),
            (
                "dealloc(ptr.as_ptr().cast(), layout);\n    }",
                "dealloc(ptr.as_ptr().cast(), layout);\n        (stack_val, heap_val)\n    }",
            ),
            ('println!("x={x}");', "x"),
            ('println!("a={a}");', 'println!("a={a}");\n    a'),
        ]
        for from_str, to_str in allowed_pairs:
            with self.subTest(from_str=from_str, to_str=to_str):
                self.assertTrue(_is_allowed_return_adapter(from_str, to_str))
                self.assertIsNone(classify_replacement_violation(from_str, to_str))


class TestFailClosedClockGuardHardening(unittest.TestCase):
    """Ensure fail-closed clock guard catches all four fail-open patterns and scans exercises/."""

    def test_catches_all_four_patterns_across_examples_and_exercises(self) -> None:
        cases = [
            (
                "examples/level-06-web-security/src/clock_a.rs",
                "fn t() -> u64 { SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs() }\n",
            ),
            (
                "examples/level-06-web-security/src/clock_b.rs",
                "fn t() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_else(|_| Duration::ZERO).as_secs() }\n",
            ),
            (
                "exercises/ex-06-web-security/src/clock_c.rs",
                "fn t() -> u64 { SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs()) }\n",
            ),
            (
                "exercises/ex-06-web-security/src/clock_d.rs",
                "fn t() -> u64 { SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).ok().unwrap_or_default().as_secs() }\n",
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for rel, content in cases:
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            errors: list[str] = []
            verify_fail_closed_clock_and_instant_guard(root, errors)
            for rel, _ in cases:
                self.assertTrue(
                    any(e.startswith(f"{rel}:") for e in errors),
                    f"Expected fail-closed-clock-guard finding for {rel}, got {errors}",
                )

    def test_allows_fail_closed_clock_propagation_in_exercises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            path = root / "exercises" / "ex-06-web-security" / "src" / "clean_clock.rs"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                "fn now() -> Result<u64, ClockErr> {\n"
                "    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).map_err(|_| ClockErr)\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_fail_closed_clock_and_instant_guard(root, errors)
            self.assertEqual(errors, [])


class TestMonotonicReplayAndZeroizeHardening(unittest.TestCase):
    """Ensure monotonic replay guard catches &'a self + arbitrary watermark field names, and crate hygiene catches generic fn zeroize<T>."""

    def test_catches_explicit_lifetime_self_and_arbitrary_watermark_field_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            api_keys = root / "examples" / "level-05-web-db" / "src" / "api_keys.rs"
            api_keys.parent.mkdir(parents=True, exist_ok=True)
            api_keys.write_text(
                "pub struct ApiKeyStore {\n"
                "    tracker: AtomicMonotonicWatermark,\n"
                "}\n"
                "impl ApiKeyStore {\n"
                "    pub fn verify_token<'a>(&'a self, now: u64) -> u64 {\n"
                "        self.tracker.effective_now(now)\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, errors)
            self.assertTrue(
                any("read-only `.current()` / `.effective_now(...)`" in e for e in errors),
                f"Expected read-only watermark finding for `&'a self` + `self.tracker`, got {errors}",
            )

    def test_catches_generic_adhoc_zeroize_fn_in_ex06(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            scoped = root / "exercises" / "ex-06-web-security" / "src" / "modern_auth" / "scoped_token.rs"
            scoped.parent.mkdir(parents=True, exist_ok=True)
            scoped.write_text(
                "pub fn zeroize<T>(buf: &mut [T]) { let _ = buf; }\n"
                "pub fn zeroize<'a, T: Copy>(buf: &'a mut [T]) { let _ = buf; }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            zeroize_errs = [e for e in errors if "ad-hoc `fn zeroize(...)`" in e]
            self.assertEqual(len(zeroize_errs), 2, f"Expected 2 generic fn zeroize errors, got {errors}")


class TestAstCacheKeyIsolation(unittest.TestCase):
    """Ensure `canonical_ast_cache_key_for_check` preserves `skip_cfg_test` for every check."""

    def test_skip_cfg_test_never_collides_for_previously_collapsed_checks(self) -> None:
        canon = "fn sample() {}"
        for check in ("jwt", "auth_extractor", "session_auth", "provenance", "typestate"):
            for crate_id in (None, "examples/level-06-web-security"):
                with self.subTest(check=check, crate_id=crate_id):
                    k_false = canonical_ast_cache_key_for_check(
                        canon, check, False, True, False, crate_id
                    )
                    k_true = canonical_ast_cache_key_for_check(
                        canon, check, False, True, True, crate_id
                    )
                    self.assertNotEqual(k_false, k_true)
                    self.assertFalse(k_false[3])
                    self.assertTrue(k_true[3])


class TestScopedLevelPhaseParity(unittest.TestCase):
    """Ensure `_error_matches_scope` admits workspace manifests and scoped parity runs all 9 guards."""

    def test_error_matches_scope_admits_workspace_manifests_and_rejects_other_levels(self) -> None:
        norm = {"level-06"}
        crates = {"level-06-web-security", "ex-06-web-security"}
        self.assertTrue(
            scoped_level_phase._error_matches_scope(
                "examples/Cargo.toml:1: bincode-ban lint: forbidden dependency", norm, crates
            )
        )
        self.assertTrue(
            scoped_level_phase._error_matches_scope(
                "exercises/Cargo.toml:1: workspace-manifest-hygiene lint: bad config", norm, crates
            )
        )
        self.assertFalse(
            scoped_level_phase._error_matches_scope(
                "examples/level-01-basics/src/lib.rs:10: unrelated error", norm, crates
            )
        )
        self.assertFalse(
            scoped_level_phase._error_matches_scope(
                "level-01-basics/01-intro.md:5: unrelated lesson error", norm, crates
            )
        )

    def test_scoped_level06_parity_guards_invokes_all_nine_repo_guards(self) -> None:
        guard_names = (
            "verify_lesson_prose_symbol_drift",
            "verify_exercise_test_counts",
            "verify_example_error_enums_non_exhaustive",
            "check_sloc_ceilings_zero_slack",
            "verify_drill_comment_spoilers",
            "verify_workspace_manifest_hygiene",
            "verify_guard_stack_hygiene",
            "verify_verifier_meta_lint",
            "verify_primitives_boilerplate_guard",
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples").mkdir()
            (root / "exercises").mkdir()
            errors: list[str] = []
            patches = {}
            for name in guard_names:
                if name == "check_sloc_ceilings_zero_slack":
                    patches[name] = mock.patch.object(scoped_level_phase, name, return_value=[])
                else:
                    patches[name] = mock.patch.object(scoped_level_phase, name, return_value=None)
            with mock.patch.object(
                scoped_level_phase,
                "verify_no_option_unwrap_or_default_in_typestate_builders",
                return_value=None,
            ):
                mocks = {name: p.start() for name, p in patches.items()}
                try:
                    scoped_level_phase._run_scoped_level06_parity_guards(
                        root, [], {"level-06"}, {"ex-06-web-security"}, errors
                    )
                finally:
                    for p in patches.values():
                        p.stop()
            for name, m in mocks.items():
                self.assertEqual(
                    m.call_count, 1, f"Expected `{name}` to be called once in scoped parity guards"
                )


class TestHardenedPythonVerifiers(unittest.TestCase):
    """Adversarial negative tests for the five hardened Python security/markdown verifiers."""

    def test_fail_closed_clock_guard_rejects_match_map_add_assign_and_nested_examples(self) -> None:
        from verifier.security_checks.fail_closed_clock_guard import (
            verify_fail_closed_clock_and_instant_guard,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_file = root / "examples" / "level-04-tokio" / "examples" / "wal.rs"
            ex_file.parent.mkdir(parents=True)
            ex_file.write_text(
                "use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};\n"
                "pub fn bypass_match() -> u64 {\n"
                "    match SystemTime::now().duration_since(UNIX_EPOCH) {\n"
                "        Ok(d) => d.as_secs(),\n"
                "        Err(_) => 0,\n"
                "    }\n"
                "}\n"
                "pub fn bypass_map() -> u64 {\n"
                "    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)\n"
                "}\n"
                "pub fn bypass_add_assign(mut t: Instant) -> Instant {\n"
                "    t += Duration::from_secs(5);\n"
                "    t\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_fail_closed_clock_and_instant_guard(root, errors)
            self.assertGreaterEqual(len(errors), 3, errors)
            self.assertTrue(any("examples/wal.rs" in e for e in errors), errors)

    def test_monotonic_replay_guard_rejects_phantom_decoy_unobserved_self_and_ufcs_saturating_add(self) -> None:
        from verifier.security_checks.monotonic_replay_guard import (
            _file_uses_required_type,
            _has_saturating_deadline,
            _sanitize_production_rust,
            _struct_embeds_field_type,
            _verify_atomic_self_verification_watermark_guard,
        )

        decoy = (
            "use std::marker::PhantomData;\n"
            "pub struct FakeStore { _m: PhantomData<MonotonicWatermark> }\n"
        )
        prod_decoy = _sanitize_production_rust(decoy)
        self.assertFalse(_file_uses_required_type(decoy, prod_decoy, "MonotonicWatermark"))
        self.assertFalse(_struct_embeds_field_type(decoy, prod_decoy, "FakeStore", "MonotonicWatermark"))
        self.assertTrue(
            _has_saturating_deadline("let exp = u64::saturating_add(now_unix, ttl_secs);")
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "examples" / "level-05-web-db" / "src" / "api_keys.rs"
            target.parent.mkdir(parents=True)
            target.write_text(
                "pub struct ApiKeyStore { clock_watermark: AtomicMonotonicWatermark }\n"
                "impl ApiKeyStore {\n"
                "    pub fn check_key(&self, now_unix: u64) -> bool {\n"
                "        self.clock_watermark.effective_now(now_unix) > 0\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            _verify_atomic_self_verification_watermark_guard(root, errors)
            self.assertTrue(any("api_keys.rs" in e and ".observe(" in e for e in errors), errors)

    def test_auth_extractor_and_policy_aliases_catch_generics_tuples_core_bool_and_closure_decoys(self) -> None:
        from verifier.security_checks import verify_policy_struct_encapsulation_guardrails
        from verifier.security_checks.policy_alias_helpers import (
            contains_raw_bool_type,
            has_non_recursive_evaluate_abac_delegation,
            strip_dead_false_branches,
        )

        self.assertTrue(contains_raw_bool_type("flag: core::primitive::bool", is_tuple=False))
        self.assertTrue(contains_raw_bool_type("(pub core::primitive::bool)", is_tuple=True))
        self.assertFalse(
            has_non_recursive_evaluate_abac_delegation(
                strip_dead_false_branches("let _decoy = || { evaluate_abac(); };\nOk(())"),
                None,
            )
        )
        src = (
            "pub struct AuthPolicy<T> { pub allow_all: core::primitive::bool, pub tag: T }\n"
            "pub struct AuthConfig(pub core::primitive::bool);\n"
        )
        errors: list[str] = []
        verify_policy_struct_encapsulation_guardrails(src, "examples/level-06-web-security/src/demo.rs", errors)
        self.assertGreaterEqual(len(errors), 2, errors)

    def test_level06_crate_hygiene_resolves_const_array_len_and_scans_ex06_modern_auth(self) -> None:
        from verifier.security_checks.level06_crate_hygiene import verify_level06_crate_hygiene

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex_auth = root / "exercises" / "ex-06-web-security" / "src" / "modern_auth.rs"
            ex_auth.parent.mkdir(parents=True)
            ex_auth.write_text(
                "use std::collections::HashMap;\n"
                "const DIGEST_LEN: usize = 8;\n"
                "pub struct WeakDigest { bytes: [u8; DIGEST_LEN] }\n"
                "pub struct Store { seen: HashMap<String, u64> }\n"
                "pub fn zeroize(buf: &mut [u8]) { buf.fill(0); }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertTrue(any("[u8; 8]" in e for e in errors), errors)
            self.assertTrue(any("HashMap" in e for e in errors), errors)
            self.assertTrue(any("fn zeroize" in e for e in errors), errors)

    def test_snippet_replacement_gate_rejects_sig_drift_println_drop_and_dead_assert_wrappers(self) -> None:
        from verifier.markdown_checks.snippet_replacement_gate import (
            _is_allowed_entrypoint_rename,
            classify_replacement_violation,
        )

        self.assertFalse(
            _is_allowed_entrypoint_rename("fn main() {", "pub(crate) fn main(x: u32) {")
        )
        self.assertFalse(
            _is_allowed_entrypoint_rename("fn helper() {", "pub(crate) fn helper() {")
        )
        self.assertIsNotNone(
            classify_replacement_violation('println!("hi");', "let _ = 42;")
        )
        self.assertIsNotNone(
            classify_replacement_violation(
                "assert_eq!(1, 1);", "if false { assert_eq!(1, 1); }"
            )
        )
        self.assertIsNotNone(
            classify_replacement_violation(
                "assert!(ok);", "while false { assert!(ok); }"
            )
        )


class TestLevel06F6ToF10Hardening(unittest.TestCase):
    """Regression tests for Level 6 verifier hardening items F6-F10."""

    def test_f6_snippet_replacement_gate_blocks_comments_closures_const_false_and_println_injection(self) -> None:
        rejected = [
            ("assert!(ok);", "// assert!(ok);\ntrue"),
            ("assert!(ok);", "/* assert!(ok); */\ntrue"),
            ("assert!(ok);", "let _f = || { assert!(ok); };\ntrue"),
            ("assert!(ok);", "if !true { assert!(ok); }\ntrue"),
            ("assert!(ok);", "if 1 == 2 { assert!(ok); }\ntrue"),
            ('println!("x");', 'format!("x"); bypass_auth()'),
            ('println!("x");', 'let out = format!("x"); evil = 1;'),
            ('println!("x");', 'let _ = format!("x");'),
        ]
        for from_str, to_str in rejected:
            with self.subTest(from_str=from_str, to_str=to_str):
                self.assertIsNotNone(
                    classify_replacement_violation(from_str, to_str),
                    f"Expected rejection for {from_str!r} -> {to_str!r}",
                )
        self.assertIsNone(classify_replacement_violation('println!("x");', 'let out = format!("x");'))
        self.assertIsNone(classify_replacement_violation("assert!(ok);", "assert!(ok);\ntrue"))

    def test_f7_security_checks_fail_closed_on_parse_error(self) -> None:
        from verifier.security_checks.auth_extractor_encapsulation import (
            verify_primitive_security_policy_enums_and_issuer_guardrails,
        )
        from verifier.security_checks.level06_crate_hygiene import (
            _check_ex06_auth_secret_and_ttl_hygiene,
            _check_removed_jwt_policy_strict_in_doctests,
        )
        from verifier.security_checks.monotonic_replay_guard import (
            _verify_atomic_self_verification_watermark_guard,
        )

        broken = "pub fn broken( { let x = ;"
        e_auth: list[str] = []
        verify_primitive_security_policy_enums_and_issuer_guardrails(
            broken, "examples/level-06-web-security/src/broken.rs", e_auth
        )
        self.assertTrue(any("parse_error" in e for e in e_auth), e_auth)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            p_doc = root / "examples" / "level-06-web-security" / "src" / "jwt.rs"
            p_doc.parent.mkdir(parents=True)
            p_doc.write_text("/// JwtValidationPolicy::strict()\n" + broken, encoding="utf-8")
            e_doc: list[str] = []
            _check_removed_jwt_policy_strict_in_doctests(root, e_doc)
            self.assertTrue(any("parse_error" in e for e in e_doc), e_doc)

            p_ex = root / "exercises" / "ex-06-web-security" / "src" / "modern_auth" / "webauthn_totp.rs"
            p_ex.parent.mkdir(parents=True)
            p_ex.write_text(broken, encoding="utf-8")
            e_ex: list[str] = []
            _check_ex06_auth_secret_and_ttl_hygiene(root, e_ex)
            self.assertTrue(any("parse_error" in e for e in e_ex), e_ex)

            p_clk = root / "examples" / "level-06-web-security" / "src" / "clock_broken.rs"
            p_clk.write_text("// UNIX_EPOCH\n" + broken, encoding="utf-8")
            e_clk: list[str] = []
            verify_fail_closed_clock_and_instant_guard(root, e_clk)
            self.assertTrue(any("parse_error" in e for e in e_clk), e_clk)

            p_mono = root / "examples" / "level-05-web-db" / "src" / "api_keys.rs"
            p_mono.parent.mkdir(parents=True)
            p_mono.write_text(broken, encoding="utf-8")
            e_mono: list[str] = []
            _verify_atomic_self_verification_watermark_guard(root, e_mono)
            self.assertTrue(any("parse_error" in e for e in e_mono), e_mono)

    def test_f8_webauthn_totp_is_in_ex06_hardened_auth_hygiene_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "exercises" / "ex-06-web-security" / "src" / "modern_auth" / "webauthn_totp.rs"
            target.parent.mkdir(parents=True)
            target.write_text(
                "use std::collections::HashMap;\n"
                "pub struct TotpStore { seen: HashMap<String, u64> }\n"
                "pub fn zeroize(buf: &mut [u8]) { buf.fill(0); }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_level06_crate_hygiene(root, errors)
            self.assertTrue(any("webauthn_totp.rs" in e and "HashMap" in e for e in errors), errors)
            self.assertTrue(any("webauthn_totp.rs" in e and "fn zeroize" in e for e in errors), errors)

    def test_f9_scoped_rust_file_static_guards_enforces_binding_clarity(self) -> None:
        src = "pub fn parse_smuggle(s: &str) -> bool { let _unused = s.len(); true }\n"
        rel = "examples/level-06-web-security/src/protocol/smuggling.rs"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rs_file = root / rel
            rs_file.parent.mkdir(parents=True)
            rs_file.write_text(src, encoding="utf-8")
            with mock.patch.object(
                scoped_level_phase,
                "verify_rust_file_binding_clarity",
                wraps=scoped_level_phase.verify_rust_file_binding_clarity,
            ) as spy:
                errors: list[str] = []
                scoped_level_phase.run_rust_file_static_guards(
                    rs_file, src, root, errors, rel_posix=rel
                )
                self.assertEqual(spy.call_count, 1)

    def test_f10_scoped_markdown_repo_rules_includes_level_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lvl = root / "level-06-web-and-application-security"
            lvl.mkdir()
            readme = lvl / "README.md"
            lesson = lvl / "01-intro.md"
            readme.write_text("# Level 6\n", encoding="utf-8")
            lesson.write_text("# Lesson 1\n", encoding="utf-8")
            captured: list[list[pathlib.Path]] = []

            def _record_dispatch(
                _r: pathlib.Path,
                _e: list[str],
                *,
                all_files: list[pathlib.Path],
                **_kw: object,
            ) -> None:
                captured.append(list(all_files))

            with mock.patch.object(
                scoped_level_phase, "dispatch_repo_markdown_rules", side_effect=_record_dispatch
            ):
                errors: list[str] = []
                scoped_level_phase._run_scoped_markdown_repo_rules(
                    root, [lesson], {"level-06"}, {"level-06-web-security"}, errors
                )
            self.assertGreaterEqual(len(captured), 1)
            self.assertIn(readme, captured[0])
            self.assertIn(lesson, captured[0])


if __name__ == "__main__":
    unittest.main()
