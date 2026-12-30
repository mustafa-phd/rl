"""Wave 38C negative regression tests for Level 6 crate discovery, scoped monotonic guards,
static security guard hardening, and the updated 30-exercise diagnostic."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.cargo_checks.compile_fail_doctests import (  # noqa: E402
    _collect_and_verify_compile_fail_doctest_pins,
)
from verifier.cli.scoped_level_phase import (  # noqa: E402
    _matching_example_crate_dirs,
    _run_scoped_level06_parity_guards,
)
from verifier.core import LEVEL06_SHARED_CRATE_HINTS  # noqa: E402
from verifier.markdown_checks.level06_appendix_guards import (  # noqa: E402
    _has_strict_cookie_octet_guard,
    validate_upload_uses_sof_result,
)
from verifier.markdown_checks.level06_snippet_security import (  # noqa: E402
    verify_level06_snippet_security_guards,
)
from verifier.markdown_checks.level06_wave36_guards import (  # noqa: E402
    verify_l06_wave36_guards,
)
from verifier.markdown_checks.wave8c_pedagogy_guards import (  # noqa: E402
    _CORE_LEVEL_SHARED_DEP_CRATES,
    _verify_level_cargo_shared_crate_parity,
)
from verifier.security_checks import (  # noqa: E402
    _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES,
)
from verifier.security_checks.monotonic_replay_guard import (  # noqa: E402
    verify_monotonic_replay_watermark_guard,
)

_REPO_ROOT = _SCRIPTS_DIR.parent


def _check_l06_lesson(lesson_name: str, markdown: str) -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        path = root / "level-06-web-and-application-security" / lesson_name
        path.parent.mkdir(parents=True)
        errors: list[str] = []
        verify_level06_snippet_security_guards(path, markdown, root, errors)
        return errors


class TestWave38CLevel06CrateDiscoveryAndScoping(unittest.TestCase):
    def test_level06_shared_crate_hints_and_preauth_prefixes_include_new_crates(self) -> None:
        self.assertIn("session-primitives", LEVEL06_SHARED_CRATE_HINTS)
        self.assertIn("idempotency-primitives", LEVEL06_SHARED_CRATE_HINTS)
        for crate in LEVEL06_SHARED_CRATE_HINTS:
            self.assertIn(f"examples/{crate}/src/", _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES)

    def test_core_level_shared_dep_crates_include_new_crates_and_exclude_test_harnesses(self) -> None:
        self.assertIn("session-primitives", _CORE_LEVEL_SHARED_DEP_CRATES)
        self.assertIn("idempotency-primitives", _CORE_LEVEL_SHARED_DEP_CRATES)
        for excluded in ("rl-alloc-counter", "rl-snippet-harness", "rl-test-utils"):
            self.assertNotIn(excluded, _CORE_LEVEL_SHARED_DEP_CRATES)

    def test_dynamic_cargo_shared_crate_parity_discovers_future_crates_and_skips_harnesses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            examples = root / "examples"
            (examples / "level-06-web-security").mkdir(parents=True)
            (examples / "Cargo.toml").write_text(
                '[workspace]\nmembers = [\n'
                '    "level-06-web-security",\n'
                '    "future-security-primitives",\n'
                '    "rl-alloc-counter",\n'
                '    "rl-snippet-harness",\n'
                '    "rl-test-utils",\n'
                ']\n',
                encoding="utf-8",
            )
            (examples / "level-06-web-security" / "Cargo.toml").write_text(
                '[package]\nname = "level-06-web-security"\nversion = "0.1.0"\n'
                '[dependencies]\n'
                'future-security-primitives = { workspace = true }\n'
                'rl-alloc-counter = { workspace = true }\n'
                'rl-snippet-harness = { workspace = true }\n'
                'rl-test-utils = { workspace = true }\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            _verify_level_cargo_shared_crate_parity(
                examples,
                {"level-06": ("level-06-web-and-application-security", "No shared crate mention")},
                errors,
            )
            self.assertTrue(
                any("future-security-primitives" in e for e in errors),
                errors,
            )
            for excluded in ("rl-alloc-counter", "rl-snippet-harness", "rl-test-utils"):
                self.assertFalse(any(excluded in e for e in errors), errors)

    def test_scoped_only_level_06_discovers_session_and_idempotency_crates_and_doctests(self) -> None:
        matched_names = {d.name for d in _matching_example_crate_dirs(_REPO_ROOT, {"level-06"})}
        self.assertIn("session-primitives", matched_names)
        self.assertIn("idempotency-primitives", matched_names)

        errors: list[str] = []
        doctests = _collect_and_verify_compile_fail_doctest_pins(
            _REPO_ROOT, errors, only_levels={"level-06"}
        )
        self.assertEqual(errors, [])
        dt_crates = {
            dt.file_path.relative_to(_REPO_ROOT).parts[1]
            for dt in doctests
            if dt.file_path.relative_to(_REPO_ROOT).parts[0] == "examples"
        }
        self.assertIn("session-primitives", dt_crates)
        self.assertIn("idempotency-primitives", dt_crates)

    def test_scoped_level06_parity_runs_monotonic_replay_guard_for_l06_companions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Broken Level 6 + companion files AND a broken unrelated Level 20 file.
            files = {
                "examples/level-06-web-security/src/protocol/webhook.rs": "pub struct Webhook;\n",
                "examples/ttl-store/src/clock.rs": "pub struct PlainClock;\n",
                "examples/session-primitives/src/registry.rs": "pub struct BlindedSessionRegistry { raw: u64 }\n",
                "examples/idempotency-primitives/src/lib.rs": "pub struct IdempotencyCache;\n",
                "examples/level-20-network-edge/src/ip_link.rs": "pub struct NeighborCache { raw: u64 }\n",
            }
            for rel, content in files.items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            errors: list[str] = []
            _run_scoped_level06_parity_guards(
                root,
                lesson_files=[],
                norm_levels={"level-06"},
                scoped_crates={
                    "level-06-web-security",
                    "ttl-store",
                    "session-primitives",
                    "idempotency-primitives",
                },
                errors=errors,
            )
            for expected_rel in (
                "examples/level-06-web-security/src/protocol/webhook.rs",
                "examples/ttl-store/src/clock.rs",
                "examples/session-primitives/src/registry.rs",
                "examples/idempotency-primitives/src/lib.rs",
            ):
                self.assertTrue(
                    any(expected_rel in e and "monotonic-replay-guard" in e for e in errors),
                    f"expected scoped monotonic diagnostic for {expected_rel}, got: {errors}",
                )
            self.assertFalse(
                any("level-20-network-edge" in e for e in errors),
                f"unrelated level-20 diagnostic leaked into level-06 scope: {errors}",
            )


class TestWave38CStaticSecurityGuardBypasses(unittest.TestCase):
    def test_bypass1_sof_discard_rejects_wrapped_discards_and_unused_aliases(self) -> None:
        adversarial_cases = [
            "fn validate_upload(b: &[u8]) -> Result<(u32, u32), &'static str> { (jpeg_sof_dims(b)); Ok((1, 1)) }",
            "fn validate_upload(b: &[u8]) -> Result<(u32, u32), &'static str> { Some(jpeg_sof_dims(b)); Ok((1, 1)) }",
            "fn validate_upload(b: &[u8]) -> Result<(u32, u32), &'static str> { let _ = (jpeg_sof_dims(b)); Ok((1, 1)) }",
            "fn validate_upload(b: &[u8]) -> Result<(u32, u32), &'static str> { let _ = Some(jpeg_sof_dims(b)); Ok((1, 1)) }",
            "fn validate_upload(b: &[u8]) -> Result<(u32, u32), &'static str> { drop((jpeg_sof_dims(b))); Ok((1, 1)) }",
            "fn validate_upload(b: &[u8]) -> Result<(u32, u32), &'static str> { drop(Some(jpeg_sof_dims(b))); Ok((1, 1)) }",
            "fn validate_upload(b: &[u8]) -> Result<(u32, u32), &'static str> { let dims = jpeg_sof_dims(b)?; let alias = dims; Ok((1, 1)) }",
            "fn validate_upload(b: &[u8]) -> Result<(u32, u32), &'static str> { let dims = (jpeg_sof_dims(b)?); let a = dims; let b2 = a; let _ = b2; Ok((1, 1)) }",
        ]
        for snippet in adversarial_cases:
            with self.subTest(snippet=snippet):
                self.assertFalse(validate_upload_uses_sof_result(snippet), snippet)

        valid_case = (
            "fn validate_upload(b: &[u8]) -> Result<(u32, u32), &'static str> {\n"
            "    let (w, h) = jpeg_sof_dims(b)?;\n"
            "    if w > 4096 || h > 4096 { return Err(\"too large\"); }\n"
            "    Ok((w, h))\n"
            "}\n"
        )
        self.assertTrue(validate_upload_uses_sof_result(valid_case))

    def test_bypass2_cookie_octet_guard_rejects_disjunctions_and_dead_closures(self) -> None:
        strict_pat = "0x21 | 0x23..=0x2B | 0x2D..=0x39 | 0x3C..=0x5B | 0x5D..=0x7E"
        adversarial_cases = [
            f"fn rot(s: &str) -> bool {{ s.bytes().all(|b| matches!(b, {strict_pat}) || true) }}",
            f"fn rot(s: &str) -> bool {{ let _ = |b: u8| matches!(b, {strict_pat}); !s.is_empty() }}",
            f"fn rot(s: &str) -> bool {{ let dead = |b: u8| matches!(b, {strict_pat}); !s.is_empty() }}",
            f"fn rot(s: &str) -> bool {{ drop(|b: u8| matches!(b, {strict_pat})); !s.is_empty() }}",
            'fn rot(s: &str) -> bool { let _ = |b: u8| matches!(b, 0x21..=0x7E if !b"\\\",:;\\\\".contains(&b)); !s.is_empty() }',
        ]
        for snippet in adversarial_cases:
            with self.subTest(snippet=snippet):
                self.assertFalse(_has_strict_cookie_octet_guard(snippet), snippet)

        valid_case = f"fn rot(s: &str) -> bool {{ s.bytes().all(|b| matches!(b, {strict_pat})) }}"
        self.assertTrue(_has_strict_cookie_octet_guard(valid_case))

    def test_bypass3_string_literal_smuggling_rejected_in_level06_guards(self) -> None:
        # Lesson 6.6: decode_ascii_path( inside string literal must not satisfy guard
        l06_06 = (
            "## ملحق\n\n```rust\n"
            'fn classify_route(p: &str) -> bool { let _ = "decode_ascii_path("; p.starts_with("/metrics") }\n'
            "```\n"
        )
        errs_06 = _check_l06_lesson("06-infrastructure-dos-and-patch-bypass.md", l06_06)
        self.assertTrue(any("decode_ascii_path" in e for e in errs_06), errs_06)

        # Lesson 6.1: PrimaryVerifier / StepUpVerifier inside string literal must not satisfy guard
        l06_01 = (
            "## ملحق\n\n```rust\n"
            "mod auth_machine {\n"
            '    pub fn login(_pw: &[u8]) -> Option<()> { let _ = "PrimaryVerifier StepUpVerifier"; Some(()) }\n'
            "    pub fn step_up(_otp: &[u8]) -> Option<()> { Some(()) }\n"
            "}\n```\n"
        )
        errs_01 = _check_l06_lesson("01-authentication-identity-and-ato.md", l06_01)
        self.assertTrue(any("PrimaryVerifier" in e for e in errs_01), errs_01)

        # Lesson 6.1b: PasskeyStatus inside string literal must not satisfy guard
        l06_01b = (
            "## ملحق\n\n```rust\n"
            "struct CounterGuard { last: u32 }\n"
            'impl CounterGuard { fn check_counter(&mut self, _x: u32) -> Result<(), &\'static str> { let _ = "PasskeyStatus"; Ok(()) } }\n'
            "```\n"
        )
        errs_01b = _check_l06_lesson("01b-passkeys-argon2id-and-mfa-hardening.md", l06_01b)
        self.assertTrue(any("PasskeyStatus" in e for e in errs_01b), errs_01b)

        # Lesson 6.2: .chars().find( inside string literal must not satisfy TSV guard
        l06_02 = (
            "## ملحق\n\n```rust\n"
            'fn classify_tsv_cell(_s: &str) -> bool { let _ = ".chars().find("; true }\n'
            "```\n"
        )
        errs_02 = _check_l06_lesson("02-authorization-idor-and-data-exposure.md", l06_02)
        self.assertTrue(any(".chars().find" in e for e in errs_02), errs_02)

        # Lesson 6.5: SSRF tokens inside string literals must not satisfy guard
        l06_05 = (
            "## ملحق\n\n```rust\n"
            'fn is_public_ip(_ip: IpAddr) -> bool { let _ = "is_multicast() is_documentation() 100, 64..=127 0x2002 0x3fff"; true }\n'
            "```\n"
        )
        errs_05 = _check_l06_lesson("05-protocol-ssrf-and-request-smuggling.md", l06_05)
        self.assertTrue(any("is_multicast" in e for e in errs_05), errs_05)
        self.assertTrue(any("CGNAT" in e for e in errs_05), errs_05)
        self.assertTrue(any("0x2002" in e for e in errs_05), errs_05)

        # Lesson 6.5b: percent_decode_once( / decode_strict( inside string literals must not satisfy guard
        l06_05b = (
            "## ملحق\n\n```rust\n"
            'fn check_cache_deception(p: &str) -> Result<String, &\'static str> { let _ = "percent_decode_once("; Ok(p.into()) }\n'
            'fn canonicalize_query_full(p: &str) -> Result<String, &\'static str> { let _ = "decode_strict("; Ok(p.into()) }\n'
            "```\n"
        )
        errs_05b = _check_l06_lesson("05b-cache-poisoning-and-race-conditions.md", l06_05b)
        self.assertTrue(any("percent_decode_once" in e for e in errs_05b), errs_05b)
        self.assertTrue(any("decode_strict" in e for e in errs_05b), errs_05b)

    def test_bypass4_monotonic_replay_guard_rejects_comments_literals_and_cfg_test(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cases = {
                # Smuggled in line comment
                "examples/level-06-web-security/src/protocol/webhook.rs": (
                    "// MonotonicReplayStore\n"
                    "pub struct WebhookVerifier;\n"
                ),
                # Smuggled in string literal
                "examples/idempotency-primitives/src/lib.rs": (
                    'pub const NOTE: &str = "MonotonicWatermark";\n'
                    "pub struct IdempotencyStore;\n"
                ),
                # Smuggled in #[cfg(test)] and block comment inside struct body
                "examples/session-primitives/src/registry.rs": (
                    "pub struct BlindedSessionRegistry {\n"
                    "    /* MonotonicKeyedTtlStore */\n"
                    "    raw: u64,\n"
                    "}\n"
                    "#[cfg(test)]\n"
                    "mod tests {\n"
                    "    use ttl_store::MonotonicKeyedTtlStore;\n"
                    "}\n"
                ),
            }
            for rel, content in cases.items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, errors)
            self.assertTrue(
                any("webhook.rs" in e and "MonotonicReplayStore" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("idempotency-primitives/src/lib.rs" in e and "MonotonicWatermark" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("session-primitives/src/registry.rs" in e and "MonotonicKeyedTtlStore" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("BlindedSessionRegistry" in e and "embed a `MonotonicKeyedTtlStore` field" in e for e in errors),
                errors,
            )


class TestWave38CStaleExerciseCountDiagnostic(unittest.TestCase):
    def test_stale_27_exercises_diagnostic_reports_30_exercises(self) -> None:
        errors: list[str] = []
        verify_l06_wave36_guards(
            "README.md",
            "level-06-web-and-application-security/README.md",
            "هذا المختبر يضم 27 تمرين عملي.\n",
            (),
            errors,
        )
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("30 exercises", errors[0])
        self.assertNotIn("28 exercises", errors[0])

    def test_wave36_rejects_summary_fence_missing_blank_line_check_action_context_bool_and_literal_smuggling(
        self,
    ) -> None:
        from verifier.core import CodeBlock

        # 1. Missing blank line after </summary> before ```rust
        summary_md = "<details><summary>Stage 2</summary>\n```rust\nfn demo() {}\n```\n</details>\n"
        errs_sum: list[str] = []
        verify_l06_wave36_guards(
            "02b-rbac-abac-rebac-and-policy-engines.md",
            "level-06-web-and-application-security/02b-rbac-abac-rebac-and-policy-engines.md",
            summary_md,
            (),
            errs_sum,
        )
        self.assertTrue(any("</summary>" in e for e in errs_sum), errs_sum)

        # 2. Raw bool in check_action_context rejected, typed enums allowed
        bad_ctx = CodeBlock(
            file_path=pathlib.Path("02b.md"),
            line_no=10,
            end_line=14,
            info="rust",
            fence_len=3,
            body="fn check_action_context(mfa_verified: bool, in_window: bool) -> Result<(), ()> { Ok(()) }",
        )
        errs_ctx: list[str] = []
        verify_l06_wave36_guards(
            "02b-rbac-abac-rebac-and-policy-engines.md",
            "level-06-web-and-application-security/02b-rbac-abac-rebac-and-policy-engines.md",
            "",
            (bad_ctx,),
            errs_ctx,
        )
        self.assertTrue(any("check_action_context" in e for e in errs_ctx), errs_ctx)

        # 3. String literal smuggling in Wave 36 guards must NOT satisfy checks
        lit_05c = CodeBlock(
            file_path=pathlib.Path("05c.md"),
            line_no=10,
            end_line=14,
            info="rust",
            fence_len=3,
            body='fn decode_percent_once(s: &str) -> Option<u8> { let _ = "is_ascii_hexdigit()"; u8::from_str_radix(s, 16).ok() }',
        )
        errs_05c: list[str] = []
        verify_l06_wave36_guards("05c-routing-webhooks-and-graphql-security.md", "05c.md", "", (lit_05c,), errs_05c)
        self.assertTrue(any("is_ascii_hexdigit" in e for e in errs_05c), errs_05c)

        lit_01b = CodeBlock(
            file_path=pathlib.Path("01b.md"),
            line_no=10,
            end_line=14,
            info="rust",
            fence_len=3,
            body='fn hash_password_argon2id(pepper_key: &[u8]) { let _ = "pepper_key.len() < 32"; }',
        )
        errs_01b: list[str] = []
        verify_l06_wave36_guards("01b-passkeys-argon2id-and-mfa-hardening.md", "01b.md", "", (lit_01b,), errs_01b)
        self.assertTrue(any("pepper_key.len() < 32" in e for e in errs_01b), errs_01b)

        lit_02b = CodeBlock(
            file_path=pathlib.Path("02b.md"),
            line_no=10,
            end_line=14,
            info="rust",
            fence_len=3,
            body='impl FromRequestParts<S> for P { async fn from_request_parts() { let user_id = 1; let _ = "user_id == 0"; } }',
        )
        errs_02b: list[str] = []
        verify_l06_wave36_guards("02b-rbac-abac-rebac-and-policy-engines.md", "02b.md", "", (lit_02b,), errs_02b)
        self.assertTrue(any("user_id == 0" in e for e in errs_02b), errs_02b)

    def test_monotonic_replay_rejects_dead_imports_and_auth_encap_rejects_option_bool(self) -> None:
        from verifier.security_checks.auth_extractor_encapsulation import (
            verify_primitive_security_policy_enums_and_issuer_guardrails,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wh = root / "examples" / "level-06-web-security" / "src" / "protocol" / "webhook.rs"
            wh.parent.mkdir(parents=True)
            wh.write_text(
                "use ttl_store::MonotonicReplayStore;\n"
                "struct WebhookNonceState { map: std::collections::HashMap<String, u64> }\n",
                encoding="utf-8",
            )
            idem = root / "examples" / "idempotency-primitives" / "src" / "lib.rs"
            idem.parent.mkdir(parents=True)
            idem.write_text(
                "use ttl_store::MonotonicWatermark;\n"
                "pub(crate) struct IdempotencyTables<D, V> { raw: std::marker::PhantomData<(D, V)> }\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_monotonic_replay_watermark_guard(root, errs)
            self.assertTrue(any("WebhookNonceState" in e for e in errs), errs)
            self.assertTrue(any("IdempotencyTables" in e for e in errs), errs)

        cors_errs: list[str] = []
        verify_primitive_security_policy_enums_and_issuer_guardrails(
            "impl CorsAllowOrigin { pub fn validate_with_credentials(raw: &str, cred: Option<bool>) {} }\n",
            "examples/authority-primitives/src/cors.rs",
            cors_errs,
        )
        self.assertTrue(any("CorsAllowOrigin::validate_with_credentials" in e for e in cors_errs), cors_errs)

    def test_wave42_tuple_struct_monotonic_missing_files_lifetime_bool_allowlist_and_wave36_tuples(
        self,
    ) -> None:
        from verifier.core import CodeBlock
        from verifier.security_checks.auth_extractor_encapsulation import (
            verify_primitive_security_policy_enums_and_issuer_guardrails,
            verify_session_auth_security_drift_guardrails,
            verify_starter_policy_struct_allowlist_paths,
        )
        from verifier.security_checks.monotonic_replay_guard import _extract_struct_body

        # 1) Tuple struct must stop at `;` and never bleed into a subsequent struct.
        tuple_src = (
            "use ttl_store::MonotonicReplayStore;\n"
            "pub struct WebhookNonceState(std::collections::HashMap<String, u64>);\n"
            "pub struct Unrelated { replay: MonotonicReplayStore }\n"
        )
        extracted = _extract_struct_body(tuple_src, "WebhookNonceState")
        self.assertIsNotNone(extracted)
        self.assertNotIn("MonotonicReplayStore", extracted or "")
        self.assertIsNone(_extract_struct_body("pub struct UnitState;\npub struct Next { a: u8 }\n", "UnitState"))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wh = root / "examples" / "level-06-web-security" / "src" / "protocol" / "webhook.rs"
            wh.parent.mkdir(parents=True)
            wh.write_text(tuple_src, encoding="utf-8")
            # Unused import only (no real usage anywhere in file).
            idem = root / "examples" / "idempotency-primitives" / "src" / "lib.rs"
            idem.parent.mkdir(parents=True)
            idem.write_text(
                "use ttl_store::MonotonicWatermark;\n"
                "pub struct IdempotencyTables { count: u64 }\n",
                encoding="utf-8",
            )
            errs: list[str] = []
            verify_monotonic_replay_watermark_guard(root, errs)
            self.assertTrue(any("WebhookNonceState" in e for e in errs), errs)
            self.assertTrue(any("idempotency-primitives/src/lib.rs" in e and "MonotonicWatermark" in e for e in errs), errs)

        # 2) Fail-closed missing ttl-store / api_keys files in full workspace.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "examples").mkdir(parents=True)
            (root / "examples" / "Cargo.toml").write_text('[workspace]\nmembers = []\n', encoding="utf-8")
            missing_errs: list[str] = []
            verify_monotonic_replay_watermark_guard(root, missing_errs)
            self.assertTrue(any("ttl-store/src/clock.rs" in e and "missing" in e for e in missing_errs), missing_errs)
            self.assertTrue(any("ttl-store/src/replay.rs" in e and "missing" in e for e in missing_errs), missing_errs)
            self.assertTrue(any("ttl-store/src/lib.rs" in e and "missing" in e for e in missing_errs), missing_errs)
            self.assertTrue(any("level-05-web-db/src/api_keys.rs" in e and "missing" in e for e in missing_errs), missing_errs)

        # 3) Lifetime-annotated bool refs in auth_extractor_encapsulation.py.
        for sig in (
            "pub fn verify_password_custom<'a>(ok: &'a bool) -> bool { *ok }\n",
            "pub fn verify_password_custom(ok: &'_ bool) -> bool { *ok }\n",
            "pub fn verify_password_custom<'a>(ok: Option<&'a mut bool>) -> bool { ok.is_some() }\n",
        ):
            auth_errs: list[str] = []
            verify_session_auth_security_drift_guardrails(sig, "auth.rs", auth_errs)
            self.assertTrue(any("raw `bool`" in e for e in auth_errs), (sig, auth_errs))

        cors_lt_errs: list[str] = []
        verify_primitive_security_policy_enums_and_issuer_guardrails(
            "impl CorsAllowOrigin { pub fn validate_with_credentials<'a>(raw: &str, cred: Option<&'a mut bool>) {} }\n",
            "examples/authority-primitives/src/cors.rs",
            cors_lt_errs,
        )
        self.assertTrue(any("CorsAllowOrigin::validate_with_credentials" in e for e in cors_lt_errs), cors_lt_errs)

        # 4) Stale allowlist path detection fails closed and real repo passes.
        real_allow_errs: list[str] = []
        verify_starter_policy_struct_allowlist_paths(_REPO_ROOT, real_allow_errs)
        self.assertEqual(real_allow_errs, [])

        fake_allow_errs: list[str] = []
        verify_starter_policy_struct_allowlist_paths(
            _REPO_ROOT,
            fake_allow_errs,
            allowlist=[("exercises/ex-guard-kit/src/ast/taint/value_taint.rs", "TaintQueryConfig")],
        )
        self.assertTrue(any("value_taint.rs" in e and "stale" in e for e in fake_allow_errs), fake_allow_errs)

        # 5) Wave 36 check_action_context balanced parens (tuple param) and Option<&'a bool>.
        for bad_body in (
            "fn check_action_context(pair: (u64, u64), mfa: bool) -> Result<(), ()> { Ok(()) }",
            "fn check_action_context(mfa: Option<&bool>) -> Result<(), ()> { Ok(()) }",
            "fn check_action_context<'a>(mfa: Option<&'a mut bool>) -> Result<(), ()> { Ok(()) }",
            "fn check_action_context<'a>(mfa: &'a bool) -> Result<(), ()> { Ok(()) }",
        ):
            blk = CodeBlock(
                file_path=pathlib.Path("02b.md"),
                line_no=10,
                end_line=12,
                info="rust",
                fence_len=3,
                body=bad_body,
            )
            w36_errs: list[str] = []
            verify_l06_wave36_guards("02b-rbac-abac-rebac-and-policy-engines.md", "02b.md", "", (blk,), w36_errs)
            self.assertTrue(any("check_action_context" in e for e in w36_errs), (bad_body, w36_errs))

        good_blk = CodeBlock(
            file_path=pathlib.Path("02b.md"),
            line_no=10,
            end_line=12,
            info="rust",
            fence_len=3,
            body="fn check_action_context(pair: (u64, u64), mfa: MfaVerification, win: MaintenanceWindow) -> Result<(), ()> { Ok(()) }",
        )
        good_errs: list[str] = []
        verify_l06_wave36_guards("02b-rbac-abac-rebac-and-policy-engines.md", "02b.md", "", (good_blk,), good_errs)
        self.assertEqual(good_errs, [])


if __name__ == "__main__":
    unittest.main()
