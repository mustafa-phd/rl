"""Consolidated security_checks verifier tests (test_security_checks_35.py).

Consolidated from: test_wave48_clock_overflow.py, test_verifier_hardening_wave30.py, test_wave21_verifier_hardening.py
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
_SCRIPTS_DIR = SCRIPTS_DIR
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.security_checks import verify_monotonic_replay_watermark_guard
from verifier.cargo_checks.external_rust_blocks import verify_no_cross_block_local_mod_imports  # noqa: E402
from verifier.core import CodeBlock  # noqa: E402
from verifier.markdown_checks.predict_spoiler_guard import verify_predict_section_no_comment_spoilers  # noqa: E402
from verifier.markdown_checks.short_fn_main import verify_short_fn_main_wrappers  # noqa: E402
from verifier.security_checks.auth_extractor_encapsulation import (  # noqa: E402
    _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES,
)
from verifier.security_checks.preauth_error_zero import (  # noqa: E402
    verify_preauth_error_zero_alloc_guardrails,
)
from verifier.security_checks.exercise_security_parity import (  # noqa: E402
    _check_typestate_builder_option_antipattern,
)
from verifier.security_checks.typestate_compliance import verify_typestate_compliance  # noqa: E402
from verifier.core import CodeBlock
from verifier.exercise_checks.exercise_structural_and import verify_exercise_api_guard_coverage
from verifier.markdown_checks.rust_block_length import (
    _detect_tuple_expression_golfing,
    verify_lesson_rust_line_lengths,
    verify_rust_block_line_length,
)
from verifier.security_checks.exercise_security_parity import (
    verify_examples_target_feature_safety,
    verify_no_contains_key_before_insert,
)


class Wave48ClockOverflowGuardTests(unittest.TestCase):
    def test_flags_saturating_clock_helpers_in_ttl_store_clock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            clock = root / "examples" / "ttl-store" / "src" / "clock.rs"
            clock.parent.mkdir(parents=True)
            clock.write_text(
                "pub struct MonotonicWatermark;\n"
                "pub struct AtomicMonotonicWatermark;\n"
                "impl MonotonicWatermark {\n"
                "    pub fn observe_with_ttl(&mut self, now: u64, ttl: u64) -> (u64, u64) {\n"
                "        (now, now.saturating_add(ttl))\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, errors)
            self.assertTrue(
                any("clock-overflow-guard" in e and "observe_with_ttl" in e for e in errors),
                f"expected clock-overflow-guard error for clock.rs, got: {errors}",
            )

    def test_flags_observe_with_ttl_call_in_monotonic_consumer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            mqtt = root / "examples" / "level-20-network-edge" / "src" / "rpc_mqtt.rs"
            mqtt.parent.mkdir(parents=True)
            mqtt.write_text(
                "pub struct MqttQosTracker { clock: MonotonicWatermark }\n"
                "impl MqttQosTracker {\n"
                "    pub fn publish_with_ttl(&mut self, now: u64, ttl: u64) {\n"
                "        let _ = self.clock.observe_with_ttl(now, ttl);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, errors)
            self.assertTrue(
                any("rpc_mqtt.rs" in e and "clock-overflow-guard" in e and "observe_with_ttl" in e for e in errors),
                f"expected observe_with_ttl error for rpc_mqtt.rs, got: {errors}",
            )

    def test_flags_saturating_deadline_arithmetic_in_monotonic_consumers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ip_link = root / "examples" / "level-20-network-edge" / "src" / "ip_link.rs"
            ip_link.parent.mkdir(parents=True)
            ip_link.write_text(
                "pub struct NeighborCache { clock: MonotonicWatermark }\n"
                "pub struct DhcpLeaseTable { clock: MonotonicWatermark }\n"
                "impl DhcpLeaseTable {\n"
                "    pub fn allocate(&mut self, now_secs: u64, lease_secs: u64) -> u64 {\n"
                "        let now = self.clock.observe(now_secs);\n"
                "        let expires_at = now.saturating_add(lease_secs);\n"
                "        expires_at\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            cloud = root / "examples" / "level-20-network-edge" / "src" / "cloud_primitives.rs"
            cloud.write_text(
                "pub struct EdgeQueue { clock: MonotonicWatermark, visibility_timeout: u64 }\n"
                "impl EdgeQueue {\n"
                "    pub fn lease_next(&mut self, now: u64) -> u64 {\n"
                "        let visible_at = now.saturating_add(self.visibility_timeout);\n"
                "        visible_at\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, errors)
            self.assertTrue(
                any("ip_link.rs" in e and "clock-overflow-guard" in e and "saturating_add" in e for e in errors),
                f"expected saturating_add deadline error for ip_link.rs, got: {errors}",
            )
            self.assertTrue(
                any("cloud_primitives.rs" in e and "clock-overflow-guard" in e and "saturating_add" in e for e in errors),
                f"expected saturating_add deadline error for cloud_primitives.rs, got: {errors}",
            )

    def test_flags_rotate_with_grace_observing_before_checked_add(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            api_keys = root / "examples" / "level-05-web-db" / "src" / "api_keys.rs"
            api_keys.parent.mkdir(parents=True)
            api_keys.write_text(
                "pub struct ApiKeyStore { clock_watermark: AtomicMonotonicWatermark }\n"
                "impl ApiKeyStore {\n"
                "    pub fn rotate_with_grace(&mut self, now_unix: u64, grace: u64) -> Option<u64> {\n"
                "        let now = self.clock_watermark.observe(now_unix);\n"
                "        now.checked_add(grace)\n"
                "    }\n"
                "    pub fn revoke(&mut self) {\n"
                "        let _ = self.occupied_entry();\n"
                "        let _ = ApiKeyStatus::Revoked;\n"
                "        self.update_expiry(None);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, errors)
            self.assertTrue(
                any("api_keys.rs" in e and "rotate_with_grace" in e and "checked_add" in e for e in errors),
                f"expected validate-before-observe error for rotate_with_grace, got: {errors}",
            )

    def test_accepts_staged_watermark_commit_and_rejects_uncommitted_stage_in_rotate_with_grace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            api_keys = root / "examples" / "level-05-web-db" / "src" / "api_keys.rs"
            api_keys.parent.mkdir(parents=True)
            api_keys.write_text(
                "pub struct ApiKeyStore { clock_watermark: AtomicMonotonicWatermark }\n"
                "impl ApiKeyStore {\n"
                "    fn insert_new_key(&mut self, now_unix: Option<u64>) {\n"
                "        let staged = now_unix.map(|t| self.clock_watermark.stage(t));\n"
                "        if let Some(guard) = staged { let _ = guard.commit(); }\n"
                "    }\n"
                "    pub fn rotate_with_grace(&mut self, now_unix: u64, grace: u64) -> Option<u64> {\n"
                "        let staged = self.clock_watermark.stage(now_unix);\n"
                "        let candidate = staged.effective_now();\n"
                "        let grace_exp = candidate.checked_add(grace)?;\n"
                "        drop(staged);\n"
                "        self.insert_new_key(Some(candidate));\n"
                "        Some(grace_exp)\n"
                "    }\n"
                "    pub fn revoke(&mut self) {\n"
                "        let _ = self.occupied_entry();\n"
                "        let _ = ApiKeyStatus::Revoked;\n"
                "        self.update_expiry(None);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            ok_errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, ok_errors)
            relevant_ok = [e for e in ok_errors if "api_keys.rs" in e]
            self.assertEqual(relevant_ok, [])

            # Regression: staging without committing watermark must fail.
            api_keys.write_text(
                "pub struct ApiKeyStore { clock_watermark: AtomicMonotonicWatermark }\n"
                "impl ApiKeyStore {\n"
                "    pub fn rotate_with_grace(&mut self, now_unix: u64, grace: u64) -> Option<u64> {\n"
                "        let staged = self.clock_watermark.stage(now_unix);\n"
                "        let candidate = staged.effective_now();\n"
                "        candidate.checked_add(grace)\n"
                "    }\n"
                "    pub fn revoke(&mut self) {\n"
                "        let _ = self.occupied_entry();\n"
                "        let _ = ApiKeyStatus::Revoked;\n"
                "        self.update_expiry(None);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, bad_errors)
            self.assertTrue(
                any("api_keys.rs" in e and "rotate_with_grace" in e for e in bad_errors),
                f"expected uncommitted stage error for rotate_with_grace, got: {bad_errors}",
            )

    def test_passes_clean_checked_deadline_fixtures_and_non_deadline_saturating_add(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            clock = root / "examples" / "ttl-store" / "src" / "clock.rs"
            clock.parent.mkdir(parents=True)
            clock.write_text(
                "pub struct MonotonicWatermark;\n"
                "pub struct AtomicMonotonicWatermark;\n"
                "impl MonotonicWatermark {\n"
                "    pub fn try_expires_at_unix(&self, ttl: u64) -> Option<u64> { Some(ttl) }\n"
                "    pub fn try_observe_with_ttl(&mut self, now: u64, ttl: u64) -> Option<u64> {\n"
                "        now.checked_add(ttl)\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            ip_link = root / "examples" / "level-20-network-edge" / "src" / "ip_link.rs"
            ip_link.parent.mkdir(parents=True)
            ip_link.write_text(
                "pub struct NeighborCache { clock: MonotonicWatermark }\n"
                "pub struct DhcpLeaseTable { clock: MonotonicWatermark }\n"
                "impl DhcpLeaseTable {\n"
                "    pub fn allocate(&mut self, now_secs: u64, lease_secs: u64) -> Option<u64> {\n"
                "        let eff = self.clock.effective_now(now_secs);\n"
                "        let deadline = FutureDeadline::after(eff, lease_secs)?;\n"
                "        let _ = self.clock.observe(now_secs);\n"
                "        let _bound = 1usize.saturating_add(4);\n"
                "        Some(deadline.as_unix())\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            api_keys = root / "examples" / "level-05-web-db" / "src" / "api_keys.rs"
            api_keys.parent.mkdir(parents=True)
            api_keys.write_text(
                "pub struct ApiKeyStore { clock_watermark: AtomicMonotonicWatermark }\n"
                "impl ApiKeyStore {\n"
                "    pub fn rotate_with_grace(&mut self, now_unix: u64, grace: u64) -> Option<u64> {\n"
                "        let candidate = self.clock_watermark.effective_now(now_unix);\n"
                "        let grace_exp = candidate.checked_add(grace)?;\n"
                "        let _ = self.clock_watermark.observe(now_unix);\n"
                "        Some(grace_exp)\n"
                "    }\n"
                "    pub fn revoke(&mut self) {\n"
                "        let _ = self.occupied_entry();\n"
                "        let _ = ApiKeyStatus::Revoked;\n"
                "        self.update_expiry(None);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, errors)
            relevant = [
                e
                for e in errors
                if "clock-overflow-guard" in e
                or "clock.rs" in e
                or "ip_link.rs" in e
                or "api_keys.rs" in e
            ]
            self.assertEqual(relevant, [])

    def test_wave49_flags_renamed_clock_var_saturating_add_and_webhook_guard_checked_add(self) -> None:
        from verifier.markdown_checks.level06_snippet_security import verify_level06_snippet_security_guards

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ip_link = root / "examples" / "level-20-network-edge" / "src" / "ip_link.rs"
            ip_link.parent.mkdir(parents=True)
            ip_link.write_text(
                "pub struct NeighborCache { clock: MonotonicWatermark }\n"
                "pub struct DhcpLeaseTable { clock: MonotonicWatermark }\n"
                "impl DhcpLeaseTable {\n"
                "    pub fn allocate(&mut self, t: u64, dur: u64) -> u64 {\n"
                "        let observed = self.clock.observe(t);\n"
                "        let end = observed.saturating_add(dur);\n"
                "        end\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_monotonic_replay_watermark_guard(root, errors)
            self.assertTrue(
                any("ip_link.rs" in e and "clock-overflow-guard" in e for e in errors),
                f"expected renamed clock var saturating_add error, got: {errors}",
            )

            md_path = root / "level-06-web-and-application-security" / "05c-routing-webhooks-and-graphql-security.md"
            md_path.parent.mkdir(parents=True)
            base_md = (
                "```rust\n"
                "fn safe_redirect_path(s: &str) -> Option<&str> { (![\"%0a\", \"%0d\"].iter().any(|p| s.contains(p))).then_some(s) }\n"
                'fn preflight_depth(_q: &str) -> Result<usize, &\'static str> { let _ = (b\'#\', b\'\\\\\', b"\\"\\"\\""); Ok(1) }\n'
                "struct WebhookGuard;\n"
                "impl WebhookGuard { fn verify_webhook(&mut self, now_unix: i64, body: &[u8], _v: &dyn MacVerifier) { %EXPR%; self.seen.retain(|_, exp| *exp >= now_unix); } }\n"
                "```\n"
            )
            bad_errs: list[str] = []
            verify_level06_snippet_security_guards(md_path, base_md.replace("%EXPR%", "let _ = now_unix.saturating_add(60)"), root, bad_errs)
            self.assertTrue(any("checked_add" in e and "saturating_add" in e for e in bad_errs), bad_errs)

            good_errs: list[str] = []
            verify_level06_snippet_security_guards(md_path, base_md.replace("%EXPR%", "let _ = now_unix.checked_add(60)"), root, good_errs)
            self.assertEqual(good_errs, [])

class TestCrossBlockLocalModImports(unittest.TestCase):
    def test_catches_phantom_sibling_mod_import_and_allows_local_or_std(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-10-os-nostd-and-ebpf" / "02b-demo.md"
            md.parent.mkdir(parents=True)
            b1 = CodeBlock(
                file_path=md,
                line_no=10,
                end_line=15,
                info="rust",
                body="pub mod pressure_gauge { pub struct Gauge; }\n",
                fence_len=3,
            )
            b2 = CodeBlock(
                file_path=md,
                line_no=20,
                end_line=25,
                info="rust",
                body="use pressure_gauge::Gauge;\nfn demo() { let _ = Gauge; }\n",
                fence_len=3,
            )
            errors: list[str] = []
            verify_no_cross_block_local_mod_imports([b1, b2], root, errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("cross-block-local-mod-import lint", errors[0])
            self.assertIn("pressure_gauge", errors[0])

            # Same-block mod declaration + std/external crate imports pass cleanly.
            b_ok = CodeBlock(
                file_path=md,
                line_no=30,
                end_line=36,
                info="rust",
                body=(
                    "use std::collections::HashMap;\n"
                    "pub mod local_m { pub struct S; }\n"
                    "use local_m::S;\n"
                ),
                fence_len=3,
            )
            ok_errors: list[str] = []
            verify_no_cross_block_local_mod_imports([b_ok], root, ok_errors)
            self.assertEqual(ok_errors, [])

class TestSealedOrderTypestateRules(unittest.TestCase):
    def test_typestate_sealed_rules_reject_unsealed_order_and_accept_sealed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-12-formal-verification-and-capstone" / "05-demo.md"
            md.parent.mkdir(parents=True)

            unsealed = CodeBlock(
                file_path=md,
                line_no=10,
                end_line=14,
                info="rust",
                body="pub struct Order<S> { seq: u64, _s: core::marker::PhantomData<fn() -> S> }\n",
                fence_len=3,
            )
            errs: list[str] = []
            verify_typestate_compliance(unsealed, root, errs)
            self.assertTrue(any("sealed-typestate lint" in e for e in errs), errs)

            sealed_ok = CodeBlock(
                file_path=md,
                line_no=20,
                end_line=28,
                info="rust",
                body=(
                    "pub mod orders {\n"
                    "    mod sealed { pub trait Sealed {} }\n"
                    "    pub trait State: sealed::Sealed {}\n"
                    "    pub struct Order<S: State> { seq: u64, _s: core::marker::PhantomData<fn() -> S> }\n"
                    "}\n"
                ),
                fence_len=3,
            )
            ok_errs: list[str] = []
            verify_typestate_compliance(sealed_ok, root, ok_errs)
            self.assertEqual(ok_errs, [])

class TestPredictSpoilerAndMainWrapperHardening(unittest.TestCase):
    def test_predict_spoiler_catches_block_comment_and_non_rust_fence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-01-foundations" / "02-demo.md"
            md.parent.mkdir(parents=True)

            rust_block_comment = (
                "### توقّع النتيجة\n\n"
                "```rust\n"
                "let x = 40 + 2; /* يطبع: 42 */\n"
                "println!(\"{x}\");\n"
                "```\n\n"
                "<details><summary>الجواب</summary>\n42\n</details>\n"
            )
            errs1: list[str] = []
            verify_predict_section_no_comment_spoilers(md, rust_block_comment, root, errs1)
            self.assertTrue(any("predict-spoiler lint" in e for e in errs1), errs1)

            non_rust_fence = (
                "### توقّع النتيجة\n\n"
                "```bash\n"
                "# Output: 42\n"
                "echo 42\n"
                "```\n\n"
                "<details><summary>الجواب</summary>\n42\n</details>\n"
            )
            errs2: list[str] = []
            verify_predict_section_no_comment_spoilers(md, non_rust_fence, root, errs2)
            self.assertTrue(any("predict-spoiler lint" in e for e in errs2), errs2)

    def test_short_fn_main_catches_async_fn_main_and_allows_fallible_result_with_qmark(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-04-concurrency-and-async" / "03-demo.md"
            md.parent.mkdir(parents=True)

            bad_async = (
                "# 4.3\n\n"
                "```rust\n"
                "async fn main() {\n"
                "    let x = 1 + 2;\n"
                "    println!(\"{x}\");\n"
                "}\n"
                "```\n"
            )
            errs_async: list[str] = []
            verify_short_fn_main_wrappers(md, bad_async, root, errs_async)
            self.assertTrue(any("short-fn-main lint" in e for e in errs_async), errs_async)

            ok_fallible = (
                "# 4.3\n\n"
                "```rust\n"
                "async fn main() -> std::io::Result<()> {\n"
                "    let _ = std::fs::metadata(\".\")?;\n"
                "    Ok(())\n"
                "}\n"
                "```\n"
            )
            errs_fallible: list[str] = []
            verify_short_fn_main_wrappers(md, ok_fallible, root, errs_fallible)
            self.assertEqual(errs_fallible, [])

class TestTypestateAllowFileBanAndEx20Preauth(unittest.TestCase):
    def test_typestate_allow_file_banned_in_markdown_and_exercise_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-02-domain-and-abstractions" / "05-demo.md"
            md.parent.mkdir(parents=True)
            blk = CodeBlock(
                file_path=md,
                line_no=5,
                end_line=8,
                info="rust",
                body="// typestate-lint: allow-file\npub fn ok() {}\n",
                fence_len=3,
            )
            md_errs: list[str] = []
            verify_typestate_compliance(blk, root, md_errs)
            self.assertTrue(any("typestate-lint: allow-file" in e and "forbidden" in e for e in md_errs), md_errs)

            ex_errs: list[str] = []
            _check_typestate_builder_option_antipattern(
                "// typestate-lint: allow-file\npub fn ok() {}\n",
                "exercises/ex-02-typestate/src/lib.rs",
                ex_errs,
            )
            self.assertTrue(any("typestate-lint: allow-file" in e and "forbidden" in e for e in ex_errs), ex_errs)

    def test_typestate_builder_option_allow_is_line_scoped(self) -> None:
        code = (
            "pub struct AllowedInlineBuilder<S> { host: Option<String>, _s: core::marker::PhantomData<S> }\n"
            "impl<S> AllowedInlineBuilder<S> {\n"
            "    pub fn build(self) -> String {\n"
            "        self.host.unwrap_or_default() // typestate-lint: allow\n"
            "    }\n"
            "}\n"
            "pub struct AllowedPrevBuilder<S> { host: Option<String>, _s: core::marker::PhantomData<S> }\n"
            "impl<S> AllowedPrevBuilder<S> {\n"
            "    pub fn build(self) -> String {\n"
            "        // typestate-lint: allow\n"
            "        self.host.unwrap_or_default()\n"
            "    }\n"
            "}\n"
            "pub struct UnannotatedBuilder<S> { host: Option<String>, _s: core::marker::PhantomData<S> }\n"
            "impl<S> UnannotatedBuilder<S> {\n"
            "    pub fn build(self) -> String {\n"
            "        self.host.unwrap_or_default()\n"
            "    }\n"
            "}\n"
        )
        errs: list[str] = []
        _check_typestate_builder_option_antipattern(
            code,
            "exercises/ex-02-typestate/src/lib.rs",
            errs,
            require_inline_mod=False,
        )
        self.assertEqual(len(errs), 1, errs)
        self.assertIn("UnannotatedBuilder", errs[0])
        self.assertIn(":17:", errs[0])

    def test_ex20_network_edge_registered_in_preauth_zero_alloc_guard(self) -> None:
        self.assertIn("exercises/ex-20-network-edge/src/", _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES)
        bad = "pub enum EdgeProtocolError { BadInput(String) }\n"
        errs: list[str] = []
        verify_preauth_error_zero_alloc_guardrails(
            bad, "exercises/ex-20-network-edge/src/edge.rs", errs
        )
        self.assertTrue(any("EdgeProtocolError" in e and "String" in e for e in errs), errs)

class Wave21VerifierHardeningTests(unittest.TestCase):
    def test_target_feature_safety_catches_aliased_unsafe_fn_trampoline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "examples" / "demo" / "src" / "lib.rs"
            src.parent.mkdir(parents=True)
            src.write_text(
                "type Kernel = unsafe fn(*const u8);\n"
                "pub fn run_kernel(k: Kernel, p: *const u8) { let _ = (k, p); }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_examples_target_feature_safety(root, errors)
            self.assertTrue(
                any("target-feature-safety lint" in e for e in errors),
                f"expected aliased unsafe fn trampoline error, got: {errors}",
            )

    def test_contains_key_before_insert_ast_catches_or_chain_and_skips_cfg_test(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "exercises" / "ex-demo" / "src" / "lib.rs"
            src.parent.mkdir(parents=True)
            src.write_text(
                "use std::collections::HashMap;\n"
                "pub fn put(m: &mut HashMap<String, u8>, k: &str, v: u8) {\n"
                "    if v == 0 || (m).contains_key(&k.to_string()) { return; }\n"
                "    m.insert(k.to_owned(), v);\n"
                "}\n"
                "pub fn get_dup(m: &HashMap<String, u8>, k: &str) -> Option<u8> {\n"
                "    if m.contains_key(k) { return m.get(k).copied(); }\n"
                "    None\n"
                "}\n"
                "pub fn bad_ws(s: &str) -> String {\n"
                "    s.split_whitespace().collect::<Vec<_>>().join(\" \")\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use std::collections::HashMap;\n"
                "    fn ok(m: &mut HashMap<String, u8>, k: &str) {\n"
                "        if !m.contains_key(k) { m.insert(k.to_string(), 1); }\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_no_contains_key_before_insert(root, errors)
            self.assertEqual(len(errors), 3, f"expected 3 prod errors, got: {errors}")
            joined = "\n".join(errors)
            self.assertIn("map-entry-lookup lint", joined)
            self.assertIn("hot-path allocation lint", joined)

    def test_api_guard_coverage_passes_real_repo_and_flags_unguarded_temp_types(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "exercises" / "ex-99-demo" / "src" / "lib.rs"
            src.parent.mkdir(parents=True)
            src.write_text(
                "#[non_exhaustive]\n"
                "pub enum UncoveredErr { A }\n"
                "pub struct UncoveredWrap(String);\n"
                "pub struct UnitMarker(());\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_exercise_api_guard_coverage(root, errors)
            joined = "\n".join(errors)
            self.assertIn("UncoveredErr", joined)
            self.assertIn("UncoveredWrap", joined)
            self.assertNotIn("UnitMarker", joined)

    def test_rust_block_length_tuple_golfing_and_fail_closed_max_chars(self) -> None:
        self.assertIsNone(
            _detect_tuple_expression_golfing("let x: (Box<dyn Iterator<Item = u8>>, u8);")
        )
        self.assertIsNone(
            _detect_tuple_expression_golfing("let y = (if let Some(v) = opt { v } else { 0 }, 1);")
        )
        self.assertIsNotNone(_detect_tuple_expression_golfing("let z = (a = 1, b = 2);"))
        self.assertIsNotNone(_detect_tuple_expression_golfing("let z = (a, b).0;"))

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md = root / "level-01-foundations" / "01-demo.md"
            md.parent.mkdir(parents=True)
            block = CodeBlock(
                file_path=md,
                line_no=10,
                fence_len=3,
                info="rust",
                body="let a = 1; let b = 2;\n",
                end_line=13,
            )
            errors: list[str] = []
            verify_rust_block_line_length(block, root, errors, max_chars=0)
            self.assertTrue(any("invalid max_chars=0" in e for e in errors), errors)
            self.assertTrue(len(errors) >= 2, f"expected fail-closed check to still lint block: {errors}")

            lesson_errors: list[str] = []
            verify_lesson_rust_line_lengths(md, [block], root, lesson_errors, max_chars=-5)
            self.assertTrue(any("invalid max_chars=-5" in e for e in lesson_errors), lesson_errors)
            self.assertTrue(len(lesson_errors) >= 2, lesson_errors)


if __name__ == "__main__":
    unittest.main()
