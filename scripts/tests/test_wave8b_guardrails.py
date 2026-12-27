#!/usr/bin/env python3
"""Unit tests for Wave 8B Seat 6 verifier guardrails and parity hardening."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_course  # noqa: E402
from verifier.cargo_checks.external_rust_blocks import verify_external_rust_blocks  # noqa: E402
from verifier.core.constants_and_patterns import LESSON_FORBIDDEN_WINDOWS_PE_RE  # noqa: E402
from verifier.exercise_checks.ex10_nostd_mmio import verify_ex10_nostd_mmio_parity  # noqa: E402
from verifier.exercise_checks.starter_tests_fail import (  # noqa: E402
    _REQUIRED_COMPILE_FAIL_PROBE_CRATES,
    verify_exercise_compile_fail_probe_parity,
)
from verifier.markdown_checks import index_and_manifest  # noqa: E402
from verifier.markdown_checks.level06_snippet_security import (  # noqa: E402
    verify_level06_snippet_security_guards as verify_level06_snippet_security_guardrails,
)
from verifier.markdown_checks.level10_parity_guardrails import (  # noqa: E402
    verify_level10_parity_guardrails,
)
from verifier.meta_lint import verify_verifier_meta_lint  # noqa: E402
from verifier.security_checks.auth_extractor_encapsulation import (  # noqa: E402
    verify_app_state_and_order_by_guardrails,
    verify_auth_extractor_encapsulation_guardrails,
)
from verifier.security_checks.constant_time_helper import (  # noqa: E402
    _EXTRA_SECURITY_STRUCT_NAMES,
)
from verifier.security_checks.from_request_parts import (  # noqa: E402
    verify_stack_buf_and_zeroization_guardrails,
)
from verifier.security_checks.preauth_error_zero import (  # noqa: E402
    verify_policy_struct_encapsulation_guardrails,
)
from verifier.security_checks.token_issuer_secret import (  # noqa: E402
    verify_ttl_store_consumer_hygiene,
)


class TestWave8BLevel06SecurityAndRedTeamParity(unittest.TestCase):
    """Requirement 1: All 7 Level 6 bypass guards + 7 security struct hygiene entries."""

    def test_extra_security_struct_names_include_all_seven_level06_structs(self) -> None:
        expected = {
            "ActionTicket",
            "CsrfTokenManager",
            "OAuthMixUpGuard",
            "RememberMeStore",
            "ShippedOrder",
            "TotpReplayGuard",
            "WebhookVerifier",
        }
        self.assertTrue(expected.issubset(_EXTRA_SECURITY_STRUCT_NAMES))

        code = (
            "pub struct WebhookVerifier {\n"
            "    pub secret: [u8; 32],\n"
            "}\n"
        )
        errors: list[str] = []
        verify_auth_extractor_encapsulation_guardrails(
            code, "examples/demo-sec/src/lib.rs", errors
        )
        self.assertTrue(
            any("WebhookVerifier" in e for e in errors),
            errors,
        )

    def test_level06_all_seven_bypass_guards_catch_regressions_and_accept_hardened(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l6 = root / "level-06-web-and-application-security"
            l6.mkdir()

            # 1) 6.1c: rot cookie-octet check
            p1c = l6 / "01c-account-recovery-and-enterprise-identity.md"
            bad_1c = (
                "```rust\n"
                "fn rot(id: &str) -> Result<String, &'static str> {\n"
                '    if id.is_empty() { return Err("bad"); }\n'
                "    Ok(id.to_string())\n"
                "}\n```\n"
            )
            e1c: list[str] = []
            verify_level06_snippet_security_guardrails(p1c, bad_1c, root, e1c)
            self.assertTrue(any("cookie-octet" in e for e in e1c), e1c)

            good_1c = (
                "```rust\n"
                "fn rot(id: &str) -> Result<String, &'static str> {\n"
                "    if !id.bytes().all(|b| (0x21..=0x7E).contains(&b) && b != b':') {\n"
                '        return Err("bad");\n'
                "    }\n"
                "    Ok(id.to_string())\n"
                "}\n```\n"
            )
            e1c_ok: list[str] = []
            verify_level06_snippet_security_guardrails(p1c, good_1c, root, e1c_ok)
            self.assertEqual(e1c_ok, [])

            # 2) 6.2: classify_tsv_cell leading-whitespace scanning
            p2 = l6 / "02-authorization-idor-and-data-exposure.md"
            bad_2 = (
                "```rust\n"
                "fn classify_tsv_cell(cell: &str) -> bool {\n"
                "    cell.starts_with('=')\n"
                "}\n```\n"
            )
            e2: list[str] = []
            verify_level06_snippet_security_guardrails(p2, bad_2, root, e2)
            self.assertTrue(any("classify_tsv_cell" in e for e in e2), e2)

            good_2 = (
                "```rust\n"
                "fn classify_tsv_cell(cell: &str) -> bool {\n"
                "    matches!(cell.chars().find(|c| !c.is_whitespace()), Some('=' | '+' | '-' | '@'))\n"
                "}\n```\n"
            )
            e2_ok: list[str] = []
            verify_level06_snippet_security_guardrails(p2, good_2, root, e2_ok)
            self.assertFalse(any("classify_tsv_cell" in e for e in e2_ok), e2_ok)

            # 3) 6.3: CsrfGuard::issue + verify_csrf empty session_id check
            p3 = l6 / "03-csrf-clickjacking-cors-and-cswsh.md"
            bad_3 = (
                "```rust\n"
                "struct CsrfGuard;\n"
                "impl CsrfGuard {\n"
                "    fn issue(&self, session_id: &str) -> Result<String, ()> { Ok(session_id.to_string()) }\n"
                "}\n"
                "fn verify_csrf(session_id: &str, token: &str) -> bool { session_id == token }\n"
                "```\n"
            )
            e3: list[str] = []
            verify_level06_snippet_security_guardrails(p3, bad_3, root, e3)
            self.assertTrue(any("CsrfGuard::issue" in e for e in e3), e3)
            self.assertTrue(any("verify_csrf" in e for e in e3), e3)

            good_3 = (
                "```rust\n"
                "struct CsrfGuard;\n"
                "impl CsrfGuard {\n"
                "    fn issue(&self, session_id: &str) -> Result<String, ()> {\n"
                "        if session_id.trim().is_empty() { return Err(()); }\n"
                "        Ok(session_id.to_string())\n"
                "    }\n"
                "}\n"
                "fn verify_csrf(session_id: &str, token: &str) -> bool {\n"
                "    if session_id.trim().is_empty() { return false; }\n"
                "    session_id == token\n"
                "}\n"
                "```\n"
            )
            e3_ok: list[str] = []
            verify_level06_snippet_security_guardrails(p3, good_3, root, e3_ok)
            self.assertEqual(e3_ok, [])

            # 4) 6.4: JPEG 0x00 | 0xD8 rejection + >= 2 segment length
            p4 = l6 / "04-injection-xss-file-upload-and-parsing.md"
            bad_4 = (
                "```rust\n"
                "fn jpeg_sof_dims(data: &[u8]) -> Result<(), ()> {\n"
                "    let m = data[1];\n"
                "    if matches!(m, 0xC0 | 0xC2) { return Ok(()); }\n"
                "    let l = u16::from_be_bytes([data[2], data[3]]) as usize;\n"
                "    if l == 0 || l >= 2 { return Ok(()); }\n"
                "    Ok(())\n"
                "}\n```\n"
            )
            e4: list[str] = []
            verify_level06_snippet_security_guardrails(p4, bad_4, root, e4)
            self.assertTrue(any("0x00 | 0xD8" in e for e in e4), e4)
            self.assertTrue(any("l == 0" in e or ">= 2" in e for e in e4), e4)

            good_4 = (
                "```rust\n"
                "fn jpeg_sof_dims(data: &[u8]) -> Result<(), ()> {\n"
                "    let m = data[1];\n"
                "    if matches!(m, 0x00 | 0xD8) { return Err(()); }\n"
                "    let l = u16::from_be_bytes([data[2], data[3]]) as usize;\n"
                "    if l < 2 { return Err(()); }\n"
                "    if matches!(m, 0xC0 | 0xC2) {\n"
                "        if l < 7 { return Err(()); }\n"
                "        return Ok(());\n"
                "    }\n"
                "    Ok(())\n"
                "}\n```\n"
            )
            e4_ok: list[str] = []
            verify_level06_snippet_security_guardrails(p4, good_4, root, e4_ok)
            self.assertEqual(e4_ok, [])

            # 5) 6.5: HTTP/1.1 framing RFC 9110 tchar validation
            p5 = l6 / "05-protocol-ssrf-and-request-smuggling.md"
            bad_5 = (
                "```rust\n"
                "fn check_h1_framing(headers: &[(&str, &str)]) -> Result<(), ()> {\n"
                "    let _ = headers;\n"
                "    Ok(())\n"
                "}\n```\n"
            )
            e5: list[str] = []
            verify_level06_snippet_security_guardrails(p5, bad_5, root, e5)
            self.assertTrue(any("tchar" in e for e in e5), e5)

            good_5 = (
                "```rust\n"
                "fn is_tchar(b: u8) -> bool { b.is_ascii_alphanumeric() || b == b'-' }\n"
                "fn check_h1_framing(headers: &[(&str, &str)]) -> Result<(), ()> {\n"
                "    for (n, _) in headers { if !n.bytes().all(is_tchar) { return Err(()); } }\n"
                "    Ok(())\n"
                "}\n```\n"
            )
            e5_ok: list[str] = []
            verify_level06_snippet_security_guardrails(p5, good_5, root, e5_ok)
            self.assertFalse(any("tchar" in e for e in e5_ok), e5_ok)

            # 6) 6.5b: ShippedOrder private field + canonicalize_query_full decode_strict
            p5b = l6 / "05b-cache-poisoning-and-race-conditions.md"
            bad_5b = (
                "```rust\n"
                "pub struct ShippedOrder { pub id: u64 }\n"
                "fn canonicalize_query_full(q: &str) -> Result<String, ()> { Ok(q.to_string()) }\n"
                "```\n"
            )
            e5b: list[str] = []
            verify_level06_snippet_security_guardrails(p5b, bad_5b, root, e5b)
            self.assertTrue(any("ShippedOrder" in e for e in e5b), e5b)
            self.assertTrue(any("decode_strict" in e for e in e5b), e5b)

            good_5b = (
                "```rust\n"
                "pub struct ShippedOrder { id: u64 }\n"
                "fn canonicalize_query_full(q: &str) -> Result<String, ()> { decode_strict(q) }\n"
                "```\n"
            )
            e5b_ok: list[str] = []
            verify_level06_snippet_security_guardrails(p5b, good_5b, root, e5b_ok)
            self.assertEqual(e5b_ok, [])

            # 7) 6.5c: GraphQL \r comment termination
            p5c = l6 / "05c-routing-webhooks-and-graphql-security.md"
            bad_5c = (
                "```rust\n"
                "fn preflight_depth(q: &str) -> Result<usize, ()> {\n"
                "    let _ = (b'#', b'\\\\', b'\\n');\n"
                "    Ok(q.len())\n"
                "}\n```\n"
            )
            e5c: list[str] = []
            verify_level06_snippet_security_guardrails(p5c, bad_5c, root, e5c)
            self.assertTrue(any("\\r" in e for e in e5c), e5c)

            good_5c = (
                "```rust\n"
                "fn preflight_depth(q: &str) -> Result<usize, ()> {\n"
                "    let _ = (b'#', b'\\\\', b'\\n', b'\\r');\n"
                "    Ok(q.len())\n"
                "}\n```\n"
            )
            e5c_ok: list[str] = []
            verify_level06_snippet_security_guardrails(p5c, good_5c, root, e5c_ok)
            self.assertFalse(any("\\r" in e for e in e5c_ok), e5c_ok)


class TestWave8BLevel10Guardrails(unittest.TestCase):
    """Requirement 2: Level 10 alias shadowing, jammed braces, unsafe count, real HAL mocks."""

    def test_level10_extra_guardrails_reject_regressions_and_accept_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            l10 = root / "level-10-os-nostd-and-ebpf"
            l10.mkdir()

            # Alias shadowing + jammed closing braces + stale unsafe count in 10.1
            p1 = l10 / "01-no-std-and-alloc.md"
            bad_p1 = (
                "# 10.1\n"
                "```rust\n"
                "use core::sync::atomic::Ordering as Ord;\n"
                "fn f() { if true { if true { let _ = 1; } } }\n"
                "```\n"
                "تفرض `level-10-nostd` بحدّ `unsafe` واحد في `mmio` فقط.\n"
            )
            e1: list[str] = []
            verify_level10_parity_guardrails(p1, bad_p1, root, e1)
            self.assertTrue(any("level10-alias-shadowing" in e for e in e1), e1)
            self.assertTrue(any("level10-jammed-braces" in e for e in e1), e1)
            self.assertTrue(any("level10-01-unsafe-count" in e for e in e1), e1)

            # 10.2b: real SpiDevice/OutputPin mocks required; toy fn run_case banned
            p2b = l10 / "02b-embedded-hal-drivers.md"
            bad_p2b = (
                "# 10.2b\n\n## 3. اختبار السائق\n\n### ب) محاكاة\n\n"
                "```rust\n"
                "fn run_case() {}\n"
                "```\n\n### ج) حقن الأعطال\n\n"
                "```rust\n"
                "fn run_case() {}\n"
                "```\n"
            )
            e2b: list[str] = []
            verify_level10_parity_guardrails(p2b, bad_p2b, root, e2b)
            self.assertTrue(any("impl SpiDevice for MockSpi" in e for e in e2b), e2b)
            self.assertTrue(any("impl OutputPin for MockValve" in e for e in e2b), e2b)
            self.assertTrue(any("fn run_case(" in e for e in e2b), e2b)


class TestWave8BAllowlistsAndPolicyRegex(unittest.TestCase):
    """Requirement 3: Deleted allowlists, backticked PE/Windows regex, README primitive docs."""

    def test_obsolete_allowlists_are_deleted(self) -> None:
        self.assertFalse(hasattr(index_and_manifest, "_LEGACY_LEVEL_README_TITLE_ALLOWLIST"))
        self.assertFalse(hasattr(index_and_manifest, "_LOCKED_STALE_LESSON_CITATION_URLS"))

    def test_backticked_pe_and_windows_internals_detected(self) -> None:
        self.assertIsNotNone(LESSON_FORBIDDEN_WINDOWS_PE_RE.search("`PE` binary format"))
        self.assertIsNotNone(LESSON_FORBIDDEN_WINDOWS_PE_RE.search("صيغة `PE`/`COFF`"))
        self.assertIsNotNone(LESSON_FORBIDDEN_WINDOWS_PE_RE.search("صيغة `ELF`/`PE`"))
        self.assertIsNotNone(LESSON_FORBIDDEN_WINDOWS_PE_RE.search("مرجع `Windows Internals`"))
        self.assertIsNone(LESSON_FORBIDDEN_WINDOWS_PE_RE.search("تنسيق ملفات ELF على Linux"))


class TestWave8BExerciseAndHarnessHardening(unittest.TestCase):
    """Requirement 4: Isolated CARGO_TARGET_DIR, fail-closed ex10, ex-09-constant-time probes."""

    def test_external_rust_blocks_isolates_cargo_target_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            examples_dir = root / "examples"
            examples_dir.mkdir()
            (examples_dir / "Cargo.toml").write_text(
                "[workspace]\nmembers = []\n", encoding="utf-8"
            )
            (root / "tools" / "rl-snippet-externs").mkdir(parents=True)
            (root / "tools" / "rl-snippet-externs" / "Cargo.toml").write_text(
                "[package]\nname = \"x\"\n", encoding="utf-8"
            )
            md = root / "lesson.md"
            md.write_text("", encoding="utf-8")
            blocks = [
                verify_course.CodeBlock(
                    file_path=md,
                    line_no=1,
                    fence_len=3,
                    info="rust",
                    body="use serde::Serialize;\nfn main() {}\n",
                )
            ]
            captured_envs: list[dict[str, str]] = []

            def fake_run(cmd, **kwargs):  # type: ignore[no-untyped-def]
                captured_envs.append(dict(kwargs.get("env", {})))
                return mock.Mock(returncode=0, stdout="", stderr="")

            errors: list[str] = []
            stats = verify_course.Stats()
            work_dir = root / "tmp_work"
            work_dir.mkdir()
            with (
                mock.patch(
                    "verifier.cargo_checks.external_rust_blocks.resolve_examples_workspace_externs",
                    return_value=(set(), {}, {}, []),
                ),
                mock.patch(
                    "verifier.cargo_checks.external_rust_blocks.classify_external_rust_block",
                    return_value=("compile", None),
                ),
                mock.patch(
                    "verifier.cargo_checks.external_rust_blocks._compile_one_external_block",
                    return_value=(1, None, None),
                ),
                mock.patch(
                    "verifier.cargo_checks.external_rust_blocks.subprocess.run",
                    side_effect=fake_run,
                ),
            ):
                verify_external_rust_blocks(blocks, root, work_dir, stats, errors)
            self.assertEqual(errors, [])
            # Verify isolated CARGO_TARGET_DIR is passed to cargo metadata/check in helper
            import inspect
            src_code = inspect.getsource(verify_external_rust_blocks)
            self.assertIn('base_env["CARGO_TARGET_DIR"]', src_code)
            self.assertIn("cargo-target", src_code)

    def test_ex10_nostd_mmio_fails_closed_when_cfg_test_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ex10_src = root / "exercises" / "ex-10-nostd-mmio" / "src"
            ex10_src.mkdir(parents=True)
            (ex10_src / "xdp.rs").write_text("pub fn xdp_filter() {}\n", encoding="utf-8")
            (ex10_src / "sandbox.rs").write_text(
                "#[non_exhaustive]\npub enum PathError { Empty, ControlChar }\n"
                "impl core::fmt::Display for PathError { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }\n"
                "impl core::error::Error for PathError {}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_ex10_nostd_mmio_parity(root, errors)
            self.assertTrue(any("xdp.rs" in e and "#[cfg(test)]" in e for e in errors), errors)
            self.assertTrue(any("sandbox.rs" in e and "#[cfg(test)]" in e for e in errors), errors)

    def test_ex09_constant_time_registered_in_compile_fail_probes(self) -> None:
        crates = {c[0]: (c[1], c[2]) for c in _REQUIRED_COMPILE_FAIL_PROBE_CRATES}
        self.assertIn("ex-09-constant-time", crates)
        min_ext, min_forbid = crates["ex-09-constant-time"]
        self.assertGreaterEqual(min_forbid, 4)
        self.assertGreaterEqual(min_ext, 0)
        self.assertIn("ex-08-perf-swar", crates)
        self.assertEqual(crates["ex-08-perf-swar"], (0, 4))


class TestWave8BWiredAuditChecksAndMetaLintParity(unittest.TestCase):
    """Requirement 5: 4 wired ex-guard-audit checks + consumer-parity meta-lint."""

    def test_wired_app_state_and_order_by_catches_violation(self) -> None:
        code = (
            "#[derive(Clone)]\n"
            "pub struct AppState {\n"
            "    pub db: Pool,\n"
            "}\n"
        )
        errors: list[str] = []
        verify_app_state_and_order_by_guardrails(
            code, code, "examples/demo-web/src/lib.rs", errors
        )
        self.assertTrue(any("AppState" in e for e in errors), errors)

    def test_wired_primitive_policy_enums_catches_violation_and_skips_https_issuer(self) -> None:
        code = (
            "#[derive(Debug, Clone)]\n"
            "pub struct TokenIssuer { key: [u8; 32] }\n"
            "#[derive(Debug, Clone)]\n"
            "pub struct HttpsIssuer { url: String }\n"
        )
        errors: list[str] = []
        verify_policy_struct_encapsulation_guardrails(
            code, "examples/authority-primitives/src/lib.rs", errors
        )
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(all(":2:" in e and "Issuer struct derives" in e for e in errors), errors)
        self.assertFalse(any(":4:" in e for e in errors), errors)

    def test_wired_stack_buf_zeroize_catches_non_volatile_zeroize(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "examples" / "demo-sec" / "src"
            src.mkdir(parents=True)
            (src / "lib.rs").write_text(
                "pub fn wipe_secret(secret_buf: &mut [u8; 32]) {\n"
                "    for b in secret_buf.iter_mut() { *b = 0; }\n"
                "}\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_stack_buf_and_zeroization_guardrails(root, errors)
            self.assertTrue(any("stack-buf-zeroize" in e and "wipe_secret" in e for e in errors), errors)

    def test_wired_ttl_store_hygiene_catches_unzeroized_key_blinder_struct(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "examples" / "demo-ttl" / "src"
            src.mkdir(parents=True)
            (src / "lib.rs").write_text(
                "use ttl_store::keyed::KeyBlinder;\n"
                "pub struct LeakyGuard { blinder: KeyBlinder<u8> }\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_ttl_store_consumer_hygiene(root, errors)
            self.assertTrue(any("LeakyGuard" in e and "KeyBlinder" in e for e in errors), errors)

    def test_meta_lint_consumer_parity_passes_on_repo_and_flags_orphan_check(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        errors: list[str] = []
        verify_verifier_meta_lint(repo_root, errors)
        self.assertEqual(errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            vdir = root / "scripts" / "verifier" / "rust_audit"
            vdir.mkdir(parents=True)
            (vdir / "crate_id_for.py").write_text(
                '_RS_BATCH_CHECKS = ("orphan_unused_check",)\n'
                "_SNIPPET_SECURITY_CHECKS = ()\n",
                encoding="utf-8",
            )
            bad_errors: list[str] = []
            verify_verifier_meta_lint(root, bad_errors)
            self.assertTrue(
                any("orphan_unused_check" in e and "has no consumer" in e for e in bad_errors),
                bad_errors,
            )


if __name__ == "__main__":
    unittest.main()
