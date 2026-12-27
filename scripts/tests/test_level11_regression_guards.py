"""Unit tests for Level 11 generalized 12-level anti-regression guardrails."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.core import CodeBlock  # noqa: E402
from verifier.markdown_checks import (  # noqa: E402
    verify_double_negation_sync_send_guard,
    verify_level11_re_lab_regression_guard,
    verify_w3c_traceparent_spec_guard,
)
from verifier.security_checks import (  # noqa: E402
    verify_empty_rustls_signer_stub_guard,
    verify_reversible_vault_xor_and_slsa_gate_guard,
    verify_rust_file_security_drift_guardrails,
    verify_security_drift_guardrails,
    verify_traceparent_rust_code_guard,
)


def _make_rust_block(
    body: str,
    info: str = "rust",
    rel: str = "level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md",
) -> CodeBlock:
    return CodeBlock(
        file_path=REPO_ROOT / rel,
        line_no=20,
        end_line=20 + len(body.splitlines()),
        info=info,
        body=body,
        fence_len=3,
    )


class TestW3CTraceparentSpecGuard(unittest.TestCase):
    """Tests for the W3C `traceparent` non-zero spec guard (prose + Rust code)."""

    def test_rejects_arabic_and_english_prose_claiming_all_four_parts_nonzero(self) -> None:
        md_path = (
            REPO_ROOT
            / "level-11-reverse-engineering-and-hardening"
            / "05-supply-chain-sbom-slsa-and-observability.md"
        )
        bad_md = (
            "تعتمد ترويسة `traceparent` صيغة `00-<trace-id>-<parent-id>-<trace-flags>`، "
            "بـ 4 أجزاء ست عشرية صغيرة غير صفرية.\n"
            "In W3C `traceparent`, all four parts must be non-zero hex strings.\n"
            "For `traceparent`, `trace-flags` must be non-zero.\n"
        )
        errors: list[str] = []
        verify_w3c_traceparent_spec_guard(md_path, bad_md, REPO_ROOT, errors)
        self.assertEqual(len(errors), 3, f"expected 3 errors, got {errors}")
        self.assertTrue(all("w3c-traceparent-spec lint" in e for e in errors))

    def test_allows_accurate_w3c_traceparent_prose(self) -> None:
        md_path = (
            REPO_ROOT
            / "level-11-reverse-engineering-and-hardening"
            / "05-supply-chain-sbom-slsa-and-observability.md"
        )
        good_md = (
            "تعتمد ترويسة `traceparent` صيغة `<version>-<trace-id>-<parent-id>-<trace-flags>`: "
            "يُسمح أن يكون `version` صفريًا (`00`) و`trace-flags` صفرية (`00`)، "
            "بينما يجب فقط ألّا يكون `trace-id` أو `parent-id` صفريًا بالكامل.\n"
            "In W3C `traceparent`, `version` (`00`) and `trace-flags` (`00`) are allowed to be zero; "
            "only `trace-id` and `parent-id` must be non-zero.\n"
        )
        errors: list[str] = []
        verify_w3c_traceparent_spec_guard(md_path, good_md, REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_rejects_rust_code_rejecting_zero_version_or_flags(self) -> None:
        md_path = (
            REPO_ROOT
            / "level-05-web-and-databases"
            / "01-axum-and-tower-architecture.md"
        )
        bad_md = (
            "```rust\n"
            "fn parse_traceparent(h: &str) -> Option<()> {\n"
            '    let mut parts = h.split(\'-\');\n'
            "    let version = parts.next()?;\n"
            "    let trace_id = parts.next()?;\n"
            "    let parent_id = parts.next()?;\n"
            "    let trace_flags = parts.next()?;\n"
            '    if trace_flags == "00" { return None; }\n'
            "    let _ = (version, trace_id, parent_id);\n"
            "    Some(())\n"
            "}\n"
            "```\n"
        )
        errors: list[str] = []
        verify_w3c_traceparent_spec_guard(md_path, bad_md, REPO_ROOT, errors)
        self.assertEqual(len(errors), 1, f"expected 1 error, got {errors}")
        self.assertIn("w3c-traceparent-spec lint", errors[0])

        prod_errors: list[str] = []
        verify_traceparent_rust_code_guard(
            'pub fn parse_traceparent(version: &str, flags: &str) -> bool {\n'
            '    if version == "00" { return false; }\n'
            '    !flags.is_empty()\n'
            '}\n',
            "examples/level-11-security/src/synthetic_telemetry.rs",
            prod_errors,
        )
        self.assertEqual(len(prod_errors), 1)
        self.assertIn("w3c-traceparent-spec lint", prod_errors[0])

    def test_allows_valid_traceparent_parser_and_exempts_vulnerable_blocks(self) -> None:
        md_path = (
            REPO_ROOT
            / "level-11-reverse-engineering-and-hardening"
            / "05-supply-chain-sbom-slsa-and-observability.md"
        )
        good_md = (
            "```rust\n"
            "fn parse_traceparent(h: &str) -> Option<()> {\n"
            '    let mut parts = h.split(\'-\');\n'
            "    let version = parts.next()?;\n"
            "    let trace_id = parts.next()?;\n"
            "    let parent_id = parts.next()?;\n"
            "    let flags = parts.next()?;\n"
            '    if version != "00" { return None; }\n'
            "    if !is_non_zero_hex(trace_id) || !is_non_zero_hex(parent_id) { return None; }\n"
            "    if flags.len() != 2 { return None; }\n"
            "    Some(())\n"
            "}\n"
            "```\n\n"
            "```rust\n"
            "// [before-fix]\n"
            'fn parse_traceparent(version: &str, flags: &str) -> Option<()> {\n'
            '    if flags == "00" || version == "00" { return None; }\n'
            "    Some(())\n"
            "}\n"
            "```\n"
        )
        errors: list[str] = []
        verify_w3c_traceparent_spec_guard(md_path, good_md, REPO_ROOT, errors)
        self.assertEqual(errors, [])

    def test_repro_traceparent_prose_false_bypass_and_valid_code_branches(self) -> None:
        md_path = (
            REPO_ROOT
            / "level-11-reverse-engineering-and-hardening"
            / "05-supply-chain-sbom-slsa-and-observability.md"
        )
        # Bare "false" in return-value prose must NOT exempt an inaccurate claim.
        bad_prose = (
            "In `traceparent`, `version` must be non-zero or validation returns false.\n\n"
            "## W3C `traceparent` rules\n"
            "All four parts must be non-zero.\n"
        )
        prose_errors: list[str] = []
        verify_w3c_traceparent_spec_guard(md_path, bad_prose, REPO_ROOT, prose_errors)
        self.assertEqual(len(prose_errors), 2, f"expected 2 prose errors, got {prose_errors}")

        # Valid W3C parser checking v00 part count and computing sampled flag must NOT be flagged.
        valid_code = (
            "```rust\n"
            "fn parse_traceparent(h: &str) -> Option<bool> {\n"
            '    let parts: Vec<&str> = h.split(\'-\').collect();\n'
            "    let version = parts[0];\n"
            "    let flags = parts[3];\n"
            '    if version == "00" && parts.len() != 4 { return None; }\n'
            '    let sampled = if flags == "00" { false } else { true };\n'
            "    Some(sampled)\n"
            "}\n"
            "```\n"
        )
        valid_errors: list[str] = []
        verify_w3c_traceparent_spec_guard(md_path, valid_code, REPO_ROOT, valid_errors)
        self.assertEqual(valid_errors, [])

        # Negated inner .all(|c| c == '0') closure must be flagged.
        negated_all = (
            "fn parse_traceparent(h: &str) -> Option<()> {\n"
            "    let parts: Vec<&str> = h.split('-').collect();\n"
            "    if !parts.iter().all(|p| !p.chars().all(|c| c == '0')) { return None; }\n"
            "    Some(())\n"
            "}\n"
        )
        neg_errors: list[str] = []
        verify_traceparent_rust_code_guard(negated_all, "test:1", neg_errors)
        self.assertEqual(len(neg_errors), 1, f"expected 1 error, got {neg_errors}")


class TestDoubleNegationSyncSendGuard(unittest.TestCase):
    """Tests for `!Sync` / `!Send` double-negation guard across all 12 levels."""

    def test_rejects_arabic_and_english_double_negations(self) -> None:
        md_path = (
            REPO_ROOT
            / "level-04-concurrency-and-tokio"
            / "01-threads-send-sync-and-channels.md"
        )
        bad_md = (
            "- جلسة PKCS#11 ليست `!Sync`.\n"
            "- هذا النوع ليست !Sync.\n"
            "- المؤشر ليس `!Send`.\n"
            "- `Rc<T>` is not `!Sync` and is not !Send.\n"
        )
        errors: list[str] = []
        verify_double_negation_sync_send_guard(md_path, bad_md, REPO_ROOT, errors)
        self.assertEqual(len(errors), 4, f"expected 4 errors, got {errors}")
        self.assertTrue(all("double-negation-trait lint" in e for e in errors))

    def test_allows_correct_arabic_and_english_phrasing(self) -> None:
        md_path = (
            REPO_ROOT
            / "level-11-reverse-engineering-and-hardening"
            / "03-secure-transport-and-hardware-keys.md"
        )
        good_md = (
            "- جلسة `PKCS#11` (`Session`) **ليست `Sync` (أي إنها `!Sync`)**.\n"
            "- `Rc<T>` is not `Send` (i.e. it is `!Send`) and is not `Sync` (`!Sync`).\n"
            "- This type is `Sync`, not `!Sync`.\n"
            "- هذا النوع `Sync`، وليس `!Sync`.\n"
        )
        errors: list[str] = []
        verify_double_negation_sync_send_guard(md_path, good_md, REPO_ROOT, errors)
        self.assertEqual(errors, [])


class TestEmptyRustlsSignerStubGuard(unittest.TestCase):
    """Tests for empty-signature `rustls` `Signer::sign` stub guard."""

    def test_rejects_empty_signature_stubs_in_signer_impls(self) -> None:
        for stub_ret in (
            "Ok(vec![])",
            "Ok(Vec::new())",
            "Ok(Vec::with_capacity(0))",
            "Ok(Default::default())",
            "Ok(Vec::default())",
            "Ok(vec![0u8; 0])",
            'Ok(b"".to_vec())',
            "let sig = Vec::new(); Ok(sig)",
        ):
            block = _make_rust_block(
                "impl Signer for MockHsmKey {\n"
                "    fn sign(&self, _msg: &[u8]) -> Result<Vec<u8>, rustls::Error> {\n"
                f"        {stub_ret}\n"
                "    }\n"
                "}\n"
            )
            errors: list[str] = []
            verify_security_drift_guardrails(block, REPO_ROOT, errors)
            self.assertTrue(
                any("empty-signer-stub lint" in e for e in errors),
                f"expected empty-signer-stub error for {stub_ret}, got {errors}",
            )

    def test_allows_real_signer_and_exempts_vulnerable_and_cfg_test(self) -> None:
        good_block = _make_rust_block(
            "impl Signer for VaultEd25519Signer {\n"
            "    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {\n"
            "        Ok(self.signing_key.sign(message).to_bytes().to_vec())\n"
            "    }\n"
            "}\n"
        )
        errors: list[str] = []
        verify_security_drift_guardrails(good_block, REPO_ROOT, errors)
        self.assertFalse(any("empty-signer-stub" in e for e in errors))

        for marker, info in (
            ("// [vulnerable]\n", "rust"),
            ("// [before-fix]\n", "rust"),
            ("// ❌\n", "rust"),
            ("", "rust,compile_fail"),
        ):
            exempt = _make_rust_block(
                marker
                + "impl Signer for BadSigner {\n"
                "    fn sign(&self, _m: &[u8]) -> Result<Vec<u8>, rustls::Error> { Ok(vec![]) }\n"
                "}\n",
                info=info,
            )
            exempt_errors: list[str] = []
            verify_security_drift_guardrails(exempt, REPO_ROOT, exempt_errors)
            self.assertEqual(exempt_errors, [], f"marker={marker!r} info={info!r} should be exempt")

        cfg_test_errors: list[str] = []
        verify_empty_rustls_signer_stub_guard(
            "#[cfg(test)]\nmod tests {\n"
            "    impl Signer for Dummy {\n"
            "        fn sign(&self, _m: &[u8]) -> Result<Vec<u8>, rustls::Error> { Ok(vec![]) }\n"
            "    }\n"
            "}\n",
            "examples/level-11-security/src/synthetic_tls.rs",
            cfg_test_errors,
            skip_cfg_test=True,
        )
        self.assertEqual(cfg_test_errors, [])


class TestReversibleVaultXorAndSlsaGateGuard(unittest.TestCase):
    """Tests for reversible XOR/rotate vault key-leak & caller-string SLSA gate guard."""

    def test_rejects_reversible_xor_rotate_vault_sign(self) -> None:
        bad_vaults = (
            "struct Vault { secret: u64 }\n"
            "impl Vault {\n"
            "    fn sign(&self, msg: u64) -> Result<u64, &'static str> {\n"
            "        Ok(self.secret.rotate_left(7) ^ msg)\n"
            "    }\n"
            "}\n",
            "struct RateLimitedHsm { secret: u64 }\n"
            "impl RateLimitedHsm {\n"
            "    fn sign(&self, msg: u64) -> Result<u64, &'static str> {\n"
            "        let mixed = msg ^ self.secret.rotate_left(13);\n"
            "        Ok(mixed)\n"
            "    }\n"
            "}\n",
            "struct MockVault { secret: u64 }\n"
            "let v = MockVault { secret: 0xCAFE_1337 };\n",
            "struct TupleVault(u64);\n"
            "impl TupleVault {\n"
            "    fn sign(&self, msg: u64) -> u64 { self.0 ^ msg }\n"
            "}\n",
            "struct AliasHsm { secret: u64 }\n"
            "impl AliasHsm {\n"
            "    fn compute_mac(&self, msg: u64) -> u64 {\n"
            "        let k = self.secret;\n"
            "        k ^ msg\n"
            "    }\n"
            "}\n",
        )
        for snippet in bad_vaults:
            block = _make_rust_block(snippet)
            errors: list[str] = []
            verify_security_drift_guardrails(block, REPO_ROOT, errors)
            self.assertTrue(
                any("reversible-vault-xor lint" in e for e in errors),
                f"expected reversible-vault-xor error for snippet:\n{snippet}\ngot {errors}",
            )

    def test_allows_hmac_vault_and_non_vault_fast_xor(self) -> None:
        good_vault = _make_rust_block(
            "struct HmacVault { key: [u8; 32] }\n"
            "impl HmacVault {\n"
            "    fn sign(&self, msg: &[u8]) -> Result<[u8; 32], &'static str> {\n"
            '        let m = Hmac::<sha2::Sha256>::new_from_slice(&self.key).map_err(|_| "bad")?;\n'
            "        Ok(m.chain_update(msg).finalize().into_bytes().into())\n"
            "    }\n"
            "}\n"
        )
        errors: list[str] = []
        verify_reversible_vault_xor_and_slsa_gate_guard(good_vault.body, "test:1", errors)
        self.assertEqual(errors, [])

        fast_xor_snippet = (
            "pub fn fast_xor(buf: &mut [u8], mut key: u8) {\n"
            "    for byte in buf.iter_mut() {\n"
            "        *byte ^= key;\n"
            "        key = key.rotate_left(1);\n"
            "    }\n"
            "}\n"
        )
        errors.clear()
        verify_reversible_vault_xor_and_slsa_gate_guard(fast_xor_snippet, "test:2", errors)
        self.assertEqual(errors, [])

    def test_rejects_caller_string_and_bool_slsa_gates(self) -> None:
        bad_slsa_snippets = (
            "mod gate {\n"
            "    pub struct Draft(&'static str);\n"
            "    pub struct Signed(&'static str);\n"
            "    impl Draft {\n"
            "        pub fn attest(self, iss: &str, exp: &str) -> Result<Signed, &'static str> {\n"
            '            (iss == exp).then_some(Signed(self.0)).ok_or("SLSA mismatch")\n'
            "        }\n"
            "    }\n"
            "}\n",
            "fn verify_slsa(ok: bool) -> Result<(), &'static str> {\n"
            '    ok.then_some(()).ok_or("SLSA provenance mismatch")\n'
            "}\n",
            "struct Artifact;\n"
            "fn verify_slsa(issuer: &str) -> Result<Artifact, &'static str> {\n"
            '    if issuer == "https://token.actions.githubusercontent.com" {\n'
            "        return Ok(Artifact);\n"
            "    }\n"
            '    Err("bad issuer")\n'
            "}\n",
            "struct Signed;\n"
            "fn verify_provenance(issuer: &str, expected_issuer: &str) -> Result<Signed, &'static str> {\n"
            '    if issuer != expected_issuer { return Err("mismatch"); }\n'
            "    Ok(Signed)\n"
            "}\n",
            "fn verify_and_decode(payload: &[u8], sig_ok: bool) -> Result<&str, &'static str> {\n"
            '    sig_ok.then_some(()).ok_or("invalid DSSE signature")?;\n'
            '    std::str::from_utf8(payload).map_err(|_| "bad utf8")\n'
            "}\n",
            "fn admit_envelope(body: &[u8], signature_ok: bool) -> Result<&[u8], &'static str> {\n"
            '    if !signature_ok { return Err("bad sig"); }\n'
            "    Ok(body)\n"
            "}\n",
            "fn check_payload(body: &[u8], mac_ok: bool) -> Result<&[u8], &'static str> {\n"
            '    mac_ok.then_some(body).ok_or("bad mac")\n'
            "}\n",
            "fn promote_bundle(name: &str, attest_ok: bool) -> Result<&str, &'static str> {\n"
            '    attest_ok.then_some(name).ok_or("unverified")\n'
            "}\n",
        )
        for snippet in bad_slsa_snippets:
            block = _make_rust_block(
                snippet,
                rel="level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md",
            )
            errors: list[str] = []
            verify_security_drift_guardrails(block, REPO_ROOT, errors)
            self.assertTrue(
                any("slsa-caller-gate lint" in e for e in errors),
                f"expected slsa-caller-gate error for snippet:\n{snippet}\ngot {errors}",
            )

        # Also verify `.rs` crate files reject `sig_ok: bool` and `dsse_ok: bool`.
        crate_rs = REPO_ROOT / "examples" / "level-11-security" / "src" / "synthetic_gate.rs"
        for bad_crate_src in (
            "pub fn verify_and_decode(payload: &[u8], sig_ok: bool) -> Result<&str, &'static str> {\n"
            '    sig_ok.then_some(()).ok_or("invalid DSSE signature")?;\n'
            '    std::str::from_utf8(payload).map_err(|_| "bad utf8")\n'
            "}\n",
            "pub fn decode_dsse(payload: &[u8], dsse_ok: bool) -> Result<&[u8], &'static str> {\n"
            '    if !dsse_ok { return Err("bad dsse"); }\n'
            "    Ok(payload)\n"
            "}\n",
        ):
            crate_errors: list[str] = []
            verify_rust_file_security_drift_guardrails(
                crate_rs, bad_crate_src, REPO_ROOT, crate_errors
            )
            self.assertTrue(
                any("slsa-caller-gate lint" in e for e in crate_errors),
                f"expected crate slsa-caller-gate error for:\n{bad_crate_src}\ngot {crate_errors}",
            )

    def test_allows_cryptographic_slsa_gate_and_prod_rs_checks(self) -> None:
        good_slsa = (
            "mod gate {\n"
            "    pub struct Draft(&'static str);\n"
            "    pub struct Signed(&'static str);\n"
            "    impl Draft {\n"
            "        pub fn attest(self, key: &[u8], sig: &[u8]) -> Result<Signed, &'static str> {\n"
            '            let mut m = Hmac::<sha2::Sha256>::new_from_slice(key).map_err(|_| "bad")?;\n'
            "            m.update(self.0.as_bytes());\n"
            '            m.verify_slice(sig).map(|()| Signed(self.0)).map_err(|_| "invalid SLSA")\n'
            "        }\n"
            "    }\n"
            "}\n"
        )
        errors: list[str] = []
        verify_reversible_vault_xor_and_slsa_gate_guard(good_slsa, "test:3", errors)
        self.assertEqual(errors, [])

        # Unrelated boolean parameters (not signature/verification bypasses) must pass.
        non_bypass_bool = (
            "pub fn format_span(body: &[u8], sampled: bool) -> Result<usize, &'static str> {\n"
            "    let _ = sampled;\n"
            "    Ok(body.len())\n"
            "}\n"
        )
        errors.clear()
        verify_reversible_vault_xor_and_slsa_gate_guard(non_bypass_bool, "test:4", errors)
        self.assertEqual(errors, [])

        prod_rs = REPO_ROOT / "examples" / "level-11-security" / "src" / "synthetic_vault.rs"
        prod_errors: list[str] = []
        verify_rust_file_security_drift_guardrails(
            prod_rs,
            "pub struct ToyVault { secret: u64 }\n"
            "impl ToyVault {\n"
            "    pub fn sign(&self, msg: u64) -> u64 { self.secret.rotate_left(7) ^ msg }\n"
            "}\n",
            REPO_ROOT,
            prod_errors,
        )
        self.assertTrue(any("reversible-vault-xor lint" in e for e in prod_errors))


class TestLevel11ReLabRegressionGuard(unittest.TestCase):
    """Tests for Level 11.1 Reverse Engineering & Stripped-Binary Lab regression guard."""

    def test_rejects_missing_objdump_re_vault_and_example_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            lesson = (
                root
                / "level-11-reverse-engineering-and-hardening"
                / "01-reverse-engineering-and-assembly.md"
            )
            lesson.parent.mkdir(parents=True)
            bad_md = "# 11.1\n\nSome prose without disassembly or stripped lab.\n"
            errors: list[str] = []
            verify_level11_re_lab_regression_guard(lesson, bad_md, root, errors)
            self.assertEqual(len(errors), 4, f"expected 4 errors, got {errors}")
            self.assertTrue(any("objdump" in e for e in errors))
            self.assertTrue(any("re_vault_target" in e for e in errors))
            self.assertTrue(any("fast_xor_demo.rs" in e for e in errors))
            self.assertTrue(any("re_vault_target.rs" in e for e in errors))

    def test_passes_on_real_level11_lesson_01_and_examples(self) -> None:
        lesson = (
            REPO_ROOT
            / "level-11-reverse-engineering-and-hardening"
            / "01-reverse-engineering-and-assembly.md"
        )
        text = lesson.read_text(encoding="utf-8")
        errors: list[str] = []
        verify_level11_re_lab_regression_guard(lesson, text, REPO_ROOT, errors)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
