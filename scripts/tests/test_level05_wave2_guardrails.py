"""Unit tests for Level 5 Wave 2 generalized 12-level anti-regression guardrails."""

from __future__ import annotations

import pathlib
import sys
import unittest

_VIRTUAL_ROOT = pathlib.Path("/virtual-repo")
SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verifier.core import CodeBlock  # noqa: E402
from verifier.markdown_checks import (  # noqa: E402
    verify_256bit_atoms_myth,
    verify_dataloader_new_caching_myth,
)
from verifier.security_checks import (  # noqa: E402
    verify_plaintext_secret_and_forgeable_fingerprint_guardrails,
    verify_rust_file_security_drift_guardrails,
    verify_security_drift_guardrails,
)


def _make_rust_block(body: str, info: str = "rust", rel: str = "level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md") -> CodeBlock:
    return CodeBlock(
        file_path=_VIRTUAL_ROOT / rel,
        line_no=10,
        end_line=10 + len(body.splitlines()),
        info=info,
        body=body,
        fence_len=3,
    )


class TestPlaintextSecretAndForgeableFingerprintGuard(unittest.TestCase):
    """Tests for plaintext secret / forgeable API key fingerprint anti-regression guard."""

    def test_rejects_length_prefixed_plaintext_fingerprint(self) -> None:
        block = _make_rust_block(
            'let stored = "7:sk_live:3:k01:6:sec_v1";\n'
            'assert_eq!(stored, "7:sk_live:3:k01:6:sec_v1");\n'
        )
        errors: list[str] = []
        verify_security_drift_guardrails(block, _VIRTUAL_ROOT, errors)
        self.assertTrue(
            any("plaintext-secret-fingerprint lint" in e for e in errors),
            f"expected plaintext-secret-fingerprint error, got {errors}",
        )

    def test_rejects_plaintext_digest_literal_and_comparison(self) -> None:
        block = _make_rust_block(
            'struct KeyStore { id: &\'static str, digest: &\'static str }\n'
            'fn check(store: &KeyStore, secret: &str) -> bool { secret == store.digest }\n'
            'let s = KeyStore { id: "k01", digest: "sec_v1" };\n'
        )
        errors: list[str] = []
        verify_security_drift_guardrails(block, _VIRTUAL_ROOT, errors)
        matching = [e for e in errors if "plaintext-secret-fingerprint lint" in e]
        self.assertGreaterEqual(len(matching), 2, f"expected >=2 errors, got {errors}")

    def test_rejects_key_length_only_forgeable_signature(self) -> None:
        block = _make_rust_block(
            'fn compute_api_key_mac(secret: &str) -> String {\n'
            '    format!("sig:{}", secret.len())\n'
            '}\n'
        )
        errors: list[str] = []
        verify_security_drift_guardrails(block, _VIRTUAL_ROOT, errors)
        self.assertTrue(
            any("forgeable-fingerprint lint" in e for e in errors),
            f"expected forgeable-fingerprint error, got {errors}",
        )

    def test_rejects_length_only_bytes_signature(self) -> None:
        errors: list[str] = []
        verify_plaintext_secret_and_forgeable_fingerprint_guardrails(
            "let sig = key.len().to_le_bytes();\n",
            "examples/level-05-web-db/src/api_keys.rs",
            errors,
        )
        self.assertTrue(
            any("forgeable-fingerprint lint" in e for e in errors),
            f"expected forgeable-fingerprint error, got {errors}",
        )

    def test_allows_hmac_pae_digest_and_exempts_vulnerable_markers(self) -> None:
        good_block = _make_rust_block(
            'let mac = compute_hs256_mac_pae(&pepper, &[b"sk_live", b"k01", secret.as_bytes()]);\n'
            'let ok: bool = mac.ct_eq(&stored_mac).into();\n'
        )
        errors: list[str] = []
        verify_security_drift_guardrails(good_block, _VIRTUAL_ROOT, errors)
        self.assertFalse(
            any(
                "plaintext-secret-fingerprint" in e or "forgeable-fingerprint" in e
                for e in errors
            ),
            f"unexpected error on HMAC PAE snippet: {errors}",
        )

        for marker, info in (
            ("// [vulnerable]\n", "rust"),
            ("// [before-fix]\n", "rust"),
            ("// ❌\n", "rust"),
            ("", "rust,compile_fail"),
        ):
            exempt_block = _make_rust_block(
                marker + 'let s = KeyStore { id: "k01", digest: "sec_v1" };\n',
                info=info,
            )
            exempt_errors: list[str] = []
            verify_security_drift_guardrails(exempt_block, _VIRTUAL_ROOT, exempt_errors)
            self.assertEqual(exempt_errors, [], f"marker={marker!r} info={info!r} should be exempt")

    def test_rust_file_guard_checks_prod_and_skips_cfg_test(self) -> None:
        prod_rs = _VIRTUAL_ROOT / "examples" / "level-05-web-db" / "src" / "synthetic_api_keys.rs"
        prod_errors: list[str] = []
        verify_rust_file_security_drift_guardrails(
            prod_rs,
            'pub fn bad() -> &\'static str { "7:sk_live:3:k01:6:sec_v1" }\n',
            _VIRTUAL_ROOT,
            prod_errors,
        )
        self.assertTrue(any("plaintext-secret-fingerprint lint" in e for e in prod_errors))

        cfg_test_errors: list[str] = []
        verify_rust_file_security_drift_guardrails(
            prod_rs,
            'pub fn ok() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn demo() {\n'
            '        let _ = "7:sk_live:3:k01:6:sec_v1";\n    }\n}\n',
            _VIRTUAL_ROOT,
            cfg_test_errors,
        )
        self.assertEqual(cfg_test_errors, [])

    def test_rejects_plain_string_or_infallible_format_set_cookie(self) -> None:
        for bad_sig in (
            "pub fn format_set_cookie(&self, val: &str) -> String { format!(\"sid={val}\") }\n",
            "pub fn format_set_cookie(&self, val: &str) -> Result<String, SessionError> { Ok(val.into()) }\n",
            "pub fn format_set_cookie(&self, val: &str) -> SecretString { SecretString::new(val) }\n",
        ):
            errors: list[str] = []
            verify_plaintext_secret_and_forgeable_fingerprint_guardrails(
                bad_sig,
                "examples/level-05-web-db/src/sessions.rs",
                errors,
            )
            self.assertTrue(
                any("plaintext-secret-cookie lint" in e for e in errors),
                f"expected plaintext-secret-cookie error for {bad_sig!r}, got {errors}",
            )

        ok_errors: list[str] = []
        verify_plaintext_secret_and_forgeable_fingerprint_guardrails(
            "pub fn format_set_cookie(&self, val: &str) -> Result<SecretString, SessionError> { todo!() }\n",
            "examples/level-05-web-db/src/sessions.rs",
            ok_errors,
        )
        self.assertEqual(ok_errors, [])


class Test256BitUniverseAtomsMythGuard(unittest.TestCase):
    """Tests for the 2^256 universe-atoms myth guardrail across all 12 levels."""

    def test_rejects_arabic_and_english_false_claims(self) -> None:
        md_path = _VIRTUAL_ROOT / "level-09-networking-crypto-and-pqc" / "02-classical-crypto-constant-time-and-zeroize.md"
        bad_md = (
            "مفتاح 256-bit يمتلك $2^{256}$ احتمالًا — وهو رقم يفوق عدد الذرّات في الكون المنظور كله!\n"
            "A 2^256 keyspace exceeds the number of atoms in the observable universe.\n"
        )
        errors: list[str] = []
        verify_256bit_atoms_myth(md_path, bad_md, _VIRTUAL_ROOT, errors)
        self.assertEqual(len(errors), 2, f"expected 2 errors, got {errors}")

    def test_allows_accurate_comparison_and_myth_debunking(self) -> None:
        md_path = _VIRTUAL_ROOT / "level-05-web-and-databases" / "03b-api-keys-and-modern-access-methods.md"
        good_md = (
            "- مفتاح `256-bit` يمتلك $2^{256} \\approx 1.15 \\times 10^{77}$ احتمالًا — "
            "يقترب من عدد الذرّات في الكون المنظور ($10^{80}$ ذرّة، وإن كان أقلّ منه بنحو ثلاث رتب عشرية).\n"
            "- خرافة شائعة أن 2^256 يفوق عدد ذرّات الكون؛ الصحيح أنه أصغر قليلًا من ~10^80.\n"
            "- Note that 2^256 does not exceed the number of atoms in the observable universe (~10^80).\n"
        )
        errors: list[str] = []
        verify_256bit_atoms_myth(md_path, good_md, _VIRTUAL_ROOT, errors)
        self.assertEqual(errors, [])


class TestDataLoaderNewCachingMythGuard(unittest.TestCase):
    """Tests for the DataLoader::new caching myth guardrail across all 12 levels."""

    def test_rejects_prose_claiming_dataloader_new_caches(self) -> None:
        md_path = _VIRTUAL_ROOT / "level-05-web-and-databases" / "01c-graphql-in-rust-and-security.md"
        bad_md = (
            "تُفعّل `DataLoader::new(AuthorLoader, tokio::spawn)` التخزين المؤقت للنتائج داخل الطلب.\n"
            "Calling `DataLoader::new` caches results across calls in the request.\n"
        )
        errors: list[str] = []
        verify_dataloader_new_caching_myth(md_path, bad_md, _VIRTUAL_ROOT, errors)
        self.assertEqual(len(errors), 2, f"expected 2 errors, got {errors}")

    def test_rejects_non_vulnerable_rust_snippet_calling_dataloader_new_without_nocache(self) -> None:
        md_path = _VIRTUAL_ROOT / "level-06-web-and-application-security" / "05c-routing-webhooks-and-graphql-security.md"
        bad_md = (
            "```rust\n"
            "let loader = DataLoader::new(AuthorLoader, tokio::spawn);\n"
            "```\n"
        )
        errors: list[str] = []
        verify_dataloader_new_caching_myth(md_path, bad_md, _VIRTUAL_ROOT, errors)
        self.assertEqual(len(errors), 1, f"expected 1 error, got {errors}")

    def test_allows_nocache_clarification_with_cache_and_vulnerable_exemptions(self) -> None:
        md_path = _VIRTUAL_ROOT / "level-05-web-and-databases" / "01c-graphql-in-rust-and-security.md"
        good_md = (
            "الدالة `DataLoader::new` تستخدم `NoCache` افتراضيًا ولا تخزّن النتائج عبر الاستدعاءات؛ "
            "لتفعيل التخزين المؤقت استخدم `DataLoader::with_cache(AuthorLoader, tokio::spawn, HashMapCache::default())`.\n\n"
            "```rust\n"
            "let loader = DataLoader::with_cache(AuthorLoader, tokio::spawn, HashMapCache::default());\n"
            "```\n\n"
            "```rust\n"
            "// [before-fix]\n"
            "let loader = DataLoader::new(AuthorLoader, tokio::spawn);\n"
            "```\n\n"
            "```rust\n"
            "// [vulnerable]\n"
            "let loader = DataLoader::new(AuthorLoader, tokio::spawn);\n"
            "```\n\n"
            "```rust\n"
            "// ❌\n"
            "let loader = DataLoader::new(AuthorLoader, tokio::spawn);\n"
            "```\n"
        )
        errors: list[str] = []
        verify_dataloader_new_caching_myth(md_path, good_md, _VIRTUAL_ROOT, errors)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
