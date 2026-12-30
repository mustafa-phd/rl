"""Isolated unit tests for Wave 48 external-crate security snippet anti-regression guards."""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from verifier.markdown_checks.level11_regression_guards import (
    verify_level11_05_slsa_ed25519_dsse_pae_guard,
)
from verifier.security_checks.level11_security_guards import (
    verify_reversible_vault_xor_and_slsa_gate_guard,
)


class Wave48ExternalSecuritySnippetsTests(unittest.TestCase):
    def test_ast_guard_rejects_unlinked_payload_pae(self) -> None:
        bad = """
fn verify_and_decode<'a>(
    verifying_key: &VerifyingKey,
    payload: &'a [u8],
    pae: &[u8],
    signature: &Signature,
) -> Result<&'a str, ProvenanceError> {
    verifying_key.verify_strict(pae, signature).map_err(|_| ProvenanceError::InvalidSignature)?;
    std::str::from_utf8(payload).map_err(|_| ProvenanceError::InvalidUtf8)
}
"""
        errors: list[str] = []
        verify_reversible_vault_xor_and_slsa_gate_guard(bad, "synthetic.md:1", errors)
        self.assertTrue(
            any("slsa-unlinked-pae" in e for e in errors),
            f"expected slsa-unlinked-pae error, got {errors}",
        )

    def test_ast_guard_rejects_le_unframed_dsse_encoder(self) -> None:
        bad = """
fn encode_canonical_fields(fields: &[&str]) -> Vec<u8> {
    let mut out = (fields.len() as u64).to_le_bytes().to_vec();
    for field in fields {
        out.extend_from_slice(&(field.len() as u64).to_le_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out
}
"""
        errors: list[str] = []
        verify_reversible_vault_xor_and_slsa_gate_guard(bad, "synthetic.md:1", errors)
        self.assertTrue(
            any("dsse-encoder-framing" in e for e in errors),
            f"expected dsse-encoder-framing error, got {errors}",
        )

    def test_ast_guard_rejects_generic_signing_key_hardcoded_alg(self) -> None:
        bad = """
struct HsmSigningKey<S>(S);
impl<S: Signer + Clone + 'static> SigningKey for HsmSigningKey<S> {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&self.0.scheme()).then(|| Box::new(self.0.clone()) as Box<dyn Signer>)
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}
"""
        errors: list[str] = []
        verify_reversible_vault_xor_and_slsa_gate_guard(bad, "synthetic.md:1", errors)
        self.assertTrue(
            any("generic-signing-key-alg" in e for e in errors),
            f"expected generic-signing-key-alg error, got {errors}",
        )

    def test_ast_guard_rejects_split_clock_jsonwebtoken(self) -> None:
        bad = """
pub fn verify_eddsa_jwt(token: &str, ed_der_key: &[u8], now_unix: u64) -> Result<Claims, Error> {
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.validate_nbf = true;
    let token_data = jsonwebtoken::decode::<Claims>(token, &DecodingKey::from_ed_der(ed_der_key), &validation)?;
    if token_data.claims.iat > now_unix {
        return Err(Error::from(ErrorKind::InvalidToken));
    }
    Ok(token_data.claims)
}
"""
        errors: list[str] = []
        verify_reversible_vault_xor_and_slsa_gate_guard(bad, "synthetic.md:1", errors)
        self.assertTrue(
            any("jwt-split-clock" in e for e in errors),
            f"expected jwt-split-clock error, got {errors}",
        )

    def test_markdown_guard_rejects_per_block_le_and_jwt_crit_prose_in_tempdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_path = root / "level-09-networking-crypto-and-pqc" / "sample.md"
            md_path.parent.mkdir(parents=True, exist_ok=True)
            content = (
                "تتحقّق `verify_eddsa_jwt` من التوقيع أولًا ثم ترفض أي ترويسة `crit` غير مدعومة.\n\n"
                "```rust\n"
                "fn encode_canonical_fields(fields: &[&str]) -> Vec<u8> {\n"
                "    (fields.len() as u64).to_le_bytes().to_vec()\n"
                "}\n"
                "```\n"
            )
            md_path.write_text(content, encoding="utf-8")
            errors: list[str] = []
            verify_level11_05_slsa_ed25519_dsse_pae_guard(
                md_path,
                content,
                root,
                errors,
                rel_posix="level-09-networking-crypto-and-pqc/sample.md",
            )
            self.assertTrue(
                any("to_le_bytes()" in e for e in errors),
                f"expected per-block to_le_bytes error, got {errors}",
            )
            self.assertTrue(
                any('DSSEv1' in e for e in errors),
                f"expected per-block DSSEv1 error, got {errors}",
            )
            self.assertTrue(
                any("jwt-crit-prose" in e for e in errors),
                f"expected jwt-crit-prose error, got {errors}",
            )

    def test_markdown_guard_accepts_clean_fixed_snippets_in_tempdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            md_path = root / "level-09-networking-crypto-and-pqc" / "clean.md"
            md_path.parent.mkdir(parents=True, exist_ok=True)
            content = (
                "تقيّم `verify_eddsa_jwt` بوابات الزمن مقابل `now_unix`، بينما يفرض `token-primitives` رفض `crit`.\n\n"
                "```rust\n"
                "fn encode_canonical_fields(fields: &[&str]) -> Vec<u8> {\n"
                "    let mut pae = b\"DSSEv1 \".to_vec();\n"
                "    pae.extend_from_slice(&(fields.len() as u64).to_be_bytes());\n"
                "    pae\n"
                "}\n"
                "```\n"
            )
            md_path.write_text(content, encoding="utf-8")
            errors: list[str] = []
            verify_level11_05_slsa_ed25519_dsse_pae_guard(
                md_path,
                content,
                root,
                errors,
                rel_posix="level-09-networking-crypto-and-pqc/clean.md",
            )
            self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
