"""Generalized 12-level Rust code anti-regression guards from the Level 11 external review.

Enforces three security & specification accuracy guardrails across non-vulnerable Rust
lesson snippets and non-test production `.rs` files:
1. W3C `traceparent` non-zero spec guard: rejects Rust code that rejects `version == "00"`
   or `trace_flags == "00"` / `flags == "00"` (only `trace_id` and `parent_id` must be non-zero).
2. Empty-signature `rustls` `Signer::sign` stub guard: rejects `Signer` / TLS `fn sign`
   implementations returning empty stubs (`Ok(vec![])`, `Ok(Vec::new())`, `Ok(b"".to_vec())`).
3. Reversible XOR/rotate vault key-leak & caller-string/bool SLSA gate guard:
   - Rejects `Vault`/`Hsm` `fn sign` methods using trivial reversible XOR + bit-rotate on a
     secret key (e.g. `0xCAFE_1337`, `rotate_left` + `^`, `^ self.key`).
   - Rejects SLSA/provenance gate code that promotes an artifact to signed/attested/verified
     solely by checking a caller-supplied boolean or literal string equality without invoking
     a cryptographic verifier.
"""

from __future__ import annotations

import re
from typing import List

from verifier.core import _extract_fn_decl_and_body_spans, strip_line_comments
from verifier.rust_audit import lex_rust2024_via_audit, strip_cfg_test_via_audit

# --- 1. W3C traceparent non-zero spec guard (Rust code) ---

_TRACEPARENT_CTX_RE = re.compile(
    r"\b(?:traceparent|parse_traceparent|TraceContext|trace_flags|parent_id)\b",
    re.IGNORECASE,
)

# Rejects `version == "00"` / `ver == "00"` or `flags == "00"` / `trace_flags == "00"`
# inside a rejection branch (`if ... { return None/Err/false }`).
_TRACEPARENT_REJECT_ZERO_FIELD_RE = re.compile(
    r"\bif\b[^{;\n]*\b(?:"
    r"(?:version|ver|trace_flags|flags)\s*==\s*(?:b?\"00\"|0x00\b|0u8\b|0\b)"
    r"|(?:b?\"00\"|0x00\b|0u8\b|0\b)\s*==\s*(?:version|ver|trace_flags|flags)\b"
    r"|!\s*(?:is_non_zero(?:_hex)?|non_zero)\s*\(\s*(?:version|ver|trace_flags|flags)\s*\)"
    r"|(?:is_all_zero|all_zero|is_zero)\s*\(\s*(?:version|ver|trace_flags|flags)\s*\)"
    r"|(?:version|ver|trace_flags|flags)\s*\.\s*(?:bytes|chars)\s*\(\s*\)\s*\.\s*all\s*\([^)]*==\s*(?:b?'0'|0)"
    r")"
)

# Rejects requiring all 4 `parts` to be non-zero (e.g. `parts.iter().all(|p| is_non_zero(p))`
# or `parts.iter().any(|p| is_all_zero(p))`).
_TRACEPARENT_ALL_PARTS_NONZERO_RE = re.compile(
    r"\bparts\s*\.\s*(?:iter\s*\(\s*\)\s*\.)?"
    r"(?:all\s*\([^;\n]*(?:non_zero|!=\s*(?:b?'0'|\"00\"|0))"
    r"|any\s*\([^;\n]*(?:all_zero|is_zero|==\s*\"00\"))"
)

# --- 2. Empty-signature rustls Signer::sign stub guard ---

_SIGNER_IMPL_CTX_RE = re.compile(
    r"\b(?:impl\b[^{;]*\bSigner\b(?:\s+for\b)?|rustls\s*::|SignatureScheme\b|SigningKey\b)"
)

_EMPTY_SIG_RETURN_RE = re.compile(
    r"\bOk\s*\(\s*(?:"
    r"vec!\s*\[\s*\]"
    r"|Vec\s*::\s*new\s*\(\s*\)"
    r"|Vec\s*::\s*with_capacity\s*\(\s*0\s*\)"
    r"|b\"\"\s*(?:\[\s*\.\.\s*\])?\s*\.\s*to_vec\s*\(\s*\)"
    r"|\[\s*\]\s*\.\s*to_vec\s*\(\s*\)"
    r")\s*\)"
)

# --- 3a. Reversible XOR/rotate vault/HSM key-leak guard ---

_VAULT_OR_HSM_TYPE_RE = re.compile(
    r"\b(?:struct|impl)\b[^{;\n]*\b[A-Za-z0-9_]*(?:Vault|Hsm|HSM)[A-Za-z0-9_]*\b"
)

_TOY_VAULT_MAGIC_SECRET_RE = re.compile(
    r"\b0xCAFE(?:_?1337|_?BABE)\b",
    re.IGNORECASE,
)

_ROTATE_CALL_RE = re.compile(r"\.\s*rotate_(?:left|right)\s*\(")

_XOR_OP_RE = re.compile(r"\^=?")

_DIRECT_SECRET_XOR_RE = re.compile(
    r"(?:\bself\s*\.\s*(?:secret|key|secret_key|master_key)\b[^;\n]{0,40}\^"
    r"|\^[^;\n]{0,40}\bself\s*\.\s*(?:secret|key|secret_key|master_key)\b)"
)

_REAL_CRYPTO_SIGN_RE = re.compile(
    r"\b(?:Hmac|Sha256|Sha384|Sha512|Ed25519|SigningKey|sign_with|session\s*\.\s*sign|"
    r"cryptoki|pkcs11|ring\s*::|aws_lc_rs|ed25519_dalek|p256|ecdsa|ml_dsa)\b"
)

# --- 3b. Caller-string / caller-bool SLSA / provenance gate guard ---

_SLSA_PROVENANCE_CTX_RE = re.compile(
    r"(?:(?:^|[^A-Za-z0-9])(?:slsa|provenance|attest)(?:[^A-Za-z0-9]|$)"
    r"|\b[A-Za-z0-9_]*(?:slsa|provenance|attest)[A-Za-z0-9_]*\b"
    r"|\b(?:BuildPolicy|ImageDigest|Artifact|Signed|Attested)\b)",
    re.IGNORECASE,
)

_SLSA_GATE_FN_NAME_RE = re.compile(
    r"^(?:attest|verify_slsa|verify_provenance|verify_policy|admit_artifact|promote_artifact|"
    r"verify_attestation|verify_bundle|verify_build_policy|sign_artifact)$"
)

_SLSA_CRYPTO_VERIFIER_RE = re.compile(
    r"\b(?:verify_slice|verify_strict|verify_signature|verify_mac|verify_tag|ct_eq|"
    r"Hmac|Mac|Sha256|Sha384|Sha512|Ed25519|VerifyingKey|PublicKey|ring\s*::|"
    r"aws_lc_rs|ed25519_dalek|openssl|cosign|sigstore|slsa_mac|hmac_sha256)\b"
)

_SLSA_CALLER_BOOL_OR_STR_EQ_RE = re.compile(
    r"(?:"
    r"\b(?:ok|valid|is_valid|verified|is_verified|attested|trusted|sig_ok|signature_ok)\s*\.\s*then(?:_some)?\s*\("
    r"|\bif\s+(?:!\s*)?(?:ok|valid|is_valid|verified|is_verified|attested|trusted|sig_ok|signature_ok)\b"
    r"|\b(?:iss|issuer|expected_issuer|exp|builder|subject|digest|signer)\s*==\s*[A-Za-z0-9_.]+"
    r"|[A-Za-z0-9_.]+\s*==\s*(?:iss|issuer|expected_issuer|exp|builder)\b"
    r")"
)

_SLSA_PROMOTE_RETURN_RE = re.compile(
    r"(?:Signed|Attested|Verified|Admitted)\s*\(|Result\s*<\s*(?:Signed|Attested|Verified|\(\s*\))"
)


def verify_traceparent_rust_code_guard(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Reject non-vulnerable Rust code that rejects `version == "00"` or `trace_flags == "00"`
    in W3C `traceparent` parsing/validation."""
    if not _TRACEPARENT_CTX_RE.search(raw_code):
        return
    effective = strip_cfg_test_via_audit(raw_code) if skip_cfg_test else raw_code
    masked = lex_rust2024_via_audit(effective).masked_code
    if not _TRACEPARENT_CTX_RE.search(masked):
        return
    code_no_comments = strip_line_comments(effective)

    if _TRACEPARENT_REJECT_ZERO_FIELD_RE.search(code_no_comments) or _TRACEPARENT_ALL_PARTS_NONZERO_RE.search(
        code_no_comments
    ):
        errors.append(
            f"{loc}: w3c-traceparent-spec lint: Rust `traceparent` code must not reject "
            '`version == "00"` or `trace_flags == "00"` (or require all 4 fields to be non-zero); '
            "per W3C Trace Context Level 1, only `trace_id` and `parent_id` must be non-zero"
        )


def verify_empty_rustls_signer_stub_guard(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Reject non-vulnerable Rust code implementing `Signer::sign` (rustls/TLS/crypto)
    with an empty signature stub (`Ok(vec![])`, `Ok(Vec::new())`, `Ok(b"".to_vec())`)."""
    if "sign" not in raw_code:
        return
    effective = strip_cfg_test_via_audit(raw_code) if skip_cfg_test else raw_code
    masked = lex_rust2024_via_audit(effective).masked_code
    if not _SIGNER_IMPL_CTX_RE.search(masked):
        return

    for fn_name, _decl_start, body_start, body_end in _extract_fn_decl_and_body_spans(masked):
        if fn_name != "sign":
            continue
        raw_body = strip_line_comments(effective[body_start:body_end])
        if _EMPTY_SIG_RETURN_RE.search(raw_body):
            errors.append(
                f"{loc}: empty-signer-stub lint: `Signer::sign` returns an empty signature stub "
                '(`Ok(vec![])` / `Ok(Vec::new())` / `Ok(b"".to_vec())`); delegate to a real '
                "cryptographic signer (e.g. `ed25519-dalek`, `ring`, `aws-lc-rs`, or PKCS#11 HSM)"
            )
            return


def _check_vault_xor_key_leak(
    effective: str,
    masked: str,
    loc: str,
    errors: List[str],
) -> None:
    if not _VAULT_OR_HSM_TYPE_RE.search(masked):
        return
    if _TOY_VAULT_MAGIC_SECRET_RE.search(masked):
        errors.append(
            f"{loc}: reversible-vault-xor lint: toy magic secret literal (`0xCAFE_1337` / "
            "`0xCAFE_BABE`) in Vault/HSM code; use a real 256-bit key with `HMAC-SHA256` or `Ed25519`"
        )
        return
    for fn_name, _decl_start, body_start, body_end in _extract_fn_decl_and_body_spans(masked):
        if fn_name != "sign":
            continue
        body_masked = masked[body_start:body_end]
        if _REAL_CRYPTO_SIGN_RE.search(body_masked):
            continue
        has_rot_xor = bool(_ROTATE_CALL_RE.search(body_masked) and _XOR_OP_RE.search(body_masked))
        has_secret_xor = bool(_DIRECT_SECRET_XOR_RE.search(body_masked))
        if has_rot_xor or has_secret_xor:
            errors.append(
                f"{loc}: reversible-vault-xor lint: Vault/HSM `fn sign` computes a trivial "
                "reversible XOR/rotate over the secret key (`rotate_left` + `^` / `self.secret ^`), "
                "leaking key material; use `HMAC-SHA256` or `Ed25519` instead"
            )
            return


def _check_slsa_caller_string_gate(
    effective: str,
    masked: str,
    loc: str,
    errors: List[str],
) -> None:
    if not _SLSA_PROVENANCE_CTX_RE.search(masked):
        return
    for fn_name, decl_start, body_start, body_end in _extract_fn_decl_and_body_spans(masked):
        decl_and_body = masked[decl_start:body_end]
        is_slsa_gate = bool(_SLSA_GATE_FN_NAME_RE.match(fn_name)) or (
            fn_name in ("verify", "admit", "promote")
            and bool(_SLSA_PROMOTE_RETURN_RE.search(decl_and_body))
        )
        if not is_slsa_gate:
            continue
        body_masked = masked[body_start:body_end]
        if _SLSA_CRYPTO_VERIFIER_RE.search(body_masked):
            continue
        if _SLSA_CALLER_BOOL_OR_STR_EQ_RE.search(body_masked):
            errors.append(
                f"{loc}: slsa-caller-gate lint: SLSA/provenance gate `{fn_name}` promotes or "
                "verifies an artifact using only a caller-supplied boolean or plain string "
                "equality without cryptographic verification; verify an `HMAC-SHA256` or "
                "`Ed25519` signature bound to the artifact digest and issuer"
            )
            return


def verify_reversible_vault_xor_and_slsa_gate_guard(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Reject reversible XOR/rotate Vault/HSM signing and caller-string/bool SLSA gates."""
    has_vault = bool(_VAULT_OR_HSM_TYPE_RE.search(raw_code))
    has_slsa = bool(_SLSA_PROVENANCE_CTX_RE.search(raw_code))
    if not (has_vault or has_slsa):
        return
    effective = strip_cfg_test_via_audit(raw_code) if skip_cfg_test else raw_code
    masked = lex_rust2024_via_audit(effective).masked_code
    if has_vault:
        _check_vault_xor_key_leak(effective, masked, loc, errors)
    if has_slsa:
        _check_slsa_caller_string_gate(effective, masked, loc, errors)


def verify_level11_security_code_guardrails(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Run all Level 11 generalized Rust code anti-regression security guardrails."""
    verify_traceparent_rust_code_guard(raw_code, loc, errors, skip_cfg_test=skip_cfg_test)
    verify_empty_rustls_signer_stub_guard(raw_code, loc, errors, skip_cfg_test=skip_cfg_test)
    verify_reversible_vault_xor_and_slsa_gate_guard(
        raw_code, loc, errors, skip_cfg_test=skip_cfg_test
    )
