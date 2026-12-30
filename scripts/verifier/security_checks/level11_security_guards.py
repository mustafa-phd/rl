"""Generalized 12-level Rust code anti-regression guards from the Level 11 external review.

Thin Python wrappers delegating to `syn` 2 AST passes in `ex-guard-audit`
(`level11_traceparent`, `level11_empty_signer`, `level11_vault_xor`, `level11_slsa_gate`):
1. W3C `traceparent` non-zero spec guard: rejects Rust code that rejects `version == "00"`
   or `trace_flags == "00"` / `flags == "00"` (only `trace_id` and `parent_id` must be non-zero).
2. Empty-signature `rustls` `Signer::sign` stub guard: rejects `Signer` / TLS `fn sign`
   implementations returning empty stubs (`Ok(vec![])`, `Ok(Vec::new())`, `Ok(Default::default())`,
   `Ok(b"".to_vec())`, or local empty buffer bindings).
3. Reversible XOR/rotate vault key-leak & caller-string/bool SLSA gate guard:
   - Rejects `Vault`/`Hsm` signing/MAC methods using trivial reversible XOR + bit-rotate on a
     secret key (including `self.0`, local secret aliases, and `0xCAFE_1337`/`0xCAFE_BABE`).
   - Rejects SLSA/DSSE/provenance/security gate code that promotes/decodes an artifact
     using a caller-supplied boolean signature/verification bypass parameter (`sig_ok: bool`,
     `signature_ok: bool`, `sig_valid: bool`, `mac_ok: bool`, `attest_ok: bool`, `dsse_ok: bool`,
     etc.) or plain `==`/`!=` string comparison without invoking a cryptographic verifier.
   - Rejects unlinked `(payload, pae)` verifiers, little-endian or unframed DSSE/canonical-field
     encoders, generic `SigningKey` wrappers hardcoding `SignatureAlgorithm::*`, and split
     `now_unix` + wall-clock `jsonwebtoken::decode` checks across all 12 levels.
"""

from __future__ import annotations

from typing import Dict, List, Sequence

from verifier.rust_audit import audit_ast_checks_via_audit


def _append_level11_findings(
    findings: Sequence[Dict[str, object]],
    loc: str,
    errors: List[str],
) -> None:
    for finding in findings:
        if finding.get("kind") == "parse_error":
            continue
        detail = str(finding.get("detail", "")).strip()
        if detail:
            errors.append(f"{loc}: {detail}")


def verify_traceparent_rust_code_guard(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Reject non-vulnerable Rust code that rejects `version == "00"` or `trace_flags == "00"`
    in W3C `traceparent` parsing/validation."""
    if not raw_code or not raw_code.strip():
        return
    findings = audit_ast_checks_via_audit(
        raw_code,
        ["level11_traceparent"],
        skip_cfg_test=skip_cfg_test,
    )
    _append_level11_findings(findings, loc, errors)


def verify_empty_rustls_signer_stub_guard(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Reject non-vulnerable Rust code implementing `Signer::sign` (rustls/TLS/crypto)
    with an empty signature stub (`Ok(vec![])`, `Ok(Vec::new())`, `Ok(Default::default())`,
    `Ok(b"".to_vec())`, or local empty buffer bindings)."""
    if not raw_code or not raw_code.strip():
        return
    findings = audit_ast_checks_via_audit(
        raw_code,
        ["level11_empty_signer"],
        skip_cfg_test=skip_cfg_test,
    )
    _append_level11_findings(findings, loc, errors)


def verify_reversible_vault_xor_and_slsa_gate_guard(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Reject reversible XOR/rotate Vault/HSM signing and caller-string/bool SLSA gates."""
    if not raw_code or not raw_code.strip():
        return
    findings = audit_ast_checks_via_audit(
        raw_code,
        ["level11_vault_xor", "level11_slsa_gate"],
        skip_cfg_test=skip_cfg_test,
    )
    _append_level11_findings(findings, loc, errors)


def verify_level11_security_code_guardrails(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Run all Level 11 generalized Rust code anti-regression security guardrails."""
    if not raw_code or not raw_code.strip():
        return
    findings = audit_ast_checks_via_audit(
        raw_code,
        [
            "level11_traceparent",
            "level11_empty_signer",
            "level11_vault_xor",
            "level11_slsa_gate",
            "discarded_audit_log",
        ],
        skip_cfg_test=skip_cfg_test,
    )
    _append_level11_findings(findings, loc, errors)


def verify_ebpf_unchecked_data_add_ast(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Delegate unchecked eBPF `ctx.data() + offset` arithmetic detection to `ex-guard-audit`."""
    if not raw_code or not raw_code.strip():
        return
    findings = audit_ast_checks_via_audit(
        raw_code,
        ["ebpf_unchecked_data_add"],
        skip_cfg_test=skip_cfg_test,
    )
    _append_level11_findings(findings, loc, errors)


def verify_extern_c_catch_unwind_ast(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Delegate `extern \"C\"` missing `catch_unwind` detection to `ex-guard-audit`."""
    if not raw_code or not raw_code.strip():
        return
    findings = audit_ast_checks_via_audit(
        raw_code,
        ["extern_c_catch_unwind"],
        skip_cfg_test=skip_cfg_test,
    )
    _append_level11_findings(findings, loc, errors)
