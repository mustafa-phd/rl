"""Declarative check-profile scoping and sound keyword prefilters for `ex-guard-audit`."""

from __future__ import annotations

from typing import List, Optional, Tuple

from .rust_exemption_index import mask_typestate_allow_lines_unified

STRUCTURAL_CHECKS: Tuple[str, ...] = ("lex", "exercise_inspect", "symbol_index")

INTERNAL_TOOLING_CRATES: frozenset[str] = frozenset(
    {
        "exercises/ex-ast-core",
        "exercises/ex-guard-kit",
        "exercises/ex-guard-audit",
    }
)

# Exact lowercase ASCII tokens required for `audit_level11_slsa_gate` in `slsa_gate.rs`
# to emit any finding (covers `has_slsa_context`, `is_public_slsa_verify_entrypoint_name`,
# and `EXPLICIT_SIG_BYPASS_BOOL_PARAMS`, including raw identifiers `r#...`).
_SLSA_GATE_PREFILTER_TOKENS: Tuple[str, ...] = (
    "slsa",
    "provenance",
    "attest",
    "dsse",
    "buildpolicy",
    "imagedigest",
    "artifact",
    "signed",
    "verify_policy",
    "verify_bundle",
    "verify_and_decode",
    "verify_envelope",
    "decode_verified",
    "sig_ok",
    "signature_ok",
    "sig_valid",
    "signature_valid",
    "sig_verified",
    "signature_verified",
    "sig_passed",
    "signature_passed",
    "verified_sig",
    "valid_sig",
    "mac_ok",
    "hmac_ok",
    "tag_ok",
)

# Checks queried on workspace test files (`*/tests/*.rs`, excluding `tests/ui/`).
_TEST_FILE_SECURITY_CHECKS: Tuple[str, ...] = (
    "safety",
    "typestate",
    "jwt",
    "ct_helpers",
    "mac_verifier_ct",
    "auth_extractor",
    "session_auth",
    "provenance",
    "from_request_parts",
    "blocking_in_async",
    "typestate_builder_option",
    "app_state_and_order_by",
    "ttl_store_hygiene",
    "canonical_ed25519_key",
    "level11_traceparent",
    "level11_empty_signer",
    "level11_vault_xor",
    "level11_slsa_gate",
    "newtype_privacy",
    "safe_raw_ptr_write",
    "discarded_audit_log",
    "api_guard_calls",
    "safe_unsafe_fn_trampoline",
)


def needs_slsa_gate_check(source: str) -> bool:
    """Return True iff `source` contains any case-insensitive token inspected by `level11_slsa_gate`."""
    lowered = source.lower()
    return any(tok in lowered for tok in _SLSA_GATE_PREFILTER_TOKENS)


def needs_safety_check(source: str) -> bool:
    """Return True iff `source` contains the `unsafe` keyword inspected by `safety`."""
    return "unsafe" in source


def is_internal_tooling_crate(crate_id: Optional[str]) -> bool:
    """Return True if `crate_id` belongs to internal verifier/AST tooling crates."""
    return crate_id in INTERNAL_TOOLING_CRATES


def is_non_prod_test_or_drill_rel(rel_posix: Optional[str]) -> bool:
    """Return True if `rel_posix` is a drill, bench, or UI compile-fail test file."""
    if not rel_posix:
        return False
    parts = rel_posix.split("/")
    if "drills" in parts or "benches" in parts:
        return True
    return "tests" in parts and "ui" in parts


def is_structural_only_rs_file(
    rel_posix: Optional[str],
    crate_id: Optional[str],
) -> bool:
    """Return True if a workspace `.rs` file receives only `STRUCTURAL_CHECKS` (no security/typestate AST checks)."""
    return is_internal_tooling_crate(crate_id) or is_non_prod_test_or_drill_rel(rel_posix)


def resolve_rs_batch_checks(
    rel_posix: Optional[str],
    crate_id: Optional[str],
    source: str,
    full_rs_checks: Tuple[str, ...],
) -> List[str]:
    """Resolve the minimal sound set of `ex-guard-audit` checks for a workspace `.rs` file."""
    if is_structural_only_rs_file(rel_posix, crate_id):
        checks = list(STRUCTURAL_CHECKS)
        if (
            not is_internal_tooling_crate(crate_id)
            and needs_safety_check(source)
            and (not rel_posix or "drills" not in rel_posix.split("/"))
        ):
            checks.append("safety")
        return checks
    run_slsa = needs_slsa_gate_check(source)
    run_safety = needs_safety_check(source)
    if rel_posix and "/tests/" in f"/{rel_posix}":
        checks = list(STRUCTURAL_CHECKS)
        for chk in _TEST_FILE_SECURITY_CHECKS:
            if (chk == "level11_slsa_gate" and not run_slsa) or (chk == "safety" and not run_safety):
                continue
            checks.append(chk)
        return checks
    return [
        chk
        for chk in full_rs_checks
        if chk != "anti_golfing"
        and (chk != "level11_slsa_gate" or run_slsa)
        and (chk != "safety" or run_safety)
    ]


def mask_typestate_allow_lines(source: str) -> Optional[str]:
    """Space-blank `typestate-lint: allow` lines and `compile_fail` doc blocks, preserving newlines."""
    return mask_typestate_allow_lines_unified(source)


def resolve_snippet_batch_checks(
    source: str,
    snippet_security_checks: Tuple[str, ...],
    *,
    include_security_checks: bool,
) -> List[str]:
    """Resolve the minimal sound set of `ex-guard-audit` checks for a Markdown Rust snippet."""
    checks = list(STRUCTURAL_CHECKS)
    if not include_security_checks:
        return checks
    run_slsa = needs_slsa_gate_check(source)
    run_safety = needs_safety_check(source)
    for chk in snippet_security_checks:
        if (chk == "level11_slsa_gate" and not run_slsa) or (chk == "safety" and not run_safety):
            continue
        checks.append(chk)
    return checks
