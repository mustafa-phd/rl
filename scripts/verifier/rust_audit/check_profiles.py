"""Declarative check-profile scoping and sound keyword prefilters for `ex-guard-audit`."""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from verifier.snapshot import RUST_WORKSPACE_ROOTS

from .rust_exemption_index import mask_typestate_allow_lines_unified

STRUCTURAL_CHECKS: Tuple[str, ...] = ("lex", "exercise_inspect", "symbol_index")


def _needs_ident_tokens_for_rs(rel_posix: Optional[str], crate_id: Optional[str]) -> bool:
    """Return True iff `CrateSymbolIndex` (`miri_block.py`) indexes `ident_tokens` for this `.rs` file."""
    if not rel_posix or is_internal_tooling_crate(crate_id) or is_non_prod_test_or_drill_rel(rel_posix):
        return False
    parts = rel_posix.split("/")
    return len(parts) >= 3 and parts[0] in RUST_WORKSPACE_ROOTS


def projection_options_for_rs_request(
    rel_posix: Optional[str],
    crate_id: Optional[str],
) -> Dict[str, bool]:
    """Return per-request `ex-guard-audit` JSON projection flags for a prewarmed workspace `.rs` file."""
    return {
        "omit_lex_masked_code": True,
        "omit_lex_ident_tokens": not _needs_ident_tokens_for_rs(rel_posix, crate_id),
        "compact_symbol_index": True,
    }


def projection_options_for_snippet(*, include_symbol_index: bool = True) -> Dict[str, bool]:
    """Return per-request `ex-guard-audit` JSON projection flags for a prewarmed Markdown/doctest snippet."""
    opts: Dict[str, bool] = {
        "omit_lex_masked_code": True,
        "omit_lex_ident_tokens": True,
        "compact_symbol_index": True,
    }
    if not include_symbol_index:
        opts["omit_symbol_index"] = True
    return opts

INTERNAL_TOOLING_CRATES: frozenset[str] = frozenset(
    {
        "exercises/ex-ast-core",
        "exercises/ex-guard-kit",
        "exercises/ex-guard-audit",
    }
)

# Checks queried on workspace test files (`*/tests/*.rs`, excluding `tests/ui/`).
_TEST_FILE_SECURITY_CHECKS: Tuple[str, ...] = (
    "safety",
    "typestate",
    "typestate_extra",
    "security_drift",
    "jwt",
    "ct_helpers",
    "mac_verifier_ct",
    "auth_boundary",
    "auth_extractor",
    "session_auth",
    "provenance",
    "from_request_parts",
    "blocking_in_async",
    "typestate_builder_option",
    "app_state_and_order_by",
    "ttl_store_hygiene",
    "ttl_and_cookie_extra",
    "canonical_ed25519_key",
    "level11_traceparent",
    "level11_empty_signer",
    "level11_vault_xor",
    "level11_slsa_gate",
    "level_hygiene",
    "newtype_privacy",
    "safe_raw_ptr_write",
    "discarded_audit_log",
    "api_guard_calls",
    "safe_unsafe_fn_trampoline",
    "transport_typestate",
    "primitives_boilerplate",
    "fail_closed_clock",
    "guard_hygiene_extra",
    "hardcoded_past_and_router",
    "monotonic_replay",
    "parity_and_bounds",
    "plaintext_and_ssrf",
    "primitive_facade",
)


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
    run_safety = needs_safety_check(source)
    if rel_posix and "/tests/" in f"/{rel_posix}":
        checks = list(STRUCTURAL_CHECKS)
        for chk in _TEST_FILE_SECURITY_CHECKS:
            if chk == "safety" and not run_safety:
                continue
            checks.append(chk)
        return checks
    return [
        chk
        for chk in full_rs_checks
        if chk != "anti_golfing"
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
    run_safety = needs_safety_check(source)
    for chk in snippet_security_checks:
        if chk == "safety" and not run_safety:
            continue
        checks.append(chk)
    return checks
