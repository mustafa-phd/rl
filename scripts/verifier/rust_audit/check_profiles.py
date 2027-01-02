"""Declarative check-profile scoping and sound keyword prefilters for `ex-guard-audit`."""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from verifier.snapshot import RUST_WORKSPACE_ROOTS

from .ast_cache import dump_audit_registry
from .rust_exemption_index import mask_typestate_allow_lines_unified

STRUCTURAL_CHECKS: Tuple[str, ...] = ("lex", "symbol_index")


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

# Checks queried on workspace test files (`*/tests/*.rs`, excluding `tests/ui/`),
# derived dynamically from `ex-guard-audit --dump-registry`.
_TEST_FILE_SECURITY_CHECKS: Tuple[str, ...] = tuple(
    name
    for name, entry in dump_audit_registry().items()
    if entry.get("in_test_file_profile") is True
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


def needs_exercise_inspect(
    rel_posix: Optional[str],
    crate_id: Optional[str],
) -> bool:
    """Return True iff `exercise_inspect` should run for this workspace `.rs` file."""
    if is_internal_tooling_crate(crate_id):
        return False
    if crate_id and crate_id.startswith("exercises/ex-"):
        return True
    if rel_posix:
        parts = rel_posix.split("/")
        if len(parts) >= 3 and parts[0] == "exercises" and parts[1].startswith("ex-"):
            return f"{parts[0]}/{parts[1]}" not in INTERNAL_TOOLING_CRATES
    return False


def _append_exercise_inspect_if_needed(
    checks: List[str],
    rel_posix: Optional[str],
    crate_id: Optional[str],
) -> List[str]:
    if needs_exercise_inspect(rel_posix, crate_id) and "exercise_inspect" not in checks:
        checks.append("exercise_inspect")
    return checks


def resolve_rs_batch_checks(
    rel_posix: Optional[str],
    crate_id: Optional[str],
    source: str,
    full_rs_checks: Tuple[str, ...],
) -> List[str]:
    """Resolve the minimal sound set of `ex-guard-audit` checks for a workspace `.rs` file."""
    if is_structural_only_rs_file(rel_posix, crate_id):
        checks = _append_exercise_inspect_if_needed(list(STRUCTURAL_CHECKS), rel_posix, crate_id)
        if is_internal_tooling_crate(crate_id):
            checks.append("fn_length_budget")
        elif needs_safety_check(source) and (
            not rel_posix or "drills" not in rel_posix.split("/")
        ):
            checks.append("safety")
        return checks
    run_safety = needs_safety_check(source)
    if rel_posix and "/tests/" in f"/{rel_posix}":
        checks = _append_exercise_inspect_if_needed(list(STRUCTURAL_CHECKS), rel_posix, crate_id)
        for chk in _TEST_FILE_SECURITY_CHECKS:
            if chk == "safety" and not run_safety:
                continue
            checks.append(chk)
        return checks
    include_exercise_inspect = needs_exercise_inspect(rel_posix, crate_id)
    checks = [
        chk
        for chk in full_rs_checks
        if chk != "anti_golfing"
        and (chk != "safety" or run_safety)
        and (chk != "exercise_inspect" or include_exercise_inspect)
    ]
    if include_exercise_inspect and "exercise_inspect" not in checks:
        checks.append("exercise_inspect")
    return checks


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
