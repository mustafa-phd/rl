"""Anti-regression guards for Level 12 Capstone backpressure & single-copy UnsafeCell slab (AST-backed)."""

from __future__ import annotations

import pathlib
from typing import List, Set

from verifier.rust_audit import audit_ast_checks_via_audit, lex_rust2024_via_audit
from verifier.snapshot import snapshot_is_file, snapshot_read_text

_SERVICE_RS_REL = "examples/level-12-verification/src/service.rs"
_SLOT_POOL_RS_REL = "examples/level-12-verification/src/slot_pool.rs"
_SERVICE_TESTS_RS_RELS = (
    "examples/level-12-verification/src/service_tests.rs",
    "examples/level-12-verification/src/service_backpressure_tests.rs",
)
_ALLOC_BUDGETS_RS_REL = "examples/level-12-verification/tests/allocation_budgets.rs"

_SLOT_POOL_LABELS = {
    "worker_scratch": "`worker_scratch` fallback",
    "copy_slot_into": "`copy_slot_into` double-copy helper",
    "module_allow_unsafe": "module-wide `#![allow(unsafe_code)]`",
}


def _check_service_backpressure_invariants(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    service_rs = repo_root / _SERVICE_RS_REL
    if not snapshot_is_file(service_rs):
        return
    for finding in audit_ast_checks_via_audit(
        snapshot_read_text(service_rs), ("level_hygiene",), skip_cfg_test=True
    ):
        kind = finding.get("kind")
        line_no = int(finding.get("line", 1) or 1)
        if kind == "level12_drop_notify_space":
            errors.append(
                f"{_SERVICE_RS_REL}:{line_no}: level12-backpressure-guard lint: "
                "`EnqueueSlotGuard::drop` must not call `notify_space_available()` unconditionally "
                "(only `pool.release(slot)` may notify when a slab slot actually returns)"
            )
        elif kind == "level12_enqueue_wait_missing_deadline":
            errors.append(
                f"{_SERVICE_RS_REL}:{line_no}: level12-backpressure-guard lint: "
                "`enqueue_wait_with_timeout` must check `Instant::now() >= target` before awaiting "
                "`timeout_at` so expired deadlines return `BackpressureTimeout` even under spurious wakeups"
            )


def _check_slot_pool_single_copy_invariants(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    slot_pool_rs = repo_root / _SLOT_POOL_RS_REL
    if not snapshot_is_file(slot_pool_rs):
        return
    seen_details: Set[str] = set()
    for finding in audit_ast_checks_via_audit(
        snapshot_read_text(slot_pool_rs), ("level_hygiene",), skip_cfg_test=True
    ):
        if finding.get("kind") != "level12_slot_pool_regression":
            continue
        detail = str(finding.get("detail", ""))
        if detail in seen_details or detail not in _SLOT_POOL_LABELS:
            continue
        seen_details.add(detail)
        line_no = int(finding.get("line", 1) or 1)
        errors.append(
            f"{_SLOT_POOL_RS_REL}:{line_no}: level12-backpressure-guard lint: "
            f"forbidden regression to {_SLOT_POOL_LABELS[detail]} in `slot_pool.rs`; keep single-copy `UnsafeCell` "
            "`SlabStorage` with narrow `#[allow(unsafe_code)]` strictly on `SlabStorage`"
        )


def _check_level12_regression_test_coverage(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    existing_service_tests = [
        repo_root / rel for rel in _SERVICE_TESTS_RS_RELS if snapshot_is_file(repo_root / rel)
    ]
    if existing_service_tests:
        combined_text = "\n".join(
            lex_rust2024_via_audit(snapshot_read_text(path)).masked_code
            for path in existing_service_tests
        )
        has_retained_lease_timeout = (
            "Vec<FrameLease>" in combined_text
            and "BackpressurePolicy::WaitWithTimeout" in combined_text
            and "ServiceError::BackpressureTimeout" in combined_text
        )
        if not has_retained_lease_timeout:
            errors.append(
                f"{_SERVICE_TESTS_RS_RELS[0]}:1: level12-backpressure-guard lint: "
                "missing retained-`FrameLease` `WaitWithTimeout` regression test covering "
                "`ServiceError::BackpressureTimeout`"
            )

    alloc_budgets_rs = repo_root / _ALLOC_BUDGETS_RS_REL
    if snapshot_is_file(alloc_budgets_rs):
        budget_text = lex_rust2024_via_audit(snapshot_read_text(alloc_budgets_rs)).masked_code
        has_multi_lease_budget = (
            "Vec<FrameLease>" in budget_text
            and "ALLOC.measure_allocs" in budget_text
            and "AllocDelta::ZERO" in budget_text
        )
        if not has_multi_lease_budget:
            errors.append(
                f"{_ALLOC_BUDGETS_RS_REL}:1: level12-backpressure-guard lint: "
                "missing concurrent multi-`FrameLease` `AllocDelta::ZERO` allocation budget test"
            )


def verify_level12_backpressure_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Level 12 Capstone backpressure, single-copy slab, and regression test guards."""
    _check_service_backpressure_invariants(repo_root, errors)
    _check_slot_pool_single_copy_invariants(repo_root, errors)
    _check_level12_regression_test_coverage(repo_root, errors)
