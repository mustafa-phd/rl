"""Anti-regression guards for Level 12 Capstone backpressure & single-copy UnsafeCell slab:
1. Reject `notify_space_available` inside `EnqueueSlotGuard::drop` in
   `examples/level-12-verification/src/service.rs` (prevents self-wakeup livelock when
   `self.slot` is `None`).
2. Require an explicit deadline check (`Instant::now() >= target` or `target <= Instant::now()`)
   in `ServiceHandle::enqueue_wait_with_timeout` before awaiting `timeout_at`.
3. Reject regressions back to `worker_scratch` / `copy_slot_into` or module-wide
   `#![allow(unsafe_code)]` in `examples/level-12-verification/src/slot_pool.rs`.
4. Ensure retained-lease timeout regression tests in `service_tests.rs` and multi-lease
   `AllocDelta::ZERO` budget tests in `tests/allocation_budgets.rs` remain present.
"""

from __future__ import annotations

import pathlib
import re
from typing import List

from verifier.rust_audit import (
    extract_brace_body,
    lex_rust2024_via_audit,
    strip_cfg_test_via_audit,
)
from verifier.snapshot import snapshot_is_file, snapshot_read_text

_SERVICE_RS_REL = "examples/level-12-verification/src/service.rs"
_SLOT_POOL_RS_REL = "examples/level-12-verification/src/slot_pool.rs"
_SERVICE_TESTS_RS_RELS = (
    "examples/level-12-verification/src/service_tests.rs",
    "examples/level-12-verification/src/service_backpressure_tests.rs",
)
_ALLOC_BUDGETS_RS_REL = "examples/level-12-verification/tests/allocation_budgets.rs"

_ENQUEUE_GUARD_DROP_RE = re.compile(
    r"\bimpl\b[^{]*\bDrop\s+for\s+EnqueueSlotGuard\b[^{]*\{"
)
_ENQUEUE_WAIT_FN_RE = re.compile(r"\basync\s+fn\s+enqueue_wait_with_timeout\b[^{]*\{")
_NOTIFY_SPACE_CALL_RE = re.compile(r"\bnotify_space_available\s*\(")
_DEADLINE_CHECK_RE = re.compile(
    r"\bInstant::now\s*\(\s*\)\s*>=\s*target\b|\btarget\s*<=\s*Instant::now\s*\(\s*\)"
)
_WORKER_SCRATCH_RE = re.compile(r"\bworker_scratch\b")
_COPY_SLOT_INTO_RE = re.compile(r"\bcopy_slot_into\b")
_MODULE_ALLOW_UNSAFE_RE = re.compile(r"#!\s*\[\s*allow\s*\(\s*unsafe_code\s*\)\s*\]")


def _strip_comments_and_cfg_test(text: str) -> str:
    return lex_rust2024_via_audit(strip_cfg_test_via_audit(text)).masked_code


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _check_service_backpressure_invariants(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    service_rs = repo_root / _SERVICE_RS_REL
    if not snapshot_is_file(service_rs):
        return
    prod_code = _strip_comments_and_cfg_test(snapshot_read_text(service_rs))

    drop_match = _ENQUEUE_GUARD_DROP_RE.search(prod_code)
    if drop_match is not None:
        drop_body = extract_brace_body(prod_code, drop_match.end() - 1) or ""
        notify_match = _NOTIFY_SPACE_CALL_RE.search(drop_body)
        if notify_match is not None:
            line_no = _line_number_at(prod_code, drop_match.end() - 1 + notify_match.start())
            errors.append(
                f"{_SERVICE_RS_REL}:{line_no}: level12-backpressure-guard lint: "
                "`EnqueueSlotGuard::drop` must not call `notify_space_available()` unconditionally "
                "(only `pool.release(slot)` may notify when a slab slot actually returns)"
            )

    wait_match = _ENQUEUE_WAIT_FN_RE.search(prod_code)
    if wait_match is not None:
        wait_body = extract_brace_body(prod_code, wait_match.end() - 1) or ""
        if not _DEADLINE_CHECK_RE.search(wait_body):
            line_no = _line_number_at(prod_code, wait_match.start())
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
    prod_code = _strip_comments_and_cfg_test(snapshot_read_text(slot_pool_rs))

    for pattern, label in (
        (_WORKER_SCRATCH_RE, "`worker_scratch` fallback"),
        (_COPY_SLOT_INTO_RE, "`copy_slot_into` double-copy helper"),
        (_MODULE_ALLOW_UNSAFE_RE, "module-wide `#![allow(unsafe_code)]`"),
    ):
        match = pattern.search(prod_code)
        if match is not None:
            line_no = _line_number_at(prod_code, match.start())
            errors.append(
                f"{_SLOT_POOL_RS_REL}:{line_no}: level12-backpressure-guard lint: "
                f"forbidden regression to {label} in `slot_pool.rs`; keep single-copy `UnsafeCell` "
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
