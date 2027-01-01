"""AST-backed anti-regression guard for fail-closed wall-clock reads and checked `Instant` recovery:
1. Reject `.duration_since(UNIX_EPOCH).unwrap_or_default()` (and `.unwrap_or`/`.unwrap`/`.expect`)
   in production code under `examples/*/src/**/*.rs` so pre-epoch host clocks fail closed instead
   of silently writing epoch `0`.
2. Reject unchecked `Instant + Duration` arithmetic in durable persistence modules
   (`examples/level-04-tokio/src/durable_queue/**/*.rs` and `wal.rs`/`checkpoint.rs`/`replay.rs`/
   `store.rs` under `examples/*/src/`), requiring `.checked_add(...)` instead.
3. Enforce that `examples/level-04-tokio/src/durable_queue/wal.rs` defines `try_now_epoch_ms` and
   `try_epoch_ms_to_instant` (backed by `.checked_add(`) and does not regress to infallible
   `now_epoch_ms` / `epoch_ms_to_instant`.
"""

from __future__ import annotations

import pathlib
from typing import List

from verifier.rust_audit import audit_ast_checks_via_audit
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

__all__ = ("verify_fail_closed_clock_and_instant_guard",)

_L4_WAL_RS_REL = "examples/level-04-tokio/src/durable_queue/wal.rs"
_PERSISTENCE_FILENAMES = frozenset({"wal.rs", "checkpoint.rs", "replay.rs", "store.rs"})
_INTERNAL_GUARD_CRATES = frozenset({"ex-ast-core", "ex-guard-kit", "ex-guard-audit"})


def _is_test_source_path(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    if "tests" in parts or "unit_tests" in parts:
        return True
    base = parts[-1]
    return (
        base == "tests.rs"
        or base == "unit_tests.rs"
        or base.endswith("_tests.rs")
        or base.startswith("tests_")
    )


def _is_durable_persistence_module(rel_posix: str) -> bool:
    base = rel_posix.rsplit("/", 1)[-1]
    if base == "worker.rs":
        return False
    if "/durable_queue/" in rel_posix:
        return True
    return base in _PERSISTENCE_FILENAMES


def _check_level04_wal_invariants(repo_root: pathlib.Path, errors: List[str]) -> None:
    wal_rs = repo_root / _L4_WAL_RS_REL
    if not snapshot_is_file(wal_rs):
        return
    raw = snapshot_read_text(wal_rs)
    findings = audit_ast_checks_via_audit(raw, ["fail_closed_clock"], skip_cfg_test=True)

    has_try_now = False
    try_to_instant_checked: bool | None = None
    for f in findings:
        kind = str(f.get("kind", ""))
        item = str(f.get("item_name", ""))
        line_no = int(f.get("line", 1) or 1)
        if kind == "parse_error":
            detail = str(f.get("detail", "")).strip() or "failed to parse Rust source"
            errors.append(
                f"{_L4_WAL_RS_REL}:{line_no}: fail-closed-clock-guard lint (parse_error): {detail}"
            )
        elif kind == "wal_legacy_fn":
            new_name = "try_now_epoch_ms" if item == "now_epoch_ms" else "try_epoch_ms_to_instant"
            errors.append(
                f"{_L4_WAL_RS_REL}:{line_no}: fail-closed-clock-guard lint: "
                f"infallible `{item}` is forbidden; use fail-closed `{new_name}` returning `Result<_, StoreError>`"
            )
        elif kind == "wal_has_try_now_epoch_ms":
            has_try_now = True
        elif kind == "wal_has_try_epoch_ms_to_instant":
            try_to_instant_checked = item == "checked_add"

    if not has_try_now:
        errors.append(
            f"{_L4_WAL_RS_REL}:1: fail-closed-clock-guard lint: "
            "missing fail-closed `try_now_epoch_ms` helper in durable queue WAL module"
        )
    if try_to_instant_checked is None:
        errors.append(
            f"{_L4_WAL_RS_REL}:1: fail-closed-clock-guard lint: "
            "missing checked `try_epoch_ms_to_instant` helper in durable queue WAL module"
        )
    elif not try_to_instant_checked:
        errors.append(
            f"{_L4_WAL_RS_REL}:1: fail-closed-clock-guard lint: "
            "`try_epoch_ms_to_instant` must compute recovery deadlines with `Instant::checked_add`"
        )


def verify_fail_closed_clock_and_instant_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject fail-open `duration_since(UNIX_EPOCH)` fallbacks in `examples/*/src/` and
    `exercises/*/src/`, and unchecked `Instant + Duration` arithmetic in durable persistence modules."""
    for root_name in RUST_WORKSPACE_ROOTS:
        root_dir = repo_root / root_name
        if not snapshot_is_dir(root_dir):
            continue

        for rs_path in snapshot_iter_rs_files(root_dir):
            rel_posix = snapshot_rel_posix(rs_path, repo_root)
            parts = rel_posix.split("/")
            is_allowed_subdir = (
                parts[2] == "src" or (root_name == "examples" and parts[2] == "examples")
                if len(parts) >= 4
                else False
            )
            if len(parts) < 4 or parts[0] != root_name or not is_allowed_subdir:
                continue
            if root_name == "exercises" and parts[1] in _INTERNAL_GUARD_CRATES:
                continue
            if _is_test_source_path(rel_posix):
                continue

            raw_text = snapshot_read_text(rs_path)
            has_clock_hint = "UNIX_EPOCH" in raw_text or "duration_since" in raw_text
            is_persistence = root_name == "examples" and _is_durable_persistence_module(rel_posix)
            has_counter_hint = root_name == "examples" and (
                "saturating_add" in raw_text or "wrapping_add" in raw_text
            )
            if not has_clock_hint and not is_persistence and not has_counter_hint:
                continue

            findings = audit_ast_checks_via_audit(
                raw_text, ["fail_closed_clock"], skip_cfg_test=True
            )
            for f in findings:
                kind = str(f.get("kind", ""))
                line_no = int(f.get("line", 1) or 1)
                if kind == "parse_error":
                    detail = str(f.get("detail", "")).strip() or "failed to parse Rust source"
                    errors.append(
                        f"{rel_posix}:{line_no}: fail-closed-clock-guard lint (parse_error): {detail}"
                    )
                elif kind == "fail_open_duration_since" and has_clock_hint:
                    errors.append(
                        f"{rel_posix}:{line_no}: fail-closed-clock-guard lint: "
                        "fail-open `duration_since(UNIX_EPOCH)` fallback is forbidden in production code; "
                        "propagate a typed clock error (e.g. `StoreError::ClockUnavailable`) instead of masking to `0`"
                    )
                elif kind == "unchecked_instant_add" and is_persistence:
                    errors.append(
                        f"{rel_posix}:{line_no}: fail-closed-clock-guard lint: "
                        "unchecked `Instant + Duration` arithmetic is forbidden in durable persistence modules; "
                        "use `Instant::checked_add(...)` and return a structured `StoreError::Persistence` on overflow"
                    )
                elif kind == "forbidden_monotonic_counter_add" and has_counter_hint:
                    detail = str(f.get("detail", "")).strip()
                    errors.append(
                        f"{rel_posix}:{line_no}: fail-closed-clock-guard lint: {detail}"
                    )

    _check_level04_wal_invariants(repo_root, errors)
