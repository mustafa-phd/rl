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
import re
from typing import List

from verifier.rust_audit import extract_fn_body
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .rust_scan_utils import line_number_at, strip_comments_and_cfg_test

__all__ = ("verify_fail_closed_clock_and_instant_guard",)

_L4_WAL_RS_REL = "examples/level-04-tokio/src/durable_queue/wal.rs"
_PERSISTENCE_FILENAMES = frozenset({"wal.rs", "checkpoint.rs", "replay.rs", "store.rs"})
_INTERNAL_GUARD_CRATES = frozenset({"ex-ast-core", "ex-guard-kit", "ex-guard-audit"})

_UNIX_EPOCH_FAIL_OPEN_RE = re.compile(
    r"\.\s*duration_since\s*\(\s*(?:(?:std|core)::time::)?(?:SystemTime::)?UNIX_EPOCH\s*\)"
    r"(?:\s*\.\s*ok\s*\(\s*\))?"
    r"\s*\.\s*(?:(?:unwrap_or_default|unwrap_or_else|unwrap_or|unwrap|expect)\s*\("
    r"|map_or\s*\(\s*(?:0(?:_?u(?:64|128|size))?\b|Duration::ZERO\b))"
)

_UNCHECKED_INSTANT_ADD_RE = re.compile(
    r"(?:\bnow_instant\s*\+\s*"
    r"|\bInstant::now\s*\(\s*\)\s*\+\s*"
    r"|\+\s*(?:(?:std|core|tokio)::time::)?Duration::(?:from_millis|from_secs|from_micros|from_nanos|new)\s*\("
    r"|\bnow\s*\+\s*(?:lease_duration|backoff_delay|duration|delta|timeout|ttl)\b)"
)

_LEGACY_NOW_EPOCH_FN_RE = re.compile(r"\bfn\s+now_epoch_ms\s*\(")
_LEGACY_EPOCH_TO_INSTANT_FN_RE = re.compile(r"\bfn\s+epoch_ms_to_instant\s*\(")
_TRY_NOW_EPOCH_FN_RE = re.compile(r"\bfn\s+try_now_epoch_ms\s*\(")
_TRY_EPOCH_TO_INSTANT_FN_RE = re.compile(r"\bfn\s+try_epoch_ms_to_instant\s*\(")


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
    prod_code = strip_comments_and_cfg_test(snapshot_read_text(wal_rs))

    for legacy_re, old_name, new_name in (
        (_LEGACY_NOW_EPOCH_FN_RE, "now_epoch_ms", "try_now_epoch_ms"),
        (_LEGACY_EPOCH_TO_INSTANT_FN_RE, "epoch_ms_to_instant", "try_epoch_ms_to_instant"),
    ):
        match = legacy_re.search(prod_code)
        if match is not None:
            line_no = line_number_at(prod_code, match.start())
            errors.append(
                f"{_L4_WAL_RS_REL}:{line_no}: fail-closed-clock-guard lint: "
                f"infallible `{old_name}` is forbidden; use fail-closed `{new_name}` returning `Result<_, StoreError>`"
            )

    if _TRY_NOW_EPOCH_FN_RE.search(prod_code) is None:
        errors.append(
            f"{_L4_WAL_RS_REL}:1: fail-closed-clock-guard lint: "
            "missing fail-closed `try_now_epoch_ms` helper in durable queue WAL module"
        )

    if _TRY_EPOCH_TO_INSTANT_FN_RE.search(prod_code) is None:
        errors.append(
            f"{_L4_WAL_RS_REL}:1: fail-closed-clock-guard lint: "
            "missing checked `try_epoch_ms_to_instant` helper in durable queue WAL module"
        )
    else:
        fn_body = extract_fn_body(prod_code, "try_epoch_ms_to_instant", already_masked=True)
        if fn_body is None or ".checked_add(" not in fn_body:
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
            if len(parts) < 4 or parts[0] != root_name or parts[2] != "src":
                continue
            if root_name == "exercises" and parts[1] in _INTERNAL_GUARD_CRATES:
                continue
            if _is_test_source_path(rel_posix):
                continue

            raw_text = snapshot_read_text(rs_path)
            has_clock_hint = "UNIX_EPOCH" in raw_text or "duration_since" in raw_text
            is_persistence = root_name == "examples" and _is_durable_persistence_module(rel_posix)
            if not has_clock_hint and not is_persistence:
                continue

            prod_code = strip_comments_and_cfg_test(raw_text)

            if has_clock_hint:
                for match in _UNIX_EPOCH_FAIL_OPEN_RE.finditer(prod_code):
                    line_no = line_number_at(prod_code, match.start())
                    errors.append(
                        f"{rel_posix}:{line_no}: fail-closed-clock-guard lint: "
                        "fail-open `duration_since(UNIX_EPOCH)` fallback is forbidden in production code; "
                        "propagate a typed clock error (e.g. `StoreError::ClockUnavailable`) instead of masking to `0`"
                    )

            if is_persistence:
                for match in _UNCHECKED_INSTANT_ADD_RE.finditer(prod_code):
                    line_no = line_number_at(prod_code, match.start())
                    errors.append(
                        f"{rel_posix}:{line_no}: fail-closed-clock-guard lint: "
                        "unchecked `Instant + Duration` arithmetic is forbidden in durable persistence modules; "
                        "use `Instant::checked_add(...)` and return a structured `StoreError::Persistence` on overflow"
                    )

    _check_level04_wal_invariants(repo_root, errors)
