"""Anti-regression guard banning shadowed definitions of canonical workspace primitives.

Flags local `struct` definitions of:
- `BoundedBlockingExecutor` outside `capstones/mini-cms-core/`
  (narrowly allowing the standalone Level 4 Tokio concurrency exercise
  `exercises/ex-04-atomics/src/tokio_patterns.rs`),
- `IdempotencyLease` outside `examples/idempotency-primitives/`, and
- `Secret` outside `examples/secret-primitives/`.
"""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Tuple

from verifier.rust_audit import get_rust_symbol_index, lex_rust2024_via_audit
from verifier.snapshot import (
    RUST_POLICY_WORKSPACE_ROOTS,
    snapshot_is_dir,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .rust_scan_utils import line_number_at

__all__ = [
    "CANONICAL_PRIMITIVE_OWNERS",
    "verify_shadowed_primitives_guard",
]

# Maps canonical struct name -> (canonical_crate_prefix, allowed_exact_paths, canonical_import_hint)
CANONICAL_PRIMITIVE_OWNERS: Dict[str, Tuple[str, frozenset[str], str]] = {
    "BoundedBlockingExecutor": (
        "capstones/mini-cms-core/",
        frozenset({"exercises/ex-04-atomics/src/tokio_patterns.rs"}),
        "mini_cms_core::blocking::BoundedBlockingExecutor",
    ),
    "IdempotencyLease": (
        "examples/idempotency-primitives/",
        frozenset(),
        "idempotency_primitives::IdempotencyLease",
    ),
    "Secret": (
        "examples/secret-primitives/",
        frozenset(),
        "secret_primitives::Secret",
    ),
}

_SHADOWED_STRUCT_FALLBACK_RE = re.compile(
    r"\bstruct\s+(BoundedBlockingExecutor|IdempotencyLease|Secret)\b"
)


def _is_non_production_rs_path(rel_posix: str) -> bool:
    """Return True for test harnesses, standalone drill fixtures, and split unit-test files."""
    parts = rel_posix.split("/")
    if any(part in ("tests", "drills", "mini-cms-tests") for part in parts):
        return True
    name = parts[-1] if parts else ""
    return name.endswith("_tests.rs") or name == "tests.rs"


def _is_allowed_owner(struct_name: str, rel_posix: str) -> bool:
    canonical_prefix, allowed_exact, _ = CANONICAL_PRIMITIVE_OWNERS[struct_name]
    return rel_posix.startswith(canonical_prefix) or rel_posix in allowed_exact


def verify_shadowed_primitives_guard(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Flag shadowed definitions of canonical workspace primitives outside their owning crates."""
    for root_name in RUST_POLICY_WORKSPACE_ROOTS:
        root_dir = repo_root / root_name
        if not snapshot_is_dir(root_dir):
            continue
        for rs_file in snapshot_iter_rs_files(root_dir):
            rel_posix = snapshot_rel_posix(rs_file, repo_root)
            if _is_non_production_rs_path(rel_posix):
                continue
            raw = snapshot_read_text(rs_file)
            if not any(name in raw for name in CANONICAL_PRIMITIVE_OWNERS):
                continue
            sym_idx = get_rust_symbol_index(raw)
            if sym_idx.parse_ok:
                for st in sym_idx.structs:
                    if st.in_cfg_test or st.name not in CANONICAL_PRIMITIVE_OWNERS:
                        continue
                    if _is_allowed_owner(st.name, rel_posix):
                        continue
                    canonical_prefix, _, import_hint = CANONICAL_PRIMITIVE_OWNERS[st.name]
                    errors.append(
                        f"{rel_posix}:{st.start_line}: shadowed-primitives-guard lint: "
                        f"shadowed `struct {st.name}` is forbidden outside `{canonical_prefix}`; "
                        f"reuse `{import_hint}` instead"
                    )
            else:
                masked = lex_rust2024_via_audit(raw).masked_code
                for match in _SHADOWED_STRUCT_FALLBACK_RE.finditer(masked):
                    name = match.group(1)
                    if _is_allowed_owner(name, rel_posix):
                        continue
                    canonical_prefix, _, import_hint = CANONICAL_PRIMITIVE_OWNERS[name]
                    line_no = line_number_at(masked, match.start())
                    errors.append(
                        f"{rel_posix}:{line_no}: shadowed-primitives-guard lint: "
                        f"shadowed `struct {name}` is forbidden outside `{canonical_prefix}`; "
                        f"reuse `{import_hint}` instead"
                    )
