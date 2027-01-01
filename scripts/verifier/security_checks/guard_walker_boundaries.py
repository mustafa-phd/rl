"""Anti-regression boundary meta-lint for shared AST walkers and guard test size caps.

Enforces two permanent invariants across `exercises/`:
1. No duplicate `fn scan_macro` or `fn unwrap_closure_expr` definitions outside
   `exercises/ex-ast-core/`; downstream crates must reuse
   `ex_ast_core::ast::MacroExpandingWalker` and `ex_ast_core::shared::unwrap_closure_expr`.
2. Single test functions in guard crates (`exercises/ex-ast-core/`,
   `exercises/ex-guard-kit/`, `exercises/ex-guard-audit/`) must remain compact
   (`<= 150` lines per function).
"""

from __future__ import annotations

import pathlib
from typing import List

from verifier.rust_audit import get_rust_symbol_index
from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

__all__ = ["verify_guard_walker_boundaries"]

_EX_AST_CORE_PREFIX = "exercises/ex-ast-core/"
_GUARD_CRATE_PREFIXES = (
    "exercises/ex-ast-core/",
    "exercises/ex-guard-kit/",
    "exercises/ex-guard-audit/",
)
_MAX_GUARD_TEST_FN_LINES = 150
_FORBIDDEN_WALKER_FNS = frozenset({"scan_macro", "unwrap_closure_expr"})


def _is_test_submodule_name(filename: str) -> bool:
    return filename == "tests.rs" or filename.endswith("_tests.rs") or filename.startswith("tests_")


def verify_guard_walker_boundaries(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Reject duplicate `scan_macro`/`unwrap_closure_expr` outside `ex-ast-core` and oversized guard tests."""
    exercises_dir = repo_root / "exercises"
    if not snapshot_is_dir(exercises_dir):
        return

    for rs_path in sorted(snapshot_iter_rs_files(exercises_dir)):
        rel_posix = snapshot_rel_posix(rs_path, repo_root)
        rel_parts = pathlib.PurePosixPath(rel_posix).parts
        if "target" in rel_parts or ".git" in rel_parts:
            continue

        is_guard_crate = rel_posix.startswith(_GUARD_CRATE_PREFIXES)
        check_walker_dup = not rel_posix.startswith(_EX_AST_CORE_PREFIX)

        needs_walker_idx = False
        if check_walker_dup:
            text = snapshot_read_text(rs_path)
            needs_walker_idx = "scan_macro" in text or "unwrap_closure_expr" in text

        if not needs_walker_idx and not is_guard_crate:
            continue

        sym_idx = get_rust_symbol_index(rs_path)

        if needs_walker_idx:
            for fn in sym_idx.functions:
                if fn.name not in _FORBIDDEN_WALKER_FNS:
                    continue
                replacement = (
                    "`ex_ast_core::ast::MacroExpandingWalker`"
                    if fn.name == "scan_macro"
                    else "`ex_ast_core::shared::unwrap_closure_expr`"
                )
                errors.append(
                    f"{rel_posix}:{fn.start_line}: guard-walker-boundary lint: forbidden duplicate "
                    f"`fn {fn.name}` outside `exercises/ex-ast-core/`; reuse {replacement}"
                )

        if is_guard_crate:
            is_test_file = "tests" in rel_parts or _is_test_submodule_name(rs_path.name)
            for fn in sym_idx.functions:
                if not fn.has_body:
                    continue
                if not (fn.is_test or fn.in_cfg_test or is_test_file):
                    continue
                fn_lines = fn.end_line - fn.start_line + 1
                if fn_lines > _MAX_GUARD_TEST_FN_LINES:
                    errors.append(
                        f"{rel_posix}:{fn.start_line}: guard-walker-boundary lint: guard test "
                        f"function `{fn.name}` spans {fn_lines} lines (max <= {_MAX_GUARD_TEST_FN_LINES}); "
                        "refactor into a compact table-driven test or focused helpers"
                    )
