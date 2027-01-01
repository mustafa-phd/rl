"""Anti-regression AST/lex guard for production safety invariants in `capstones/*/src/`.

Enforces three production invariants across all Rust source files in `capstones/*/src/`:
1. Multi-row `SELECT` queries (`list_*` or `while ... .next()` loops, excluding internal
   `schema_migrations`) must include a SQL `LIMIT` clause.
2. Fallible (`Result`-returning) production functions must not silently clamp zero capacity
   with `.max(1)` instead of failing closed.
3. Production functions not gated by `#[cfg(test)]` or `#[cfg(... feature = "test-support" ...)]`
   must not call runtime `assert!` / `assert_eq!` / `assert_ne!` macros.
"""

from __future__ import annotations

import pathlib
from typing import Dict, List, Optional, Sequence, Tuple

from verifier.core.path_helpers import is_test_file_name
from verifier.rust_audit import (
    RustFnSymbol,
    RustLexResult,
    extract_fn_decl_and_body_spans,
    lex_rust2024_via_audit,
    strip_cfg_test_via_audit,
    symbol_index_via_audit,
)
from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .rust_scan_utils import line_number_at

__all__ = ("verify_capstone_safety_guard",)

_ASSERT_MACROS: Tuple[str, ...] = ("assert!(", "assert_eq!(", "assert_ne!(")
_MAX_ONE_LITERALS: frozenset[str] = frozenset(
    {
        "1",
        "1usize",
        "1u8",
        "1u16",
        "1u32",
        "1u64",
        "1i32",
        "1i64",
        "1isize",
        "1_usize",
        "1_u16",
        "1_i64",
    }
)


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _has_test_or_support_cfg_gate(
    stripped: str,
    lex: RustLexResult,
    decl_start: int,
) -> bool:
    """Return True if an attribute attached directly to `decl_start` gates it to test/test-support."""
    masked = lex.masked_code
    for attr_start, attr_end in lex.attr_spans:
        if attr_end > decl_start:
            break
        between = masked[attr_end:decl_start]
        if ";" in between or "{" in between or "}" in between:
            continue
        compact = "".join(stripped[attr_start:attr_end].split())
        if compact.startswith("#[cfg(") and (
            "test-support" in compact or compact == "#[cfg(test)]"
        ):
            return True
    return False


def _returns_result(
    fn_name: str,
    decl_line: int,
    decl_slice: str,
    fn_by_key: Dict[Tuple[str, int], RustFnSymbol],
) -> bool:
    """Return True if the function signature returns a `Result` type."""
    sym = fn_by_key.get((fn_name, decl_line))
    if sym is not None and sym.return_type is not None:
        return "Result" in sym.return_type
    arrow_idx = decl_slice.find("->")
    if arrow_idx == -1:
        return False
    return "Result" in decl_slice[arrow_idx + 2 :]


def _find_silent_max_one_offset(body_masked: str) -> Optional[int]:
    """Return the first offset of a `.max(1)` call in `body_masked`, or None."""
    search_from = 0
    while True:
        idx = body_masked.find(".max(", search_from)
        if idx == -1:
            return None
        arg_start = idx + len(".max(")
        depth = 1
        pos = arg_start
        end_idx = -1
        while pos < len(body_masked):
            ch = body_masked[pos]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    end_idx = pos
                    break
            pos += 1
        if end_idx == -1:
            return None
        arg = "".join(body_masked[arg_start:end_idx].split())
        if arg in _MAX_ONE_LITERALS:
            return idx
        search_from = arg_start


def _find_unguarded_assert_offset(body_masked: str) -> Optional[Tuple[int, str]]:
    """Return `(offset, macro_name)` for the first runtime `assert*!` call in `body_masked`."""
    best: Optional[Tuple[int, str]] = None
    for macro in _ASSERT_MACROS:
        search_from = 0
        while True:
            idx = body_masked.find(macro, search_from)
            if idx == -1:
                break
            search_from = idx + 1
            if idx > 0 and _is_ident_char(body_masked[idx - 1]):
                continue
            prefix = "".join(body_masked[:idx].split())
            if prefix.endswith("const{"):
                continue
            macro_label = macro[:-1]
            if best is None or idx < best[0]:
                best = (idx, macro_label)
            break
    return best


def _check_unbounded_selects(
    rel_posix: str,
    fn_name: str,
    stripped: str,
    body_masked: str,
    body_start: int,
    body_end: int,
    literal_spans: Sequence[Tuple[int, int]],
    errors: List[str],
) -> None:
    """Flag multi-row `SELECT` string literals lacking a SQL `LIMIT` clause."""
    is_multi_row = fn_name.startswith("list_") or (
        "while " in body_masked and ".next()" in body_masked
    )
    if not is_multi_row:
        return

    for lit_start, lit_end in literal_spans:
        if lit_start < body_start or lit_end > body_end:
            continue
        lit_text = stripped[lit_start:lit_end]
        sql_norm = " ".join(lit_text.upper().split())
        if "SELECT " not in sql_norm or " FROM " not in sql_norm:
            continue
        if "FROM SCHEMA_MIGRATIONS" in sql_norm:
            continue
        if " LIMIT " not in sql_norm:
            line_no = line_number_at(stripped, lit_start)
            errors.append(
                f"{rel_posix}:{line_no}: capstone-safety-guard lint: "
                f"multi-row query in `{fn_name}` executes `SELECT` without a `LIMIT` clause; "
                "enforce a bounded `QueryLimit` / `LIMIT` clause"
            )


def _audit_capstone_file(
    rel_posix: str,
    raw_text: str,
    errors: List[str],
) -> None:
    """Audit a single Rust production file under `capstones/*/src/`."""
    stripped = strip_cfg_test_via_audit(raw_text)
    lex = lex_rust2024_via_audit(stripped)
    sym_idx = symbol_index_via_audit(raw_text)
    fn_by_key: Dict[Tuple[str, int], RustFnSymbol] = {
        (fn.name, fn.start_line): fn for fn in sym_idx.functions if not fn.in_cfg_test
    }

    for fn_name, decl_start, body_start, body_end in extract_fn_decl_and_body_spans(
        lex.masked_code, already_masked=True
    ):
        if _has_test_or_support_cfg_gate(stripped, lex, decl_start):
            continue

        body_masked = lex.masked_code[body_start:body_end]
        decl_line = line_number_at(stripped, decl_start)

        _check_unbounded_selects(
            rel_posix,
            fn_name,
            stripped,
            body_masked,
            body_start,
            body_end,
            lex.literal_spans,
            errors,
        )

        if _returns_result(fn_name, decl_line, lex.masked_code[decl_start:body_start], fn_by_key):
            max_one_off = _find_silent_max_one_offset(body_masked)
            if max_one_off is not None:
                line_no = line_number_at(stripped, body_start + max_one_off)
                errors.append(
                    f"{rel_posix}:{line_no}: capstone-safety-guard lint: "
                    f"fallible function `{fn_name}` silently clamps capacity with `.max(1)`; "
                    "fail closed and propagate an explicit configuration error instead"
                )

        assert_hit = _find_unguarded_assert_offset(body_masked)
        if assert_hit is not None:
            rel_off, macro_label = assert_hit
            line_no = line_number_at(stripped, body_start + rel_off)
            errors.append(
                f"{rel_posix}:{line_no}: capstone-safety-guard lint: "
                f"production function `{fn_name}` contains unguarded `{macro_label}`; "
                'gate test helpers behind `#[cfg(any(test, feature = "test-support"))]`'
            )


def verify_capstone_safety_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce bounded queries, fail-closed capacity, and test-gated asserts in `capstones/*/src/`."""
    capstones_dir = repo_root / "capstones"
    if not snapshot_is_dir(capstones_dir):
        return

    for rs_path in snapshot_iter_rs_files(capstones_dir):
        if is_test_file_name(rs_path.name):
            continue
        rel_posix = snapshot_rel_posix(rs_path, repo_root)
        parts = rel_posix.split("/")
        if len(parts) < 4 or parts[0] != "capstones" or parts[2] != "src":
            continue
        raw_text = snapshot_read_text(rs_path)
        _audit_capstone_file(rel_posix, raw_text, errors)
