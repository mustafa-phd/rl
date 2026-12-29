"""Anti-regression guard for shared hex/SHA-256 primitives and allocation-budget suites.

Enforces two repository-wide invariants across `examples/`, `exercises/`, and `capstones/`:
1. No hand-rolled `const HEX*` lookup tables or `fn hex_nibble` helpers outside
   `examples/stack-buf-primitives/` and `examples/token-primitives/`.
2. Every `allocation_budgets*.rs` harness must declare its global allocator and sequential
   runner via `rl_alloc_counter::allocation_budget_suite!` instead of raw
   `#[global_allocator]` boilerplate.
"""

from __future__ import annotations

import pathlib
import re
from typing import List

from verifier.rust_audit import strip_line_comments
from verifier.snapshot import (
    RUST_POLICY_WORKSPACE_ROOTS,
    snapshot_is_dir,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

_HEX_PRIMITIVE_PREFIXES = (
    "examples/stack-buf-primitives/",
    "examples/token-primitives/",
)

_HAND_ROLLED_HEX_TABLE_RE = re.compile(
    r"\bconst\s+HEX[A-Z0-9_]*\s*:\s*(?:&\[u8\s*;\s*16\]|\[u8\s*;\s*16\]|&\[u8\])\s*="
)
_HAND_ROLLED_HEX_NIBBLE_RE = re.compile(r"\bfn\s+hex_nibble\b")
_RAW_GLOBAL_ALLOC_ATTR_RE = re.compile(r"#\[\s*global_allocator\s*\]")
_ALLOC_BUDGET_SUITE_MACRO_RE = re.compile(r"\ballocation_budget_suite\s*!")


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def verify_primitives_boilerplate_guard(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Ban hand-rolled hex tables/hex_nibble helpers and raw allocation_budgets boilerplate."""
    for root_name in RUST_POLICY_WORKSPACE_ROOTS:
        root_dir = repo_root / root_name
        if not snapshot_is_dir(root_dir):
            continue
        for rs_file in snapshot_iter_rs_files(root_dir):
            rel_posix = snapshot_rel_posix(rs_file, repo_root)
            raw_text = snapshot_read_text(rs_file)
            code_text = strip_line_comments(raw_text)

            if not rel_posix.startswith(_HEX_PRIMITIVE_PREFIXES):
                m_table = _HAND_ROLLED_HEX_TABLE_RE.search(code_text)
                if m_table is not None:
                    line = _line_number_at(code_text, m_table.start())
                    errors.append(
                        f"{rel_posix}:{line}: primitives-boilerplate lint: hand-rolled `const HEX` "
                        "table is forbidden outside `examples/stack-buf-primitives/` and "
                        "`examples/token-primitives/` (reuse `stack_buf_primitives::HEX_LOWER`, "
                        "`HEX_UPPER`, `token_primitives::sha256_hex`, or `hex_encode_into` instead)"
                    )
                m_nibble = _HAND_ROLLED_HEX_NIBBLE_RE.search(code_text)
                if m_nibble is not None:
                    line = _line_number_at(code_text, m_nibble.start())
                    errors.append(
                        f"{rel_posix}:{line}: primitives-boilerplate lint: hand-rolled `fn hex_nibble` "
                        "helper is forbidden outside `examples/stack-buf-primitives/` and "
                        "`examples/token-primitives/` (reuse `stack_buf_primitives::hex_digit_value` "
                        "or `token_primitives::hex_digit_value` instead)"
                    )

            if rs_file.name.startswith("allocation_budgets") and rs_file.name.endswith(".rs"):
                m_alloc = _RAW_GLOBAL_ALLOC_ATTR_RE.search(code_text)
                if m_alloc is not None:
                    line = _line_number_at(code_text, m_alloc.start())
                    errors.append(
                        f"{rel_posix}:{line}: primitives-boilerplate lint: raw `#[global_allocator]` "
                        "boilerplate in `allocation_budgets*.rs` is forbidden; use "
                        "`rl_alloc_counter::allocation_budget_suite!` instead"
                    )
                if _ALLOC_BUDGET_SUITE_MACRO_RE.search(code_text) is None:
                    errors.append(
                        f"{rel_posix}:1: primitives-boilerplate lint: `allocation_budgets*.rs` "
                        "must invoke `rl_alloc_counter::allocation_budget_suite!`"
                    )
