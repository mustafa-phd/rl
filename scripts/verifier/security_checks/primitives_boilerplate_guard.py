"""Anti-regression guard for shared hex/SHA-256 primitives and allocation-budget suites.

Enforces two repository-wide invariants across `examples/`, `exercises/`, and `capstones/`:
1. No hand-rolled `const HEX*` lookup tables or `fn hex_nibble` helpers outside
   `examples/stack-buf-primitives/` and `examples/token-primitives/` (checked via
   `ex-guard-audit`'s `primitives_boilerplate` AST rule).
2. Every `allocation_budgets*.rs` harness must declare its global allocator and sequential
   runner via `rl_alloc_counter::allocation_budget_suite!` instead of raw
   `#[global_allocator]` boilerplate.
"""

from __future__ import annotations

import pathlib
from typing import List

from verifier.rust_audit import audit_ast_checks_via_audit
from verifier.snapshot import (
    RUST_POLICY_WORKSPACE_ROOTS,
    snapshot_is_dir,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .shadowed_primitives_guard import verify_shadowed_primitives_guard

_HEX_PRIMITIVE_PREFIXES = (
    "examples/stack-buf-primitives/",
    "examples/token-primitives/",
)


def verify_primitives_boilerplate_guard(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Ban hand-rolled hex tables/hex_nibble helpers and raw allocation_budgets boilerplate."""
    for root_name in RUST_POLICY_WORKSPACE_ROOTS:
        root_dir = repo_root / root_name
        if not snapshot_is_dir(root_dir):
            continue
        for rs_file in snapshot_iter_rs_files(root_dir):
            rel_posix = snapshot_rel_posix(rs_file, repo_root)
            is_alloc_budget = rs_file.name.startswith("allocation_budgets") and rs_file.name.endswith(".rs")
            is_hex_exempt = rel_posix.startswith(_HEX_PRIMITIVE_PREFIXES)
            raw_text = snapshot_read_text(rs_file)

            needs_ast = (
                is_alloc_budget
                or (not is_hex_exempt and ("HEX" in raw_text or "hex_nibble" in raw_text))
            )
            if not needs_ast:
                continue

            findings = (
                audit_ast_checks_via_audit(raw_text, ["primitives_boilerplate", "guard_hygiene_extra"], skip_cfg_test=False)
                if is_alloc_budget
                else audit_ast_checks_via_audit(raw_text, ["primitives_boilerplate"], skip_cfg_test=False)
            )
            has_alloc_suite_macro = False
            reported_parse_err = False
            for finding in findings:
                kind = str(finding.get("kind", ""))
                if kind == "parse_error":
                    if not reported_parse_err:
                        reported_parse_err = True
                        line_no = int(finding.get("line", 1))
                        detail = str(finding.get("detail", "")).strip() or "failed to parse Rust source"
                        errors.append(
                            f"{rel_posix}:{line_no}: primitives-boilerplate lint (parse_error): {detail}"
                        )
                    continue
                if kind == "has_alloc_budget_suite_macro":
                    has_alloc_suite_macro = True
                    continue
                if kind in ("hand_rolled_hex_table", "hand_rolled_hex_nibble") and is_hex_exempt:
                    continue
                if kind == "raw_global_allocator" and not is_alloc_budget:
                    continue
                if kind in ("hand_rolled_hex_table", "hand_rolled_hex_nibble", "raw_global_allocator"):
                    line_no = int(finding.get("line", 1))
                    detail = str(finding.get("detail", ""))
                    errors.append(f"{rel_posix}:{line_no}: {detail}")

            if is_alloc_budget and not has_alloc_suite_macro:
                errors.append(
                    f"{rel_posix}:1: primitives-boilerplate lint: `allocation_budgets*.rs` "
                    "must invoke `rl_alloc_counter::allocation_budget_suite!`"
                )

    verify_shadowed_primitives_guard(repo_root, errors)
