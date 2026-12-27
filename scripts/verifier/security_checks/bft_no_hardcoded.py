"""Submodule `bft_no_hardcoded` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
from typing import List
from verifier.rust_audit import lex_rust2024_via_audit, strip_cfg_test_via_audit
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS, snapshot_iter_rs_files, snapshot_read_text, snapshot_rel_posix,
)

from .no_hardcoded_past import _BFT_HARDCODED_SAFETY_FIELD_RE, _BFT_HARDCODED_SAFETY_LET_RE


def verify_bft_no_hardcoded_safety_preserved(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject hardcoded literal `safety_preserved: true` in non-test Rust production code.

    Scans `examples/` and `exercises/` (excluding `tests/`, `*_tests.rs`, `*_test.rs`,
    `exercises/ex-guard-audit/`, and inline `#[cfg(test)]` items via `ex-guard-audit`)
    so BFT/consensus simulators always compute safety via a real invariant check.
    """
    for subdir in RUST_WORKSPACE_ROOTS:
        root_sub = repo_root / subdir
        if not root_sub.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(root_sub):
            rel = pathlib.PurePosixPath(snapshot_rel_posix(rs_file, repo_root))
            rel_posix = rel.as_posix()
            if (
                "tests" in rel.parts
                or rel.name.endswith(("_tests.rs", "_test.rs"))
                or rel_posix.startswith("exercises/ex-guard-audit/")
            ):
                continue
            raw_text = snapshot_read_text(rs_file)
            if "safety_preserved" not in raw_text:
                continue
            non_test = strip_cfg_test_via_audit(raw_text)
            masked = lex_rust2024_via_audit(non_test).masked_code
            for pat in (_BFT_HARDCODED_SAFETY_FIELD_RE, _BFT_HARDCODED_SAFETY_LET_RE):
                for m in pat.finditer(masked):
                    line_no = masked.count("\n", 0, m.start()) + 1
                    errors.append(
                        f"{rel_posix}:{line_no}: bft-safety-honesty lint: hardcoded literal "
                        f"`safety_preserved: true` in non-test production code; compute safety "
                        f"via a real invariant check (e.g. `self.check_safety(...)`) instead"
                    )
