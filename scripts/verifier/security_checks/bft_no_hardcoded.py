"""Submodule `bft_no_hardcoded` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
from typing import List

from verifier.rust_audit import audit_ast_checks_via_audit
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS,
    snapshot_is_dir,
    snapshot_iter_rs_entries,
    snapshot_read_text,
)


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
        if not snapshot_is_dir(root_sub):
            continue
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(root_sub, repo_root):
            rel = pathlib.PurePosixPath(_rel_rs_file)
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
            for finding in audit_ast_checks_via_audit(
                raw_text, ["hardcoded_past_and_router"], skip_cfg_test=True
            ):
                if finding.get("kind") == "bft_hardcoded_safety_preserved":
                    line_no = int(finding.get("line", 1) or 1)
                    errors.append(
                        f"{rel_posix}:{line_no}: bft-safety-honesty lint: hardcoded literal "
                        "`safety_preserved: true` in non-test production code; compute safety "
                        "via a real invariant check (e.g. `self.check_safety(...)`) instead"
                    )
