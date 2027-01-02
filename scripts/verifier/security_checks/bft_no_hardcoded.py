"""Submodule `bft_no_hardcoded` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
from typing import List

from .ast_policy_dispatcher import run_registry_audit_guard


def verify_bft_no_hardcoded_safety_preserved(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject hardcoded literal `safety_preserved: true` in non-test Rust production code."""
    run_registry_audit_guard("hardcoded_past_and_router", repo_root, errors)
