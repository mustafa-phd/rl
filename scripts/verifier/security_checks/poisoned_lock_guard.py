"""Anti-regression AST guard forbidding `PoisonError::into_inner` in production Rust code."""

from __future__ import annotations

import pathlib
from typing import List

from .ast_policy_dispatcher import run_registry_audit_guard


def verify_poisoned_lock_guard(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Reject `PoisonError::into_inner` and lock-poison swallowing in production `examples/` and `capstones/`."""
    run_registry_audit_guard("poisoned_lock_guard", repo_root, errors)
