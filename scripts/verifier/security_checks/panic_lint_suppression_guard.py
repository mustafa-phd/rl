"""Repo-wide AST guard against blanket/reasonless panic and indexing Clippy suppressions."""

from __future__ import annotations

import pathlib
from typing import List

from verifier.rust_audit import audit_ast_checks_via_audit

from .ast_policy_dispatcher import run_registry_audit_guard

__all__ = ("verify_panic_lint_suppression",)


def verify_panic_lint_suppression(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce AST-level governance over panic/indexing Clippy suppressions repo-wide."""
    run_registry_audit_guard(
        "panic_lint_suppression",
        repo_root,
        errors,
        audit_fn=audit_ast_checks_via_audit,
    )
