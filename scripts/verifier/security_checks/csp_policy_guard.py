"""Repo-wide AST guard against Content-Security-Policy nonce and directive injection."""

from __future__ import annotations

import pathlib
from typing import List, Tuple

from verifier.rust_audit import audit_ast_checks_via_audit, dump_audit_registry

from .ast_policy_dispatcher import run_registry_audit_guard

__all__ = ("_CSP_PREFILTER_MARKERS", "verify_csp_policy_guard")

_CSP_ENTRY = dump_audit_registry().get("csp_policy", {})
_CSP_PREFILTER_MARKERS: Tuple[str, ...] = tuple(
    str(x)
    for x in (_CSP_ENTRY.get("source_any_substrings") or ())
    if isinstance(x, str)
)


def verify_csp_policy_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce AST-level CSP nonce validation and directive-injection guardrails repo-wide."""
    run_registry_audit_guard(
        "csp_policy", repo_root, errors, audit_fn=audit_ast_checks_via_audit
    )
