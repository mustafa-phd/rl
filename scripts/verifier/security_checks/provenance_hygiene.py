"""AST-backed provenance key hygiene guard across `exercises/` (zero regex)."""

from __future__ import annotations

import pathlib
from typing import List

from .ast_policy_dispatcher import run_registry_audit_guard

__all__ = ("check_provenance_hygiene", "verify_provenance_hygiene")


def verify_provenance_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject leaky derives on secret structs and symmetric HMAC keys misnamed as `VerifyingKey`."""
    run_registry_audit_guard("provenance", repo_root, errors)


check_provenance_hygiene = verify_provenance_hygiene
