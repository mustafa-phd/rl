"""AST-backed provenance key hygiene guard across `exercises/` (zero regex)."""

from __future__ import annotations

import pathlib
from typing import FrozenSet, List

from verifier.core.path_helpers import is_test_file_name
from verifier.rust_audit import audit_ast_checks_via_audit
from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

__all__ = ("check_provenance_hygiene", "verify_provenance_hygiene")

_PROVENANCE_HYGIENE_KINDS: FrozenSet[str] = frozenset(
    {
        "secret_struct_leaky_derive",
        "symmetric_verifying_key_misnamed",
    }
)


def verify_provenance_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject leaky derives on secret structs and symmetric HMAC keys misnamed as `VerifyingKey`."""
    exercises_dir = repo_root / "exercises"
    if not snapshot_is_dir(exercises_dir):
        return
    for rs_path in snapshot_iter_rs_files(exercises_dir):
        if is_test_file_name(rs_path.name):
            continue
        rel_posix = snapshot_rel_posix(rs_path, repo_root)
        if (
            "/src/" not in f"/{rel_posix}"
            or "/tests/" in f"/{rel_posix}"
            or "/drills/" in f"/{rel_posix}"
        ):
            continue
        raw_text = snapshot_read_text(rs_path)
        findings = audit_ast_checks_via_audit(
            raw_text,
            ["provenance"],
            skip_cfg_test=True,
            repo_root=repo_root,
        )
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            kind = str(finding.get("kind", ""))
            if kind not in _PROVENANCE_HYGIENE_KINDS:
                continue
            line = int(finding.get("line", 1) or 1)
            detail = str(finding.get("detail", "provenance hygiene violation"))
            errors.append(f"{rel_posix}:{line}: {detail}")


check_provenance_hygiene = verify_provenance_hygiene
