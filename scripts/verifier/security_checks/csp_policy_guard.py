"""Repo-wide AST guard against Content-Security-Policy nonce and directive injection."""

from __future__ import annotations

import pathlib
from typing import List

from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    crate_id_for_rs_path,
    is_structural_only_rs_file,
)
from verifier.snapshot import (
    RUST_POLICY_WORKSPACE_ROOTS,
    snapshot_is_dir,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

__all__ = ("verify_csp_policy_guard",)

_CSP_PREFILTER_MARKERS = (
    "content-security-policy",
    "default-src",
    "script-src",
    "style-src",
    "frame-ancestors",
    "object-src",
    "base-uri",
    "connect-src",
    "img-src",
    "'unsafe-inline'",
    "'unsafe-eval'",
    "nonce-",
)


def _is_test_file_name(name: str) -> bool:
    return name == "tests.rs" or name.endswith("_tests.rs") or name.startswith("tests_")


def verify_csp_policy_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce AST-level CSP nonce validation and directive-injection guardrails repo-wide."""
    for root_name in RUST_POLICY_WORKSPACE_ROOTS:
        root_dir = repo_root / root_name
        if not snapshot_is_dir(root_dir):
            continue
        for rs_path in snapshot_iter_rs_files(root_dir):
            if _is_test_file_name(rs_path.name):
                continue
            rel_posix = snapshot_rel_posix(rs_path, repo_root)
            if "/tests/" in f"/{rel_posix}" or "/benches/" in f"/{rel_posix}":
                continue
            if is_structural_only_rs_file(rel_posix, crate_id_for_rs_path(rs_path, repo_root)):
                continue
            raw_text = snapshot_read_text(rs_path)
            lower = raw_text.lower()
            if not any(marker in lower for marker in _CSP_PREFILTER_MARKERS):
                continue
            findings = audit_ast_checks_via_audit(
                raw_text,
                ("csp_policy",),
                skip_cfg_test=True,
                repo_root=repo_root,
            )
            for finding in findings:
                if finding.get("audit") == "csp_policy":
                    line_no = int(finding.get("line", 1))
                    detail = str(finding.get("detail", ""))
                    errors.append(f"{rel_posix}:{line_no}: {detail}")
