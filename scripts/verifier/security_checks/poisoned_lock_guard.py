"""Anti-regression AST guard forbidding `PoisonError::into_inner` in production Rust code."""

from __future__ import annotations

import pathlib
from typing import List

from verifier.rust_audit import audit_ast_checks_via_audit
from verifier.snapshot import snapshot_iter_rs_files, snapshot_read_text, snapshot_rel_posix

_SCAN_ROOTS = ("examples", "capstones")
_TEST_FILE_SUFFIXES = ("_tests.rs", "_test.rs")
_TEST_DIR_PARTS = frozenset({"tests", "unit_tests", "benches", "target"})


def _is_production_src_rs(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    if len(parts) < 4 or parts[0] not in _SCAN_ROOTS:
        return False
    if "src" not in parts[2:]:
        return False
    if any(part in _TEST_DIR_PARTS for part in parts):
        return False
    filename = parts[-1]
    if filename == "tests.rs" or filename.endswith(_TEST_FILE_SUFFIXES):
        return False
    return True


def verify_poisoned_lock_guard(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Reject `PoisonError::into_inner` and lock-poison swallowing in production `examples/` and `capstones/`."""
    for root_name in _SCAN_ROOTS:
        root_dir = repo_root / root_name
        for rs_path in snapshot_iter_rs_files(root_dir):
            rel = snapshot_rel_posix(rs_path, repo_root)
            if not _is_production_src_rs(rel):
                continue
            raw = snapshot_read_text(rs_path)
            findings = audit_ast_checks_via_audit(
                raw, ["poisoned_lock_guard"], skip_cfg_test=True
            )
            for finding in findings:
                line_no = int(finding.get("line", 1) or 1)
                detail = str(finding.get("detail", "")).strip()
                if not detail:
                    detail = (
                        "poisoned-lock-guard lint: production lock path swallows `PoisonError`; "
                        "fail closed with a typed `StatePoisoned` error"
                    )
                errors.append(f"{rel}:{line_no}: {detail}")
