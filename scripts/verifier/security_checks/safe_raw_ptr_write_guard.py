"""Permanent 12-level guard banning safe functions that dereference/write caller-supplied raw pointers.

Flags any safe `fn` (i.e., NOT `unsafe fn`, NOT `#[test]` / `#[cfg(test)]`, and NOT inside a
`compile_fail` / near-miss / vulnerable-demo block) whose parameter list accepts a raw pointer
(`*const T`, `*mut T`, or `NonNull<T>`) AND whose body contains `unsafe { ... }` performing
raw pointer dereference, write, copy, offset, or raw slice construction.
"""

from __future__ import annotations

import pathlib
from typing import List, Optional

from verifier.core import extract_fenced_blocks
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    classify_block,
    crate_id_for_rs_path,
    is_structural_only_rs_file,
)
from verifier.snapshot import RUST_WORKSPACE_ROOTS, is_course_track_dir, snapshot_is_dir, snapshot_iter_rs_entries, snapshot_read_text, snapshot_rel_posix

from .constant_time_helper import is_vulnerable_demo_block


def verify_safe_raw_ptr_write_code(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = True,
    require_inline_mod: bool = True,
    repo_root: pathlib.Path | None = None,
    crate_id: str | None = None,
) -> None:
    """Flag any safe `fn` accepting `*const T` / `*mut T` / `NonNull<T>` (including local
    type aliases) that dereferences, writes, replaces, swaps, copies, or offsets raw pointers
    inside an `unsafe { ... }` block via `ex-guard-audit`."""
    if not raw_code or "unsafe" not in raw_code:
        return

    findings = audit_ast_checks_via_audit(
        raw_code,
        ["safe_raw_ptr_write"],
        require_inline_mod=require_inline_mod,
        skip_cfg_test=skip_cfg_test,
        repo_root=repo_root,
        crate_id=crate_id,
    )
    for finding in findings:
        if finding.get("kind") == "parse_error":
            continue
        detail = str(finding.get("detail", "")).strip()
        if detail:
            errors.append(f"{loc}: {detail}")


def verify_safe_raw_ptr_write_markdown_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Scan positive Rust code blocks across all 12 levels (`level-*/**/*.md`) for unsound
    safe functions dereferencing or writing caller-supplied raw pointers."""
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    if not rel.parts or not is_course_track_dir(rel.parts[0]):
        return
    if "unsafe" not in text:
        return

    rel_posix = rel.as_posix()
    for block in extract_fenced_blocks(file_path, text, repo_root=repo_root):
        if not is_rust_fence_info(block.info):
            continue
        expectation, _ = classify_block(block)
        if expectation != "positive":
            continue
        if is_vulnerable_demo_block(block):
            continue
        verify_safe_raw_ptr_write_code(
            block.body,
            f"{rel_posix}:{block.line_no}",
            errors,
            skip_cfg_test=True,
        )


def verify_safe_raw_ptr_write_repo_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Scan all non-test `.rs` files in `examples/` and `exercises/` for unsound safe functions
    dereferencing or writing caller-supplied raw pointers."""
    for subdir in RUST_WORKSPACE_ROOTS:
        root_sub = repo_root / subdir
        if not snapshot_is_dir(root_sub):
            continue
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(root_sub, repo_root):
            rel = pathlib.PurePosixPath(_rel_rs_file)
            rel_posix = rel.as_posix()
            cid = crate_id_for_rs_path(rs_file, repo_root)
            if (
                "tests" in rel.parts
                or "benches" in rel.parts
                or rel.name.endswith(("_tests.rs", "_test.rs"))
                or is_structural_only_rs_file(rel_posix, cid)
            ):
                continue
            raw_text = snapshot_read_text(rs_file)
            verify_safe_raw_ptr_write_code(
                raw_text,
                rel_posix,
                errors,
                skip_cfg_test=True,
                require_inline_mod=False,
                repo_root=repo_root,
                crate_id=cid,
            )
