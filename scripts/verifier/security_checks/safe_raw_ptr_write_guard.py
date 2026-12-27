"""Permanent 12-level guard banning safe functions that dereference/write caller-supplied raw pointers.

Flags any safe `fn` (i.e., NOT `unsafe fn`, NOT `#[test]` / `#[cfg(test)]`, and NOT inside a
`compile_fail` / near-miss / vulnerable-demo block) whose parameter list accepts a raw pointer
(`*const T`, `*mut T`, or `NonNull<T>`) AND whose body contains `unsafe { ... }` performing
raw pointer dereference, write, copy, offset, or raw slice construction.
"""

from __future__ import annotations

import pathlib
import re
from typing import List

from verifier.core import classify_block, extract_fenced_blocks
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import lex_rust2024_via_audit, symbol_index_via_audit
from verifier.snapshot import is_course_track_dir, snapshot_iter_rs_files, snapshot_read_text

from .constant_time_helper import _is_vulnerable_demo_block

_RAW_PTR_PARAM_TYPE_RE = re.compile(r"(?:\*\s*(?:const|mut)\b|\bNonNull\s*<)")
_UNSAFE_BLOCK_START_RE = re.compile(r"\bunsafe\s*\{")
_RAW_PTR_UNSAFE_OP_RE = re.compile(
    r"(?:"
    r"\bptr\s*::\s*(?:write(?:_bytes|_unaligned|_volatile)?|copy(?:_nonoverlapping)?|"
    r"read(?:_unaligned|_volatile)?)\b"
    r"|\.\s*(?:write(?:_bytes|_unaligned|_volatile)?|"
    r"copy_(?:to|from)(?:_nonoverlapping)?|"
    r"as_mut|as_ref|offset|add|sub|byte_add|byte_sub|byte_offset)\s*\("
    r"|\.\s*as_ptr\s*\(\s*\)\s*\."
    r"|\bslice\s*::\s*from_raw_parts(?:_mut)?\b"
    r"|(?:^|[\s({\[;=&,!+:-])\*\s*(?:mut\s+)?[a-zA-Z_]\w*"
    r")",
    re.MULTILINE,
)


def _extract_unsafe_block_bodies(masked_fn_body: str) -> List[str]:
    """Return the inner source slices of all `unsafe { ... }` blocks inside `masked_fn_body`."""
    bodies: List[str] = []
    n = len(masked_fn_body)
    for m in _UNSAFE_BLOCK_START_RE.finditer(masked_fn_body):
        open_idx = m.end() - 1
        depth = 0
        pos = open_idx
        while pos < n:
            ch = masked_fn_body[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    bodies.append(masked_fn_body[open_idx + 1 : pos])
                    break
            pos += 1
        else:
            bodies.append(masked_fn_body[open_idx + 1 :])
    return bodies


def verify_safe_raw_ptr_write_code(
    raw_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = True,
) -> None:
    """Flag any safe `fn` accepting `*const T` / `*mut T` / `NonNull<T>` that dereferences,
    writes, copies, or offsets raw pointers inside an `unsafe { ... }` block."""
    if not raw_code or "unsafe" not in raw_code:
        return
    if "*" not in raw_code and "NonNull" not in raw_code:
        return

    sym_idx = symbol_index_via_audit(raw_code)
    if not sym_idx.parse_ok:
        return

    candidates = [
        fn
        for fn in sym_idx.functions
        if not fn.is_unsafe
        and not fn.is_test
        and not (skip_cfg_test and fn.in_cfg_test)
        and fn.has_body
        and any(_RAW_PTR_PARAM_TYPE_RE.search(pt) for pt in fn.param_types)
    ]
    if not candidates:
        return

    masked_lines = lex_rust2024_via_audit(raw_code).masked_code.splitlines()
    for fn in candidates:
        start_idx = max(0, fn.start_line - 1)
        end_idx = min(len(masked_lines), max(fn.end_line, fn.start_line))
        fn_body = "\n".join(masked_lines[start_idx:end_idx])
        unsafe_bodies = _extract_unsafe_block_bodies(fn_body)
        if not unsafe_bodies:
            continue
        if any(_RAW_PTR_UNSAFE_OP_RE.search(ub) for ub in unsafe_bodies):
            errors.append(
                f"{loc}: safe-raw-ptr-write lint: safe `fn {fn.name}` accepts a caller-supplied "
                "raw pointer (`*const T` / `*mut T` / `NonNull<T>`) and performs raw-pointer "
                "dereference/write/copy/offset inside `unsafe { ... }`; either mark the function "
                "`unsafe fn` with a `# Safety` contract or accept a safe slice/reference "
                "(e.g. `&mut [MaybeUninit<u8>]`)"
            )


def verify_safe_raw_ptr_write_markdown_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Scan positive Rust code blocks across all 12 levels (`level-*/**/*.md`) for unsound
    safe functions dereferencing or writing caller-supplied raw pointers."""
    rel = file_path.relative_to(repo_root)
    if not rel.parts or not is_course_track_dir(rel.parts[0]):
        return
    if "unsafe" not in text:
        return
    if "*" not in text and "NonNull" not in text:
        return

    rel_posix = rel.as_posix()
    for block in extract_fenced_blocks(file_path, text, repo_root=repo_root):
        if not is_rust_fence_info(block.info):
            continue
        expectation, _ = classify_block(block)
        if expectation != "positive":
            continue
        if _is_vulnerable_demo_block(block):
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
    for subdir in ("examples", "exercises"):
        root_sub = repo_root / subdir
        if not root_sub.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(root_sub):
            rel = rs_file.relative_to(repo_root)
            rel_posix = rel.as_posix()
            if (
                "tests" in rel.parts
                or "benches" in rel.parts
                or rel.name.endswith(("_tests.rs", "_test.rs"))
                or rel_posix.startswith("exercises/ex-guard-audit/")
            ):
                continue
            raw_text = snapshot_read_text(rs_file)
            verify_safe_raw_ptr_write_code(
                raw_text,
                rel_posix,
                errors,
                skip_cfg_test=True,
            )
