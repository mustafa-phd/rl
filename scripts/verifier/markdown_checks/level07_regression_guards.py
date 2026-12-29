"""Anti-regression guards for Level 7 (`Unsafe`, `FFI`, `Miri`, `ASan`/`TSan`, `tracing`, Never `!`)."""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional

from verifier.core import extract_fenced_blocks
from verifier.parsers import is_rust_fence_info
from verifier.snapshot import snapshot_rel_posix

_L07_01_REL = "level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md"
_L07_02_REL = "level-07-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md"
_L07_03_REL = "level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md"
_L07_05_REL = "level-07-unsafe-ffi-and-miri/05-sanitizers-tracing-and-core-dumps.md"
_L07_06_REL = "level-07-unsafe-ffi-and-miri/06-rust-2024-edition-features.md"

_NEVER_RETURN_RE = re.compile(r"\bfn\s+\w+[^{;]*->\s*!")
_HANDROLLED_SPAN_STRUCT_RE = re.compile(r"\bstruct\s+Span\b")


def verify_level07_regression_guards(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Enforce technical-accuracy anti-regression gates across Level 7 lessons."""
    rel_posix = (rel_posix or snapshot_rel_posix(file_path, repo_root))
    blocks = extract_fenced_blocks(file_path, text)

    if rel_posix == _L07_01_REL:
        if "from_raw_parts_mut" in text and "خلف المراجع" not in text:
            errors.append(
                f"{rel_posix}: level07-01-regression lint: must document that default Miri "
                "does not recursively validate bytes behind references (`خلف المراجع`)"
            )
        return

    if rel_posix == _L07_02_REL:
        for block in blocks:
            if is_rust_fence_info(block.info):
                if "let _v = x;" in block.body and "*p = 20;" in block.body:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level07-02-regression lint: "
                        "fabricated Stacked Borrows UB (`let _v = x;` does not pop a "
                        "`SharedReadWrite` raw pointer); use a write through `x` instead"
                    )
        has_miri_report = (
            "error: Undefined Behavior:" in text
            and "does not exist in the borrow stack" in text
            and "invalidated" in text
        )
        if not has_miri_report:
            errors.append(
                f"{rel_posix}: level07-02-regression lint: missing real verbatim Miri "
                "Stacked Borrows diagnostic (`error: Undefined Behavior:` + borrow stack + invalidated)"
            )
        return

    if rel_posix == _L07_03_REL:
        has_c_block = any(
            block.info_tokens and block.info_tokens[0].lower() == "c"
            for block in blocks
        )
        if not has_c_block or "build.rs" not in text:
            errors.append(
                f"{rel_posix}: level07-03-regression lint: must demonstrate real C source "
                "(` ```c `) compiled and linked via `build.rs`"
            )
        missing_ffi_safety = [
            tok
            for tok in ("c_int::try_from", "checked_add", "FFI_ERR_OVERFLOW")
            if tok not in text
        ]
        if missing_ffi_safety:
            errors.append(
                f"{rel_posix}: level07-03-regression lint: Lesson 7.3 FFI arithmetic wrapper "
                f"must retain checked conversion/overflow guard(s): {', '.join(missing_ffi_safety)}"
            )
        return

    if rel_posix == _L07_05_REL:
        if "tracing_subscriber::" not in text:
            errors.append(
                f"{rel_posix}: level07-05-regression lint: must use real `tracing_subscriber::` "
                "instead of a signature-only or hand-rolled mock"
            )
        for block in blocks:
            if is_rust_fence_info(block.info) and _HANDROLLED_SPAN_STRUCT_RE.search(block.body):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level07-05-regression lint: "
                    "hand-rolled `struct Span` mock forbidden; use real `tracing` + `tracing_subscriber`"
                )
        if "AddressSanitizer: heap-buffer-overflow" not in text:
            errors.append(
                f"{rel_posix}: level07-05-regression lint: missing real verbatim "
                "`AddressSanitizer: heap-buffer-overflow` diagnostic report"
            )
        if "ThreadSanitizer: data race" not in text:
            errors.append(
                f"{rel_posix}: level07-05-regression lint: missing real verbatim "
                "`ThreadSanitizer: data race` diagnostic report"
            )
        return

    if rel_posix == _L07_06_REL:
        has_never_fn = any(
            is_rust_fence_info(block.info) and _NEVER_RETURN_RE.search(block.body)
            for block in blocks
        )
        if not has_never_fn:
            errors.append(
                f"{rel_posix}: level07-06-regression lint: Never (`!`) section must include "
                "a genuine diverging function signature (`fn ... -> !`)"
            )
