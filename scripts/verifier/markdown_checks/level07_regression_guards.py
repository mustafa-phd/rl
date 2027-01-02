"""Anti-regression guards for Level 7 (`Unsafe`, `FFI`, `Miri`, `ASan`/`TSan`, `tracing`, Never `!`)."""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional

from verifier.core import DETAILS_OPEN_TAG_RE, RUST_LINE_COMMENT_TAIL_RE
from verifier.parsers import is_rust_fence_info
from verifier.snapshot import ParsedMarkdownDoc, get_parsed_markdown_doc, snapshot_rel_posix

_L07_01_REL = "level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md"
_L07_02_REL = "level-07-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md"
_L07_03_REL = "level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md"
_L07_05_REL = "level-07-unsafe-ffi-and-miri/05-sanitizers-tracing-and-core-dumps.md"
_L07_06_REL = "level-07-unsafe-ffi-and-miri/06-rust-2024-edition-features.md"

_NEVER_RETURN_RE = re.compile(r"\bfn\s+\w+[^{;]*->\s*!")
_HANDROLLED_SPAN_STRUCT_RE = re.compile(r"\bstruct\s+Span\b")
_MIRI_QUOTED_SOURCE_LINE_RE = re.compile(r"^\s*\d+\s*\|\s*(.+?)\s*$")
_MIRI_CARET_ONLY_RE = re.compile(r"^[\^~\-\s]+$")
_STALE_L07_02_REF_RE = re.compile(r"\bx\s*=\s*20\b|\bp:\s*\*mut\s+i32\b")
_CHECKED_FFI_SLICE_SIG_RE = re.compile(
    r"\bfn\s+\w+\s*(?:<[^>]+>)?\s*\(\s*"
    r"\w+\s*:\s*&(?:'\w+\s+)?\[u8\]\s*,\s*"
    r"\w+\s*:\s*usize\s*,\s*"
    r"\w+\s*:\s*usize\s*,?\s*"
    r"\)\s*->\s*Option\s*<\s*&(?:'\w+\s+)?\[u8\]\s*>",
    re.S,
)


def _extract_details_line_ranges(lines: tuple[str, ...]) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    open_start: Optional[int] = None
    for line_no, raw_line in enumerate(lines, 1):
        if open_start is None and DETAILS_OPEN_TAG_RE.search(raw_line):
            open_start = line_no
        if open_start is not None and "</details>" in raw_line.lower():
            ranges.append((open_start, line_no))
            open_start = None
    if open_start is not None:
        ranges.append((open_start, len(lines) + 1))
    return ranges


def _check_l07_05_checked_ffi_slice_spoiler(
    lines: tuple[str, ...],
    blocks: list,
    rel_posix: str,
    errors: List[str],
) -> None:
    details_ranges = _extract_details_line_ranges(lines)
    if not details_ranges:
        return
    for block in blocks:
        if not is_rust_fence_info(block.info):
            continue
        if not any(start <= block.line_no <= end for start, end in details_ranges):
            continue
        if (
            _CHECKED_FFI_SLICE_SIG_RE.search(block.body)
            and "checked_add(" in block.body
            and ".get(" in block.body
        ):
            errors.append(
                f"{rel_posix}:{block.line_no}: level07-05-regression lint: anti-spoiler "
                "violation — `<details>` block duplicates `checked_ffi_slice` signature "
                "(`(&[u8], usize, usize) -> Option<&[u8]>`) and `checked_add` + `.get(...)` body"
            )


def _strip_rust_code_line(line: str) -> str:
    return RUST_LINE_COMMENT_TAIL_RE.sub("", line).strip()


def _check_stale_l07_02_refs(
    lines: tuple[str, ...],
    rel_posix: str,
    lint_tag: str,
    errors: List[str],
) -> None:
    for line_no, raw_line in enumerate(lines, 1):
        match = _STALE_L07_02_REF_RE.search(raw_line)
        if match:
            errors.append(
                f"{rel_posix}:{line_no}: {lint_tag}: stale Lesson 7.2 identifier reference "
                f"`{match.group(0)}` (use `target` / `raw_ptr` to match the Rust snippet)"
            )


def _check_l07_02_miri_source_parity(
    blocks: list,
    rel_posix: str,
    errors: List[str],
) -> None:
    last_rust_block = None
    for block in blocks:
        if is_rust_fence_info(block.info):
            last_rust_block = block
            continue
        is_miri_block = (
            "error: Undefined Behavior:" in block.body
            and "does not exist in the borrow stack" in block.body
        )
        if not is_miri_block:
            continue
        if last_rust_block is None:
            errors.append(
                f"{rel_posix}:{block.line_no}: level07-02-regression lint: Miri diagnostic block "
                "must follow the broken Rust snippet it reports on"
            )
            continue
        rust_code_lines = {
            norm
            for raw in last_rust_block.body.splitlines()
            if (norm := _strip_rust_code_line(raw))
        }
        for offset, miri_line in enumerate(block.body.splitlines(), 1):
            m = _MIRI_QUOTED_SOURCE_LINE_RE.match(miri_line)
            if not m:
                continue
            quoted = m.group(1).strip()
            if not quoted or _MIRI_CARET_ONLY_RE.match(quoted):
                continue
            if quoted not in rust_code_lines:
                errors.append(
                    f"{rel_posix}:{block.line_no + offset}: level07-02-regression lint: "
                    f"Miri diagnostic quotes `{quoted}` which does not match any statement "
                    f"in the preceding Rust block (line {last_rust_block.line_no})"
                )


def verify_level07_regression_guards(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce technical-accuracy anti-regression gates across Level 7 lessons."""
    rel_posix = (rel_posix or snapshot_rel_posix(file_path, repo_root))
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    blocks = parsed.code_blocks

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
        else:
            _check_l07_02_miri_source_parity(blocks, rel_posix, errors)
        _check_stale_l07_02_refs(parsed.lines, rel_posix, "level07-02-regression lint", errors)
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
        _check_l07_05_checked_ffi_slice_spoiler(parsed.lines, blocks, rel_posix, errors)
        _check_stale_l07_02_refs(parsed.lines, rel_posix, "level07-05-regression lint", errors)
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
