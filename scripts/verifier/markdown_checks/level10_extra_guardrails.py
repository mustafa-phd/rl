"""Additional Level 10 anti-regression guardrails (Wave 8B)."""

from __future__ import annotations

import pathlib
import re
from typing import List

from verifier.core import extract_fenced_blocks, strip_fenced_blocks_for_links, strip_line_comments
from verifier.parsers import is_rust_fence_info

_ORDERING_SHADOW_ALIAS_RE = re.compile(
    r"\buse\s+[^;]*\bOrdering\s+as\s+Ord\b"
    r"|\buse\s+[^;]*\bAtomicU(?:size|8|16|32|64)\s+as\s+(?:Au|A8|A16|A32|A64)\b"
)
_JAMMED_CLOSING_BRACES_RE = re.compile(r"\}[ \t]+\}[ \t]+\}")
_STALE_SINGLE_UNSAFE_RE = re.compile(r"بحدّ\s*`?unsafe`?\s*واحد")
_EXACT_FIVE_UNSAFE_RE = re.compile(r"\b5\s+كتل\s+`?unsafe`?")
_IMPL_SPIDEVICE_MOCKSPI_RE = re.compile(r"\bimpl\s+SpiDevice\s+for\s+MockSpi\b")
_IMPL_OUTPUTPIN_MOCKVALVE_RE = re.compile(r"\bimpl\s+OutputPin\s+for\s+MockValve\b")


def verify_level10_common_code_hygiene(
    file_path: pathlib.Path,
    text: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject `Ordering as Ord` / atomic alias shadowing and jammed `} } }` closing braces in Level 10."""
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        code = strip_line_comments(block.body)
        if _ORDERING_SHADOW_ALIAS_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level10-alias-shadowing lint: "
                "avoid aliasing `Ordering as Ord` or compact atomic aliases (`Au`/`A8`); "
                "use the canonical `Ordering` / `AtomicUsize` / `AtomicU8` names"
            )
        if _JAMMED_CLOSING_BRACES_RE.search(code):
            errors.append(
                f"{rel_posix}:{block.line_no}: level10-jammed-braces lint: "
                "jammed closing braces `} } }` in Level 10 snippet; format each closing brace on its own line"
            )


def verify_level10_01_unsafe_count(
    text: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Enforce accurate `stack-buf-primitives` `unsafe` block count (5 blocks, never stale 1) in Lesson 10.1."""
    has_headings = bool(re.search(r"^#+\s+", text, re.M))
    found_five_count = False
    for line_no, raw in strip_fenced_blocks_for_links(text):
        if _STALE_SINGLE_UNSAFE_RE.search(raw):
            errors.append(
                f"{rel_posix}:{line_no}: level10-01-unsafe-count lint: "
                "stale claim of 1 `unsafe` block in `stack-buf-primitives`; "
                "document the actual 5 `unsafe` blocks accurately"
            )
        if "stack-buf-primitives" in raw and _EXACT_FIVE_UNSAFE_RE.search(raw):
            found_five_count = True
    if has_headings and "stack-buf-primitives" in text and not found_five_count:
        errors.append(
            f"{rel_posix}:1: level10-01-unsafe-count lint: "
            "Lesson 10.1 must document the 5 `unsafe` blocks in `stack-buf-primitives` accurately"
        )


def verify_level10_02b_real_hal_mocks(
    file_path: pathlib.Path,
    text: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Ensure Lesson 10.2b Section 3.ب and 3.ج implement real `SpiDevice`/`OutputPin` traits on mocks."""
    prose_lines = list(strip_fenced_blocks_for_links(text))
    sec3_start = next(
        (ln for ln, raw in prose_lines if re.match(r"^##\s+3\.\s+", raw.strip())),
        None,
    )
    if sec3_start is None:
        return
    sec3_end = next(
        (ln for ln, raw in prose_lines if ln > sec3_start and raw.strip().startswith("## ")),
        len(text.splitlines()) + 1,
    )
    sec3b_start = next(
        (
            ln
            for ln, raw in prose_lines
            if sec3_start < ln < sec3_end and raw.strip().startswith("### ب)")
        ),
        None,
    )
    sec3c_start = next(
        (
            ln
            for ln, raw in prose_lines
            if sec3_start < ln < sec3_end and raw.strip().startswith("### ج)")
        ),
        None,
    )

    rust_blocks = [
        b for b in extract_fenced_blocks(file_path, text) if is_rust_fence_info(b.info)
    ]

    if sec3b_start is not None:
        sec3b_end = next(
            (
                ln
                for ln, raw in prose_lines
                if sec3b_start < ln < sec3_end and raw.strip().startswith("### ")
            ),
            sec3_end,
        )
        for block in rust_blocks:
            if not (sec3b_start < block.line_no < sec3b_end):
                continue
            code = strip_line_comments(block.body)
            if not _IMPL_SPIDEVICE_MOCKSPI_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-hal-mock-trait lint: "
                    "Section 3.ب `MockSpi` must implement `impl SpiDevice for MockSpi`"
                )
            if not _IMPL_OUTPUTPIN_MOCKVALVE_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-hal-mock-trait lint: "
                    "Section 3.ب `MockValve` must implement `impl OutputPin for MockValve`"
                )

    if sec3c_start is not None:
        for block in rust_blocks:
            if not (sec3c_start < block.line_no < sec3_end):
                continue
            code = strip_line_comments(block.body)
            if "fn run_case(" in code:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-hal-mock-trait lint: "
                    "Section 3.ج must test `PressureGauge::sample_and_flag` via real `MockSpi`/`MockValve` "
                    "trait impls instead of a disconnected `fn run_case(` shortcut"
                )
            if not _IMPL_SPIDEVICE_MOCKSPI_RE.search(code) or not _IMPL_OUTPUTPIN_MOCKVALVE_RE.search(code):
                errors.append(
                    f"{rel_posix}:{block.line_no}: level10-hal-mock-trait lint: "
                    "Section 3.ج fault-injection block must implement `SpiDevice for MockSpi` "
                    "and `OutputPin for MockValve`"
                )
