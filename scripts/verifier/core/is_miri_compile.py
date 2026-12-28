"""Submodule `is_miri_compile` for `verifier.core`."""

from __future__ import annotations

import re
from typing import List
from verifier.snapshot import snapshot_is_file, snapshot_read_text

from .basic_syntax_reteach_rule import (
    DISALLOWED_BLOCK_EDITIONS,
    REDUNDANT_BLOCK_EDITIONS,
    REQUIRED_WORKSPACE_EDITION,
)
from .code_block import CodeBlock, _INLINE_UNCODED_COMPILE_FAIL_RE
from .compile_fail_doctest import UNCODED_COMPILE_FAIL_MARKER_RE


def has_uncoded_compile_fail_marker(block: CodeBlock) -> bool:
    """Return True if a `compile_fail` block is explicitly exempted from E#### pinning via
    `<!-- verify: uncoded-compile-fail -->` above the fence or `// verify: uncoded-compile-fail` inside."""
    first_nonempty = next(
        (ln.strip() for ln in block.body.splitlines() if ln.strip()), ""
    )
    if _INLINE_UNCODED_COMPILE_FAIL_RE.match(first_nonempty):
        return True
    if snapshot_is_file(block.file_path) and block.line_no >= 2:
        try:
            text_lines = snapshot_read_text(block.file_path).splitlines()
        except OSError:
            return False
        prev_idx = block.line_no - 2
        while prev_idx >= 0 and prev_idx < len(text_lines) and not text_lines[prev_idx].strip():
            prev_idx -= 1
        if (
            0 <= prev_idx < len(text_lines)
            and UNCODED_COMPILE_FAIL_MARKER_RE.fullmatch(text_lines[prev_idx].strip())
        ):
            return True
    return False


def find_disallowed_block_editions(block: CodeBlock) -> List[str]:
    """Return any legacy Rust edition fence tags (2015/2018/2021) present on a code block."""
    return sorted(tok for tok in set(block.info_tokens) if tok in DISALLOWED_BLOCK_EDITIONS)


def find_redundant_block_editions(block: CodeBlock) -> List[str]:
    """Return any redundant `edition2024` fence tags present on a code block."""
    return sorted(tok for tok in set(block.info_tokens) if tok in REDUNDANT_BLOCK_EDITIONS)


def resolve_block_edition(block: CodeBlock) -> str:
    """Return the required Rust edition ("2024") for a Markdown code block."""
    disallowed = find_disallowed_block_editions(block)
    if disallowed:
        raise ValueError(
            f"legacy Rust edition tag(s) {disallowed} are disallowed; only Rust {REQUIRED_WORKSPACE_EDITION} is supported"
        )
    redundant = find_redundant_block_editions(block)
    if redundant:
        raise ValueError(
            f"redundant Rust edition tag(s) {redundant} are disallowed; use plain ```rust fences (Rust {REQUIRED_WORKSPACE_EDITION} is the sole course edition)"
        )
    return REQUIRED_WORKSPACE_EDITION


def miri_manifest_text(edition: str = REQUIRED_WORKSPACE_EDITION) -> str:
    if edition != REQUIRED_WORKSPACE_EDITION:
        raise ValueError(
            f"Miri crate edition must be '{REQUIRED_WORKSPACE_EDITION}', got {edition!r}"
        )
    return (
        '[package]\n'
        'name = "miri_check"\n'
        'version = "0.1.0"\n'
        f'edition = "{edition}"\n'
        '\n'
        '[lints.rust]\n'
        'unsafe_op_in_unsafe_fn = "deny"\n'
    )


EXPECT_ERROR_COMMENT_RE = re.compile(r"//[^\n]*\bexpect_error\s*[:=]([^\n]*)", re.I)


EXPECT_ERROR_FENCE_RE = re.compile(r"\bexpect_error\s*[:=]\s*([^\s,]+)", re.I)


def first_diagnostic_line(stderr: str) -> str:
    for line in stderr.splitlines():
        s = line.strip()
        if s:
            return s
    return "(no stderr output)"


FN_QUALIFIER_WORDS = ("pub", "const", "async", "unsafe", "default", "extern")
