"""Submodule `rust_block_length` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import List
from verifier.core import (
    CodeBlock, DEFAULT_MAX_CONSECUTIVE_RUST_LINES, DEFAULT_MAX_RUST_BLOCK_LINES,
    DEFAULT_MAX_RUST_LINE_CHARS, DEFAULT_MAX_SINGLE_LINE_ITEM_CHARS,
    DEFAULT_MIN_INTERLEAVED_PROSE_LINES, HTML_DETAILS_SUMMARY_RE, MARKDOWN_HEADING_RE,
    MARKDOWN_HR_RE, MARKDOWN_TABLE_SEP_RE, REBUILT_STRICT_RUST_LINE_LEVELS,
    STRICT_MAX_RUST_LINE_CHARS, _is_fence_close, _parse_fence_open,
)
from verifier.rust_audit import lex_rust2024_via_audit


def verify_rust_block_length(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
    max_lines: int = DEFAULT_MAX_RUST_BLOCK_LINES,
) -> None:
    """Enforce the len code-wall guardrail on fenced Rust blocks in lessons."""
    rel = block.file_path.relative_to(repo_root)
    effective_max = max_lines
    if max_lines <= 0:
        errors.append(
            f"{rel}:{block.line_no}: rust-block-length lint: invalid max_lines={max_lines} "
            "(must be >= 1; disabling the cap is disallowed)"
        )
        effective_max = DEFAULT_MAX_RUST_BLOCK_LINES
    line_count = sum(1 for ln in block.body.splitlines() if ln.strip())
    if line_count > effective_max:
        errors.append(
            f"{rel}:{block.line_no}: rust code block has {line_count} lines "
            f"(exceeds len guardrail limit of {effective_max} lines); split into smaller "
            "progressive chunks interleaved with explanations"
        )


SINGLE_LINE_RUST_ITEM_RE = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?(?:impl|struct)\b.*\{(.+)\}\s*$"
)


SINGLE_LINE_RETURN_GUARD_RE = re.compile(
    r"^(?:else\s+)?if\b.+\{\s*return\b[^}]*\}\s*$"
)


LEVEL_09_NO_SINGLE_LINE_GUARD_FILES = frozenset(
    {
        "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
        "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md",
        "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
        "level-09-networking-crypto-and-pqc/03-quantum-threats-and-post-quantum-crypto.md",
        "level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md",
        "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
    }
)


_MULTI_IMPL_DECL_RE = re.compile(r"(?:^|[};\]])\s*(?:unsafe\s+)?impl\b")


_MULTI_PUB_FIELD_RE = re.compile(
    r"\bpub(?:\s*\([^)]*\))?\s+"
    r"(?!const\b|static\b|fn\b|struct\b|enum\b|trait\b|type\b|mod\b|use\b|unsafe\b|async\b|extern\b)"
    r"[a-z_][a-z0-9_]*\s*:(?!:)"
)


_HTML_COMMENT_INLINE_RE = re.compile(r"<!--.*?-->")


def _strip_trailing_rust_line_comment(line: str) -> str:
    """Strip a trailing `// ...` comment outside double-quoted string literals."""
    in_str = False
    escaped = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "/" and i + 1 < n and line[i + 1] == "/":
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def verify_rust_block_line_length(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_RUST_LINE_CHARS,
    max_single_line_item_chars: int = DEFAULT_MAX_SINGLE_LINE_ITEM_CHARS,
) -> None:
    """Enforce jammed-line, multi-declaration, and single-line `impl`/`struct` guardrails."""
    if max_chars <= 0 and max_single_line_item_chars <= 0:
        return
    rel = block.file_path.relative_to(repo_root)
    is_strict_line_level = bool(rel.parts and rel.parts[0] in REBUILT_STRICT_RUST_LINE_LEVELS)
    strict_max_chars = (
        min(max_chars, STRICT_MAX_RUST_LINE_CHARS)
        if (is_strict_line_level and max_chars > 0)
        else 0
    )
    raw_lines = block.body.splitlines()
    masked_lines = lex_rust2024_via_audit(block.body).masked_code.splitlines()
    for offset, raw_line in enumerate(raw_lines, start=1):
        code = _strip_trailing_rust_line_comment(raw_line)
        line_no = block.line_no + offset
        full_line_len = len(raw_line.rstrip())
        if strict_max_chars > 0 and full_line_len > strict_max_chars:
            errors.append(
                f"{rel}:{line_no}: jammed-rust-line lint: Rust line has {full_line_len} chars "
                f"(exceeds strict rebuilt-level guardrail limit of {strict_max_chars} chars); "
                "wrap code and comments to <= 100 chars"
            )
            continue
        if max_chars > 0 and len(code) > max_chars:
            errors.append(
                f"{rel}:{line_no}: jammed-rust-line lint: Rust code line has {len(code)} chars "
                f"(exceeds guardrail limit of {max_chars} chars); wrap across readable lines"
            )
            continue
        masked_line = masked_lines[offset - 1] if offset - 1 < len(masked_lines) else ""
        impl_decls = _MULTI_IMPL_DECL_RE.findall(masked_line)
        if len(impl_decls) >= 2:
            errors.append(
                f"{rel}:{line_no}: jammed-rust-line lint: Rust code line packs "
                f"{len(impl_decls)} `impl` declarations onto one line; place each `impl` on "
                "its own readable line"
            )
            continue
        pub_fields = _MULTI_PUB_FIELD_RE.findall(masked_line)
        if len(pub_fields) >= 2:
            errors.append(
                f"{rel}:{line_no}: jammed-rust-line lint: Rust code line packs "
                f"{len(pub_fields)} `pub` struct fields onto one line; place each field on "
                "its own readable line"
            )
            continue
        stripped = code.strip()
        if max_single_line_item_chars > 0 and len(stripped) > max_single_line_item_chars:
            m = SINGLE_LINE_RUST_ITEM_RE.match(stripped)
            if m and m.group(1).strip():
                errors.append(
                    f"{rel}:{line_no}: jammed-rust-line lint: single-line `impl`/`struct` block "
                    f"has {len(stripped)} chars (exceeds {max_single_line_item_chars} chars); "
                    "format across multiple readable lines"
                )
                continue
        if SINGLE_LINE_RETURN_GUARD_RE.match(masked_line.strip()):
            rel_posix = rel.as_posix()
            if rel_posix in LEVEL_09_NO_SINGLE_LINE_GUARD_FILES:
                errors.append(
                    f"{rel}:{line_no}: jammed-rust-line lint: single-line `if ... {{ return ... }}` "
                    "guard is disallowed in Level 9 refactored lessons; format across multiple "
                    "readable lines"
                )
            elif (
                max_single_line_item_chars > 0
                and len(stripped) > max_single_line_item_chars
            ):
                errors.append(
                    f"{rel}:{line_no}: jammed-rust-line lint: single-line `if ... {{ return ... }}` "
                    f"guard has {len(stripped)} chars (exceeds {max_single_line_item_chars} chars); "
                    "format across multiple readable lines"
                )


def verify_lesson_rust_line_lengths(
    file_path: pathlib.Path,
    rust_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_RUST_LINE_CHARS,
    max_single_line_item_chars: int = DEFAULT_MAX_SINGLE_LINE_ITEM_CHARS,
) -> None:
    """Run jammed-line checks across a lesson's Rust blocks unconditionally."""
    if max_chars <= 0 and max_single_line_item_chars <= 0:
        return
    for block in rust_blocks:
        verify_rust_block_line_length(
            block,
            repo_root,
            errors,
            max_chars=max_chars,
            max_single_line_item_chars=max_single_line_item_chars,
        )


def _count_substantive_prose_lines(
    lines: List[str],
    prev_end_line: int,
    next_start_line: int,
) -> int:
    """Count substantive non-empty prose lines strictly between two fenced blocks.

    Ignores blank lines, bare Markdown headings, horizontal rules, HTML
    <details>/<summary> wrappers, Markdown table delimiter rows, and lines
    inside non-Rust fenced code blocks.
    """
    if next_start_line <= prev_end_line + 1:
        return 0
    count = 0
    in_fence = False
    fence_char = ""
    fence_len = 0
    for raw_line in lines[prev_end_line : next_start_line - 1]:
        if not in_fence:
            opened = _parse_fence_open(raw_line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                continue
        else:
            if _is_fence_close(raw_line, fence_char, fence_len):
                in_fence = False
            continue
        stripped = raw_line.strip()
        if not stripped:
            continue
        if MARKDOWN_HEADING_RE.match(stripped):
            continue
        if MARKDOWN_HR_RE.match(stripped):
            continue
        if MARKDOWN_TABLE_SEP_RE.match(stripped):
            continue
        if HTML_DETAILS_SUMMARY_RE.match(stripped):
            continue
        count += 1
    return count


def verify_consecutive_rust_block_walls(
    file_path: pathlib.Path,
    text: str,
    rust_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
    max_lines: int = DEFAULT_MAX_CONSECUTIVE_RUST_LINES,
    min_prose_lines: int = DEFAULT_MIN_INTERLEAVED_PROSE_LINES,
) -> None:
    """Reject back-to-back fenced Rust blocks that form a stacked code wall.

    Adjacent Rust blocks separated by fewer than `min_prose_lines` substantive
    prose lines are grouped into a run. Any multi-block run whose combined body
    lines exceed `max_lines` fails verification.
    """
    if max_lines <= 0 or len(rust_blocks) < 2:
        return

    lines = text.splitlines()
    rel = file_path.relative_to(repo_root)

    def _block_end(block: CodeBlock) -> int:
        if block.end_line > 0:
            return block.end_line
        return block.line_no + len(block.body.splitlines()) + 1

    def _flush_run(run: List[CodeBlock]) -> None:
        if len(run) < 2:
            return
        total_lines = sum(len(b.body.splitlines()) for b in run)
        if total_lines > max_lines:
            run_start = run[0].line_no
            run_end = _block_end(run[-1])
            errors.append(
                f"{rel}:{run_start}-{run_end}: consecutive rust code blocks "
                f"({len(run)} blocks, {total_lines} lines) exceed len guardrail limit "
                f"of {max_lines} lines with fewer than {min_prose_lines} substantive "
                "prose lines between blocks; extract scaffolding to a companion crate "
                "or interleave mental-model checkpoints"
            )

    current_run: List[CodeBlock] = [rust_blocks[0]]
    for block in rust_blocks[1:]:
        prev_end = _block_end(current_run[-1])
        prose_count = _count_substantive_prose_lines(lines, prev_end, block.line_no)
        if prose_count < min_prose_lines:
            current_run.append(block)
        else:
            _flush_run(current_run)
            current_run = [block]
    _flush_run(current_run)


def _count_adjacent_block_separator_lines(
    lines: List[str],
    prev_end_line: int,
    next_start_line: int,
) -> int:
    """Count substantive prose or Markdown heading lines strictly between two fenced blocks."""
    if next_start_line <= prev_end_line + 1:
        return 0
    count = 0
    for raw_line in lines[prev_end_line : next_start_line - 1]:
        stripped = raw_line.strip()
        if not stripped:
            continue
        if MARKDOWN_HR_RE.match(stripped):
            continue
        if MARKDOWN_TABLE_SEP_RE.match(stripped):
            continue
        if HTML_DETAILS_SUMMARY_RE.match(stripped):
            continue
        count += 1
    return count
