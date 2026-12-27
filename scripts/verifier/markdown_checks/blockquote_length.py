"""Submodule `blockquote_length` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
import unicodedata
from typing import Dict, List, Optional, Set
from verifier.core import (
    BLOCKQUOTE_PREFIX_RE, DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS,
    DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS, DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS,
    DEFAULT_MAX_LESSON_BULLET_CHARS, DEFAULT_POST_TABLE_HIGH_MIN_SHARED_TOKENS,
    DEFAULT_POST_TABLE_HIGH_OVERLAP_THRESHOLD, DEFAULT_POST_TABLE_LOOKAHEAD_LINES,
    DEFAULT_POST_TABLE_MIN_SHARED_TOKENS, DEFAULT_POST_TABLE_OVERLAP_THRESHOLD,
    HTML_WRAPPER_LINE_RE, MARKDOWN_HEADING_RE, MARKDOWN_HR_RE, MARKDOWN_LIST_ITEM_RE,
    MARKDOWN_TABLE_SEP_RE, OVERLAP_STOPWORDS, OVERLAP_TOKEN_RE, flush_block_buffer,
    is_fence_close, parse_fence_open, strip_fenced_blocks_for_links,
)

from .adjacent_fenced_blocks import _course_doc_label, _is_lesson_file
from verifier.snapshot import snapshot_rel_posix


def verify_blockquote_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_line_chars: int = DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS,
    max_bullet_chars: int = DEFAULT_MAX_LESSON_BULLET_CHARS,
    max_block_chars: int = DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS,
) -> None:
    """Enforce len ceilings on blockquote lines, quoted bullets, and contiguous blocks."""
    if max_line_chars <= 0 and max_bullet_chars <= 0 and max_block_chars <= 0:
        return
    rel = pathlib.PurePosixPath(snapshot_rel_posix(file_path, repo_root))
    label = _course_doc_label(rel)
    if label is None:
        return
    rel_posix = rel.as_posix()

    block_parts: List[str] = []
    block_start_line: Optional[int] = None
    block_end_line: Optional[int] = None
    prev_bq_line: Optional[int] = None
    in_quoted_fence = False
    q_fence_char = ""
    q_fence_len = 0

    def _emit_blockquote(parts: List[str]) -> None:
        if max_block_chars <= 0 or block_start_line is None or block_end_line is None:
            return
        joined = " ".join(parts)
        if len(joined) > max_block_chars:
            loc = (
                f"{rel_posix}:{block_start_line}"
                if block_start_line == block_end_line
                else f"{rel_posix}:{block_start_line}-{block_end_line}"
            )
            errors.append(
                f"{loc}: {label} blockquote block has {len(joined)} chars "
                f"(exceeds len guardrail limit of {max_block_chars} chars); shorten "
                "callout or convert into structured bullets or a compact table"
            )

    def _reset_blockquote() -> None:
        nonlocal block_start_line, block_end_line, in_quoted_fence, q_fence_char, q_fence_len
        flush_block_buffer(block_parts, _emit_blockquote)
        block_start_line = None
        block_end_line = None
        in_quoted_fence = False
        q_fence_char = ""
        q_fence_len = 0

    for line_no, raw_line in strip_fenced_blocks_for_links(text):
        stripped = raw_line.strip()
        if not stripped.startswith(">"):
            _reset_blockquote()
            prev_bq_line = None
            continue

        if prev_bq_line is not None and line_no != prev_bq_line + 1:
            _reset_blockquote()
        prev_bq_line = line_no

        inner = BLOCKQUOTE_PREFIX_RE.sub("", raw_line)
        inner_stripped = inner.strip()

        if in_quoted_fence:
            if is_fence_close(inner, q_fence_char, q_fence_len):
                in_quoted_fence = False
                q_fence_char = ""
                q_fence_len = 0
            continue

        opened = parse_fence_open(inner)
        if opened is not None:
            q_fence_char, q_fence_len, _ = opened
            in_quoted_fence = True
            continue

        if not inner_stripped:
            continue

        if (
            "**المصادر:**" in raw_line
            or inner_stripped.startswith("|")
            or MARKDOWN_HEADING_RE.match(inner_stripped)
            or MARKDOWN_HR_RE.match(inner_stripped)
            or HTML_WRAPPER_LINE_RE.match(inner)
        ):
            continue

        if MARKDOWN_LIST_ITEM_RE.match(inner):
            if max_bullet_chars > 0 and len(raw_line) > max_bullet_chars:
                errors.append(
                    f"{rel_posix}:{line_no}: {label} quoted bullet has {len(raw_line)} chars "
                    f"(exceeds len guardrail limit of {max_bullet_chars} chars); convert to "
                    "unquoted structured bullets or split into concise items"
                )
        else:
            if max_line_chars > 0 and len(raw_line) > max_line_chars:
                errors.append(
                    f"{rel_posix}:{line_no}: {label} blockquote line has {len(raw_line)} chars "
                    f"(exceeds len guardrail limit of {max_line_chars} chars); tighten callout "
                    "or convert multi-point note to bullets or a table"
                )

        if block_start_line is None:
            block_start_line = line_no
        block_end_line = line_no
        block_parts.append(inner_stripped)

    _reset_blockquote()


def verify_closing_takeaway_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS,
) -> None:
    """Enforce the len closing-takeaway ceiling on bullets between the final `---` and `**المصادر:**`."""
    if max_chars <= 0:
        return
    rel = pathlib.PurePosixPath(snapshot_rel_posix(file_path, repo_root))
    if not _is_lesson_file(rel):
        return
    rel_posix = rel.as_posix()
    non_fenced = strip_fenced_blocks_for_links(text)
    sources_line: Optional[int] = None
    for line_no, raw_line in non_fenced:
        if "**المصادر:**" in raw_line:
            sources_line = line_no
    if sources_line is None:
        return
    last_hr_line: Optional[int] = None
    for line_no, raw_line in non_fenced:
        if line_no < sources_line and MARKDOWN_HR_RE.match(raw_line.strip()):
            last_hr_line = line_no
    if last_hr_line is None:
        return
    for line_no, raw_line in non_fenced:
        if not (last_hr_line < line_no < sources_line):
            continue
        if MARKDOWN_LIST_ITEM_RE.match(raw_line) and len(raw_line) > max_chars:
            errors.append(
                f"{rel_posix}:{line_no}: closing takeaway bullet has {len(raw_line)} chars "
                f"(exceeds len guardrail limit of {max_chars} chars); split into 2-4 crisp "
                "takeaways and place companion crate links in a callout above '---'"
            )


def _tokenize_for_overlap(line: str) -> Set[str]:
    """Extract normalized Arabic/Latin/alphanumeric tokens for table-to-bullet overlap checks."""
    cleaned = re.sub(r"\]\([^)]+\)", "]", line)
    return {
        tok.lower()
        for tok in OVERLAP_TOKEN_RE.findall(cleaned)
        if len(tok) >= 2 and tok.lower() not in OVERLAP_STOPWORDS
    }


def verify_post_table_duplication(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    enabled: bool = True,
    lookahead_lines: int = DEFAULT_POST_TABLE_LOOKAHEAD_LINES,
) -> None:
    """Flag bullets within `lookahead_lines` below a Markdown table that duplicate table rows."""
    if not enabled:
        return
    rel = pathlib.PurePosixPath(snapshot_rel_posix(file_path, repo_root))
    if not _is_lesson_file(rel):
        return
    rel_posix = rel.as_posix()
    lines = text.splitlines()
    non_fenced_map: Dict[int, str] = dict(strip_fenced_blocks_for_links(text))
    n = len(lines)
    idx = 1
    while idx <= n:
        if idx in non_fenced_map and non_fenced_map[idx].lstrip().startswith("|"):
            tbl_rows: List[str] = []
            while idx <= n and idx in non_fenced_map and non_fenced_map[idx].lstrip().startswith("|"):
                row = non_fenced_map[idx]
                if not MARKDOWN_TABLE_SEP_RE.match(row.strip()):
                    tbl_rows.append(row)
                idx += 1
            tbl_end = idx - 1
            body_rows = tbl_rows[1:] if len(tbl_rows) > 1 else tbl_rows
            if not body_rows:
                continue
            table_tokens: Set[str] = set()
            for row in body_rows:
                table_tokens |= _tokenize_for_overlap(row)
            if not table_tokens:
                continue
            for b_idx in range(tbl_end + 1, min(n, tbl_end + lookahead_lines) + 1):
                if b_idx not in non_fenced_map:
                    break
                b_line = non_fenced_map[b_idx]
                b_stripped = b_line.strip()
                if MARKDOWN_HEADING_RE.match(b_stripped) or MARKDOWN_HR_RE.match(b_stripped):
                    break
                if not MARKDOWN_LIST_ITEM_RE.match(b_line):
                    continue
                bullet_tokens = _tokenize_for_overlap(b_line)
                if not bullet_tokens:
                    continue
                shared_count = len(bullet_tokens & table_tokens)
                overlap = shared_count / len(bullet_tokens)
                is_high_overlap = (
                    len(bullet_tokens) >= 8
                    and shared_count >= DEFAULT_POST_TABLE_HIGH_MIN_SHARED_TOKENS
                    and overlap >= DEFAULT_POST_TABLE_HIGH_OVERLAP_THRESHOLD
                )
                is_substantive_overlap = (
                    len(bullet_tokens) >= 12
                    and shared_count >= DEFAULT_POST_TABLE_MIN_SHARED_TOKENS
                    and overlap >= DEFAULT_POST_TABLE_OVERLAP_THRESHOLD
                )
                if is_high_overlap or is_substantive_overlap:
                    errors.append(
                        f"{rel_posix}:{b_idx}: post-table bullet duplicates preceding table "
                        f"({shared_count}/{len(bullet_tokens)} tokens, {overlap:.0%} overlap); "
                        "split dense table rows cleanly or reference an existing subsection "
                        "instead of repeating table cells"
                    )
        else:
            idx += 1


def verify_heading_table_spacing(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject any non-fenced Markdown heading immediately followed by a pipe-delimited table row."""
    rel_posix = snapshot_rel_posix(file_path, repo_root)
    in_fence = False
    fence_char = ""
    fence_len = 0
    prev_was_heading = False
    prev_line_no = 0
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        if not in_fence:
            opened = parse_fence_open(raw_line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                prev_was_heading = False
                continue
        else:
            if is_fence_close(raw_line, fence_char, fence_len):
                in_fence = False
                prev_was_heading = False
            continue
        stripped = raw_line.lstrip()
        if prev_was_heading and stripped.startswith("|"):
            errors.append(
                f"{rel_posix}:{prev_line_no}-{line_no}: Markdown heading is immediately followed "
                "by a pipe-delimited table row with zero blank lines; insert a blank line between them"
            )
        prev_was_heading = bool(MARKDOWN_HEADING_RE.match(stripped))
        prev_line_no = line_no


def _is_commonmark_whitespace(ch: Optional[str]) -> bool:
    """Return True if ch is None (line boundary) or CommonMark 0.31.2 Unicode whitespace."""
    if ch is None:
        return True
    return ch in (" ", "\t", "\n", "\r", "\f") or unicodedata.category(ch) == "Zs"


def _is_commonmark_punctuation(ch: Optional[str]) -> bool:
    """Return True if ch is CommonMark 0.31.2 Unicode punctuation (P* or S* categories)."""
    if ch is None:
        return False
    return unicodedata.category(ch)[0] in ("P", "S")
