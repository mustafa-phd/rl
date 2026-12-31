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
    strip_fenced_blocks_for_links,
)

from .adjacent_fenced_blocks import _course_doc_label, _is_lesson_file
from verifier.snapshot import ParsedMarkdownDoc, get_parsed_markdown_view_for_text, snapshot_rel_posix


def verify_blockquote_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_line_chars: int = DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS,
    max_bullet_chars: int = DEFAULT_MAX_LESSON_BULLET_CHARS,
    max_block_chars: int = DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS,
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce len ceilings on blockquote lines, quoted bullets, and contiguous blocks."""
    if max_line_chars <= 0 and max_bullet_chars <= 0 and max_block_chars <= 0:
        return
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    label = _course_doc_label(rel)
    if label is None:
        return
    rel_posix = rel.as_posix()

    bq_groups: List[List[tuple[int, str, str]]] = []
    cur_group: List[tuple[int, str, str]] = []
    prev_bq_line: Optional[int] = None

    non_fenced = (
        doc.non_fenced_lines
        if doc is not None
        else get_parsed_markdown_view_for_text(text).non_fenced_lines
    )
    for line_no, raw_line in non_fenced:
        stripped = raw_line.strip()
        if not stripped.startswith(">"):
            if cur_group:
                bq_groups.append(cur_group)
                cur_group = []
            prev_bq_line = None
            continue
        if prev_bq_line is not None and line_no != prev_bq_line + 1 and cur_group:
            bq_groups.append(cur_group)
            cur_group = []
        prev_bq_line = line_no
        cur_group.append((line_no, raw_line, BLOCKQUOTE_PREFIX_RE.sub("", raw_line)))
    if cur_group:
        bq_groups.append(cur_group)

    for group in bq_groups:
        block_parts: List[str] = []
        block_start_line: Optional[int] = None
        block_end_line: Optional[int] = None
        inner_text = "\n".join(item[2] for item in group)
        if "```" in inner_text or "~~~" in inner_text:
            inner_lines = get_parsed_markdown_view_for_text(inner_text).non_fenced_lines
        else:
            inner_lines = tuple(enumerate((item[2] for item in group), 1))
        for inner_idx, inner in inner_lines:
            line_no, raw_line, _ = group[inner_idx - 1]
            inner_stripped = inner.strip()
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

        flush_block_buffer(block_parts, _emit_blockquote)


def verify_closing_takeaway_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS,
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce the len closing-takeaway ceiling on bullets between the final `---` and `**المصادر:**`."""
    if max_chars <= 0:
        return
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    if not _is_lesson_file(rel):
        return
    rel_posix = rel.as_posix()
    non_fenced = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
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
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Flag bullets within `lookahead_lines` below a Markdown table that duplicate table rows."""
    if not enabled:
        return
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    if not _is_lesson_file(rel):
        return
    rel_posix = rel.as_posix()
    lines = doc.lines if doc is not None else text.splitlines()
    non_fenced_map: Dict[int, str] = dict(
        doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    )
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
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject any non-fenced Markdown heading immediately followed by a pipe-delimited table row."""
    rel_posix = (rel_posix or snapshot_rel_posix(file_path, repo_root))
    prev_was_heading = False
    prev_line_no = 0
    non_fenced = (
        doc.non_fenced_lines
        if doc is not None
        else get_parsed_markdown_view_for_text(text).non_fenced_lines
    )
    for line_no, raw_line in non_fenced:
        stripped = raw_line.lstrip()
        if prev_was_heading and line_no == prev_line_no + 1 and stripped.startswith("|"):
            errors.append(
                f"{rel_posix}:{prev_line_no}-{line_no}: Markdown heading is immediately followed "
                "by a pipe-delimited table row with zero blank lines; insert a blank line between them"
            )
        prev_was_heading = bool(MARKDOWN_HEADING_RE.match(stripped))
        prev_line_no = line_no


def _count_gfm_table_cells(row: str) -> int:
    """Count GFM table cells in `row`, treating `\\|` as escaped and unescaped `|` (even inside backticks) as separators."""
    s = row.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        # Strip trailing unescaped `|` (odd backslashes before `|` means escaped `\|`).
        bs = 0
        idx = len(s) - 2
        while idx >= 0 and s[idx] == "\\":
            bs += 1
            idx -= 1
        if bs % 2 == 0:
            s = s[:-1]
    cells = 1
    bs = 0
    for ch in s:
        if ch == "\\":
            bs += 1
        elif ch == "|":
            if bs % 2 == 0:
                cells += 1
            bs = 0
        else:
            bs = 0
    return cells


def verify_gfm_table_columns(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Verify every GFM pipe table row matches its header column count (catching unescaped `|` inside backticks)."""
    rel_posix = rel_posix or snapshot_rel_posix(file_path, repo_root)
    non_fenced = (
        doc.non_fenced_lines
        if doc is not None
        else get_parsed_markdown_view_for_text(text).non_fenced_lines
    )
    n = len(non_fenced)
    i = 0
    while i + 1 < n:
        hdr_line_no, hdr_raw = non_fenced[i]
        sep_line_no, sep_raw = non_fenced[i + 1]
        if (
            sep_line_no == hdr_line_no + 1
            and "|" in hdr_raw
            and MARKDOWN_TABLE_SEP_RE.match(sep_raw.strip())
        ):
            hdr_cols = _count_gfm_table_cells(hdr_raw)
            sep_cols = _count_gfm_table_cells(sep_raw)
            if sep_cols != hdr_cols:
                errors.append(
                    f"{rel_posix}:{sep_line_no}: gfm-table-columns lint: table delimiter row has "
                    f"{sep_cols} column(s) but header has {hdr_cols}"
                )
            j = i + 2
            prev_ln = sep_line_no
            while j < n:
                row_ln, row_raw = non_fenced[j]
                stripped = row_raw.strip()
                if row_ln != prev_ln + 1 or not stripped or not stripped.startswith("|"):
                    break
                row_cols = _count_gfm_table_cells(row_raw)
                if row_cols != hdr_cols:
                    errors.append(
                        f"{rel_posix}:{row_ln}: gfm-table-columns lint: table row has {row_cols} "
                        f"column(s) but header defines {hdr_cols} (escape literal `|` inside "
                        "backticks as `\\|` in GFM tables)"
                    )
                prev_ln = row_ln
                j += 1
            i = j
            continue
        i += 1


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
