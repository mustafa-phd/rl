"""Submodule `adjacent_fenced_blocks` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
from typing import List, Optional, Tuple
from verifier.core import (
    CodeBlock, DEFAULT_MAX_LESSON_BULLET_CHARS, DEFAULT_MAX_LESSON_PROSE_CHARS,
    DEFAULT_MAX_LESSON_TABLE_ROW_CHARS, DEFAULT_MAX_LIST_BLOCK_CHARS,
    DEFAULT_MAX_LIST_BLOCK_ITEMS, DEFAULT_MAX_README_TABLE_ROW_CHARS,
    HARDENING_APPENDIX_HEADING_RE, HTML_WRAPPER_LINE_RE,
    INLINE_BACKTICK_SPAN_RE, MARKDOWN_HEADING_RE, MARKDOWN_HR_RE, MARKDOWN_LIST_ITEM_RE,
    README_TABLE_ROW_GUARDRAIL_PATHS, flush_block_buffer,
    strip_fenced_blocks_for_links,
)
from verifier.snapshot import (
    ParsedMarkdownDoc,
    RUST_WORKSPACE_ROOTS,
    get_parsed_markdown_view_for_text,
    is_course_lesson_path,
    is_course_track_readme,
    is_numbered_level_lesson_path,
    snapshot_rel_posix,
)

from .rust_block_length import _count_adjacent_block_separator_lines

DEFAULT_MAX_LESSON_BACKTICK_TOKENS = 12


def verify_adjacent_fenced_blocks(
    file_path: pathlib.Path,
    text: str,
    all_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Reject any pair of adjacent fenced code blocks (any language) in lessons
    that have zero substantive prose or heading lines between them.
    """
    if len(all_blocks) < 2:
        return

    lines = text.splitlines()
    rel = (rel_posix or snapshot_rel_posix(file_path, repo_root))

    def _block_end(block: CodeBlock) -> int:
        if block.end_line > 0:
            return block.end_line
        return block.line_no + len(block.body.splitlines()) + 1

    for prev_block, next_block in zip(all_blocks, all_blocks[1:]):
        prev_end = _block_end(prev_block)
        if _count_adjacent_block_separator_lines(lines, prev_end, next_block.line_no) == 0:
            prev_lang = prev_block.info_tokens[0] if prev_block.info_tokens else "plain"
            next_lang = next_block.info_tokens[0] if next_block.info_tokens else "plain"
            next_end = _block_end(next_block)
            errors.append(
                f"{rel}:{prev_block.line_no}-{next_end}: adjacent fenced code blocks "
                f"({prev_lang} -> {next_lang}) have zero substantive prose or heading lines "
                "between them; add a concise transition line explaining the next block"
            )


def _check_table_row_lengths(
    rel_posix: str,
    text: str,
    errors: List[str],
    max_chars: int,
    label: str,
    *,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    non_fenced = (
        doc.non_fenced_lines
        if doc is not None
        else get_parsed_markdown_view_for_text(text).non_fenced_lines
    )
    for line_no, raw_line in non_fenced:
        stripped = raw_line.lstrip()
        if stripped.startswith("|") and len(raw_line) > max_chars:
            errors.append(
                f"{rel_posix}:{line_no}: {label} table row has {len(raw_line)} chars "
                f"(exceeds len guardrail limit of {max_chars} chars); condense cell content"
            )


def _is_readme_table_row_target(rel: pathlib.Path) -> bool:
    rel_posix = rel.as_posix()
    if rel_posix in README_TABLE_ROW_GUARDRAIL_PATHS:
        return True
    return (
        len(rel.parts) == 3
        and rel.parts[0] in RUST_WORKSPACE_ROOTS
        and rel.name == "README.md"
    )


def verify_readme_table_row_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_README_TABLE_ROW_CHARS,
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce the len table-row width ceiling on top-level/workspace and sub-crate README files."""
    if max_chars <= 0:
        return
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    if not _is_readme_table_row_target(rel):
        return
    _check_table_row_lengths(rel.as_posix(), text, errors, max_chars, "README", doc=doc)


def verify_lesson_table_row_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_LESSON_TABLE_ROW_CHARS,
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce the len table-row width ceiling on all level-* lessons and level-*/README.md."""
    if max_chars <= 0:
        return
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    if not (is_course_lesson_path(rel) or is_course_track_readme(rel)):
        return
    label = "level README" if rel.name == "README.md" else "lesson"
    _check_table_row_lengths(rel.as_posix(), text, errors, max_chars, label, doc=doc)


def _is_lesson_file(rel: pathlib.Path) -> bool:
    return is_numbered_level_lesson_path(rel)


def _course_doc_label(rel: pathlib.Path) -> Optional[str]:
    if is_course_lesson_path(rel):
        return "lesson"
    rel_posix = rel.as_posix()
    if rel_posix in README_TABLE_ROW_GUARDRAIL_PATHS:
        return "README"
    if is_course_track_readme(rel):
        return "level README"
    if len(rel.parts) == 3 and rel.parts[0] in RUST_WORKSPACE_ROOTS and rel.name == "README.md":
        return "README"
    return None


def _iter_logical_list_blocks(
    text: str,
    *,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> List[List[Tuple[int, int, str]]]:
    """Parse non-fenced Markdown lines into contiguous list blocks of logical list items.

    Indented continuation lines immediately following a list item are joined into
    that logical item. A contiguous list block is broken by fenced code blocks,
    headings, tables, horizontal rules, blockquotes, HTML wrapper lines,
    `**المصادر:**` lines, or non-indented prose lines.
    """
    blocks: List[List[Tuple[int, int, str]]] = []
    cur_block: List[Tuple[int, int, str]] = []
    cur_item: Optional[Tuple[int, int, List[str]]] = None
    prev_line_no: Optional[int] = None

    def _flush_item() -> None:
        nonlocal cur_item
        if cur_item is None:
            return
        start_ln, end_ln, parts = cur_item
        if len(parts) == 1:
            logical = parts[0]
        else:
            logical = parts[0].rstrip() + " " + " ".join(p.strip() for p in parts[1:])
        cur_block.append((start_ln, end_ln, logical))
        cur_item = None

    def _flush_list_block() -> None:
        _flush_item()
        flush_block_buffer(cur_block, blocks.append)

    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    for line_no, raw_line in prose_lines:
        if prev_line_no is not None and line_no > prev_line_no + 1:
            _flush_list_block()
        prev_line_no = line_no
        stripped = raw_line.strip()
        if not stripped:
            _flush_item()
            continue
        if (
            "**المصادر:**" in raw_line
            or stripped.startswith("|")
            or stripped.startswith(">")
            or MARKDOWN_HEADING_RE.match(stripped)
            or MARKDOWN_HR_RE.match(stripped)
            or HTML_WRAPPER_LINE_RE.match(raw_line)
        ):
            _flush_list_block()
            continue
        if MARKDOWN_LIST_ITEM_RE.match(raw_line):
            _flush_item()
            cur_item = (line_no, line_no, [raw_line])
        elif cur_item is not None and (raw_line.startswith(" ") or raw_line.startswith("\t")):
            start_ln, _, parts = cur_item
            parts.append(raw_line)
            cur_item = (start_ln, line_no, parts)
        else:
            _flush_list_block()

    _flush_list_block()
    return blocks


def verify_lesson_bullet_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_LESSON_BULLET_CHARS,
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce the len bullet-length ceiling on logical list items in lessons and READMEs."""
    if max_chars <= 0:
        return
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    label = _course_doc_label(rel)
    if label is None:
        return
    rel_posix = rel.as_posix()
    for block in _iter_logical_list_blocks(text, doc=doc):
        for start_ln, end_ln, logical_item in block:
            char_len = len(logical_item)
            if char_len > max_chars:
                loc = f"{rel_posix}:{start_ln}" if start_ln == end_ln else f"{rel_posix}:{start_ln}-{end_ln}"
                errors.append(
                    f"{loc}: {label} bullet has {char_len} chars "
                    f"(exceeds len guardrail limit of {max_chars} chars); split into nested "
                    "sub-bullets with bold lead-ins or a concise table"
                )


def verify_list_block_limits(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_LIST_BLOCK_CHARS,
    max_items: int = DEFAULT_MAX_LIST_BLOCK_ITEMS,
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce len volume and item-count ceilings on uninterrupted list blocks."""
    if max_chars <= 0 and max_items <= 0:
        return
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    label = _course_doc_label(rel)
    if label is None:
        return
    rel_posix = rel.as_posix()
    for block in _iter_logical_list_blocks(text, doc=doc):
        start_ln = block[0][0]
        end_ln = block[-1][1]
        loc = f"{rel_posix}:{start_ln}" if start_ln == end_ln else f"{rel_posix}:{start_ln}-{end_ln}"
        item_count = len(block)
        total_chars = sum(len(item_text) for _, _, item_text in block)
        if max_chars > 0 and total_chars > max_chars:
            errors.append(
                f"{loc}: {label} list block has {total_chars} chars across {item_count} items "
                f"(exceeds len guardrail limit of {max_chars} chars); break up with crisp "
                "subheadings, a comparison table, or a code checkpoint"
            )
        if max_items > 0 and item_count > max_items:
            errors.append(
                f"{loc}: {label} list block has {item_count} items "
                f"(exceeds len guardrail limit of {max_items} items); split into smaller "
                "grouped lists separated by subheadings or a table"
            )


def verify_lesson_prose_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_LESSON_PROSE_CHARS,
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce the len prose-length ceiling on logical prose paragraphs in lessons and READMEs."""
    if max_chars <= 0:
        return
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    label = _course_doc_label(rel)
    if label is None:
        return
    rel_posix = rel.as_posix()

    para_lines: List[Tuple[int, str]] = []
    prev_line_no: Optional[int] = None

    def _flush_paragraph() -> None:
        nonlocal para_lines
        if not para_lines:
            return
        if len(para_lines) == 1:
            start_ln, raw = para_lines[0]
            char_len = len(raw)
            loc = f"{rel_posix}:{start_ln}"
        else:
            start_ln = para_lines[0][0]
            end_ln = para_lines[-1][0]
            joined = " ".join(line.strip() for _, line in para_lines)
            char_len = len(joined)
            loc = f"{rel_posix}:{start_ln}-{end_ln}"
        if char_len > max_chars:
            errors.append(
                f"{loc}: {label} prose paragraph has {char_len} chars "
                f"(exceeds len guardrail limit of {max_chars} chars); split into crisp "
                "2-3 sentence paragraphs or structured bullets"
            )
        para_lines = []

    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    for line_no, raw_line in prose_lines:
        stripped = raw_line.strip()
        is_excluded = (
            not stripped
            or "**المصادر:**" in raw_line
            or stripped.startswith("|")
            or stripped.startswith(">")
            or MARKDOWN_HEADING_RE.match(stripped)
            or MARKDOWN_HR_RE.match(stripped)
            or MARKDOWN_LIST_ITEM_RE.match(raw_line)
            or HTML_WRAPPER_LINE_RE.match(raw_line)
        )
        if is_excluded:
            _flush_paragraph()
            continue
        if para_lines and prev_line_no is not None and line_no != prev_line_no + 1:
            _flush_paragraph()
        para_lines.append((line_no, raw_line))
        prev_line_no = line_no
    _flush_paragraph()


def verify_lesson_backtick_token_density(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_tokens: int = DEFAULT_MAX_LESSON_BACKTICK_TOKENS,
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce the backticked-token density ceiling on main-body prose lines in lessons.

    Exempts fenced code blocks, headings, GFM tables, optional appendices, horizontal
    rules, HTML wrapper lines, and `**المصادر:**` citation lines.
    """
    if max_tokens <= 0:
        return
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    if not is_course_lesson_path(rel):
        return
    rel_str = rel.as_posix()

    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    in_appendix = False
    for line_no, raw_line in prose_lines:
        stripped = raw_line.strip()
        if not stripped:
            continue
        if MARKDOWN_HEADING_RE.match(stripped):
            if HARDENING_APPENDIX_HEADING_RE.match(stripped):
                in_appendix = True
            elif stripped.startswith("## "):
                in_appendix = False
            continue
        if in_appendix:
            continue
        if (
            "**المصادر:**" in raw_line
            or stripped.startswith("|")
            or MARKDOWN_HR_RE.match(stripped)
            or HTML_WRAPPER_LINE_RE.match(raw_line)
        ):
            continue
        token_count = len(INLINE_BACKTICK_SPAN_RE.findall(raw_line))
        if token_count > max_tokens:
            errors.append(
                f"{rel_str}:{line_no}: lesson prose line has {token_count} backticked tokens "
                f"(exceeds jargon-density limit of {max_tokens} tokens); rewrite into a clear "
                "Arabic mental-model lead-in followed by short structured bullets"
            )
