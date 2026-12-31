"""Submodule `core_snippet_line` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional
from verifier.core import (
    HARDENING_APPENDIX_HEADING_RE,
    REBUILT_APPENDIX_LEVELS,
    REBUILT_STRICT_NON_RUST_LINE_LEVELS,
    REBUILT_WORKING_OPENING_LEVELS,
    is_non_core_teaching_h2,
    strip_fenced_blocks_for_links,
)
from verifier.core.shared_patterns import ARABIC_WORD_RE, NONEMPTY_BACKTICK_SPAN_RE
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import classify_block, lex_rust2024_via_audit, should_skip_block
from verifier.snapshot import (
    ParsedMarkdownDoc,
    get_active_snapshot,
    get_parsed_markdown_doc,
    is_course_lesson_path,
    is_extended_teaching_markdown_path,
    snapshot_rel_posix,
)

from .short_fn_main import (
    _HORIZONTAL_RULE_LINE_RE, _LEVEL06_CURL_STEP_HEADING_RE, _OPTIONAL_APPENDIX_HEADING_RE,
    _REBUILT_OPENING_MAX_NON_EMPTY_LINES, _TAXONOMY_TABLE_HEADING_RE,
    _compute_details_line_flags, _is_jammed_multi_statement_line, _is_substantive_prose_line,
    verify_rebuilt_non_rust_line_lengths,
)

_APPENDIX_RUST_BLOCK_MAX_LINES = 0
_STEP1_ARABIC_WORD_RE = ARABIC_WORD_RE
_STEP1_ANALOGY_PREFIX_RE = re.compile(
    r"^\*\*(?:التشبيه(?:\s+(?:الملموس|الحسي))?|تشبيه\s+(?:حسي\s+واضح|ملموس(?:\s+وحدوده)?))\s*:\*\*"
)
_STEP1_MIN_CORE_ARABIC_WORDS = 6
_STEP1_MIN_NON_CORE_ARABIC_WORDS = 3
_WALKTHROUGH_BACKTICK_RE = NONEMPTY_BACKTICK_SPAN_RE
_WALKTHROUGH_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_WALKTHROUGH_MIN_ARABIC_WORDS_BEFORE_FENCE = 7
_MECHANICAL_WALKTHROUGH_HEADING_RE = re.compile(
    r"^\s*\*\*(?:شرح\s+خطوةً?\s+بخطوة|ما\s+يحدث\s+خطوة\s+خطوة|خطوةً?\s+بخطوة)\s*:\*\*\s*$"
)
_MECHANICAL_STEP_H3_RE = re.compile(r"^\s*###\s+الخطوة\s+[1-4]\s*:")


def verify_core_snippet_line_cap(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    max_non_empty_lines: int = _REBUILT_OPENING_MAX_NON_EMPTY_LINES,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce an optional line cap on non-appendix Rust and TOML blocks when `max_non_empty_lines > 0`.

    Disabled by default (`max_non_empty_lines <= 0`) so complete, readable main-lesson
    snippets with descriptive identifiers and clear error messages are never forced into
    code-golfing or split into disconnected blocks."""
    if max_non_empty_lines <= 0:
        return
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    if not is_extended_teaching_markdown_path(rel):
        return
    rel_posix = rel.as_posix()
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    prose_lines = parsed.non_fenced_lines
    appendix_line_no = next(
        (ln for ln, raw in prose_lines if _OPTIONAL_APPENDIX_HEADING_RE.match(raw)),
        None,
    )
    capped_blocks = [
        b
        for b in parsed.code_blocks
        if is_rust_fence_info(b.info)
        or (bool(b.info_tokens) and b.info_tokens[0].lower() == "toml")
    ]
    for block in capped_blocks:
        is_toml = bool(block.info_tokens) and block.info_tokens[0].lower() == "toml"
        if not is_toml and appendix_line_no is not None and block.line_no >= appendix_line_no:
            continue
        total_lines = len(block.body.splitlines())
        if total_lines > max_non_empty_lines:
            kind = "TOML" if is_toml else "non-appendix Rust"
            errors.append(
                f"{rel_posix}:{block.line_no}: core-snippet-cap lint: {kind} block "
                f"has {total_lines} lines (max <= {max_non_empty_lines}); "
                "split into concise progressive snippets"
            )


def verify_per_section_four_step_flow(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Verify every main-body `## ` teaching section across all course tracks introduces concept
    prose before its first Rust snippet (rejecting divider/comment/blockquote-only headers)."""
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    if not is_extended_teaching_markdown_path(rel):
        return
    rel_posix = rel.as_posix()
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    lines = parsed.lines
    prose_lines = parsed.non_fenced_lines
    appendix_line_no = next(
        (ln for ln, raw in prose_lines if _OPTIONAL_APPENDIX_HEADING_RE.match(raw)),
        None,
    )
    h2_entries = [
        (ln, raw)
        for ln, raw in prose_lines
        if raw.startswith("## ") and (appendix_line_no is None or ln < appendix_line_no)
    ]
    rust_blocks = [
        b
        for b in parsed.rust_blocks
        if appendix_line_no is None or b.line_no < appendix_line_no
    ]
    first_rust_ln = rust_blocks[0].line_no if rust_blocks else None
    for idx_h, (h_ln, h_raw) in enumerate(h2_entries):
        next_h = (
            h2_entries[idx_h + 1][0]
            if idx_h + 1 < len(h2_entries)
            else (appendix_line_no or len(lines) + 1)
        )
        sec_blocks = [b for b in rust_blocks if h_ln < b.line_no < next_h]
        if not sec_blocks:
            continue
        first_b = sec_blocks[0]
        pre_lines = [
            raw.strip()
            for ln, raw in prose_lines
            if h_ln < ln < first_b.line_no and _is_substantive_prose_line(raw)
        ]
        if not pre_lines:
            errors.append(
                f"{rel_posix}:{first_b.line_no}: section-framing lint: teaching section "
                f"at line {h_ln} must introduce concept prose before its first Rust block"
            )
            continue
        is_opening = first_rust_ln is not None and h_ln < first_rust_ln < next_h
        is_non_core = is_non_core_teaching_h2(h_raw, is_opening_section=is_opening)
        if is_non_core:
            word_count = len(_STEP1_ARABIC_WORD_RE.findall(" ".join(pre_lines)))
            if word_count < _STEP1_MIN_NON_CORE_ARABIC_WORDS:
                errors.append(
                    f"{rel_posix}:{first_b.line_no}: section-framing lint: section at line {h_ln} "
                    f"has insufficient Arabic framing ({word_count} words, min "
                    f"{_STEP1_MIN_NON_CORE_ARABIC_WORDS}) before its first Rust block"
                )
        else:
            framing_lines = [ln for ln in pre_lines if not _STEP1_ANALOGY_PREFIX_RE.match(ln)]
            word_count = len(_STEP1_ARABIC_WORD_RE.findall(" ".join(framing_lines)))
            if word_count < _STEP1_MIN_CORE_ARABIC_WORDS:
                errors.append(
                    f"{rel_posix}:{first_b.line_no}: section-framing lint: teaching section at line "
                    f"{h_ln} must state an explicit Arabic problem/context framing "
                    f"({word_count} words, min {_STEP1_MIN_CORE_ARABIC_WORDS}) before its first Rust block"
                )


def verify_no_mechanical_walkthrough_headings(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Ban mechanical walkthrough headings (`**شرح خطوةً? بخطوة:**`, `### الخطوة 1..4:`) across lessons."""
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    if not is_course_lesson_path(rel):
        return
    rel_posix = rel.as_posix()
    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    for line_no, raw_line in prose_lines:
        st = raw_line.strip()
        if _MECHANICAL_WALKTHROUGH_HEADING_RE.match(st) or _MECHANICAL_STEP_H3_RE.match(st):
            errors.append(
                f"{rel_posix}:{line_no}: mechanical-walkthrough-heading lint: mechanical heading "
                f"`{st}` is disallowed; explain the code in natural Arabic prose integrated into the section"
            )


def _prose_references_code_concept(prose_text: str, code_body: str) -> bool:
    """Return True if backticked inline code in `prose_text` references any identifier from `code_body`."""
    code_idents = set(_WALKTHROUGH_IDENT_RE.findall(code_body))
    if not code_idents:
        return True
    for m in _WALKTHROUGH_BACKTICK_RE.finditer(prose_text):
        if code_idents.intersection(_WALKTHROUGH_IDENT_RE.findall(m.group(1))):
            return True
    return False


def verify_post_code_walkthroughs(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Require a substantive post-code Arabic walkthrough after every positive main-body and appendix
    Rust block instead of jumping directly to the next heading/fence or using a trivial transition."""
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    if not is_extended_teaching_markdown_path(rel):
        return
    rel_posix = rel.as_posix()
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    lines = parsed.lines
    prose_lines = parsed.non_fenced_lines
    appendix_line_no = next(
        (ln for ln, raw in prose_lines if _OPTIONAL_APPENDIX_HEADING_RE.match(raw)),
        None,
    )
    in_details = _compute_details_line_flags(lines)
    for block in parsed.rust_blocks:
        if in_details.get(block.line_no, False):
            continue
        expectation, _ = classify_block(block)
        if expectation in ("compile_fail", "runtime_fail"):
            continue
        prose_between: List[str] = []
        boundary: Optional[str] = None
        for idx in range(block.end_line, len(lines)):
            st = lines[idx].strip()
            if not st or st.startswith("<!--") or _HORIZONTAL_RULE_LINE_RE.fullmatch(st):
                continue
            if (
                st.startswith("#")
                or st.startswith("```")
                or st.startswith("~~~")
                or st.lower().startswith(("<details", "</details"))
            ):
                boundary = st
                break
            prose_between.append(st)
        in_appendix = appendix_line_no is not None and block.line_no >= appendix_line_no
        scope = "appendix" if in_appendix else "main-body"
        if not prose_between:
            if boundary is not None and (
                boundary.startswith("#")
                or boundary.startswith("```")
                or boundary.startswith("~~~")
            ):
                if boundary.startswith("#") and _LEVEL06_CURL_STEP_HEADING_RE.match(boundary):
                    continue
                target_kind = "heading" if boundary.startswith("#") else "code block"
                errors.append(
                    f"{rel_posix}:{block.end_line}: post-code-walkthrough lint: {scope} Rust block "
                    f"jumps directly to the next {target_kind} without an Arabic walkthrough"
                )
            continue
        if boundary is not None and (boundary.startswith("```") or boundary.startswith("~~~")):
            joined = " ".join(prose_between)
            ar_words = len(_STEP1_ARABIC_WORD_RE.findall(joined))
            has_ref = _prose_references_code_concept(joined, block.body)
            if len(prose_between) == 1 and ar_words < _WALKTHROUGH_MIN_ARABIC_WORDS_BEFORE_FENCE and not has_ref:
                errors.append(
                    f"{rel_posix}:{block.end_line}: post-code-walkthrough lint: {scope} Rust block "
                    f"is followed only by a trivial one-line transition ({ar_words} Arabic words, no "
                    "code-concept reference) before the next code block; add a substantive Arabic "
                    "walkthrough explaining identifiers from the snippet"
                )


def verify_main_body_table_lead_ins(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Require an Arabic framing lead-in sentence between headings and main-body Markdown tables."""
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    if not is_course_lesson_path(rel):
        return
    rel_posix = rel.as_posix()
    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    appendix_line_no = next(
        (ln for ln, raw in prose_lines if _OPTIONAL_APPENDIX_HEADING_RE.match(raw)),
        None,
    )
    prev_nonempty: Optional[str] = None
    for line_no, raw_line in prose_lines:
        if appendix_line_no is not None and line_no >= appendix_line_no:
            break
        st = raw_line.strip()
        if not st or st.startswith("<!--"):
            continue
        if st.startswith("|") and prev_nonempty is not None and prev_nonempty.startswith("#"):
            if not _TAXONOMY_TABLE_HEADING_RE.match(prev_nonempty):
                errors.append(
                    f"{rel_posix}:{line_no}: table-lead-in lint: main-body Markdown table opens "
                    "immediately under a heading without an Arabic framing lead-in sentence"
                )
        prev_nonempty = st


def verify_rebuilt_level_guardrails(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce rebuilt-level structural guardrails (working opening, 4-step flow, appendix, non-Rust line width).

    Scoped to `REBUILT_WORKING_OPENING_LEVELS`, `REBUILT_APPENDIX_LEVELS`, and
    `REBUILT_STRICT_NON_RUST_LINE_LEVELS` across rebuilt applied levels.
    """
    rel = pathlib.PurePosixPath((_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root)))
    rel_posix = rel.as_posix()
    if len(rel.parts) != 2 or rel.name == "README.md" or rel.suffix != ".md":
        return
    level_dir = rel.parts[0]
    prose_lines = list(strip_fenced_blocks_for_links(text))
    appendix_line_no: Optional[int] = next(
        (
            line_no
            for line_no, raw_line in prose_lines
            if HARDENING_APPENDIX_HEADING_RE.match(raw_line)
        ),
        None,
    )

    if level_dir in REBUILT_WORKING_OPENING_LEVELS:
        rust_blocks = [
            b for b in get_parsed_markdown_doc(file_path, text).code_blocks if is_rust_fence_info(b.info)
        ]
        if not rust_blocks:
            errors.append(
                f"{rel_posix}:1: working-opening lint: rebuilt lesson has no opening Rust program; "
                "add a runnable Rust program before any table or diagram"
            )
        else:
            first_block = rust_blocks[0]
            # Concept-first structure guard: concept-first prose before opening block, opening block
            # before hardening appendix.
            has_pre_opening_prose = any(
                line_no < first_block.line_no
                and _is_substantive_prose_line(raw_line)
                for line_no, raw_line in prose_lines
            )
            if not has_pre_opening_prose:
                errors.append(
                    f"{rel_posix}:{first_block.line_no}: rebuilt-structure lint: rebuilt lesson "
                    "must introduce the concept/mental model in Arabic prose before the "
                    "opening Rust block"
                )
            if appendix_line_no is not None and first_block.line_no > appendix_line_no:
                errors.append(
                    f"{rel_posix}:{first_block.line_no}: rebuilt-structure lint: opening Rust "
                    "block must appear before the `## ملحق:` hardening appendix"
                )
            lowered_tokens = {tok.lower() for tok in first_block.info_tokens}
            expectation, _ = classify_block(first_block)
            if "ignore" in lowered_tokens:
                errors.append(
                    f"{rel_posix}:{first_block.line_no}: working-opening lint: opening Rust block "
                    "must be compiled and runnable, not marked `ignore`"
                )
            elif expectation != "positive":
                errors.append(
                    f"{rel_posix}:{first_block.line_no}: working-opening lint: opening Rust block "
                    "must be a runnable positive program, not a compile-fail, runtime-fail, or `no_run` snippet"
                )
            else:
                skip_reason = should_skip_block(first_block)
                if skip_reason is not None:
                    first_nonempty = next(
                        (ln.strip() for ln in first_block.body.splitlines() if ln.strip()),
                        "",
                    )
                    if (
                        skip_reason == "comment-only block"
                        or first_nonempty.startswith(("// [أداة:", "// [ليلي:", "// [no_std:"))
                    ):
                        errors.append(
                            f"{rel_posix}:{first_block.line_no}: working-opening lint: opening Rust "
                            f"block is skipped ({skip_reason}) instead of a compiled working program"
                        )
                    else:
                        from verifier.cargo_checks import (
                            LEVEL10_HOST_EXTERNAL_CRATES,
                            OPTIONAL_NON_WORKSPACE_CRATES,
                            classify_external_rust_block,
                        )

                        opening_externs = (
                            set(LEVEL10_HOST_EXTERNAL_CRATES)
                            | set(OPTIONAL_NON_WORKSPACE_CRATES)
                        )
                        if level_dir != "level-10-os-nostd-and-ebpf":
                            opening_externs.discard("aya_ebpf")
                        ext_crate_type = classify_external_rust_block(
                            first_block,
                            available_externs=opening_externs,
                        )
                        if ext_crate_type is None:
                            errors.append(
                                f"{rel_posix}:{first_block.line_no}: working-opening lint: "
                                f"opening Rust block is silently uncompiled/skipped ({skip_reason}); "
                                "use a compiled std or workspace-backed opening program"
                            )

    if level_dir in REBUILT_APPENDIX_LEVELS:
        if appendix_line_no is None:
            errors.append(
                f"{rel_posix}:1: hardening-appendix lint: rebuilt lesson is missing a dedicated "
                "`## ملحق:` hardening appendix heading for advanced internals"
            )

    if level_dir in REBUILT_STRICT_NON_RUST_LINE_LEVELS:
        verify_rebuilt_non_rust_line_lengths(file_path, text, repo_root, errors)


def verify_appendix_snippet_guardrails(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    max_lines: int = _APPENDIX_RUST_BLOCK_MAX_LINES,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce appendix anti-golfing (zero jammed multi-statement lines) and an optional
    line cap (`max_lines > 0`) across all course tracks."""
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    if not is_extended_teaching_markdown_path(rel):
        return
    rel_posix = rel.as_posix()
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    appendix_line_no = next(
        (ln for ln, raw in parsed.non_fenced_lines if _OPTIONAL_APPENDIX_HEADING_RE.match(raw)),
        None,
    )
    if appendix_line_no is None:
        return
    for block in parsed.rust_blocks:
        if block.line_no < appendix_line_no:
            continue
        if max_lines > 0:
            non_empty = [ln for ln in block.body.splitlines() if ln.strip()]
            if len(non_empty) > max_lines:
                errors.append(
                    f"{rel_posix}:{block.line_no}: appendix-snippet-cap lint: appendix Rust block "
                    f"has {len(non_empty)} non-empty lines (max <= {max_lines}); split into focused progressive "
                    "appendix snippets with Arabic walkthroughs"
                )
        masked_lines = lex_rust2024_via_audit(block.body).masked_code.splitlines()
        for offset, masked_line in enumerate(masked_lines, start=1):
            if _is_jammed_multi_statement_line(masked_line):
                errors.append(
                    f"{rel_posix}:{block.line_no + offset}: appendix-degolf lint: appendix Rust "
                    "block jams multiple statements or items onto one line; format cleanly"
                )
