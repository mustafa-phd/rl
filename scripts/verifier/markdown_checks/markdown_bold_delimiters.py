"""Submodule `markdown_bold_delimiters` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
import sys
from typing import Dict, List, Optional, Sequence, Set
from verifier.core import (
    CodeBlock,
    LABELED_SUMMARY_HEADING_RE,
    LEVEL_DIR_NUM_RE,
    MARKDOWN_HR_RE,
    MARKDOWN_LIST_ITEM_RE,
    MAX_CLOSING_TAKEAWAYS,
    MIN_CLOSING_TAKEAWAYS,
    OPENING_META_ANNOUNCEMENT_RE,
    REQUIRED_LEN_PATTERNS,
    SKIP_COMMENT_PREFIXES,
    strip_fenced_blocks_for_links,
)
from verifier.rust_audit import audit_ast_checks_via_audit, strip_line_comments, symbol_index_via_audit

from .lesson_readme_backlink import _append_lesson_safety_finding
from .source_urls import verify_source_urls
from .blockquote_length import _is_commonmark_punctuation, _is_commonmark_whitespace
from .commonmark_spacing import verify_commonmark_spacing
from verifier.snapshot import ParsedMarkdownDoc, get_active_snapshot, snapshot_rel_posix


def verify_markdown_bold_delimiters(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Detect glued bold delimiters that cannot open strong emphasis under CommonMark 0.31.2 §6.2.

    Under CommonMark §6.2, a `**` delimiter run followed by Unicode punctuation/symbol
    (such as a backtick, quote, or parenthesis) is only left-flanking when preceded by
    whitespace or punctuation. Gluing a letter directly before `**` (e.g. Arabic `و**`
    before `` `code` ``) prevents strong emphasis from opening and renders literal `**`.
    """
    rel = (rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root)))
    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    for line_no, line in prose_lines:
        n = len(line)
        i = 0
        in_bold = False
        while i < n:
            ch = line[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "`":
                j = i
                while j < n and line[j] == "`":
                    j += 1
                tick_len = j - i
                pos = j
                found_close = -1
                while pos < n:
                    if line[pos] == "`":
                        k = pos
                        while k < n and line[k] == "`":
                            k += 1
                        if k - pos == tick_len:
                            found_close = k
                            break
                        pos = k
                    else:
                        pos += 1
                i = found_close if found_close != -1 else j
                continue
            if ch == "*":
                j = i
                while j < n and line[j] == "*":
                    j += 1
                run_len = j - i
                if run_len >= 2:
                    prev_ch = line[i - 1] if i > 0 else None
                    next_ch = line[j] if j < n else None
                    prev_ws = _is_commonmark_whitespace(prev_ch)
                    next_ws = _is_commonmark_whitespace(next_ch)
                    prev_punct = _is_commonmark_punctuation(prev_ch)
                    next_punct = _is_commonmark_punctuation(next_ch)
                    left_flanking = (not next_ws) and ((not next_punct) or prev_ws or prev_punct)
                    right_flanking = (not prev_ws) and ((not prev_punct) or next_ws or next_punct)
                    if not in_bold:
                        if left_flanking:
                            in_bold = True
                        elif (not prev_ws) and (not prev_punct) and next_punct:
                            snippet = line[max(0, i - 4) : min(n, j + 16)]
                            errors.append(
                                f"{rel}:{line_no}: glued bold delimiter '{snippet}' cannot open "
                                "strong emphasis under CommonMark 0.31.2 §6.2 "
                                "(insert a space before '**')"
                            )
                            # Track as opened so its paired closing '**' (even if followed by
                            # punctuation like '؛' or '،') resets state cleanly for later spans.
                            in_bold = True
                    else:
                        if right_flanking:
                            in_bold = False
                        elif prev_punct and (not next_ws) and (not next_punct):
                            snippet = line[max(0, i - 16) : min(n, j + 6)]
                            errors.append(
                                f"{rel}:{line_no}: glued closing bold delimiter '{snippet}' "
                                "cannot close strong emphasis under CommonMark 0.31.2 §6.2 "
                                "(insert a space after '**')"
                            )
                            in_bold = False
                        elif left_flanking:
                            in_bold = True
                i = j
                continue
            i += 1


def verify_len_structure(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    strict_source_urls: bool = False,
    source_url_levels: Optional[Set[str]] = None,
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    for label, pattern in REQUIRED_LEN_PATTERNS:
        if not pattern.search(text):
            errors.append(f"{rel}: missing required len section '{label}'")
    roadmap_idx = text.find("**خريطة الدرس:**")
    if roadmap_idx != -1:
        opening_preamble = text[:roadmap_idx]
    else:
        first_h2 = re.search(r"^##\s+", text, re.M)
        opening_preamble = text[: first_h2.start()] if first_h2 else text
    if OPENING_META_ANNOUNCEMENT_RE.search(opening_preamble):
        errors.append(
            f"{rel}: opening meta-announcement 'في هذا الدرس' before lesson roadmap "
            "violates len direct-entry rule; start directly with the core concept or roadmap"
        )
    non_fenced = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    sources_line: Optional[int] = None
    for line_no, raw_line in non_fenced:
        stripped = raw_line.strip()
        if LABELED_SUMMARY_HEADING_RE.match(stripped):
            errors.append(
                f"{rel}:{line_no}: labeled summary heading '{stripped}' violates len "
                "unlabeled closing-takeaways rule; use 2-4 crisp takeaways under '---' instead"
            )
        if "**المصادر:**" in raw_line:
            sources_line = line_no
    if sources_line is not None:
        last_hr_line: Optional[int] = None
        for line_no, raw_line in non_fenced:
            if line_no < sources_line and MARKDOWN_HR_RE.match(raw_line.strip()):
                last_hr_line = line_no
        if last_hr_line is None:
            errors.append(
                f"{rel}: missing closing '---' separator with {MIN_CLOSING_TAKEAWAYS}-"
                f"{MAX_CLOSING_TAKEAWAYS} takeaway bullets before '**المصادر:**'"
            )
        else:
            takeaway_count = sum(
                1
                for line_no, raw_line in non_fenced
                if last_hr_line < line_no < sources_line
                and MARKDOWN_LIST_ITEM_RE.match(raw_line)
            )
            if not (MIN_CLOSING_TAKEAWAYS <= takeaway_count <= MAX_CLOSING_TAKEAWAYS):
                errors.append(
                    f"{rel}: closing takeaways section between final '---' and '**المصادر:**' "
                    f"has {takeaway_count} bullet(s) (expected {MIN_CLOSING_TAKEAWAYS}-"
                    f"{MAX_CLOSING_TAKEAWAYS})"
                )
    verify_source_urls(
        file_path,
        text,
        repo_root,
        errors,
        strict_all=strict_source_urls,
        enforced_levels=source_url_levels,
        doc=doc,
    )
    verify_lesson_line_count(file_path, text, repo_root, errors)
    verify_commonmark_spacing(file_path, text, repo_root, errors, rel_posix=rel.as_posix(), doc=doc)
    sys.modules["verifier.markdown_checks"].verify_level05_03_regression_guards(file_path, text, repo_root, errors)
    sys.modules["verifier.markdown_checks"].verify_level08_regression_guards(file_path, text, repo_root, errors, doc=doc)


DEFAULT_MAX_LESSON_LINES = 0


def verify_lesson_line_count(
    md_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    max_lines: int = DEFAULT_MAX_LESSON_LINES,
) -> None:
    """Flag single lesson files that exceed the bounded line-count ceiling without splitting."""
    if max_lines <= 0:
        return
    rel = (_s.rel_posix(md_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(md_file, repo_root))
    if rel.endswith("/README.md") or not LEVEL_DIR_NUM_RE.match(rel):
        return
    line_count = len(text.splitlines())
    if line_count > max_lines:
        errors.append(
            f"{rel}: lesson-bloat lint: lesson has {line_count} lines "
            f"(exceeds ceiling of {max_lines} lines; split into focused lessons)"
        )


def _unsafe_fn_has_safety_doc(lines: Sequence[str], start_line_1based: int) -> bool:
    """Return True if an `unsafe fn` at `start_line_1based` has a `/// # Safety` or `// SAFETY:` comment.

    In `syn` 2, outer doc comments (`/// ...`) are parsed as `#[doc = ...]` attributes on the
    `ItemFn`, so `start_line_1based` begins at the first doc-comment/attribute line. We therefore
    scan both forward from `start_line_1based` through contiguous comment/attribute lines up to
    the `fn` header and backward immediately above `start_line_1based`.
    """
    n = len(lines)
    idx = max(0, start_line_1based - 1)
    while idx < n:
        stripped = lines[idx].strip()
        if stripped.startswith(("//", "/*", "*")):
            lower = stripped.lower()
            if "safety:" in lower or "# safety" in lower:
                return True
            idx += 1
            continue
        if stripped.startswith("#[") or not stripped:
            idx += 1
            continue
        break

    idx = start_line_1based - 2
    while idx >= 0:
        stripped = lines[idx].strip()
        if not stripped:
            return False
        if stripped.startswith("#["):
            idx -= 1
            continue
        if stripped.startswith(("//", "/*", "*")):
            lower = stripped.lower()
            if "safety:" in lower or "# safety" in lower:
                return True
            idx -= 1
            continue
        return False
    return False


def _check_ignored_rust_block_governance(
    rel: str,
    block: CodeBlock,
    expectation: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Validate `rust,ignore` lesson code block tags, syntax, and unsafe safety comments."""
    first_nonempty = next(
        (line.strip() for line in block.body.splitlines() if line.strip()),
        "",
    )
    if not any(first_nonempty.startswith(prefix) for prefix in SKIP_COMMENT_PREFIXES):
        allowed = ", ".join(SKIP_COMMENT_PREFIXES)
        errors.append(
            f"{rel}:{block.line_no}: lesson-governance lint: untagged `rust,ignore` "
            f"fence must start with an approved skip-reason tag ({allowed})"
        )
    if expectation in ("positive", "positive_norun") and strip_line_comments(block.body).strip():
        sym_idx = symbol_index_via_audit(block.body)
        if not sym_idx.parse_ok:
            errors.append(
                f"{rel}:{block.line_no}: lesson-governance lint: positive `rust,ignore` "
                "block failed `syn` 2 Rust syntax audit; fix syntax errors so ignored "
                "positive examples remain valid Rust 2024"
            )
        elif "unsafe" in block.body:
            for finding in audit_ast_checks_via_audit(
                block.body, ["safety"], repo_root=repo_root
            ):
                inner_line = finding.get("line", 1)
                if finding.get("kind") == "missing_safety_comment":
                    errors.append(
                        f"{rel}:{block.line_no} (block line {inner_line}): "
                        "lesson-governance lint: positive `rust,ignore` block "
                        "contains `unsafe {` without a preceding '// SAFETY:' comment"
                    )
                else:
                    kind = finding.get("kind", "audit_error")
                    detail = finding.get("detail", "audit error")
                    errors.append(
                        f"{rel}:{block.line_no} (block line {inner_line}): "
                        "lesson-governance lint: positive `rust,ignore` block "
                        f"failed safety audit ({kind}: {detail})"
                    )
            body_lines = block.body.splitlines()
            for fn_sym in sym_idx.functions:
                if fn_sym.is_unsafe and not _unsafe_fn_has_safety_doc(
                    body_lines, fn_sym.start_line
                ):
                    errors.append(
                        f"{rel}:{block.line_no} (block line {fn_sym.start_line}): "
                        "lesson-governance lint: positive `rust,ignore` block "
                        f"declares `unsafe fn {fn_sym.name}` without a preceding "
                        "'/// # Safety' or '// SAFETY:' comment"
                    )
    elif (
        (expectation == "compile_fail" or "❌" in block.body)
        and strip_line_comments(block.body).strip()
    ):
        sym_idx = symbol_index_via_audit(block.body)
        if not sym_idx.parse_ok:
            errors.append(
                f"{rel}:{block.line_no}: lesson-governance lint: near-miss `rust,ignore` "
                "block with `// ❌` failed `syn` 2 Rust syntax audit; fix syntax errors so "
                "ignored near-miss examples remain valid Rust 2024 syntax"
            )


def _check_skipped_rust_block_governance(
    rel: str,
    block: CodeBlock,
    expectation: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Validate skipped-but-not-ignored positive Rust code blocks for syntax and safety docs."""
    first_nonempty = next(
        (line.strip() for line in block.body.splitlines() if line.strip()),
        "",
    )
    if not (
        expectation in ("positive", "positive_norun")
        and "❌" not in block.body
        and strip_line_comments(block.body).strip()
    ):
        return
    is_verus_or_nightly_dsl = first_nonempty.startswith("// [ليلي:") or (
        first_nonempty.startswith("// [أداة:")
        and "verus" in first_nonempty.lower()
    )
    sym_idx = symbol_index_via_audit(block.body)
    if not is_verus_or_nightly_dsl and not sym_idx.parse_ok:
        errors.append(
            f"{rel}:{block.line_no}: lesson-governance lint: skipped positive "
            "Rust block failed `syn` 2 Rust syntax audit (parse_error); fix syntax errors so "
            "skipped positive examples remain valid Rust 2024"
        )
    elif sym_idx.parse_ok and "unsafe" in block.body:
        label = (
            "conceptual `no_std` positive Rust block"
            if first_nonempty.startswith("// [no_std:")
            else "skipped positive Rust block"
        )
        for finding in audit_ast_checks_via_audit(
            block.body, ["safety"], repo_root=repo_root
        ):
            _append_lesson_safety_finding(
                errors, rel, block.line_no, label, finding
            )
        body_lines = block.body.splitlines()
        for fn_sym in sym_idx.functions:
            if fn_sym.is_unsafe and not _unsafe_fn_has_safety_doc(
                body_lines, fn_sym.start_line
            ):
                errors.append(
                    f"{rel}:{block.line_no} (block line {fn_sym.start_line}): "
                    f"lesson-governance lint: {label} "
                    f"declares `unsafe fn {fn_sym.name}` without a preceding "
                    "'/// # Safety' or '// SAFETY:' comment"
                )
