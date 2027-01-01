"""Concept-ordering and structural multi-responsibility guards for course lessons.

Enforces two complementary anti-regression invariants WITHOUT any 15-line cap:
1. Opening Concept-Ordering Guard (`verify_opening_concept_ordering_guard`):
   Flags advanced deferred constructs (such as manual `impl Service<...>`,
   `UnaryService`, `NamedService`, `Pin<Box<dyn Future>>`, or `Box::pin`) when
   they appear in a lesson's opening Rust block BEFORE the heading that
   introduces them.
2. Structural Multi-Responsibility Guard (`verify_structural_multi_responsibility_guard`):
   Flags main-body lesson Rust fences (outside `## ملحق:` appendices and
   `<details>` blocks) when a single block simultaneously mixes multiple
   top-level type/impl definitions with a multi-case assertion suite past a
   structural complexity threshold, or packs 100+ non-empty lines of multiple
   top-level definitions into one undivided fence.
"""

from __future__ import annotations

import pathlib
import re
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

from verifier.rust_audit import classify_block, lex_rust2024_via_audit, symbol_index_via_audit
from verifier.snapshot import (
    ParsedMarkdownDoc,
    get_parsed_markdown_doc,
    is_course_lesson_path,
    snapshot_rel_posix,
)

from .short_fn_main import _OPTIONAL_APPENDIX_HEADING_RE, _compute_details_line_flags

_ASSERT_MACRO_CALL_RE = re.compile(r"\b(?:debug_)?assert(?:_eq|_ne)?!\s*\(")
_HEADING_LINE_RE = re.compile(r"^#{2,3}\s+(.+)$")

# Structural complexity thresholds (explicitly NOT a 15-line cap).
MIN_MULTI_RESPONSIBILITY_LINES = 60
MIN_MULTI_RESPONSIBILITY_TYPES_AND_IMPLS = 4
MIN_MULTI_RESPONSIBILITY_ASSERTS = 4
MIN_MONOLITHIC_BLOCK_LINES = 100
MIN_MONOLITHIC_TOP_LEVEL_ITEMS = 4

# Calibrated H2 multi-concept density thresholds (main-body sections outside appendices).
MIN_BUNDLED_H2_LINES = 170
MIN_BUNDLED_H2_SUBTOPICS = 3
MIN_BUNDLED_H2_LINES_HIGH_SUBTOPICS = 160
MIN_BUNDLED_H2_HIGH_SUBTOPICS = 4


@dataclass(frozen=True)
class _DeferredOpeningConstruct:
    name: str
    code_pattern: re.Pattern[str]
    introducing_heading_pattern: re.Pattern[str]
    remediation: str


_DEFERRED_OPENING_CONSTRUCTS: Tuple[_DeferredOpeningConstruct, ...] = (
    _DeferredOpeningConstruct(
        name="manual `tower::Service` / `UnaryService` / `NamedService` boilerplate",
        code_pattern=re.compile(
            r"\bimpl\b[^{;]*\b(?:(?:tower::)?Service\s*<|UnaryService\s*<|NamedService\b)"
        ),
        introducing_heading_pattern=re.compile(
            r"(?:tower::Service|tower::Layer|\btower\b|طبقات\s+الوسيط)",
            re.IGNORECASE,
        ),
        remediation=(
            "open with the `.proto` contract and a short working `tonic` request/response "
            "program, and defer manual `tower::Service` plumbing to the middleware section"
        ),
    ),
    _DeferredOpeningConstruct(
        name="manual `Pin<Box<dyn Future>>` / `Box::pin` boilerplate",
        code_pattern=re.compile(
            r"(?:\bPin\s*<\s*Box\s*<\s*dyn\s+(?:[A-Za-z_]\w*::)*Future\b|\bBox\s*::\s*pin\s*\()"
        ),
        introducing_heading_pattern=re.compile(
            r"(?:\bPin\b|\bFuture\b|tower::Service|tower::Layer|\btower\b|التثبيت)",
            re.IGNORECASE,
        ),
        remediation=(
            "keep the opening example focused on the core request/response model and defer "
            "`Pin<Box<dyn Future>>` / `Box::pin` until the section that introduces it"
        ),
    ),
)


def _find_appendix_line(prose_lines: Sequence[Tuple[int, str]]) -> Optional[int]:
    return next(
        (ln for ln, raw in prose_lines if _OPTIONAL_APPENDIX_HEADING_RE.match(raw)),
        None,
    )


def verify_opening_concept_ordering_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject deferred advanced constructs in a lesson's opening Rust block before their heading."""
    rel = pathlib.PurePosixPath(rel_posix or snapshot_rel_posix(file_path, repo_root))
    if not is_course_lesson_path(rel):
        return
    rel_str = rel.as_posix()

    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    prose_lines = parsed.non_fenced_lines
    appendix_line = _find_appendix_line(prose_lines)

    rust_blocks = [
        b
        for b in parsed.rust_blocks
        if appendix_line is None or b.line_no < appendix_line
    ]
    if not rust_blocks:
        return

    first_h2_line = next(
        (ln for ln, raw in prose_lines if re.match(r"^##\s+", raw.strip())),
        None,
    )
    opening_blocks = [
        b
        for idx, b in enumerate(rust_blocks)
        if idx == 0 or first_h2_line is None or b.line_no < first_h2_line
    ]
    headings = [
        (ln, m.group(1))
        for ln, raw in prose_lines
        if (m := _HEADING_LINE_RE.match(raw.strip())) is not None
    ]

    for opening_block in opening_blocks:
        expectation, _ = classify_block(opening_block)
        if expectation in ("compile_fail", "runtime_fail"):
            continue

        masked_opening = lex_rust2024_via_audit(opening_block.body).masked_code

        for rule in _DEFERRED_OPENING_CONSTRUCTS:
            if not rule.code_pattern.search(masked_opening):
                continue
            introduced_before = any(
                ln < opening_block.line_no and rule.introducing_heading_pattern.search(title)
                for ln, title in headings
            )
            if introduced_before:
                continue
            later_heading = next(
                (
                    (ln, title)
                    for ln, title in headings
                    if ln > opening_block.end_line and rule.introducing_heading_pattern.search(title)
                ),
                None,
            )
            if later_heading is not None:
                later_ln, later_title = later_heading
                errors.append(
                    f"{rel_str}:{opening_block.line_no}: concept-ordering lint: opening Rust block "
                    f"uses {rule.name} before it is introduced at line {later_ln} (`{later_title}`); "
                    f"{rule.remediation}"
                )
            else:
                errors.append(
                    f"{rel_str}:{opening_block.line_no}: concept-ordering lint: opening Rust block "
                    f"uses {rule.name} without an earlier introducing heading; {rule.remediation}"
                )


def verify_structural_multi_responsibility_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Flag main-body multi-responsibility mega-blocks outside appendices and `<details>`.

    This is a structural complexity guard, explicitly NOT a 15-line cap: concise,
    single-concern Rust snippets of any reasonable length pass freely. Only main-body
    fences that simultaneously combine multiple top-level types/impls with a multi-case
    assertion suite (or exceed 100 non-empty lines with >= 4 top-level definitions) are
    flagged for progressive staging.
    """
    rel = pathlib.PurePosixPath(rel_posix or snapshot_rel_posix(file_path, repo_root))
    if not is_course_lesson_path(rel):
        return
    rel_str = rel.as_posix()

    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    appendix_line = _find_appendix_line(parsed.non_fenced_lines)
    in_details = _compute_details_line_flags(parsed.lines)

    for block in parsed.rust_blocks:
        if appendix_line is not None and block.line_no >= appendix_line:
            continue
        if in_details.get(block.line_no, False):
            continue
        expectation, _ = classify_block(block)
        if expectation in ("compile_fail", "runtime_fail"):
            continue

        non_empty_lines = sum(1 for ln in block.body.splitlines() if ln.strip())
        if non_empty_lines < MIN_MULTI_RESPONSIBILITY_LINES:
            continue

        sym = symbol_index_via_audit(block.body)
        if not sym.parse_ok:
            continue
        type_count = len(sym.structs) + len(sym.enums) + len(sym.traits)
        impl_count = len(sym.impls)
        fn_count = len(sym.functions)
        masked_code = lex_rust2024_via_audit(block.body).masked_code
        assert_count = len(_ASSERT_MACRO_CALL_RE.findall(masked_code))

        is_mixed_multi_concern = (
            (type_count + impl_count) >= MIN_MULTI_RESPONSIBILITY_TYPES_AND_IMPLS
            and assert_count >= MIN_MULTI_RESPONSIBILITY_ASSERTS
        )
        is_monolithic_mega_block = (
            non_empty_lines >= MIN_MONOLITHIC_BLOCK_LINES
            and (type_count + impl_count + fn_count) >= MIN_MONOLITHIC_TOP_LEVEL_ITEMS
        )

        if is_mixed_multi_concern or is_monolithic_mega_block:
            errors.append(
                f"{rel_str}:{block.line_no}: structural-complexity lint: main-body Rust block "
                f"({non_empty_lines} non-empty lines, {type_count} types, {impl_count} impls, "
                f"{fn_count} fns, {assert_count} asserts) mixes multiple responsibilities in one "
                "undivided fence; stage into concept-ordered units (model/invariants -> core "
                "logic -> concise verification) and move full combined listings to `<details>` "
                "or `## ملحق:`"
            )


def _is_near_miss_subheading(title: str) -> bool:
    return "خطأ قريب" in title or "near-miss" in title.lower()


def verify_h2_multi_concept_density_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Flag oversized main-body H2 sections that bundle multiple H3 subtopics.

    Appendices (`## ملحق:`) and Near-Miss H3 subheadings are exempt so optional
    hardening material and inline misconception checks do not cause false positives.
    """
    rel = pathlib.PurePosixPath(rel_posix or snapshot_rel_posix(file_path, repo_root))
    if not is_course_lesson_path(rel):
        return
    rel_str = rel.as_posix()

    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    prose_lines = parsed.non_fenced_lines
    appendix_line = _find_appendix_line(prose_lines)
    total_lines = len(parsed.lines)

    h2_sections: List[Tuple[int, str]] = []
    h3_headings: List[Tuple[int, str]] = []
    for ln, raw in prose_lines:
        if appendix_line is not None and ln >= appendix_line:
            continue
        stripped = raw.strip()
        if stripped.startswith("## "):
            h2_sections.append((ln, stripped[3:].strip()))
        elif stripped.startswith("### "):
            h3_headings.append((ln, stripped[4:].strip()))

    for idx, (start_ln, title) in enumerate(h2_sections):
        if idx + 1 < len(h2_sections):
            end_ln = h2_sections[idx + 1][0] - 1
        elif appendix_line is not None:
            end_ln = appendix_line - 1
        else:
            end_ln = total_lines
        span_lines = end_ln - start_ln + 1
        subtopic_h3s = [
            h3_title
            for h3_ln, h3_title in h3_headings
            if start_ln < h3_ln <= end_ln and not _is_near_miss_subheading(h3_title)
        ]
        subtopic_count = len(subtopic_h3s)
        is_bundled = (
            span_lines >= MIN_BUNDLED_H2_LINES and subtopic_count >= MIN_BUNDLED_H2_SUBTOPICS
        ) or (
            span_lines >= MIN_BUNDLED_H2_LINES_HIGH_SUBTOPICS
            and subtopic_count >= MIN_BUNDLED_H2_HIGH_SUBTOPICS
        )
        if is_bundled:
            errors.append(
                f"{rel_str}:{start_ln}: h2-density lint: main-body H2 section `{title}` "
                f"spans {span_lines} lines and bundles {subtopic_count} H3 subtopics; split into "
                "single-concept H2 sections and move optional hardening to `## ملحق:`"
            )
