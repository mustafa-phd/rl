"""Submodule `lesson_readme_backlink` for `verifier.markdown_checks`."""

from __future__ import annotations

from collections import defaultdict
import hashlib
import pathlib
import re
import sys
from typing import Dict, List, Optional, Sequence, Set, Tuple
from verifier.core.shared_patterns import UNCODED_COMPILE_FAIL_RE
from verifier.core import (
    BasicSyntaxReteachRule,
    CodeBlock,
    INLINE_CODE_RE,
    LINK_RE,
    MARKDOWN_HR_RE,
    UNCODED_COMPILE_FAIL_MARKER_RE,
    collect_markdown_files,
    flush_block_buffer,
    strip_fenced_blocks_for_links,
)
from verifier.rust_audit import classify_block, lex_rust2024_via_audit, should_skip_block
from verifier.snapshot import is_course_lesson_path, snapshot_is_file, snapshot_read_text, get_active_snapshot, snapshot_rel_posix, get_parsed_markdown_doc


def verify_lesson_readme_backlink(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Require every course lesson (`level-*/*.md` and `principal-judgment/*.md`) to link to sibling `README.md`."""
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    if not is_course_lesson_path(rel):
        return
    if not snapshot_is_file(file_path.parent / "README.md"):
        return

    for _line_no, line in strip_fenced_blocks_for_links(text):
        cleaned = INLINE_CODE_RE.sub("", line)
        for m in LINK_RE.finditer(cleaned):
            raw_target = m.group(1).strip()
            if not raw_target:
                continue
            target = raw_target.split()[0].strip("<>")
            raw_path = target.split("#", 1)[0]
            if raw_path in ("./README.md", "README.md"):
                return

    errors.append(
        f"{rel}: nav-parity lint: lesson is missing a relative back-link to './README.md' "
        "(level syllabus guide)"
    )


_LESSON_INLINE_UNCODED_MARKER_RE = UNCODED_COMPILE_FAIL_RE


def _format_missing_safety_site(detail: str) -> str:
    """Return an accurate Rust 2024 site label for a missing `// SAFETY:` diagnostic."""
    if "#[unsafe(" in detail:
        return "`#[unsafe(...)]` attribute"
    if "unsafe extern" in detail:
        return "`unsafe extern` block"
    if "unsafe impl" in detail:
        return "`unsafe impl`"
    return "`unsafe {`"


def _append_lesson_safety_finding(
    errors: List[str],
    rel: pathlib.Path,
    block_line_no: int,
    label: str,
    finding: Dict[str, object],
) -> None:
    inner_line = finding.get("line", 1)
    if finding.get("kind") == "missing_safety_comment":
        site_desc = _format_missing_safety_site(str(finding.get("detail", "")))
        errors.append(
            f"{rel}:{block_line_no} (block line {inner_line}): "
            f"lesson-governance lint: {label} contains "
            f"{site_desc} without a preceding '// SAFETY:' comment"
        )
    else:
        kind = finding.get("kind", "audit_error")
        detail = finding.get("detail", "audit error")
        errors.append(
            f"{rel}:{block_line_no} (block line {inner_line}): "
            f"lesson-governance lint: {label} "
            f"failed safety audit ({kind}: {detail})"
        )


def _has_lesson_uncoded_compile_fail_marker(
    text_lines: Sequence[str],
    block: CodeBlock,
) -> bool:
    """Return True if a lesson `compile_fail` block is explicitly exempted from E#### pinning."""
    # 1) HTML or plain `verify: uncoded-compile-fail` marker immediately above the opening fence.
    prev_idx = block.line_no - 2
    while prev_idx >= 0 and not text_lines[prev_idx].strip():
        prev_idx -= 1
    if prev_idx >= 0 and UNCODED_COMPILE_FAIL_MARKER_RE.fullmatch(text_lines[prev_idx].strip()):
        return True
    # 2) Leading `// verify: uncoded-compile-fail` comment inside the block body.
    first_nonempty = next((ln.strip() for ln in block.body.splitlines() if ln.strip()), "")
    return bool(_LESSON_INLINE_UNCODED_MARKER_RE.match(first_nonempty))


def verify_no_duplicate_compile_fail_blocks(
    repo_root: pathlib.Path,
    errors: List[str],
    lesson_files: Optional[Sequence[pathlib.Path]] = None,
) -> None:
    """Ensure no two lessons across the curriculum share an identical `compile_fail` near-miss block."""
    if lesson_files is None:
        _, resolved_lessons = collect_markdown_files(repo_root)
    else:
        resolved_lessons = list(lesson_files)

    seen: Dict[str, Tuple[str, int]] = {}
    for md_file in resolved_lessons:
        if not snapshot_is_file(md_file):
            continue
        rel = (_s.rel_posix(md_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(md_file, repo_root))
        text = snapshot_read_text(md_file)
        for block in get_parsed_markdown_doc(md_file, text).code_blocks:
            tokens = block.info_tokens
            if not tokens or tokens[0] != "rust":
                continue
            if should_skip_block(block) is not None:
                continue
            expectation, _ = classify_block(block)
            if expectation != "compile_fail":
                continue
            normalized = "\n".join(
                line.strip() for line in block.body.splitlines() if line.strip()
            )
            if not normalized:
                continue
            prev = seen.get(normalized)
            if prev is not None and prev[0] != rel:
                prev_rel, prev_line = prev
                errors.append(
                    f"{rel}:{block.line_no}: duplicate-nearmiss lint: identical `compile_fail` "
                    f"near-miss block duplicates {prev_rel}:{prev_line}; each lesson must "
                    "demonstrate a distinct near-miss"
                )
            elif prev is None:
                seen[normalized] = (rel, block.line_no)


_POSITIVE_BLOCK_TOKEN_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*|[0-9]+|::|->|=>|&&|\|\||[{}()\[\];,.:=<>+\-*/!&|^%?]"
)


DEFAULT_CROSS_LEVEL_DUP_MIN_LINES = 25


DEFAULT_CROSS_LEVEL_DUP_SIMILARITY = 0.75


def normalize_rust_block_lines(body: str) -> List[str]:
    """Strip Rust comments/string contents, collapse whitespace, and drop empty lines."""
    masked = lex_rust2024_via_audit(body).masked_code
    return [" ".join(line.split()) for line in masked.splitlines() if line.strip()]


def verify_no_cross_level_duplicate_rust_blocks(
    repo_root: pathlib.Path,
    errors: List[str],
    lesson_files: Optional[Sequence[pathlib.Path]] = None,
    *,
    min_normalized_lines: int = DEFAULT_CROSS_LEVEL_DUP_MIN_LINES,
    similarity_threshold: float = DEFAULT_CROSS_LEVEL_DUP_SIMILARITY,
    _skip_pairs: Optional[Set[Tuple[str, int, str, int]]] = None,
) -> None:
    """Detect identical or near-identical long Rust fenced blocks (>= 25 normalized lines)
    repeated across different curriculum levels (`level-XX-*`).

    Scans all Rust fenced blocks (including external/ignored snippets) so duplicated
    security or architectural engines cannot drift silently across levels while keeping
    short idiomatic teaching snippets (< 25 normalized lines) free of false positives.
    """
    if lesson_files is None:
        _, resolved_lessons = collect_markdown_files(repo_root)
    else:
        resolved_lessons = list(lesson_files)

    entries: List[Tuple[str, str, int, int, str, Set[Tuple[str, ...]]]] = []
    for md_file in resolved_lessons:
        if not snapshot_is_file(md_file):
            continue
        rel_path = pathlib.PurePosixPath((_s.rel_posix(md_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(md_file, repo_root)))
        if not is_course_lesson_path(rel_path):
            continue
        level_dir = rel_path.parts[0]
        rel = rel_path.as_posix()
        text = snapshot_read_text(md_file)
        for block in get_parsed_markdown_doc(md_file, text).code_blocks:
            tokens = block.info_tokens
            if not tokens or tokens[0] != "rust":
                continue
            norm_lines = normalize_rust_block_lines(block.body)
            if len(norm_lines) < min_normalized_lines:
                continue
            norm_text = "\n".join(norm_lines)
            digest = hashlib.sha256(norm_text.encode("utf-8")).hexdigest()
            code_tokens = _POSITIVE_BLOCK_TOKEN_RE.findall(norm_text)
            shingles = (
                {tuple(code_tokens[k : k + 5]) for k in range(len(code_tokens) - 4)}
                if len(code_tokens) >= 5
                else set()
            )
            entries.append((level_dir, rel, block.line_no, len(norm_lines), digest, shingles))

    skip = _skip_pairs or set()
    for i in range(len(entries)):
        lvl_a, rel_a, line_a, count_a, hash_a, shingles_a = entries[i]
        for j in range(i + 1, len(entries)):
            lvl_b, rel_b, line_b, count_b, hash_b, shingles_b = entries[j]
            if lvl_a == lvl_b:
                continue
            if (rel_a, line_a, rel_b, line_b) in skip or (rel_b, line_b, rel_a, line_a) in skip:
                continue
            if hash_a == hash_b:
                errors.append(
                    f"{rel_b}:{line_b}: cross-level-duplicate-rust lint: normalized Rust block "
                    f"({count_b} lines >= {min_normalized_lines}) is identical to "
                    f"{rel_a}:{line_a} ({lvl_a}); consolidate shared engines into a workspace crate "
                    "and link across levels"
                )
                continue
            if not shingles_a or not shingles_b:
                continue
            inter = len(shingles_a & shingles_b)
            if inter == 0:
                continue
            sim = inter / len(shingles_a | shingles_b)
            if sim >= similarity_threshold:
                errors.append(
                    f"{rel_b}:{line_b}: cross-level-duplicate-rust lint: normalized Rust block "
                    f"({count_b} lines >= {min_normalized_lines}) is {sim:.0%} similar to "
                    f"{rel_a}:{line_a} ({lvl_a}); consolidate shared engines into a workspace crate "
                    "and link across levels"
                )


def verify_no_near_duplicate_positive_blocks(
    repo_root: pathlib.Path,
    errors: List[str],
    lesson_files: Optional[Sequence[pathlib.Path]] = None,
    *,
    min_lines: int = 10,
    min_tokens: int = 25,
    similarity_threshold: float = 0.65,
) -> None:
    """Detect copied or near-duplicate positive Rust lesson blocks across distinct lessons
    using comment/string-masked 5-gram token Jaccard similarity."""
    if lesson_files is None:
        _, resolved_lessons = collect_markdown_files(repo_root)
    else:
        resolved_lessons = list(lesson_files)

    indexed: List[Tuple[str, int, Set[Tuple[str, ...]]]] = []
    for md_file in resolved_lessons:
        if not snapshot_is_file(md_file):
            continue
        rel = (_s.rel_posix(md_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(md_file, repo_root))
        text = snapshot_read_text(md_file)
        for block in get_parsed_markdown_doc(md_file, text).code_blocks:
            tokens = block.info_tokens
            if not tokens or tokens[0] != "rust" or "ignore" in tokens:
                continue
            if should_skip_block(block) is not None:
                continue
            expectation, _ = classify_block(block)
            if expectation not in ("positive", "positive_norun"):
                continue
            masked = lex_rust2024_via_audit(block.body).masked_code
            non_empty_lines = [ln.strip() for ln in masked.splitlines() if ln.strip()]
            if len(non_empty_lines) < min_lines:
                continue
            code_tokens = _POSITIVE_BLOCK_TOKEN_RE.findall(masked)
            if len(code_tokens) < min_tokens:
                continue
            shingles = {
                tuple(code_tokens[i : i + 5]) for i in range(len(code_tokens) - 4)
            }
            if not shingles:
                continue
            indexed.append((rel, block.line_no, shingles))

    shingle_to_blocks: Dict[Tuple[str, ...], List[int]] = defaultdict(list)
    for idx, (_, _, shingles) in enumerate(indexed):
        for sh in shingles:
            shingle_to_blocks[sh].append(idx)

    flagged_pairs: Set[Tuple[str, int, str, int]] = set()
    for i, (rel_a, line_a, shingles_a) in enumerate(indexed):
        overlap_counts: Dict[int, int] = defaultdict(int)
        for sh in shingles_a:
            for j in shingle_to_blocks[sh]:
                if j > i:
                    overlap_counts[j] += 1
        len_a = len(shingles_a)
        for j in sorted(overlap_counts):
            rel_b, line_b, shingles_b = indexed[j]
            if rel_a == rel_b:
                continue
            inter = overlap_counts[j]
            union = len_a + len(shingles_b) - inter
            sim = inter / union
            if sim >= similarity_threshold:
                flagged_pairs.add((rel_a, line_a, rel_b, line_b))
                errors.append(
                    f"{rel_b}:{line_b}: near-duplicate-positive lint: positive Rust block "
                    f"is {sim:.0%} similar to {rel_a}:{line_a}; deduplicate or differentiate "
                    "cross-lesson teaching examples to prevent security/pedagogical drift"
                )

    verify_no_cross_level_duplicate_rust_blocks(
        repo_root,
        errors,
        lesson_files=resolved_lessons,
        _skip_pairs=flagged_pairs,
    )
    sys.modules["verifier.markdown_checks"].verify_cross_level_topic_ownership(
        repo_root,
        errors,
        lesson_files=resolved_lessons,
    )


def _format_topic_owners(owners: Sequence[str], labels: Sequence[str]) -> str:
    if len(owners) == len(labels):
        return ", ".join(f"{path} ({lbl})" for path, lbl in zip(owners, labels))
    return ", ".join(owners)


def _line_links_to_any_owner(line: str, owners: Sequence[str]) -> bool:
    for owner in owners:
        owner_name = owner.rsplit("/", 1)[-1]
        if owner in line or owner_name in line:
            return True
    return False


def _is_contextual_one_line_reminder(line: str, owners: Sequence[str]) -> bool:
    stripped = line.strip()
    if stripped.startswith(("*(تذكير سريع", "> **تذكير سريع", "**تذكير سريع")):
        return True
    return _line_links_to_any_owner(stripped, owners)


from verifier.snapshot_helpers import HEADING_LINE_RE as _HEADING_LINE_RE


def _split_non_fenced_sections(
    non_fenced: Sequence[Tuple[int, str]],
) -> List[Tuple[int, int, str, List[Tuple[int, str]]]]:
    """Split non-fenced Markdown lines into sections delimited by headings or horizontal rules.

    Returns tuples of `(heading_line_no, heading_level, heading_text, body_lines)`.
    """
    sections: List[Tuple[int, int, str, List[Tuple[int, str]]]] = [(0, 0, "", [])]
    for line_no, raw_line in non_fenced:
        stripped = raw_line.strip()
        if MARKDOWN_HR_RE.match(stripped):
            sections.append((line_no, 0, "", []))
            continue
        hm = _HEADING_LINE_RE.match(stripped)
        if hm:
            sections.append((line_no, len(hm.group(1)), hm.group(2), []))
            continue
        sections[-1][3].append((line_no, raw_line))
    return sections


def _check_basic_syntax_reteach(
    rel: str,
    level_num: int,
    sections: Sequence[Tuple[int, int, str, List[Tuple[int, str]]]],
    rule: BasicSyntaxReteachRule,
    errors: List[str],
) -> None:
    if level_num < rule.min_enforced_level or rel in rule.canonical_owners:
        return

    owners_desc = _format_topic_owners(rule.canonical_owners, rule.owner_labels)
    for heading_line, heading_level, heading_text, body_lines in sections:
        is_legacy_exempt_section = any(
            ex_rel == rel and ex_sub in heading_text
            for ex_rel, ex_sub in rule.legacy_heading_exemptions
        )
        if heading_level >= 2 and rule.heading_pattern.search(heading_text):
            if not is_legacy_exempt_section:
                errors.append(
                    f"{rel}:{heading_line}: cross-level-topic-ownership lint: dedicated "
                    f"'{rule.display_name}' heading in Level {level_num} re-teaches foundational "
                    f"syntax; replace with a concise one-line contextual reminder linking to {owners_desc}"
                )
            continue

        if is_legacy_exempt_section:
            continue

        # Scan contiguous non-empty, non-table prose/bullet blocks for multi-line re-teaching.
        block_lines: List[Tuple[int, str]] = []

        def _check_teaching_block(lines_buf: List[Tuple[int, str]]) -> None:
            if len(lines_buf) < rule.multiline_teaching_min_lines:
                return
            non_reminder_hits = [
                (ln, ln_text)
                for ln, ln_text in lines_buf
                if rule.teaching_prose_pattern.search(ln_text)
                and not _is_contextual_one_line_reminder(ln_text, rule.canonical_owners)
            ]
            if not non_reminder_hits:
                return
            first_ln = non_reminder_hits[0][0]
            errors.append(
                f"{rel}:{first_ln}: cross-level-topic-ownership lint: multi-line "
                f"'{rule.display_name}' teaching block ({len(lines_buf)} lines) in Level {level_num} "
                f"re-teaches foundational syntax; replace with a concise one-line contextual "
                f"reminder linking to {owners_desc}"
            )

        for ln, raw_line in body_lines:
            stripped = raw_line.strip()
            if (
                not stripped
                or stripped.startswith("|")
                or "**خريطة الدرس:**" in stripped
                or "**المصادر:**" in stripped
            ):
                flush_block_buffer(block_lines, _check_teaching_block)
                continue
            block_lines.append((ln, stripped))
        flush_block_buffer(block_lines, _check_teaching_block)
