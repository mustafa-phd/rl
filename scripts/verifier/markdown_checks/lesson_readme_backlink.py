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
from verifier.snapshot import ParsedMarkdownDoc, is_course_lesson_path, snapshot_is_file, snapshot_read_text, get_active_snapshot, snapshot_rel_posix, get_parsed_markdown_doc


def verify_lesson_readme_backlink(
    file_path: pathlib.Path, text: str, repo_root: pathlib.Path, errors: List[str],
    *, rel_posix: Optional[str] = None, doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Require every course lesson (`level-*/*.md` and `principal-judgment/*.md`) to link to sibling `README.md`."""
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    if not is_course_lesson_path(rel):
        return
    if not snapshot_is_file(file_path.parent / "README.md"):
        return

    for _line_no, line in (doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)):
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


def _get_cached_block_shingle_data(
    body: str,
    shingle_cache: Optional[Dict[str, Tuple[int, str, int, frozenset[Tuple[str, ...]]]]],
) -> Tuple[int, str, int, frozenset[Tuple[str, ...]]]:
    """Return `(non_empty_line_count, norm_digest, token_count, 5gram_shingles)` with snapshot caching."""
    if shingle_cache is not None and (cached := shingle_cache.get(body)) is not None:
        return cached
    norm_lines = normalize_rust_block_lines(body)
    norm_text = "\n".join(norm_lines)
    digest = hashlib.sha256(norm_text.encode("utf-8")).hexdigest()
    code_tokens = _POSITIVE_BLOCK_TOKEN_RE.findall(norm_text)
    if len(code_tokens) >= 5:
        shingles = frozenset(
            zip(
                code_tokens,
                code_tokens[1:],
                code_tokens[2:],
                code_tokens[3:],
                code_tokens[4:],
            )
        )
    else:
        shingles = frozenset()
    result = (len(norm_lines), digest, len(code_tokens), shingles)
    if shingle_cache is not None:
        shingle_cache[body] = result
    return result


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

    active_snap = get_active_snapshot(repo_root)
    shingle_cache = (
        active_snap.get_cache("_positive_block_shingles") if active_snap is not None else None
    )
    entries: List[Tuple[str, str, int, int, str, frozenset[Tuple[str, ...]]]] = []
    for md_file in resolved_lessons:
        if not snapshot_is_file(md_file):
            continue
        rel_path = pathlib.PurePosixPath((active_snap.rel_posix(md_file) if active_snap is not None else snapshot_rel_posix(md_file, repo_root)))
        if not is_course_lesson_path(rel_path):
            continue
        level_dir = rel_path.parts[0]
        rel = rel_path.as_posix()
        text = snapshot_read_text(md_file)
        for block in get_parsed_markdown_doc(md_file, text).code_blocks:
            tokens = block.info_tokens
            if not tokens or tokens[0] != "rust":
                continue
            line_count, digest, _tok_count, shingles = _get_cached_block_shingle_data(
                block.body, shingle_cache
            )
            if line_count < min_normalized_lines:
                continue
            entries.append((level_dir, rel, block.line_no, line_count, digest, shingles))

    skip = _skip_pairs or set()
    by_digest: Dict[str, List[int]] = defaultdict(list)
    shingle_to_entries: Dict[Tuple[str, ...], List[int]] = defaultdict(list)
    for idx, (_lvl, _rel, _ln, _cnt, digest, shingles) in enumerate(entries):
        by_digest[digest].append(idx)
        for sh in shingles:
            shingle_to_entries[sh].append(idx)

    for i, (lvl_a, rel_a, line_a, _count_a, hash_a, shingles_a) in enumerate(entries):
        exact_js: Set[int] = set()
        for j in by_digest[hash_a]:
            if j <= i:
                continue
            lvl_b, rel_b, line_b, count_b, _hash_b, _shingles_b = entries[j]
            if lvl_a == lvl_b:
                continue
            if (rel_a, line_a, rel_b, line_b) in skip or (rel_b, line_b, rel_a, line_a) in skip:
                continue
            exact_js.add(j)
            errors.append(
                f"{rel_b}:{line_b}: cross-level-duplicate-rust lint: normalized Rust block "
                f"({count_b} lines >= {min_normalized_lines}) is identical to "
                f"{rel_a}:{line_a} ({lvl_a}); consolidate shared engines into a workspace crate "
                "and link across levels"
            )
        if not shingles_a:
            continue
        overlap_counts: Dict[int, int] = defaultdict(int)
        for sh in shingles_a:
            bucket = shingle_to_entries[sh]
            if len(bucket) < 2:
                continue
            for j in bucket:
                if j > i and j not in exact_js:
                    overlap_counts[j] += 1
        len_a = len(shingles_a)
        for j in sorted(overlap_counts):
            lvl_b, rel_b, line_b, count_b, _hash_b, shingles_b = entries[j]
            if lvl_a == lvl_b:
                continue
            if (rel_a, line_a, rel_b, line_b) in skip or (rel_b, line_b, rel_a, line_a) in skip:
                continue
            inter = overlap_counts[j]
            sim = inter / (len_a + len(shingles_b) - inter)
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

    active_snap = get_active_snapshot(repo_root)
    shingle_cache = (
        active_snap.get_cache("_positive_block_shingles") if active_snap is not None else None
    )
    indexed: List[Tuple[str, int, frozenset[Tuple[str, ...]]]] = []
    for md_file in resolved_lessons:
        if not snapshot_is_file(md_file):
            continue
        rel = (active_snap.rel_posix(md_file) if active_snap is not None else snapshot_rel_posix(md_file, repo_root))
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
            line_count, _digest, tok_count, shingles = _get_cached_block_shingle_data(
                block.body, shingle_cache
            )
            if line_count < min_lines or tok_count < min_tokens or not shingles:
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
            bucket = shingle_to_blocks[sh]
            if len(bucket) < 2:
                continue
            for j in bucket:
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


_UPPER_INTRA_GATE_LEVELS = frozenset({
    "level-07-unsafe-ffi-and-miri", "level-08-performance-profiling-simd", "level-09-networking-crypto-and-pqc",
    "level-10-os-nostd-and-ebpf", "level-11-reverse-engineering-and-hardening", "level-12-formal-verification-and-capstone",
    "level-20-network-edge-and-protocols", "principal-judgment",
})
_INTRA_TYPE_DEF_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?(struct|enum|trait)\s+([A-Za-z_]\w*)\b", re.M)
_INTRA_TOP_FN_RE = re.compile(r"^(?:pub(?:\([^)]*\))?\s+)?(?:(?:const|async|unsafe)\s+)*fn\s+([A-Za-z_]\w*)\b", re.M)
_INTRA_DEF_IGNORE = frozenset({"main", "new", "default", "from", "into", "drop", "fmt", "Sealed", "run"})
_LEGACY_REDEF_EXEMPT_FILES: frozenset[str] = frozenset()
_LEGACY_REDEF_EXEMPT_SYMS: Dict[str, frozenset[str]] = {}
_QUIC_IMPL_CHALLENGED_RE = re.compile(r"\bimpl\s+QuicPathMigration\s*<\s*PathChallenged\s*>\s*\{")
_QUIC_RET_VALIDATED_RE = re.compile(r"->\s*(?:Result\s*<\s*)?QuicPathMigration\s*<\s*PathValidated\s*>")
_SPI_READ_SENSOR_SIG_RE = re.compile(r"\bfn\s+read_sensor_reg\b[^{]*")
_SEALED_TRAIT_DEF_RE = re.compile(r"\btrait\s+Sealed\b")
_SEALED_TRAIT_IMPL_RE = re.compile(r"\bimpl\b[^{]*\bSealed\s+for\b")


def _section_and_details_state(doc: ParsedMarkdownDoc) -> Tuple[List[int], List[Tuple[int, int]]]:
    sec_lines, details_ranges, open_ln = [], [], None
    for ln, raw in doc.non_fenced_lines:
        s = raw.lstrip()
        if s.startswith("## "):
            sec_lines.append(ln)
        if "<details" in s and open_ln is None:
            open_ln = ln
        if "</details>" in s and open_ln is not None:
            details_ranges.append((open_ln, ln))
            open_ln = None
    if open_ln is not None:
        details_ranges.append((open_ln, len(doc.lines) + 1))
    return sec_lines, details_ranges


def verify_upper_lesson_intra_duplication_and_guards(
    file_path: pathlib.Path, text: str, repo_root: pathlib.Path, errors: List[str],
    *, rel_posix: Optional[str] = None, doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce intra-lesson anti-duplication (Levels 7-12, 20, principal-judgment) and upper-lesson regression guards."""
    active_snap = get_active_snapshot(repo_root)
    rel = rel_posix or (active_snap.rel_posix(file_path) if active_snap is not None else snapshot_rel_posix(file_path, repo_root))
    rel_path = pathlib.PurePosixPath(rel)
    if not is_course_lesson_path(rel_path) or rel_path.parts[0] not in _UPPER_INTRA_GATE_LEVELS:
        return
    shingle_cache = active_snap.get_cache("_positive_block_shingles") if active_snap is not None else None
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    h2_lines, details_ranges = _section_and_details_state(parsed)
    exempt_syms = _LEGACY_REDEF_EXEMPT_SYMS.get(rel, frozenset())
    for ln, raw in parsed.non_fenced_lines:
        if "Future::drop" in raw:
            errors.append(f"{rel}:{ln}: future-drop-misnomer lint: `Future` has no `drop` method; refer to `Drop::drop` for a cancelled `Future`")

    blocks_data: List[Tuple[int, int, bool, int, frozenset[Tuple[str, ...]], Set[Tuple[str, str]]]] = []
    for block in parsed.code_blocks:
        tokens = block.info_tokens
        if not tokens or tokens[0] != "rust" or "ignore" in tokens or classify_block(block)[0] in ("compile_fail", "runtime_fail"):
            continue
        masked = lex_rust2024_via_audit(block.body).masked_code
        if _SEALED_TRAIT_DEF_RE.search(masked) and not _SEALED_TRAIT_IMPL_RE.search(masked):
            errors.append(f"{rel}:{block.line_no}: uninhabited-sealed-trait lint: block defines `trait Sealed` without any `impl Sealed for ...`, leaving bounded types uninhabited")
        line_count, _, _, shingles = _get_cached_block_shingle_data(block.body, shingle_cache)
        defs = {(k, n) for k, n in _INTRA_TYPE_DEF_RE.findall(masked) if n not in _INTRA_DEF_IGNORE}
        defs |= {("fn", n) for n in _INTRA_TOP_FN_RE.findall(masked) if n not in _INTRA_DEF_IGNORE}
        sec = sum(1 for h2_ln in h2_lines if h2_ln <= block.line_no)
        in_details = any(lo <= block.line_no <= hi for lo, hi in details_ranges)
        blocks_data.append((block.line_no, sec, in_details, line_count, shingles, defs))

        if rel == "level-20-network-edge-and-protocols/03-transport-tcp-udp-and-quic.md":
            for m in _QUIC_IMPL_CHALLENGED_RE.finditer(masked):
                tail = masked[m.end() : m.end() + 600]
                if _QUIC_RET_VALIDATED_RE.search(tail) and "ct_eq_8" not in tail and "ConstantTimeEq" not in tail:
                    errors.append(f"{rel}:{block.line_no}: quic-path-migration-bypass lint: `QuicPathMigration<PathChallenged>` must not return `QuicPathMigration<PathValidated>` without token verification")
        if rel == "level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md" and (sig_m := _SPI_READ_SENSOR_SIG_RE.search(masked)) is not None:
            sig = sig_m.group(0)
            has_ops = all(op in masked for op in ("Operation::Write", "Operation::DelayNs", "Operation::Read"))
            if re.search(r"\b_reg\s*:", sig) or "Result<" not in sig or not has_ops:
                errors.append(f"{rel}:{block.line_no}: spi-read-sensor-reg-stub lint: `read_sensor_reg` snippet must use `reg: u8`, return `Result<...>`, and exercise `Operation::Write`/`DelayNs`/`Read`")

    for i, (line_a, sec_a, det_a, cnt_a, sh_a, defs_a) in enumerate(blocks_data):
        if i + 1 < len(blocks_data):
            line_b, sec_b, _, _, _, defs_b = blocks_data[i + 1]
            shared = sorted((k, n) for (k, n) in (defs_a & defs_b) if n not in exempt_syms)
            if sec_a == sec_b and shared and rel not in _LEGACY_REDEF_EXEMPT_FILES:
                names = ", ".join(f"`{k} {n}`" for k, n in shared[:4])
                errors.append(
                    f"{rel}:{line_b}: intra-lesson-redefinition lint: consecutive Rust block redefines "
                    f"{names} already defined at {rel}:{line_a}; define each type/helper once"
                )
        for j in range(i + 1, len(blocks_data)):
            line_b, _, det_b, cnt_b, sh_b, _ = blocks_data[j]
            min_sh = min(len(sh_a), len(sh_b))
            if min(cnt_a, cnt_b) < 10 or min_sh < 20:
                continue
            containment = len(sh_a & sh_b) / min_sh
            if containment >= (0.70 if (det_a or det_b) else 0.85):
                errors.append(
                    f"{rel}:{line_b}: intra-lesson-duplicate-rust lint: Rust block overlaps {containment:.0%} "
                    f"with {rel}:{line_a} (5-gram shingle containment); consolidate into a single canonical module"
                )

