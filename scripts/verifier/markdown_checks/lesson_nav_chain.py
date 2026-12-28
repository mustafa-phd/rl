"""Submodule `lesson_nav_chain` for `verifier.markdown_checks`.

Enforces bidirectional `**السابق:**` / `**التالي:**` navigation-chain continuity
across all curriculum lessons (`level-*/*.md`, excluding `README.md`).
"""

from __future__ import annotations

import pathlib
from typing import Dict, List, Optional, Sequence, Set, Tuple

from verifier.core import LEVEL_DIR_NUM_RE, collect_markdown_files, strip_fenced_blocks_for_links
from verifier.snapshot import snapshot_is_file, snapshot_read_text, get_active_snapshot, snapshot_rel_posix, snapshot_resolve

from .adjacent_fenced_blocks import _is_lesson_file

_FIRST_LESSON_REL = "level-01-foundations/01-cargo-variables-and-types.md"
_LAST_LESSON_REL = "level-20-network-edge-and-protocols/08-cloud-edge-queues-workflows-and-s3.md"
_PREV_MARKER = "**السابق:**"
_NEXT_MARKER = "**التالي:**"


def _advance_inline_code(text: str, start: int) -> int:
    """Given `text[start] == '`'`, return index just after the matching closing backticks."""
    n = len(text)
    tick_len = 0
    while start + tick_len < n and text[start + tick_len] == "`":
        tick_len += 1
    idx = start + tick_len
    while idx < n:
        if text[idx] == "`":
            close_len = 0
            while idx + close_len < n and text[idx + close_len] == "`":
                close_len += 1
            if close_len == tick_len:
                return idx + close_len
            idx += close_len
            continue
        idx += 1
    return start + tick_len


def _split_top_level_pipes(line: str) -> List[str]:
    """Split a Markdown line on `|` outside inline code spans and `[...]` / `(...)` groups."""
    segments: List[str] = []
    start = 0
    idx = 0
    n = len(line)
    bracket_depth = 0
    paren_depth = 0
    while idx < n:
        ch = line[idx]
        if ch == "\\" and idx + 1 < n:
            idx += 2
            continue
        if ch == "`":
            idx = _advance_inline_code(line, idx)
            continue
        if ch == "[":
            bracket_depth += 1
        elif ch == "]" and bracket_depth > 0:
            bracket_depth -= 1
        elif ch == "(":
            paren_depth += 1
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
        elif ch == "|" and bracket_depth == 0 and paren_depth == 0:
            segments.append(line[start:idx])
            start = idx + 1
        idx += 1
    segments.append(line[start:])
    return segments


def _extract_markdown_links(segment: str) -> List[str]:
    """Extract Markdown link targets `[label](target)` handling backticks and nested brackets."""
    targets: List[str] = []
    idx = 0
    n = len(segment)
    while idx < n:
        ch = segment[idx]
        if ch == "\\" and idx + 1 < n:
            idx += 2
            continue
        if ch == "`":
            idx = _advance_inline_code(segment, idx)
            continue
        if ch == "[":
            depth = 1
            j = idx + 1
            while j < n and depth > 0:
                c = segment[j]
                if c == "\\" and j + 1 < n:
                    j += 2
                    continue
                if c == "`":
                    j = _advance_inline_code(segment, j)
                    continue
                if c == "[":
                    depth += 1
                elif c == "]":
                    depth -= 1
                j += 1
            if depth == 0 and j < n and segment[j] == "(":
                k = j + 1
                pdepth = 1
                while k < n and pdepth > 0:
                    c = segment[k]
                    if c == "\\" and k + 1 < n:
                        k += 2
                        continue
                    if c == "(":
                        pdepth += 1
                    elif c == ")":
                        pdepth -= 1
                    k += 1
                if pdepth == 0:
                    raw_target = segment[j + 1 : k - 1].strip()
                    if raw_target:
                        targets.append(raw_target)
                    idx = k
                    continue
        idx += 1
    return targets


def _find_marker_outside_code(segment: str, marker: str) -> Optional[int]:
    """Return the first index of `marker` outside inline code spans, or None."""
    idx = 0
    n = len(segment)
    mlen = len(marker)
    while idx <= n - mlen:
        ch = segment[idx]
        if ch == "\\" and idx + 1 < n:
            idx += 2
            continue
        if ch == "`":
            idx = _advance_inline_code(segment, idx)
            continue
        if segment.startswith(marker, idx):
            return idx
        idx += 1
    return None


def _resolve_nav_target(
    raw_target: str,
    lesson_path: pathlib.Path,
    resolved_root: pathlib.Path,
) -> Optional[str]:
    """Normalize a Markdown relative link target to a repo-relative POSIX path."""
    token = raw_target.split()[0].strip("<>")
    path_part = token.split("#", 1)[0].split("?", 1)[0].strip()
    if not path_part or "://" in path_part or path_part.startswith(("mailto:", "#")):
        return None
    try:
        resolved = snapshot_resolve(lesson_path.parent / path_part)
        return (_s.rel_posix(resolved) if (_s := get_active_snapshot(resolved_root)) is not None else snapshot_rel_posix(resolved, resolved_root))
    except ValueError:
        return None


def _parse_lesson_nav_links(
    md_file: pathlib.Path,
    text: str,
    resolved_root: pathlib.Path,
) -> Tuple[List[Tuple[int, Optional[str]]], List[Tuple[int, Optional[str]]]]:
    """Return `(prev_entries, next_entries)` as `(line_no, resolved_target_or_none)` lists."""
    prev_entries: List[Tuple[int, Optional[str]]] = []
    next_entries: List[Tuple[int, Optional[str]]] = []
    for line_no, line in strip_fenced_blocks_for_links(text):
        if _PREV_MARKER not in line and _NEXT_MARKER not in line:
            continue
        for seg in _split_top_level_pipes(line):
            for marker, bucket in ((_PREV_MARKER, prev_entries), (_NEXT_MARKER, next_entries)):
                pos = _find_marker_outside_code(seg, marker)
                if pos is None:
                    continue
                after = seg[pos + len(marker) :]
                links = _extract_markdown_links(after)
                if not links:
                    bucket.append((line_no, None))
                else:
                    for raw_target in links:
                        bucket.append(
                            (line_no, _resolve_nav_target(raw_target, md_file, resolved_root))
                        )
    return prev_entries, next_entries


def _check_chain_reachability(
    lesson_rels: Sequence[str],
    lesson_set: Set[str],
    prev_map: Dict[str, Optional[str]],
    next_map: Dict[str, Optional[str]],
    errors: List[str],
) -> None:
    """Verify full forward and backward reachability across all lessons."""
    heads = [rel for rel in lesson_rels if prev_map.get(rel) not in lesson_set]
    tails = [rel for rel in lesson_rels if next_map.get(rel) not in lesson_set]

    if len(heads) == 1:
        visited_fwd: Set[str] = set()
        curr: Optional[str] = heads[0]
        while curr is not None and curr in lesson_set and curr not in visited_fwd:
            visited_fwd.add(curr)
            curr = next_map.get(curr)
        for rel in lesson_rels:
            if rel not in visited_fwd:
                errors.append(
                    f"{rel}: nav-chain lint: lesson is unreachable from forward traversal "
                    f"starting at '{heads[0]}'"
                )
    elif len(heads) == 0:
        errors.append(
            "nav-chain lint: no start lesson found (every lesson defines a `**السابق:**` link; "
            "possible navigation cycle)"
        )

    if len(tails) == 1:
        visited_bwd: Set[str] = set()
        curr = tails[0]
        while curr is not None and curr in lesson_set and curr not in visited_bwd:
            visited_bwd.add(curr)
            curr = prev_map.get(curr)
        for rel in lesson_rels:
            if rel not in visited_bwd:
                errors.append(
                    f"{rel}: nav-chain lint: lesson is unreachable from backward traversal "
                    f"starting at '{tails[0]}'"
                )
    elif len(tails) == 0:
        errors.append(
            "nav-chain lint: no terminal lesson found (every lesson defines a `**التالي:**` link "
            "to another lesson; possible navigation cycle)"
        )


def _partition_contiguous_level_runs(
    lessons: Sequence[Tuple[str, pathlib.Path]],
) -> List[List[Tuple[str, pathlib.Path]]]:
    """Group numbered curriculum lessons into a single unified cross-level navigation chain."""
    numbered: List[Tuple[int, Tuple[str, pathlib.Path]]] = []
    unnumbered: List[Tuple[str, pathlib.Path]] = []
    for item in lessons:
        top = item[0].split("/", 1)[0]
        m = LEVEL_DIR_NUM_RE.match(top)
        if m:
            numbered.append((int(m.group(1)), item))
        else:
            unnumbered.append(item)
    runs: List[List[Tuple[str, pathlib.Path]]] = []
    if numbered:
        numbered.sort(key=lambda pair: (pair[0], pair[1][0]))
        runs.append([item for _, item in numbered])
    if unnumbered:
        runs.append(unnumbered)
    return runs


def _is_valid_external_level_lesson(
    rel: str, target: Optional[str], resolved_root: pathlib.Path, scoped: bool
) -> bool:
    """Return True when `scoped` is True and `target` is an existing lesson file in another level."""
    if not scoped or not target or target == rel:
        return False
    target_rel = pathlib.PurePosixPath(target)
    rel_path = pathlib.PurePosixPath(rel)
    return (
        _is_lesson_file(target_rel)
        and bool(target_rel.parts)
        and bool(rel_path.parts)
        and target_rel.parts[0] != rel_path.parts[0]
        and snapshot_is_file(resolved_root / target_rel)
    )


def _verify_single_nav_chain(
    lessons: Sequence[Tuple[str, pathlib.Path]],
    resolved_root: pathlib.Path,
    errors: List[str],
    *,
    scoped: bool = False,
) -> None:
    if len(lessons) < 2:
        return
    lesson_rels = [rel for rel, _ in lessons]
    lesson_set = set(lesson_rels)
    has_canonical_first = _FIRST_LESSON_REL in lesson_set
    has_canonical_last = _LAST_LESSON_REL in lesson_set

    prev_map: Dict[str, Optional[str]] = {}
    next_map: Dict[str, Optional[str]] = {}

    for rel, md_file in lessons:
        text = snapshot_read_text(md_file)
        prev_entries, next_entries = _parse_lesson_nav_links(md_file, text, resolved_root)

        if len(prev_entries) > 1:
            errors.append(
                f"{rel}:{prev_entries[1][0]}: nav-chain lint: duplicate `**السابق:**` footer link "
                f"(first seen at line {prev_entries[0][0]})"
            )
        if len(next_entries) > 1:
            errors.append(
                f"{rel}:{next_entries[1][0]}: nav-chain lint: duplicate `**التالي:**` footer link "
                f"(first seen at line {next_entries[0][0]})"
            )

        prev_target: Optional[str] = None
        if prev_entries:
            ln, target = prev_entries[0]
            if (
                target is None
                or target == rel
                or (
                    target not in lesson_set
                    and not _is_valid_external_level_lesson(rel, target, resolved_root, scoped)
                )
            ):
                errors.append(
                    f"{rel}:{ln}: nav-chain lint: invalid `**السابق:**` target "
                    f"'{target or ''}' (expected another lesson file)"
                )
            else:
                prev_target = target
        prev_map[rel] = prev_target

        next_target: Optional[str] = None
        if next_entries:
            ln, target = next_entries[0]
            allow_readme = (rel == _LAST_LESSON_REL) if has_canonical_last else (target == "README.md")
            if target == "README.md" and allow_readme:
                next_target = "README.md"
            elif (
                target is None
                or target == rel
                or (
                    target not in lesson_set
                    and not _is_valid_external_level_lesson(rel, target, resolved_root, scoped)
                )
            ):
                errors.append(
                    f"{rel}:{ln}: nav-chain lint: invalid `**التالي:**` target "
                    f"'{target or ''}' (expected another lesson file)"
                )
            else:
                next_target = target
        else:
            errors.append(
                f"{rel}: nav-chain lint: missing `**التالي:**` footer link"
            )
        next_map[rel] = next_target

    incoming_next: Dict[str, List[str]] = {rel: [] for rel in lesson_rels}
    for rel, target in next_map.items():
        if target in incoming_next:
            incoming_next[target].append(rel)

    missing_prev = [rel for rel in lesson_rels if prev_map[rel] is None]
    for rel in missing_prev:
        if has_canonical_first:
            if rel != _FIRST_LESSON_REL:
                errors.append(
                    f"{rel}: nav-chain lint: missing `**السابق:**` footer link"
                )
        elif len(missing_prev) > 1 or incoming_next[rel]:
            errors.append(
                f"{rel}: nav-chain lint: missing `**السابق:**` footer link"
            )

    for rel in lesson_rels:
        nxt = next_map[rel]
        if nxt is not None and nxt in lesson_set and prev_map.get(nxt) != rel:
            errors.append(
                f"{rel}: nav-chain lint: bidirectional asymmetry — `**التالي:**` points to "
                f"'{nxt}', but '{nxt}' sets `**السابق:**` to '{prev_map.get(nxt) or '(missing)'}'"
            )
        prv = prev_map[rel]
        if prv is not None and prv in lesson_set and next_map.get(prv) != rel:
            errors.append(
                f"{rel}: nav-chain lint: bidirectional asymmetry — `**السابق:**` points to "
                f"'{prv}', but '{prv}' sets `**التالي:**` to '{next_map.get(prv) or '(missing)'}'"
            )

    _check_chain_reachability(lesson_rels, lesson_set, prev_map, next_map, errors)


def verify_lesson_nav_chain(
    repo_root: pathlib.Path,
    errors: List[str],
    lesson_files: Optional[Sequence[pathlib.Path]] = None,
) -> None:
    """Verify bidirectional `**السابق:**` / `**التالي:**` footer continuity across all lessons."""
    if lesson_files is None:
        _, candidate_lessons = collect_markdown_files(repo_root)
    else:
        candidate_lessons = list(lesson_files)

    resolved_root = snapshot_resolve(repo_root)
    lessons: List[Tuple[str, pathlib.Path]] = []
    for md_file in candidate_lessons:
        if not snapshot_is_file(md_file):
            continue
        rel = pathlib.PurePosixPath((_s.rel_posix(md_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(md_file, repo_root)))
        if not _is_lesson_file(rel):
            continue
        lessons.append((rel.as_posix(), md_file))

    if len(lessons) < 2:
        return

    lessons.sort(key=lambda item: item[0])
    for run in _partition_contiguous_level_runs(lessons):
        _verify_single_nav_chain(run, resolved_root, errors, scoped=(lesson_files is not None))
