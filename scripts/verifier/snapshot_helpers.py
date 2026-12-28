"""Layer-0 pure path predicates, glob matching, and single-pass Markdown view parser for `verifier.snapshot`."""

from __future__ import annotations

import bisect
import dataclasses
import fnmatch
import pathlib
import re
from typing import Iterator, List, Optional, Tuple

FENCE_OPEN_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})([^\r\n]*)$")
_SNAPSHOT_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")


def filter_entries_under(
    entries: Tuple[Tuple[str, pathlib.Path], ...],
    all_paths: Tuple[pathlib.Path, ...],
    prefix_posix: str,
) -> Tuple[pathlib.Path, ...]:
    if not prefix_posix or prefix_posix == ".":
        return all_paths
    matched: List[pathlib.Path] = []
    idx = bisect.bisect_left(entries, (prefix_posix,))
    if idx < len(entries) and entries[idx][0] == prefix_posix:
        matched.append(entries[idx][1])
    slash_prefix = prefix_posix + "/"
    idx = bisect.bisect_left(entries, (slash_prefix,))
    n = len(entries)
    while idx < n:
        rel, path = entries[idx]
        if not rel.startswith(slash_prefix):
            break
        matched.append(path)
        idx += 1
    return tuple(matched)


def match_glob_rel(rel_posix: str, pattern: str) -> bool:
    """Match a relative POSIX path against a `Path.glob`-style pattern (including `**`)."""
    pat_parts = [p for p in pattern.split("/") if p]
    if not pat_parts:
        return False
    if len(pat_parts) == 1 and pat_parts[0] != "**":
        return "/" not in rel_posix and fnmatch.fnmatchcase(rel_posix, pat_parts[0])
    rel_parts = rel_posix.split("/")
    n_pat, n_rel = len(pat_parts), len(rel_parts)

    def _rec(pi: int, ri: int) -> bool:
        while pi < n_pat and ri < n_rel:
            if pat_parts[pi] == "**":
                return _rec(pi + 1, ri) or _rec(pi, ri + 1)
            if not fnmatch.fnmatchcase(rel_parts[ri], pat_parts[pi]):
                return False
            pi += 1
            ri += 1
        while pi < n_pat and pat_parts[pi] == "**":
            pi += 1
        return pi == n_pat and ri == n_rel

    return _rec(0, 0)


def iter_rel_tails_under(
    rels: Tuple[str, ...], root: pathlib.Path, prefix_posix: str
) -> Iterator[Tuple[str, pathlib.Path]]:
    if not prefix_posix or prefix_posix == ".":
        for r in rels:
            yield r, root / r
        return
    slash_prefix = prefix_posix + "/"
    cut = len(slash_prefix)
    idx = bisect.bisect_left(rels, slash_prefix)
    n = len(rels)
    while idx < n:
        r = rels[idx]
        if not r.startswith(slash_prefix):
            break
        yield r[cut:], root / r
        idx += 1


@dataclasses.dataclass(frozen=True)
class ParsedMarkdownView:
    """Immutable single-pass parsed Markdown view cached per file on `RepoSnapshot`."""

    rel_posix: str
    text: str
    lines: Tuple[str, ...]
    raw_fenced_blocks: Tuple[Tuple[int, int, str, str, int], ...]
    unclosed_fence_start: Optional[int]
    non_fenced_lines: Tuple[Tuple[int, str], ...]
    headings: Tuple[Tuple[int, int, str], ...]


def parse_markdown_view(rel_posix: str, text: str) -> ParsedMarkdownView:
    """Parse lines, fenced blocks, non-fenced lines, and headings in a single pass."""
    raw_lines = text.splitlines(keepends=True)
    plain_lines: List[str] = []
    raw_blocks: List[Tuple[int, int, str, str, int]] = []
    non_fenced: List[Tuple[int, str]] = []
    headings: List[Tuple[int, int, str]] = []
    in_fence, fence_char, fence_len, info, start_line = False, "", 0, "", 0
    body_lines: List[str] = []
    for idx, raw_line in enumerate(raw_lines, 1):
        line = raw_line.rstrip("\r\n")
        plain_lines.append(line)
        if not in_fence:
            m = FENCE_OPEN_RE.match(line)
            if m is not None and not (m.group(1)[0] == "`" and "`" in m.group(2)):
                fence_char, fence_len, info = m.group(1)[0], len(m.group(1)), m.group(2).strip()
                in_fence, start_line, body_lines = True, idx, []
                continue
            non_fenced.append((idx, line))
            hm = _SNAPSHOT_HEADING_RE.match(line.strip())
            if hm is not None:
                headings.append((idx, len(hm.group(1)), hm.group(2)))
        else:
            s = line.lstrip(" \t")
            if s.startswith(fence_char * fence_len) and s.lstrip(fence_char).strip(" \t") == "":
                raw_blocks.append((start_line, fence_len, info, "".join(body_lines), idx))
                in_fence = False
            else:
                body_lines.append(raw_line)
    return ParsedMarkdownView(
        rel_posix=rel_posix, text=text, lines=tuple(plain_lines),
        raw_fenced_blocks=tuple(raw_blocks),
        unclosed_fence_start=start_line if in_fence else None,
        non_fenced_lines=tuple(non_fenced), headings=tuple(headings),
    )
