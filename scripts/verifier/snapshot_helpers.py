"""Layer-0 pure path predicates, glob matching, and single-pass Markdown view parser for `verifier.snapshot`."""

from __future__ import annotations

import bisect
import dataclasses
import fnmatch
import hashlib
import os
import pathlib
import re
from typing import AbstractSet, Dict, Iterator, List, Optional, Sequence, Tuple

FENCE_OPEN_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})([^\r\n]*)$")
_SNAPSHOT_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
HEADING_LINE_RE = _SNAPSHOT_HEADING_RE


@dataclasses.dataclass(frozen=True, slots=True)
class SnapshotFile:
    """Lightweight snapshot-backed file reference with precomputed relative POSIX path."""

    path: pathlib.Path
    rel_posix: str
    suffix: str


def digest_text(text: str) -> bytes:
    """Return compact SHA-256 digest bytes for keying ad-hoc text caches."""
    return hashlib.sha256(text.encode("utf-8")).digest()


def build_dir_children(
    root: pathlib.Path,
    all_files_rel: Sequence[str],
    all_dirs_rel: Sequence[str],
) -> Dict[str, Tuple[pathlib.Path, ...]]:
    """Build a `{parent_rel_posix: sorted_child_paths}` index from snapshot rels."""
    buckets: Dict[str, List[str]] = {".": []}
    for rel in all_dirs_rel:
        buckets.setdefault(rel, [])
        parent = rel.rsplit("/", 1)[0] if "/" in rel else "."
        buckets.setdefault(parent, []).append(rel)
    for rel in all_files_rel:
        parent = rel.rsplit("/", 1)[0] if "/" in rel else "."
        buckets.setdefault(parent, []).append(rel)
    return {
        parent: tuple(root / child for child in sorted(children))
        for parent, children in buckets.items()
    }


SKIP_DIR_NAMES = frozenset({".git", "target", "__pycache__", ".pytest_cache"})
_NON_NUMBERED_COURSE_TRACKS = frozenset({"principal-judgment"})


def is_course_track_dir(dir_name: str) -> bool:
    """Return True if `dir_name` is a course track directory (`level-*` or `principal-judgment`)."""
    return dir_name.startswith("level-") or dir_name in _NON_NUMBERED_COURSE_TRACKS


def is_course_lesson_path(rel: pathlib.PurePath) -> bool:
    """Return True for two-part course lesson Markdown paths (`<track>/<lesson>.md`, excluding `README.md`)."""
    return len(rel.parts) == 2 and is_course_track_dir(rel.parts[0]) and rel.suffix == ".md" and rel.name != "README.md"


def is_course_track_readme(rel: pathlib.PurePath) -> bool:
    """Return True for a course track README (`<track>/README.md`)."""
    return len(rel.parts) == 2 and is_course_track_dir(rel.parts[0]) and rel.name == "README.md"


def is_numbered_level_lesson_path(rel: pathlib.PurePath) -> bool:
    """Return True for numbered linear-chain lesson paths (`level-*/*.md`, excluding `README.md`)."""
    return is_course_lesson_path(rel) and rel.parts[0] not in _NON_NUMBERED_COURSE_TRACKS


def is_extended_teaching_markdown_path(rel: pathlib.PurePath) -> bool:
    """Return True for course lessons plus teaching guides under `capstones/` and `principal-judgment/exercises/`."""
    if is_course_lesson_path(rel):
        return True
    if rel.suffix != ".md" or not rel.parts:
        return False
    return rel.parts[0] == "capstones" or (
        len(rel.parts) >= 3 and rel.parts[0] == "principal-judgment" and rel.parts[1] == "exercises"
    )


def walk_dir_filtered(
    dir_path: pathlib.Path, *, suffix: Optional[str] = None, name: Optional[str] = None,
    exclude_dirs: AbstractSet[str] = frozenset(), skip_hidden_dirs: bool = False,
) -> List[pathlib.Path]:
    """Fallback single-pass walk for isolated temporary directories outside an active snapshot."""
    if not dir_path.is_dir():
        return []
    found: List[pathlib.Path] = []
    skip_names = SKIP_DIR_NAMES | exclude_dirs
    for dp, dnames, fnames in os.walk(dir_path):
        dnames[:] = sorted(d for d in dnames if d not in skip_names and not (skip_hidden_dirs and d.startswith(".")))
        base = pathlib.Path(dp)
        for fn in sorted(fnames):
            if (name is not None and fn != name) or (suffix is not None and not fn.endswith(suffix)):
                continue
            fp = base / fn
            if fp.is_file():
                found.append(fp)
    found.sort()
    return found


def walk_dirs_filtered(dir_path: pathlib.Path) -> List[Tuple[str, pathlib.Path]]:
    """Fallback directory walk for isolated temporary directories outside an active snapshot."""
    if not dir_path.is_dir():
        return []
    found: List[Tuple[str, pathlib.Path]] = []
    for dp, dnames, _ in os.walk(dir_path):
        dnames[:] = sorted(d for d in dnames if d not in SKIP_DIR_NAMES)
        base = pathlib.Path(dp)
        for d in dnames:
            sub = base / d
            found.append((sub.relative_to(dir_path).as_posix(), sub))
    found.sort()
    return found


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
