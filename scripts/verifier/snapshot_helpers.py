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
_FENCE_INFO_SPLIT_RE = re.compile(r"[,\s]+")


def parse_fence_info_tokens(info: str) -> List[str]:
    """Tokenize a Markdown code fence info string on commas and whitespace."""
    return [tok.strip().lower() for tok in _FENCE_INFO_SPLIT_RE.split(info) if tok.strip()]


def is_rust_fence_info(info: str) -> bool:
    """Return True if a Markdown code fence info string denotes a Rust block."""
    tokens = parse_fence_info_tokens(info)
    return bool(tokens and tokens[0] == "rust")


@dataclasses.dataclass(frozen=True, slots=True)
class CodeBlock:
    """Immutable fenced code block extracted during single-pass Markdown parsing."""

    file_path: pathlib.Path
    line_no: int
    fence_len: int
    info: str
    body: str
    end_line: int = 0
    rel_posix: str = ""

    @property
    def info_tokens(self) -> List[str]:
        return parse_fence_info_tokens(self.info)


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


@dataclasses.dataclass(frozen=True, slots=True)
class ParsedMarkdownDoc:
    """Immutable single-pass parsed Markdown IR cached per file on `RepoSnapshot`."""

    rel_posix: str
    file_path: pathlib.Path
    text: str
    lines: Tuple[str, ...]
    raw_fenced_blocks: Tuple[Tuple[int, int, str, str, int], ...]
    code_blocks: Tuple[CodeBlock, ...]
    rust_blocks: Tuple[CodeBlock, ...]
    unclosed_fence_start: Optional[int]
    non_fenced_lines: Tuple[Tuple[int, str], ...]
    non_fence_prose_ranges: Tuple[Tuple[int, int], ...]
    headings: Tuple[Tuple[int, int, str], ...]
    heading_spans: Tuple[Tuple[int, int, int, str], ...]
    summary_tag_positions: Tuple[Tuple[int, str], ...]
    fence_delim_lines: frozenset[int]
    fenced_line_numbers: frozenset[int]

    def with_path(self, file_path: pathlib.Path, rel_posix: Optional[str] = None) -> "ParsedMarkdownDoc":
        """Return a view bound to `file_path` (reusing parsed structures without re-scanning)."""
        target_rel = self.rel_posix if rel_posix is None else rel_posix
        if self.file_path == file_path and self.rel_posix == target_rel:
            return self
        blocks = tuple(
            CodeBlock(
                file_path=file_path,
                line_no=b.line_no,
                fence_len=b.fence_len,
                info=b.info,
                body=b.body,
                end_line=b.end_line,
                rel_posix=target_rel,
            )
            for b in self.code_blocks
        )
        rust = tuple(b for b in blocks if is_rust_fence_info(b.info))
        return ParsedMarkdownDoc(
            rel_posix=target_rel,
            file_path=file_path,
            text=self.text,
            lines=self.lines,
            raw_fenced_blocks=self.raw_fenced_blocks,
            code_blocks=blocks,
            rust_blocks=rust,
            unclosed_fence_start=self.unclosed_fence_start,
            non_fenced_lines=self.non_fenced_lines,
            non_fence_prose_ranges=self.non_fence_prose_ranges,
            headings=self.headings,
            heading_spans=self.heading_spans,
            summary_tag_positions=self.summary_tag_positions,
            fence_delim_lines=self.fence_delim_lines,
            fenced_line_numbers=self.fenced_line_numbers,
        )


ParsedMarkdownView = ParsedMarkdownDoc


def parse_markdown_doc(
    rel_posix: str,
    text: str,
    file_path: Optional[pathlib.Path] = None,
) -> ParsedMarkdownDoc:
    """Parse lines, CodeBlocks, headings/spans, prose ranges, and `<summary>` tags in one pass."""
    raw_lines = text.splitlines(keepends=True)
    block_path = file_path if file_path is not None else pathlib.Path(rel_posix)
    plain_lines: List[str] = []
    raw_blocks: List[Tuple[int, int, str, str, int]] = []
    code_blocks: List[CodeBlock] = []
    rust_blocks: List[CodeBlock] = []
    non_fenced: List[Tuple[int, str]] = []
    prose_ranges: List[Tuple[int, int]] = []
    headings: List[Tuple[int, int, str]] = []
    summary_tags: List[Tuple[int, str]] = []
    fence_delims: set[int] = set()
    fenced_lines: set[int] = set()
    in_fence, fence_char, fence_len, info, start_line = False, "", 0, "", 0
    prose_start: Optional[int] = None
    body_lines: List[str] = []
    for idx, raw_line in enumerate(raw_lines, 1):
        line = raw_line.rstrip("\r\n")
        plain_lines.append(line)
        if not in_fence:
            m = FENCE_OPEN_RE.match(line)
            if m is not None and not (m.group(1)[0] == "`" and "`" in m.group(2)):
                if prose_start is not None:
                    prose_ranges.append((prose_start, idx - 1))
                    prose_start = None
                fence_char, fence_len, info = m.group(1)[0], len(m.group(1)), m.group(2).strip()
                in_fence, start_line, body_lines = True, idx, []
                fence_delims.add(idx)
                continue
            if prose_start is None:
                prose_start = idx
            non_fenced.append((idx, line))
            hm = _SNAPSHOT_HEADING_RE.match(line.strip())
            if hm is not None:
                headings.append((idx, len(hm.group(1)), hm.group(2)))
            low = line.lower()
            has_open = "<summary" in low
            has_close = "</summary>" in low
            if has_open and has_close:
                summary_tags.append((idx, "both"))
            elif has_open:
                summary_tags.append((idx, "open"))
            elif has_close:
                summary_tags.append((idx, "close"))
        else:
            s = line.lstrip(" \t")
            if s.startswith(fence_char * fence_len) and s.lstrip(fence_char).strip(" \t") == "":
                body = "".join(body_lines)
                raw_blocks.append((start_line, fence_len, info, body, idx))
                cb = CodeBlock(
                    file_path=block_path,
                    line_no=start_line,
                    fence_len=fence_len,
                    info=info,
                    body=body,
                    end_line=idx,
                    rel_posix=rel_posix or None,
                )
                code_blocks.append(cb)
                if is_rust_fence_info(info):
                    rust_blocks.append(cb)
                fence_delims.add(idx)
                in_fence = False
            else:
                fenced_lines.add(idx)
                body_lines.append(raw_line)
    total_lines = len(plain_lines)
    if prose_start is not None:
        prose_ranges.append((prose_start, total_lines))
    heading_spans = tuple(
        (
            start_ln,
            headings[i + 1][0] - 1 if i + 1 < len(headings) else total_lines,
            level,
            title,
        )
        for i, (start_ln, level, title) in enumerate(headings)
    )
    return ParsedMarkdownDoc(
        rel_posix=rel_posix,
        file_path=block_path,
        text=text,
        lines=tuple(plain_lines),
        raw_fenced_blocks=tuple(raw_blocks),
        code_blocks=tuple(code_blocks),
        rust_blocks=tuple(rust_blocks),
        unclosed_fence_start=start_line if in_fence else None,
        non_fenced_lines=tuple(non_fenced),
        non_fence_prose_ranges=tuple(prose_ranges),
        headings=tuple(headings),
        heading_spans=heading_spans,
        summary_tag_positions=tuple(summary_tags),
        fence_delim_lines=frozenset(fence_delims),
        fenced_line_numbers=frozenset(fenced_lines),
    )


parse_markdown_view = parse_markdown_doc
