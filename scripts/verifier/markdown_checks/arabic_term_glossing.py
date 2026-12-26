"""First-use inline Arabic glossing verification for tracked technical acronyms."""

from __future__ import annotations

import pathlib
import re
from typing import List, Tuple

from verifier.core import strip_fenced_blocks_for_links

from .arabic_glossary_registry import TRACKED_GLOSSARY_TERMS

_URL_RE = re.compile(r"https?://\S+")
_MD_LINK_TARGET_RE = re.compile(r"\]\([^)]+\)")
_INLINE_CODE_SPAN_RE = re.compile(r"`([^`]*)`")
_CODE_LIKE_SPAN_RE = re.compile(
    r"[/:;()_=<>\\]|(?:^|\s)(?:cargo|rustup|rustc|git|curl)\s"
)
_SOURCES_LINE_RE = re.compile(r"^\s*\*\*المصادر:\*\*")
_LESSON_FILENAME_RE = re.compile(r"^0\d|advanced-hardening\.md$")


def _mask_non_term_prose(line: str) -> str:
    """Strip Markdown link URLs, bare URLs, and code-expression backtick spans.

    Preserves standalone technical terms wrapped in backticks (e.g. `` `gRPC` `` or
    `` `256-bit CSPRNG` ``) while ignoring Rust paths, CLI commands, and file paths.
    """
    cleaned = _MD_LINK_TARGET_RE.sub("]", line)
    cleaned = _URL_RE.sub(" ", cleaned)

    def _replace_span(match: re.Match[str]) -> str:
        inner = match.group(1).strip()
        if not inner or _CODE_LIKE_SPAN_RE.search(inner):
            return " "
        return f" {inner} "

    return _INLINE_CODE_SPAN_RE.sub(_replace_span, cleaned)


def _is_first_use_glossed(
    idx: int,
    prose_lines: List[Tuple[int, str]],
    gloss_stems: Tuple[str, ...],
) -> bool:
    """Check whether a tracked acronym has an inline Arabic gloss in its sentence or adjacent clause."""
    raw = prose_lines[idx][1]
    window = raw
    # If introduced in a heading or short intro line, also inspect the immediately following prose line.
    if raw.lstrip().startswith("#") and idx + 1 < len(prose_lines):
        window = f"{window} {prose_lines[idx + 1][1]}"
    return any(stem in window for stem in gloss_stems)


def verify_first_use_term_glossing(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce an inline Arabic gloss on first prose appearance of each tracked technical acronym.

    Scans non-fenced prose in `level-*/*.md` lessons, skipping fenced code blocks,
    code-like inline spans, URLs, file paths, the H1 title, and the closing `**المصادر:**`
    bibliography line.
    """
    rel = file_path.relative_to(repo_root)
    if (
        len(rel.parts) != 2
        or not rel.parts[0].startswith("level-")
        or rel.name == "README.md"
        or rel.suffix != ".md"
        or not _LESSON_FILENAME_RE.match(rel.name)
    ):
        return

    rel_posix = rel.as_posix()
    prose_lines = list(strip_fenced_blocks_for_links(text))

    for spec in TRACKED_GLOSSARY_TERMS:
        for idx, (line_no, raw_line) in enumerate(prose_lines):
            stripped = raw_line.lstrip()
            if stripped.startswith("# ") or _SOURCES_LINE_RE.match(stripped):
                continue
            searchable = _mask_non_term_prose(raw_line)
            if not spec.pattern.search(searchable):
                continue
            if not _is_first_use_glossed(idx, prose_lines, spec.gloss_stems):
                errors.append(
                    f"{rel_posix}:{line_no}: first-use-glossing lint: technical acronym "
                    f"`{spec.term}` appears for the first time without an inline Arabic gloss; "
                    f"introduce it naturally (e.g. {spec.canonical_gloss})"
                )
            break
