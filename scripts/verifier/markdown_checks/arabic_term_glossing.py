"""First-use inline Arabic glossing verification for tracked technical acronyms."""

from __future__ import annotations

import pathlib
import re
from typing import List, Tuple

from verifier.core import snapshot_read_text, strip_fenced_blocks_for_links
from verifier.snapshot import is_course_lesson_path, is_course_track_readme

from .arabic_glossary_registry import (
    TRACKED_GLOSSARY_TERMS,
    normalize_arabic_diacritics,
)

_URL_RE = re.compile(r"https?://\S+")
_MD_LINK_TARGET_RE = re.compile(r"\]\([^)]+\)")
_INLINE_CODE_SPAN_RE = re.compile(r"`([^`]*)`")
_CODE_LIKE_SPAN_RE = re.compile(
    r"[/:;()_=<>\\]|(?:^|\s)(?:cargo|rustup|rustc|git|curl)\s"
)
_SOURCES_LINE_RE = re.compile(r"^\s*\*\*المصادر:\*\*")
_LESSON_FILENAME_RE = re.compile(r"^0\d|advanced-hardening\.md$")
_GLOSSARY_ACRONYM_RE = re.compile(
    r"\b(?:[A-Z]{2,}(?:-[A-Z0-9]+)?|eBPF|mTLS|DPoP|SoA|AoS|gRPC|OAuth|WebAuthn|Argon2id|Miri|Ed25519)\b"
)
# Ubiquitous protocol/standard prefixes appearing inside multi-word glossary headings
# (e.g., `HTTP Request Smuggling`, `DNS Rebinding`, `DPoP (RFC 9449)`).
_GLOSSARY_PARITY_EXEMPT_TOKENS = frozenset({"DNS", "HTTP", "RFC"})


def _is_glossing_target(rel: pathlib.PurePath) -> bool:
    """Return True for root README.md, track READMEs, and course lesson markdown files."""
    if rel.suffix != ".md":
        return False
    if len(rel.parts) == 1:
        return rel.name == "README.md"
    if is_course_track_readme(rel):
        return True
    if is_course_lesson_path(rel):
        return bool(_LESSON_FILENAME_RE.match(rel.name))
    return False


def verify_glossary_registry_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify every acronym in GLOSSARY.md is registered in TRACKED_GLOSSARY_TERMS with non-empty gloss_stems."""
    glossary_path = repo_root / "GLOSSARY.md"
    if not glossary_path.is_file():
        return

    registered = {spec.term: spec for spec in TRACKED_GLOSSARY_TERMS}
    for spec in TRACKED_GLOSSARY_TERMS:
        if not spec.gloss_stems:
            errors.append(
                f"GLOSSARY.md: glossary-parity lint: tracked term `{spec.term}` has empty gloss_stems"
            )

    text = snapshot_read_text(glossary_path)
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.startswith("|"):
            continue
        cols = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cols) < 2 or cols[0].startswith("---") or "المصطلح" in cols[0]:
            continue
        for token in _GLOSSARY_ACRONYM_RE.findall(cols[0]):
            if token in _GLOSSARY_PARITY_EXEMPT_TOKENS:
                continue
            if token not in registered:
                errors.append(
                    f"GLOSSARY.md:{line_no}: glossary-parity lint: acronym `{token}` appears in "
                    "GLOSSARY.md but is missing from TRACKED_GLOSSARY_TERMS"
                )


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
    # If introduced in a heading, also inspect the first non-empty prose line immediately following it
    # (skipping blank lines, but stopping on any line-number gap from a fenced block or on another heading).
    if raw.lstrip().startswith("#"):
        j = idx + 1
        while j < len(prose_lines) and prose_lines[j][0] == prose_lines[j - 1][0] + 1:
            candidate = prose_lines[j][1]
            stripped = candidate.lstrip()
            if not stripped:
                j += 1
                continue
            if stripped.startswith("#"):
                break
            window = f"{window} {candidate}"
            break
    normalized_window = normalize_arabic_diacritics(window)
    return any(normalize_arabic_diacritics(stem) in normalized_window for stem in gloss_stems)


def verify_first_use_term_glossing(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce an inline Arabic gloss on first prose appearance of each tracked technical acronym.

    Scans non-fenced prose in root `README.md`, `level-*/README.md`, and `level-*/*.md` lessons,
    skipping fenced code blocks, code-like inline spans, URLs, file paths, the H1 title,
    `exclude_context` matches, and the closing `**المصادر:**` bibliography line.
    """
    rel = file_path.relative_to(repo_root)
    if not _is_glossing_target(rel):
        return

    rel_posix = rel.as_posix()
    prose_lines = list(strip_fenced_blocks_for_links(text))
    searchable_lines: List[Tuple[int, int, str, str]] = []
    for idx, (line_no, raw_line) in enumerate(prose_lines):
        stripped = raw_line.lstrip()
        if stripped.startswith("# ") or _SOURCES_LINE_RE.match(stripped):
            continue
        searchable_lines.append((idx, line_no, raw_line, _mask_non_term_prose(raw_line)))

    for spec in TRACKED_GLOSSARY_TERMS:
        for idx, line_no, raw_line, searchable in searchable_lines:
            if not spec.pattern.search(searchable):
                continue
            if spec.exclude_context is not None and spec.exclude_context.search(raw_line):
                continue
            if not _is_first_use_glossed(idx, prose_lines, spec.gloss_stems):
                errors.append(
                    f"{rel_posix}:{line_no}: first-use-glossing lint: technical acronym "
                    f"`{spec.term}` appears for the first time without an inline Arabic gloss; "
                    f"introduce it naturally (e.g. {spec.canonical_gloss})"
                )
            break
