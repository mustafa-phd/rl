"""Permanent drift guards for roadmap symbol sync, Arabic heading sequences, and L5/L6 crate leaks."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Set, Tuple

from verifier.core import (
    HARDENING_APPENDIX_HEADING_RE,
    INLINE_CODE_RE,
    strip_fenced_blocks_for_links,
)
from verifier.snapshot import ParsedMarkdownDoc, get_active_snapshot, snapshot_rel_posix

_ROADMAP_MARKER = "خريطة الدرس"
_CODE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*!?$")
_HEADING_LINE_RE = re.compile(r"^\s*#{2,6}\s+(.*)$")
_ARABIC_SEQ_LETTERS: Tuple[str, ...] = ("أ", "ب", "ج", "د", "هـ", "و")
_ARABIC_LETTER_INDEX: Dict[str, int] = {ch: idx for idx, ch in enumerate(_ARABIC_SEQ_LETTERS)}
_ARABIC_SEQ_LETTER_RE = re.compile(
    r"(?:^|[\s—\-–:(])(السيناريو|المحور)\s+(أ|ب|ج|د|هـ|و)(?=$|[\s:،.()\-—–])"
)
_ARABIC_SEQ_NUM_RE = re.compile(
    r"(?:^|[\s—\-–:(])(السيناريو|المحور)\s+(\d+)(?=$|[\s:،.()\-—–])"
)

_L5_L6_PREFIXES: Tuple[str, ...] = (
    "level-05-web-and-databases/",
    "level-06-web-and-application-security/",
)
_L5_L6_EXEMPT_NAMES: Set[str] = {"README.md", "advanced-hardening.md"}
_STRICT_SINGLE_LEAK_LESSONS: Set[str] = {
    "level-05-web-and-databases/04-templates-uploads-and-sessions.md",
    "level-06-web-and-application-security/01-authentication-identity-and-ato.md",
    "level-06-web-and-application-security/01b-passkeys-argon2id-and-mfa-hardening.md",
}
_INTERNAL_HARDENING_PRIMITIVES: Tuple[str, ...] = (
    "BlindedSessionRegistry",
    "KeyBlinder",
    "SessionAdapter",
    "MonotonicKeyedTtlStore",
    "StagedTtlOp",
    "PendingWatermarkGuard",
    "delegate_monotonic_ttl_store!",
)
_INTERNAL_HARDENING_RE = re.compile(
    r"(?<![A-Za-z0-9_])("
    + "|".join(re.escape(sym) for sym in _INTERNAL_HARDENING_PRIMITIVES)
    + r")(?![A-Za-z0-9_])"
)
_APPENDIX_H2_RE = re.compile(r"^\s*##\s+ملحق\b")


def _resolve_rel_posix(
    file_path: pathlib.Path,
    repo_root: pathlib.Path,
    rel_posix: Optional[str],
) -> str:
    if rel_posix:
        return rel_posix
    snap = get_active_snapshot(repo_root)
    if snap is not None:
        return snap.rel_posix(file_path)
    return snapshot_rel_posix(file_path, repo_root)


def _is_trackable_code_identifier(token: str) -> bool:
    """Return True for snake_case, CamelCase, path-qualified, or macro Rust identifiers."""
    if not _CODE_IDENT_RE.match(token):
        return False
    if "::" in token or token.endswith("!") or "_" in token:
        return True
    return token[0].isupper() and any(ch.islower() for ch in token)


def verify_roadmap_symbol_sync(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Fail if any backticked code identifier in `خريطة الدرس` is absent from the rest of the lesson."""
    if _ROADMAP_MARKER not in text:
        return
    rel = _resolve_rel_posix(file_path, repo_root, rel_posix)
    all_lines = doc.lines if doc is not None else text.splitlines()
    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    for line_no, line in prose_lines:
        if _ROADMAP_MARKER not in line:
            continue
        rest_text = "\n".join(all_lines[: line_no - 1] + all_lines[line_no:])
        seen_tokens: Set[str] = set()
        for match in INLINE_CODE_RE.finditer(line):
            raw = match.group(0).strip("`").strip()
            if raw in seen_tokens or not _is_trackable_code_identifier(raw):
                continue
            seen_tokens.add(raw)
            if raw not in rest_text:
                errors.append(
                    f"{rel}:{line_no}: roadmap-symbol-sync lint: roadmap (`خريطة الدرس`) "
                    f"promises `{raw}` which does not appear anywhere else in the lesson"
                )


def verify_arabic_heading_sequence(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Detect orphaned or non-contiguous Arabic sequential heading markers (`السيناريو أ/ب`, `المحور 1/2`)."""
    if "السيناريو" not in text and "المحور" not in text:
        return
    rel = _resolve_rel_posix(file_path, repo_root, rel_posix)
    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    last_letter: Dict[str, int] = {}
    last_number: Dict[str, int] = {}
    for line_no, line in prose_lines:
        heading_match = _HEADING_LINE_RE.match(line)
        if heading_match is None:
            continue
        heading_body = heading_match.group(1)
        for lm in _ARABIC_SEQ_LETTER_RE.finditer(heading_body):
            label, letter = lm.group(1), lm.group(2)
            idx = _ARABIC_LETTER_INDEX[letter]
            expected = 0 if label not in last_letter else last_letter[label] + 1
            if idx != expected:
                exp_letter = _ARABIC_SEQ_LETTERS[min(expected, len(_ARABIC_SEQ_LETTERS) - 1)]
                errors.append(
                    f"{rel}:{line_no}: arabic-heading-sequence lint: heading marker "
                    f"`{label} {letter}` breaks sequence (expected `{label} {exp_letter}`)"
                )
            last_letter[label] = idx
        for nm in _ARABIC_SEQ_NUM_RE.finditer(heading_body):
            label, num = nm.group(1), int(nm.group(2))
            expected = 1 if label not in last_number else last_number[label] + 1
            if num != expected:
                errors.append(
                    f"{rel}:{line_no}: arabic-heading-sequence lint: heading marker "
                    f"`{label} {num}` breaks sequence (expected `{label} {expected}`)"
                )
            last_number[label] = num


def verify_main_flow_internal_crate_leak(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject internal workspace hardening primitive leaks before the appendix in Levels 5 and 6."""
    rel = _resolve_rel_posix(file_path, repo_root, rel_posix)
    if not rel.startswith(_L5_L6_PREFIXES):
        return
    if pathlib.PurePosixPath(rel).name in _L5_L6_EXEMPT_NAMES:
        return
    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    strict_single = rel in _STRICT_SINGLE_LEAK_LESSONS
    found_hits: List[Tuple[int, str]] = []
    distinct_syms: Set[str] = set()
    for line_no, line in prose_lines:
        if _APPENDIX_H2_RE.match(line) or HARDENING_APPENDIX_HEADING_RE.match(line):
            break
        for m in _INTERNAL_HARDENING_RE.finditer(line):
            sym = m.group(1)
            found_hits.append((line_no, sym))
            distinct_syms.add(sym)
    if strict_single:
        for line_no, sym in found_hits:
            errors.append(
                f"{rel}:{line_no}: main-flow-internal-crate-leak lint: internal hardening "
                f"primitive `{sym}` must live in the lesson appendix or `advanced-hardening.md`, "
                "not in the main lesson flow"
            )
    elif len(distinct_syms) >= 3:
        first_line = found_hits[0][0]
        joined = ", ".join(sorted(distinct_syms))
        errors.append(
            f"{rel}:{first_line}: main-flow-internal-crate-leak lint: main lesson flow "
            f"front-loads {len(distinct_syms)} internal hardening primitives ({joined}) "
            "before the appendix heading; relocate internals to the appendix"
        )


__all__ = [
    "verify_arabic_heading_sequence",
    "verify_main_flow_internal_crate_leak",
    "verify_roadmap_symbol_sync",
]
