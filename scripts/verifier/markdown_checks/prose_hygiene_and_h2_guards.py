"""Permanent prose hygiene, Unicode ZWNJ, OWASP bilingual matrix, and H2 continuity guards."""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional

from verifier.core import strip_fenced_blocks_for_links
from verifier.core.shared_patterns import (
    ARABIC_WORD_RE,
    H2_HEADING_PREFIX_RE,
    NUMBERED_H2_PREFIX_RE,
)
from verifier.snapshot import (
    ParsedMarkdownDoc,
    get_active_snapshot,
    snapshot_is_file,
    snapshot_read_text,
    snapshot_rel_posix,
)

_ZWNJ = "\u200c"
_OWASP_MATRIX_REL = "level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md"
_OWASP_RISK_CODE_RE = re.compile(
    r"^(?:A\d{2}|CICD-SEC-\d+|K\d{2}|API\d+|LLM\d{2}|ASI\d{2})$"
)
_ITALIC_META_NOTE_RE = re.compile(r"\*\([^)]*\)\*")
_PRIMITIVE_PARSE_RE = re.compile(
    r"(?<![A-Za-z0-9_:])"
    r"(bool|char|f16|f32|f64|f128|i8|i16|i32|i64|i128|isize|u8|u16|u32|u64|u128|usize)"
    r"::parse\b"
)
_LEGACY_WORKSHEET_LABELS = (
    "**المشكلة في جملة:**",
    "**تشبيه حسي واضح:**",
    "**كود قصير:**",
)
_WORKSHEET_PROMPT_RE = re.compile(
    r"\*\*(?:"
    r"(?:ال)?مشكلة(?:\s+[^*\n]{1,40})?"
    r"|(?:ال)?تشبيه(?:\s+[^*\n]{1,50})?"
    r"|(?:أين\s+ينكسر\s+التشبيه|حد(?:ود|ّ)?\s+التشبيه)(?:\s+[^*\n]{1,40})?"
    r"|(?:ال)?كود\s+(?:ال)?قصير(?:\s+[^*\n]{1,30})?"
    r")\s*[:؟]\*\*"
)
# Temporary ratcheting allowlist for tracks scheduled for Wave 2 and Wave 3 prose rebuilds.
# Enforced immediately with zero exemptions: level-02, level-03, level-04, level-10, level-20.
_LEGACY_WORKSHEET_TRACK_ALLOWLIST = frozenset({
    "level-01-foundations",
    "level-05-web-and-databases",
    "level-06-web-and-application-security",
    "level-07-unsafe-ffi-and-miri",
    "level-08-performance-profiling-simd",
    "level-09-networking-crypto-and-pqc",
    "level-11-reverse-engineering-and-hardening",
    "level-12-formal-verification-and-capstone",
    "principal-judgment",
})
_RIGID_STEP_HEADING_RE = re.compile(r"^\s*###\s+(?:[أ-ي]\)\s*)?الخطوة\s+\d+\b")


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


def verify_no_zwnj_in_markdown(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject hidden Persian U+200C (ZWNJ) characters anywhere in Markdown files."""
    if _ZWNJ not in text:
        return
    rel = _resolve_rel_posix(file_path, repo_root, rel_posix)
    lines = doc.lines if doc is not None else text.splitlines()
    for line_no, line in enumerate(lines, start=1):
        if _ZWNJ in line:
            errors.append(
                f"{rel}:{line_no}: unicode-zwnj lint: forbidden U+200C (ZWNJ) character "
                "inside Arabic text breaks browser search and copy-paste; replace with a regular space"
            )


def verify_no_zwnj_in_glossary_json(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject hidden Persian U+200C (ZWNJ) characters inside `glossary.json`."""
    glossary_path = repo_root / "glossary.json"
    if not snapshot_is_file(glossary_path):
        return
    text = snapshot_read_text(glossary_path)
    if _ZWNJ not in text:
        return
    for line_no, line in enumerate(text.splitlines(), start=1):
        if _ZWNJ in line:
            errors.append(
                f"glossary.json:{line_no}: unicode-zwnj lint: forbidden U+200C (ZWNJ) character "
                "found in glossary.json; replace with a regular space and regenerate GLOSSARY.md"
            )


def verify_owasp_matrix_bilingual_titles(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Require every OWASP risk row in Level 6.7 to pair its English title with Arabic in column 2."""
    rel = _resolve_rel_posix(file_path, repo_root, rel_posix)
    if rel != _OWASP_MATRIX_REL:
        return
    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    for line_no, line in prose_lines:
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cols = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cols) < 2:
            continue
        code = cols[0].replace("*", "").replace("`", "").strip()
        if not _OWASP_RISK_CODE_RE.match(code):
            continue
        col2_clean = _ITALIC_META_NOTE_RE.sub("", cols[1])
        if not ARABIC_WORD_RE.search(col2_clean):
            errors.append(
                f"{rel}:{line_no}: owasp-bilingual-matrix lint: risk row `{code}` column 2 "
                "must include a clear Arabic translation alongside the English OWASP risk title"
            )


def verify_h2_numbering_continuity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce contiguous `## <N>.` heading numbering outside fenced code blocks in lessons."""
    rel = _resolve_rel_posix(file_path, repo_root, rel_posix)
    prev_num: Optional[int] = None
    prev_line = 0
    seen_unnumbered_h2 = False
    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    for line_no, line in prose_lines:
        m = NUMBERED_H2_PREFIX_RE.match(line)
        if m is None:
            if prev_num is None and H2_HEADING_PREFIX_RE.match(line):
                seen_unnumbered_h2 = True
            continue
        num = int(m.group(1))
        if prev_num is None:
            if seen_unnumbered_h2 and num != 1:
                errors.append(
                    f"{rel}:{line_no}: h2-continuity lint: initial numbered H2 heading `## {num}.` "
                    "after an unnumbered H2 heading must start at `## 1.` (expected `## 1.`)"
                )
            elif not seen_unnumbered_h2 and num > 1:
                errors.append(
                    f"{rel}:{line_no}: h2-continuity lint: initial numbered H2 heading `## {num}.` "
                    "must start at `## 0.` or `## 1.` (expected `## 1.`)"
                )
        elif num != prev_num + 1:
            errors.append(
                f"{rel}:{line_no}: h2-continuity lint: numbered H2 heading `## {num}.` "
                f"breaks contiguous numbering after `## {prev_num}.` at line {prev_line} "
                f"(expected `## {prev_num + 1}.`)"
            )
        prev_num = num
        prev_line = line_no


def verify_no_primitive_parse_in_prose(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject nonexistent primitive `::parse` tokens (e.g. `f32::parse`) in Markdown prose."""
    if "::parse" not in text:
        return
    rel = _resolve_rel_posix(file_path, repo_root, rel_posix)
    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    for line_no, line in prose_lines:
        if "::parse" not in line:
            continue
        for m in _PRIMITIVE_PARSE_RE.finditer(line):
            prim = m.group(1)
            errors.append(
                f"{rel}:{line_no}: primitive-parse-prose lint: primitive `{prim}` has no "
                f"`{prim}::parse` method in Rust; use `str::parse::<{prim}>()` instead"
            )


def verify_no_legacy_worksheet_scaffolding(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject mechanical bold worksheet prompt variants and rigid `### ... الخطوة N` headings."""
    rel = _resolve_rel_posix(file_path, repo_root, rel_posix)
    track = pathlib.PurePosixPath(rel).parts[0] if "/" in rel else ""
    in_wave_allowlist = track in _LEGACY_WORKSHEET_TRACK_ALLOWLIST
    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    for line_no, line in prose_lines:
        if in_wave_allowlist:
            for label in _LEGACY_WORKSHEET_LABELS:
                if label in line:
                    errors.append(
                        f"{rel}:{line_no}: legacy-worksheet-scaffolding lint: mechanical label "
                        f"`{label}` is disallowed; rewrite into cohesive CS50-style Arabic prose"
                    )
        else:
            for m in _WORKSHEET_PROMPT_RE.finditer(line):
                errors.append(
                    f"{rel}:{line_no}: legacy-worksheet-scaffolding lint: mechanical worksheet "
                    f"prompt `{m.group(0)}` is disallowed; rewrite into cohesive CS50-style Arabic prose"
                )
        if _RIGID_STEP_HEADING_RE.match(line):
            errors.append(
                f"{rel}:{line_no}: rigid-step-heading lint: rigid numbered step heading "
                f"`{line.strip()}` is disallowed; use a descriptive concept-based heading"
            )


__all__ = [
    "verify_h2_numbering_continuity",
    "verify_no_legacy_worksheet_scaffolding",
    "verify_no_primitive_parse_in_prose",
    "verify_no_zwnj_in_glossary_json",
    "verify_no_zwnj_in_markdown",
    "verify_owasp_matrix_bilingual_titles",
]
