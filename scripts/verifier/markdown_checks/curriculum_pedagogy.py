"""Submodule `curriculum_pedagogy` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Tuple
from verifier.core import extract_fenced_blocks
from verifier.parsers import is_rust_fence_info
from verifier.snapshot import is_extended_teaching_markdown_path, snapshot_rel_posix

from .pedagogical_ordering import (
    DEFAULT_CURRICULUM_SHORT_FN_MAIN_MAX_LINES,
    _ALL_LEVEL_PREFIXES, _SECURITY_DRIFT_ALLOW_PRAGMA_RE,
    _TYPESTATE_ALLOW_PRAGMA_RE,
)
from .concept_first_opening import verify_concept_first_opening
from .short_fn_main import verify_level_quality_guardrails, verify_short_fn_main_wrappers
from .core_snippet_line import verify_rebuilt_level_guardrails


def verify_curriculum_pedagogy(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    strict_all: bool = False,
    ratchet_table: Optional[Dict[str, int]] = None,
    max_short_fn_main_lines: int = DEFAULT_CURRICULUM_SHORT_FN_MAIN_MAX_LINES,
    rel_posix: Optional[str] = None,
) -> None:
    """Enforce curriculum-wide concept-first and short `fn main()` rules with a monotonic ratchet.

    When `strict_all=True` (via `--strict-pedagogy-all`), bypasses the ratchet table and
    reports every remaining violation across all 12 levels. Otherwise:
    - fails if a lesson exceeds its recorded baseline (growth),
    - fails if a baselined lesson now has fewer violations than recorded (stale baseline),
    - enforces a strict 0-violation limit for all lessons not in `ratchet_table`.
    """
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    rel_posix = rel.as_posix()
    if not is_extended_teaching_markdown_path(rel):
        return

    pedagogy_violations: List[str] = []
    verify_concept_first_opening(file_path, text, repo_root, pedagogy_violations)
    verify_short_fn_main_wrappers(
        file_path,
        text,
        repo_root,
        pedagogy_violations,
        max_lines=max_short_fn_main_lines,
    )
    verify_level_quality_guardrails(file_path, text, repo_root, pedagogy_violations)
    verify_rebuilt_level_guardrails(file_path, text, repo_root, pedagogy_violations)

    if strict_all:
        errors.extend(pedagogy_violations)
        return

    table: Dict[str, int] = {} if ratchet_table is None else ratchet_table
    baseline = table.get(rel_posix, 0)
    actual = len(pedagogy_violations)

    if actual > baseline:
        if baseline > 0:
            errors.append(
                f"{rel_posix}: pedagogy-ratchet lint: lesson has {actual} pedagogy violation(s) "
                f"(exceeds ratchet baseline of {baseline}); fix the new violation(s) instead of "
                "raising the baseline"
            )
        errors.extend(pedagogy_violations)
    elif actual < baseline:
        action = (
            "remove its entry from CURRICULUM_PEDAGOGY_RATCHET"
            if actual == 0
            else f"lower its baseline in CURRICULUM_PEDAGOGY_RATCHET from {baseline} to {actual}"
        )
        errors.append(
            f"{rel_posix}: pedagogy-ratchet lint: stale ratchet baseline ({baseline} recorded, "
            f"{actual} found); {action}"
        )


_OBSOLETE_LINE_CAP_RE = re.compile(
    r"(?:(?:<=|≤)\s*15\b[^\n]{0,40}(?:سطر[ً]?ا?|أسطر|\blines?\b)"
    r"|(?:سطر[ً]?ا?|أسطر|\blines?\b)[^\n]{0,40}(?:<=|≤)\s*15\b)",
    re.IGNORECASE,
)


def verify_readme_no_obsolete_line_cap(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Reject obsolete `<= 15` / `≤ 15` snippet line-cap claims in root and level READMEs."""
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    rel_posix = rel.as_posix()
    is_target = rel_posix == "README.md" or (
        len(rel.parts) == 2 and rel.name == "README.md" and rel.parts[0].startswith(_ALL_LEVEL_PREFIXES)
    )
    if not is_target:
        return
    in_fence = False
    for line_no, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if _OBSOLETE_LINE_CAP_RE.search(line):
            errors.append(
                f"{rel_posix}:{line_no}: readme-line-cap lint: obsolete `<= 15` snippet line-cap claim; "
                "use the current verifier cap (`<= 40` lines)"
            )


def verify_l10_l12_no_typestate_allow_pragmas(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Ban `// typestate-lint: allow` and `// security-drift-lint: allow` pragmas across all 12 levels."""
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    rel_posix = rel.as_posix()
    if len(rel.parts) != 2 or rel.name == "README.md" or rel.suffix != ".md":
        return
    if not rel.parts[0].startswith(_ALL_LEVEL_PREFIXES):
        return

    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        for offset, code_line in enumerate(block.body.splitlines(), 1):
            if _TYPESTATE_ALLOW_PRAGMA_RE.search(code_line):
                errors.append(
                    f"{rel_posix}:{block.line_no + offset}: typestate-pragma lint: "
                    "`// typestate-lint: allow` pragma is forbidden in lesson Rust "
                    "blocks; fix the typestate design instead of bypassing the lint"
                )
            if _SECURITY_DRIFT_ALLOW_PRAGMA_RE.search(code_line):
                errors.append(
                    f"{rel_posix}:{block.line_no + offset}: security-drift-pragma lint: "
                    "`// security-drift-lint: allow` pragma is forbidden in lesson Rust "
                    "blocks; fix the security design instead of bypassing the lint"
                )


_LET_UNDERSCORE_IDENT_RE = re.compile(
    r"\blet\s+_\s*=\s*(?!true\b|false\b|expr\b)([A-Za-z_][A-Za-z0-9_]*)"
    r"(?:\s*;|\s*(?=`|[\s،,؛)\]\}]|$)(?!\s*(?:\(|::|\.|!|\[|\+|-|\*|/|==|!=|<=|>=|&&|\|\|)))"
)


_LET_UNDERSCORE_OTHER_DROP_CONSTRUCT_RE = re.compile(
    r"(?:\bdrop\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)"
    r"|\blet\s+_\s*=\s*(?:expr\b|[A-Za-z_][A-Za-z0-9_]*\s*(?:\(|::|\.|!)))"
)


_LET_UNDERSCORE_PURPOSE_SPLIT_RE = re.compile(
    r"\s+(?:حتى|كي)\s+لا\b|\s+لئلا\b"
)


_LET_UNDERSCORE_CONTRAST_SPLIT_RE = re.compile(
    r"(?:[؛.]\s+|\s+(?:بينما|أم[ّ]?ا|بخلاف|مقابل|whereas|while|unlike)\s+"
    r"|\s+و\s+(?=`?(?:drop\s*\(|let\s+_\s*=)))",
    re.IGNORECASE,
)


_AR_DROP_VERB_PAT = (
    r"(?:"
    r"[يتأ][ُ]?سق[َِ]?ط|سقط|سقوط|إسقاط"
    r"|[يت]?تحر[ّ]?ر|[يت]حر[ّ]?ر|حر[ّ]?ر|تحرير"
    r"|[يت]فك[ّ]?|ينفك[ّ]?|فك[ّ]?"
    r"|[يت]دم[ّ]?ر|تدمير"
    r"|[يت][ُ]?طلق|إطلاق"
    r"|[يت][ُ]?نهي|ينتهي|تنتهي"
    r"|[يت][ُ]?لغي|[يت][ُ]?فرغ"
    r")"
)


_AR_IMMEDIATE_TIMING_PAT = (
    r"(?:"
    r"فور[ً]?ا|فوري[ً]?ا|فوري|مباشرة[ً]?|مبكر[ً]?ا|لحظي[ً]?ا"
    r"|على\s+الفور|في\s+الحال|حال[ً]?ا"
    r"|قبل\s+(?:تشغيل|بدء|الدخول|التنفيذ|العمل|اكتمال|انتهاء|نهاية)"
    r"|عند\s+(?:الفاصلة|نهاية\s+السطر|نهاية\s+العبارة|هذا\s+السطر|السطر)"
    r"|في\s+(?:نفس\s+السطر|السطر\s+نفسه|موضعه|مكانه)"
    r")"
)


_EN_DROP_VERB_PAT = (
    r"\b(?:drop(?:s|ped|ping)?|release(?:s|d|ing)?|unlock(?:s|ed|ing)?"
    r"|free(?:s|d|ing)?|destroy(?:s|ed|ing)?)\b"
)


_EN_IMMEDIATE_TIMING_PAT = (
    r"\b(?:"
    r"immediately|right\s+away|straight\s+away|early|prematurely"
    r"|at\s+once|instantly|eagerly"
    r"|on\s+(?:that|the\s+same)\s+line|at\s+the\s+semicolon"
    r"|before\s+(?:running|starting|entering|executing|work|the\s+work|end\s+of\s+scope)"
    r")\b"
)


_LET_UNDERSCORE_DROP_CLAIM_RE = re.compile(
    rf"(?:"
    rf"{_AR_DROP_VERB_PAT}[^\n]{{0,80}}{_AR_IMMEDIATE_TIMING_PAT}"
    rf"|{_AR_IMMEDIATE_TIMING_PAT}[^\n]{{0,60}}{_AR_DROP_VERB_PAT}"
    rf"|{_EN_DROP_VERB_PAT}[^\n]{{0,65}}{_EN_IMMEDIATE_TIMING_PAT}"
    rf"|{_EN_IMMEDIATE_TIMING_PAT}[^\n]{{0,45}}{_EN_DROP_VERB_PAT}"
    rf")",
    re.IGNORECASE,
)


_LET_UNDERSCORE_DROP_NEGATION_RE = re.compile(
    r"(?:"
    r"(?<!حتى\s)(?<!كي\s)(?:\*\*)?(?:لا|لم|لن)(?:\*\*)?\s+(?:\*\*)?"
    r"(?:ي[ُ]?سق[َِ]?ط|ت[ُ]?سق[َِ]?ط|ينقل|تنقل|ي[ُ]?حر[ّ]?ر|ت[ُ]?حر[ّ]?ر|يتحر[ّ]?ر|تتحر[ّ]?ر|يفك[ّ]?|يدم[ّ]?ر)"
    r"|خرافة|ليس\s+صحيح[ً]?ا|ليست\s+إسقاط[ً]?ا|دون\s+إسقاط|بلا\s+إسقاط|عدم\s+إسقاط"
    r"|ي[ُ]?خطئ|يظن[ّ]?ون|ظن[ّ]?[ً]?ا|يعتقدون|اعتقاد\s+خاطئ"
    r"|\b(?:does\s+not|doesn't|do\s+not|don't|must\s+not|will\s+not|won't|never|cannot|can't)\s+"
    r"(?:immediately\s+|eagerly\s+)?(?:drop|release|unlock|free|destroy|move)\b"
    r"|\b(?:not|never)\s+(?:drop|release|unlock|free|destroy)(?:s|ped|d|ing)?\s+"
    r"(?:immediately|early|right\s+away|at\s+the\s+semicolon)\b"
    r"|\b(?:myth|misconception|mistakenly)\b"
    r")",
    re.IGNORECASE,
)


_RUST_LINE_COMMENT_RE = re.compile(r"^\s*(///|//!|//)(.*)$")


_RUST_COMMENT_BULLET_RE = re.compile(r"^\s*(?:[-*]|\d+[.)])\s")


def _iter_rust_comment_units(
    lines: List[str],
    start_line_no: int = 1,
) -> List[Tuple[int, str]]:
    """Group wrapped Rust line/doc/block comments into logical units while preserving line numbers."""
    units: List[Tuple[int, str]] = []
    buf_prefix: Optional[str] = None
    buf_start_line = start_line_no
    buf_parts: List[str] = []
    in_block = False
    block_start_line = start_line_no
    block_parts: List[str] = []

    def _flush_line_buf() -> None:
        nonlocal buf_prefix, buf_parts
        if buf_parts:
            units.append((buf_start_line, " ".join(buf_parts)))
            buf_parts = []
            buf_prefix = None

    for idx, line in enumerate(lines):
        line_no = start_line_no + idx
        if in_block:
            block_parts.append(line.strip())
            if "*/" in line:
                units.append((block_start_line, " ".join(block_parts)))
                block_parts = []
                in_block = False
            continue

        m = _RUST_LINE_COMMENT_RE.match(line)
        if m:
            prefix, body = m.group(1), m.group(2)
            stripped_body = body.strip()
            if not stripped_body:
                _flush_line_buf()
                continue
            if (
                buf_prefix != prefix
                or _RUST_COMMENT_BULLET_RE.match(stripped_body)
            ):
                _flush_line_buf()
                buf_prefix = prefix
                buf_start_line = line_no
            buf_parts.append(stripped_body)
            continue

        _flush_line_buf()

        if "/*" in line:
            if "*/" in line[line.index("/*") + 2 :]:
                units.append((line_no, line))
            else:
                in_block = True
                block_start_line = line_no
                block_parts = [line.strip()]
            continue

        if "//" in line or "let _ =" in line:
            units.append((line_no, line))

    _flush_line_buf()
    if in_block and block_parts:
        units.append((block_start_line, " ".join(block_parts)))
    return units


def _check_let_underscore_drop_myth_line(
    rel_posix: str,
    line_no: int,
    text_line: str,
    errors: List[str],
) -> None:
    ident_m = _LET_UNDERSCORE_IDENT_RE.search(text_line)
    if not ident_m:
        return
    # Strip trailing purpose clauses (e.g. `حتى لا يتحرّر ...`) after `let _ = <ident>`
    # so they do not mask a preceding drop-myth claim.
    purpose_parts = _LET_UNDERSCORE_PURPOSE_SPLIT_RE.split(text_line)
    matching_purpose = [p for p in purpose_parts if _LET_UNDERSCORE_IDENT_RE.search(p)]
    scoped_text = matching_purpose[0] if matching_purpose else text_line

    # Only split at contrastive boundaries when the line also references a distinct
    # immediate-drop construct (`drop(permit)` or `let _ = sem.acquire().await;` / `expr`).
    # Otherwise inspect the entire scoped sentence so claims after `؛` or `، أمّا ...` are caught.
    if _LET_UNDERSCORE_OTHER_DROP_CONSTRUCT_RE.search(scoped_text):
        contrast_parts = _LET_UNDERSCORE_CONTRAST_SPLIT_RE.split(scoped_text)
        matching_parts = [c for c in contrast_parts if _LET_UNDERSCORE_IDENT_RE.search(c)]
        target_clause = matching_parts[0] if matching_parts else scoped_text
    else:
        target_clause = scoped_text

    if not _LET_UNDERSCORE_DROP_CLAIM_RE.search(target_clause):
        return
    if _LET_UNDERSCORE_DROP_NEGATION_RE.search(target_clause):
        return
    ident_name = ident_m.group(1)
    errors.append(
        f"{rel_posix}:{line_no}: let-underscore-drop-myth lint: claims `let _ = {ident_name};` "
        f"drops or releases `{ident_name}` immediately/early; `_` is a wildcard pattern that does "
        f"NOT move or drop a local binding immediately (use `drop({ident_name})` for immediate drop)"
    )
