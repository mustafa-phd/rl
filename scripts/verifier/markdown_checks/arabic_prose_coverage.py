"""Prose acronym, mixed-case, and single-word English jargon coverage scanners."""

from __future__ import annotations

from collections import defaultdict
import pathlib
import re
from typing import Dict, List, Sequence, Set

from verifier.core import (
    HTTP_URL_STRIP_RE,
    INLINE_BACKTICK_SPAN_RE,
    is_course_track_markdown_path,
    snapshot_read_text,
    strip_fenced_blocks_for_links,
)
from verifier.core.shared_patterns import ARABIC_WORD_RE
from verifier.snapshot import RUST_WORKSPACE_ROOTS, snapshot_rel_posix

from .arabic_glossary_registry import (
    PROSE_ACRONYM_EXEMPTIONS,
    PROSE_MIXED_CASE_EXEMPTIONS,
    PROSE_SINGLE_WORD_EXEMPTIONS,
    TRACKED_GLOSSARY_TERMS,
    normalize_arabic_diacritics,
)

_MD_LINK_TARGET_RE = re.compile(r"\]\([^)]+\)")
_FILE_PATH_RE = re.compile(r"(?:\.?/|\b[a-zA-Z0-9_-]+/)[a-zA-Z0-9_./-]+")
_SLASH_ACRONYM_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:/[A-Z][A-Z0-9]*)+$")
_ESCAPE_SEQ_RE = re.compile(r"\\[nrt0]")
_ARABIC_WORD_RE = ARABIC_WORD_RE
_SINGLE_FILE_GLOSS_RADIUS = 80
_SOURCES_LINE_RE = re.compile(r"^\s*\*\*المصادر:\*\*")
_LESSON_FILENAME_RE = re.compile(r"^0\d|advanced-hardening\.md$")
_PROSE_ACRONYM_RE = re.compile(r"\b[A-Z]{2,}(?:-[A-Z0-9]+)?\b")
_PAREN_BACKTICK_ACRONYM_RE = re.compile(r"\(\s*`([A-Z]{2,}(?:-[A-Z0-9]+)?)`\s*\)")
_BACKTICK_ACRONYM_EXEMPTIONS = frozenset(
    {"ACK", "ARP", "CA", "DSL", "GET", "GPS", "ILP", "NULL", "QPACK", "ROLLBACK", "RPC", "SAN"}
)
_PROSE_MIXED_CASE_TERM_RE = re.compile(
    r"\b(?:[a-z]+[A-Z][A-Za-z0-9]*|[A-Z][a-z]+[A-Z][A-Za-z0-9]*|[A-Z][a-z]+(?:-[A-Z][a-z]+)+)\b"
)
_PROSE_SINGLE_WORD_TERM_RE = re.compile(
    r"(?<![A-Za-z0-9_-])([A-Z][a-z]{3,})(?![A-Za-z0-9_-])"
)
_ADJACENT_LATIN_BEFORE_RE = re.compile(r"[A-Za-z](?:\s+|\s*[&/]\s*)$")
_ADJACENT_LATIN_AFTER_RE = re.compile(r"^(?:\s+|\s*[&/]\s*)[A-Za-z]")
_EXPLICIT_ARABIC_DEFINITIONAL_CUE_RE = re.compile(
    r"(?:^|[^\u0621-\u064A])"
    r"(?:أي|يعني|تعني|بمعنى|يقصد\s+به|يقصد\s+بها|المقصود\s+بـ|"
    r"المعروف\s+بـ|المعروفة\s+بـ|يعرف\s+بـ|تعرف\s+بـ|"
    r"المسمى|المسماة|اختصارا\s+لـ|اختصار\s+لـ|وهو|وهي)"
    r"(?=$|[^\u0621-\u064A])"
)
_CLAUSE_BOUNDARY_RE = re.compile(r"[.؛!?\n|]")
_COMPANION_DOC_DIRS = frozenset(RUST_WORKSPACE_ROOTS)


def _is_glossing_target(rel: pathlib.PurePath) -> bool:
    """Return True for root README.md, recursive track docs/exercises, and companion READMEs."""
    if rel.suffix != ".md":
        return False
    if len(rel.parts) == 1:
        return rel.name == "README.md"
    if rel.parts[0] in _COMPANION_DOC_DIRS:
        return True
    if is_course_track_markdown_path(rel, include_readmes=True):
        if len(rel.parts) == 2 and rel.name != "README.md":
            return bool(_LESSON_FILENAME_RE.match(rel.name))
        return True
    return False


def _strip_prose_for_acronym_scan(line: str) -> str:
    """Strip link URLs, inline code spans, bare URLs, escape sequences, and file paths for pure-prose scan."""
    cleaned = _MD_LINK_TARGET_RE.sub("]", line)
    cleaned = INLINE_BACKTICK_SPAN_RE.sub(" ", cleaned)
    cleaned = HTTP_URL_STRIP_RE.sub(" ", cleaned)
    cleaned = _ESCAPE_SEQ_RE.sub(" ", cleaned)
    return _FILE_PATH_RE.sub(
        lambda m: m.group(0).replace("/", " ") if _SLASH_ACRONYM_RE.fullmatch(m.group(0)) else " ",
        cleaned,
    )


def _has_local_arabic_gloss(text: str, start: int, end: int) -> bool:
    """Return True if `[start, end)` carries an explicit local Arabic gloss.

    Accepts only explicit gloss syntax adjacent to the term:
    1. Parenthetical apposition: Arabic phrase before `(... Term ...)` or `Term (... Arabic ...)`.
    2. Colon or dash definition pattern: `Term: Arabic...`, `Term — Arabic...`, or `Arabic: Term` / `Arabic — Term`.
    3. Explicit Arabic definitional cue adjacent to the term (e.g. `أي`, `بمعنى`, `يُعرف بـ`, `وهو`).
    """
    before_raw = text[:start]
    after_raw = text[end:]

    # 1a. Term inside parentheses preceded by an Arabic phrase: `شرح عربي (Term)`
    last_open = before_raw.rfind("(")
    last_close = before_raw.rfind(")")
    if last_open > last_close:
        next_close = after_raw.find(")")
        next_open = after_raw.find("(")
        if next_close != -1 and (next_open == -1 or next_close < next_open):
            inside_before = before_raw[last_open + 1 :]
            inside_after = after_raw[:next_close]
            if not _CLAUSE_BOUNDARY_RE.search(inside_before) and not _CLAUSE_BOUNDARY_RE.search(inside_after):
                pre_paren = before_raw[max(0, last_open - _SINGLE_FILE_GLOSS_RADIUS) : last_open]
                pre_clause = _CLAUSE_BOUNDARY_RE.split(pre_paren)[-1]
                if _ARABIC_WORD_RE.search(pre_clause):
                    return True
                if _ARABIC_WORD_RE.search(inside_before) or _ARABIC_WORD_RE.search(inside_after):
                    return True

    after_stripped = re.sub(r"^[\s*_`\"'«»]+", "", after_raw)
    after_phrase_tail = re.sub(
        r"^(?:[\s*_`\"'«»]+[A-Za-z0-9_/-]+){0,4}[\s*_`\"'«»]*",
        "",
        after_raw,
    )
    before_stripped = re.sub(r"[\s*_`\"'«»]+$", "", before_raw)
    before_phrase_head = re.sub(
        r"[\s*_`\"'«»]*(?:[A-Za-z0-9_/-]+[\s*_`\"'«»]+){0,4}$",
        "",
        before_raw,
    )

    # 1b. Term followed immediately by Arabic gloss in parentheses: `Term (شرح عربي)`
    for candidate_after in (after_stripped, after_phrase_tail):
        if candidate_after.startswith("("):
            close_idx = candidate_after.find(")")
            if close_idx > 1:
                paren_inner = candidate_after[1:close_idx]
                if _ARABIC_WORD_RE.search(paren_inner):
                    return True

    # 2a. Colon or dash definition after term: `Term: شرح عربي` or `Term — شرح عربي`
    for candidate_after in (after_stripped, after_phrase_tail):
        m_def = re.match(r"^(?::|—|–|-\s+)\s*([^\n|]{1,120})", candidate_after)
        if m_def:
            rhs_clause = _CLAUSE_BOUNDARY_RE.split(m_def.group(1))[0]
            if len(_ARABIC_WORD_RE.findall(rhs_clause)) >= 2:
                return True

    # 2b. Colon or dash definition before term: `شرح عربي: Term` or `شرح عربي — Term`
    for candidate_before in (before_stripped, before_phrase_head):
        m_pre = re.search(r"([^\n|]{1,120})\s*(?::|—|–|\s-)$", candidate_before)
        if m_pre:
            lhs_clause = _CLAUSE_BOUNDARY_RE.split(m_pre.group(1))[-1]
            if len(_ARABIC_WORD_RE.findall(lhs_clause)) >= 2:
                return True

    # 3. Explicit Arabic definitional cue adjacent to the term (within tight clause window)
    local_before = _CLAUSE_BOUNDARY_RE.split(before_raw[max(0, len(before_raw) - 45) :])[-1]
    local_after = _CLAUSE_BOUNDARY_RE.split(after_raw[:45])[0]
    norm_before = normalize_arabic_diacritics(local_before)
    norm_after = normalize_arabic_diacritics(local_after)
    m_before = _EXPLICIT_ARABIC_DEFINITIONAL_CUE_RE.search(norm_before)
    if m_before is not None:
        rest_before = f"{norm_before[: m_before.start()]} {norm_before[m_before.end() :]}"
        if _ARABIC_WORD_RE.search(rest_before):
            return True
    m_after = _EXPLICIT_ARABIC_DEFINITIONAL_CUE_RE.search(norm_after)
    if m_after is not None:
        rest_after = f"{norm_after[: m_after.start()]} {norm_after[m_after.end() :]}"
        if _ARABIC_WORD_RE.search(rest_after):
            return True

    return False


def _emit_prose_coverage_errors(
    errors: List[str],
    *,
    scan_acronyms: bool,
    scan_mixed_case: bool,
    scan_single_word: bool,
    min_files: int,
    min_backtick_files: int,
    acro_files: Dict[str, List[str]],
    bt_files: Dict[str, List[str]],
    bt_glossed: Dict[str, bool],
    mc_files: Dict[str, List[str]],
    mc_glossed: Dict[str, bool],
    sw_files: Dict[str, List[str]],
    sw_glossed: Dict[str, bool],
) -> None:
    """Append coverage lint errors for all enabled prose token categories."""
    if scan_acronyms:
        reported: Set[str] = set()
        for token, locations in sorted(acro_files.items()):
            if len(locations) >= min_files:
                reported.add(token)
                sample = ", ".join(locations[:3])
                errors.append(
                    f"glossary.json: prose-acronym-coverage lint: recurring prose acronym `{token}` "
                    f"(found in {len(locations)} files, e.g. {sample}) is absent from both "
                    "glossary.json and PROSE_ACRONYM_EXEMPTIONS"
                )
        for token, locations in sorted(bt_files.items()):
            if token in reported or len(locations) < min_backtick_files:
                continue
            if len(locations) == 1 and bt_glossed.get(token, False):
                continue
            sample = ", ".join(locations[:3])
            if len(locations) == 1:
                errors.append(
                    f"glossary.json: prose-acronym-coverage lint: single-file backtick-quoted acronym `{token}` "
                    f"(at {sample}) lacks an adjacent local Arabic gloss and is absent from both "
                    "glossary.json and PROSE_ACRONYM_EXEMPTIONS"
                )
            else:
                errors.append(
                    f"glossary.json: prose-acronym-coverage lint: recurring backtick-quoted acronym `{token}` "
                    f"(found in {len(locations)} files, e.g. {sample}) is absent from both "
                    "glossary.json and PROSE_ACRONYM_EXEMPTIONS"
                )

    if scan_mixed_case:
        mc_min = 1 if scan_acronyms else min_files
        for token, locations in sorted(mc_files.items()):
            if len(locations) < mc_min:
                continue
            if len(locations) == 1 and mc_glossed.get(token, False):
                continue
            sample = ", ".join(locations[:3])
            if len(locations) == 1:
                errors.append(
                    f"glossary.json: prose-mixed-case-coverage lint: single-file mixed-case term `{token}` "
                    f"(at {sample}) lacks an adjacent local Arabic gloss and is absent from both "
                    "glossary.json and PROSE_MIXED_CASE_EXEMPTIONS"
                )
            else:
                errors.append(
                    f"glossary.json: prose-mixed-case-coverage lint: recurring mixed-case term `{token}` "
                    f"(found in {len(locations)} files, e.g. {sample}) is absent from both "
                    "glossary.json and PROSE_MIXED_CASE_EXEMPTIONS"
                )

    if scan_single_word:
        sw_min = 1 if scan_acronyms else min_files
        for token, locations in sorted(sw_files.items()):
            if len(locations) < sw_min:
                continue
            if len(locations) == 1 and sw_glossed.get(token, False):
                continue
            sample = ", ".join(locations[:3])
            if len(locations) == 1:
                errors.append(
                    f"glossary.json: prose-single-word-coverage lint: single-file English term `{token}` "
                    f"(at {sample}) lacks an explicit local Arabic gloss and is absent from both "
                    "glossary.json and PROSE_SINGLE_WORD_EXEMPTIONS"
                )
            else:
                errors.append(
                    f"glossary.json: prose-single-word-coverage lint: recurring English term `{token}` "
                    f"(found in {len(locations)} files, e.g. {sample}) is absent from both "
                    "glossary.json and PROSE_SINGLE_WORD_EXEMPTIONS"
                )


def _scan_prose_coverage(
    repo_root: pathlib.Path,
    all_files: Sequence[pathlib.Path],
    errors: List[str],
    *,
    scan_acronyms: bool,
    scan_mixed_case: bool,
    scan_single_word: bool,
    min_files: int = 1,
    min_backtick_files: int = 1,
    tracked_terms: Set[str] | None = None,
    combined_tracked_re: re.Pattern[str] | None = None,
) -> None:
    """Single-pass prose scanner covering acronyms, mixed-case terms, and single-word jargon."""
    tracked: Set[str] = (
        tracked_terms if tracked_terms is not None else {spec.term for spec in TRACKED_GLOSSARY_TERMS}
    )
    acro_files: Dict[str, List[str]] = defaultdict(list)
    bt_files: Dict[str, List[str]] = defaultdict(list)
    bt_glossed: Dict[str, bool] = {}
    mc_files: Dict[str, List[str]] = defaultdict(list)
    mc_glossed: Dict[str, bool] = {}
    sw_files: Dict[str, List[str]] = defaultdict(list)
    sw_glossed: Dict[str, bool] = {}

    for md_file in all_files:
        rel = pathlib.PurePosixPath(snapshot_rel_posix(md_file, repo_root))
        if not _is_glossing_target(rel):
            continue
        rel_posix = rel.as_posix()
        text = snapshot_read_text(md_file)
        seen_acro: Set[str] = set()
        seen_bt: Set[str] = set()
        seen_mc: Set[str] = set()
        seen_sw: Set[str] = set()
        for line_no, raw_line in strip_fenced_blocks_for_links(text):
            stripped = raw_line.lstrip()
            if stripped.startswith("# ") or _SOURCES_LINE_RE.match(stripped):
                continue
            prose = _strip_prose_for_acronym_scan(raw_line)
            if scan_acronyms:
                for token in _PROSE_ACRONYM_RE.findall(prose):
                    if token in tracked or token in PROSE_ACRONYM_EXEMPTIONS:
                        continue
                    if token not in seen_acro:
                        seen_acro.add(token)
                        acro_files[token].append(f"{rel_posix}:{line_no}")
                for match in _PAREN_BACKTICK_ACRONYM_RE.finditer(raw_line):
                    token = match.group(1)
                    if (
                        token in tracked
                        or token in PROSE_ACRONYM_EXEMPTIONS
                        or token in _BACKTICK_ACRONYM_EXEMPTIONS
                    ):
                        continue
                    if token not in seen_bt:
                        seen_bt.add(token)
                        bt_files[token].append(f"{rel_posix}:{line_no}")
                        if token not in bt_glossed:
                            bt_glossed[token] = _has_local_arabic_gloss(
                                raw_line, match.start(1), match.end(1)
                            )
            if scan_mixed_case:
                for match in _PROSE_MIXED_CASE_TERM_RE.finditer(prose):
                    token = match.group(0)
                    if token in tracked or token in PROSE_MIXED_CASE_EXEMPTIONS:
                        continue
                    if combined_tracked_re is not None and combined_tracked_re.fullmatch(token):
                        continue
                    if token not in seen_mc:
                        seen_mc.add(token)
                        mc_files[token].append(f"{rel_posix}:{line_no}")
                        if token not in mc_glossed:
                            mc_glossed[token] = _has_local_arabic_gloss(
                                prose, match.start(), match.end()
                            )
            if scan_single_word:
                for match in _PROSE_SINGLE_WORD_TERM_RE.finditer(prose):
                    token = match.group(1)
                    if _ADJACENT_LATIN_BEFORE_RE.search(
                        prose[: match.start(1)]
                    ) or _ADJACENT_LATIN_AFTER_RE.match(prose[match.end(1) :]):
                        continue
                    if (
                        token in tracked
                        or token in PROSE_ACRONYM_EXEMPTIONS
                        or token in PROSE_MIXED_CASE_EXEMPTIONS
                        or token in PROSE_SINGLE_WORD_EXEMPTIONS
                    ):
                        continue
                    if combined_tracked_re is not None and combined_tracked_re.fullmatch(token):
                        continue
                    if token not in seen_sw:
                        seen_sw.add(token)
                        sw_files[token].append(f"{rel_posix}:{line_no}")
                        if token not in sw_glossed:
                            sw_glossed[token] = _has_local_arabic_gloss(
                                prose, match.start(1), match.end(1)
                            )

    _emit_prose_coverage_errors(
        errors,
        scan_acronyms=scan_acronyms,
        scan_mixed_case=scan_mixed_case,
        scan_single_word=scan_single_word,
        min_files=min_files,
        min_backtick_files=min_backtick_files,
        acro_files=acro_files,
        bt_files=bt_files,
        bt_glossed=bt_glossed,
        mc_files=mc_files,
        mc_glossed=mc_glossed,
        sw_files=sw_files,
        sw_glossed=sw_glossed,
    )


def verify_prose_mixed_case_term_coverage(
    repo_root: pathlib.Path,
    all_files: Sequence[pathlib.Path],
    errors: List[str],
    *,
    min_files: int = 1,
    tracked_terms: Set[str] | None = None,
    combined_tracked_re: re.Pattern[str] | None = None,
) -> None:
    """Flag mixed-case English technical terms absent from glossary.json and exemptions."""
    _scan_prose_coverage(
        repo_root,
        all_files,
        errors,
        scan_acronyms=False,
        scan_mixed_case=True,
        scan_single_word=False,
        min_files=min_files,
        tracked_terms=tracked_terms,
        combined_tracked_re=combined_tracked_re,
    )


def verify_prose_single_word_term_coverage(
    repo_root: pathlib.Path,
    all_files: Sequence[pathlib.Path],
    errors: List[str],
    *,
    min_files: int = 1,
    tracked_terms: Set[str] | None = None,
    combined_tracked_re: re.Pattern[str] | None = None,
) -> None:
    """Flag standalone capitalized single-word English jargon absent from glossary.json and exemptions."""
    _scan_prose_coverage(
        repo_root,
        all_files,
        errors,
        scan_acronyms=False,
        scan_mixed_case=False,
        scan_single_word=True,
        min_files=min_files,
        tracked_terms=tracked_terms,
        combined_tracked_re=combined_tracked_re,
    )


def verify_prose_acronym_coverage(
    repo_root: pathlib.Path,
    all_files: Sequence[pathlib.Path],
    errors: List[str],
    *,
    min_files: int = 1,
    min_backtick_files: int = 1,
    include_mixed_case: bool = True,
    include_single_word: bool = True,
    tracked_terms: Set[str] | None = None,
    combined_tracked_re: re.Pattern[str] | None = None,
) -> None:
    """Flag prose acronyms absent from glossary.json and PROSE_ACRONYM_EXEMPTIONS."""
    _scan_prose_coverage(
        repo_root,
        all_files,
        errors,
        scan_acronyms=True,
        scan_mixed_case=include_mixed_case,
        scan_single_word=include_single_word,
        min_files=min_files,
        min_backtick_files=min_backtick_files,
        tracked_terms=tracked_terms,
        combined_tracked_re=combined_tracked_re,
    )
