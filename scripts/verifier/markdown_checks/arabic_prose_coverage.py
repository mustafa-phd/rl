"""Prose acronym, mixed-case, and single-word English jargon coverage scanners."""

from __future__ import annotations

from collections import defaultdict
import pathlib
import re
from typing import Dict, List, Sequence, Set, Tuple

from verifier.core import (
    HTTP_URL_STRIP_RE,
    INLINE_BACKTICK_SPAN_RE,
    is_course_track_markdown_path,
    snapshot_read_text,
    strip_fenced_blocks_for_links,
)
from verifier.core.shared_patterns import ARABIC_WORD_RE
from verifier.snapshot import RUST_WORKSPACE_ROOTS, get_active_snapshot, snapshot_is_file, snapshot_rel_posix

from .arabic_glossary_registry import (
    GlossaryTermSpec,
    PROSE_ACRONYM_EXEMPTIONS,
    PROSE_MIXED_CASE_EXEMPTIONS,
    PROSE_SINGLE_WORD_EXEMPTIONS,
    TRACKED_GLOSSARY_TERMS,
    load_tracked_glossary_terms,
    normalize_arabic_diacritics,
)

_MD_LINK_TARGET_RE = re.compile(r"\]\([^)]+\)")
_FILE_PATH_RE = re.compile(r"(?:\.?/|\b[a-zA-Z0-9_-]+/)[a-zA-Z0-9_./-]+")
_SLASH_ACRONYM_RE = re.compile(
    r"^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*(?:/[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*)+$"
)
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
_CODE_SPAN_OPERATOR_RE = re.compile(
    r"(?:::|->|=>|&&|\|\||==|!=|<=|>=|[(){}\[\]<>#;=@$*+~\\|`]|/\*|\*/|//)"
)
_CODE_SPAN_SNAKE_OR_PATH_RE = re.compile(r"(?:_|/|^\.|^--?[a-zA-Z])")
_CODE_SPAN_ALL_LOWER_RE = re.compile(r"^[a-z][a-z0-9-]*$")
_CODE_SPAN_NUMERIC_LITERAL_RE = re.compile(
    r"^(?:0[xXbBoO][0-9a-fA-F_]+|[0-9][0-9_]*(?:\.[0-9_]+)?(?:[uif](?:8|16|32|64|128|size))?)$"
)


def is_code_backtick_span(span: str) -> bool:
    """Return True if an inline backtick span looks like code/CLI/path rather than prose jargon."""
    token = span.strip("`").strip()
    if not token:
        return True
    if _CODE_SPAN_OPERATOR_RE.search(token) or _CODE_SPAN_SNAKE_OR_PATH_RE.search(token):
        return True
    if _CODE_SPAN_ALL_LOWER_RE.fullmatch(token) or _CODE_SPAN_NUMERIC_LITERAL_RE.fullmatch(token):
        return True
    if "." in token and not token.endswith("."):
        return True
    if " " in token:
        parts = token.split()
        if parts[0] in ("cargo", "rustc", "rustup", "git", "curl", "SELECT", "INSERT", "UPDATE", "DELETE", "let", "pub", "fn", "struct", "enum", "impl", "use", "async", "unsafe"):
            return True
    return False
_EXPLICIT_ARABIC_DEFINITIONAL_CUE_RE = re.compile(
    r"(?:^|[^\u0621-\u064A])"
    r"(?:أي|يعني|تعني|بمعنى|يقصد\s+به|يقصد\s+بها|المقصود\s+بـ|"
    r"المعروف\s+بـ|المعروفة\s+بـ|يعرف\s+بـ|تعرف\s+بـ|"
    r"المسمى|المسماة|اختصارا\s+لـ|اختصار\s+لـ|وهو|وهي)"
    r"(?=$|[^\u0621-\u064A])"
)
_CLAUSE_BOUNDARY_RE = re.compile(r"(?:\.(?![A-Za-z0-9])|[؛!?\n|])")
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


def _build_combined_glossary_regex(
    terms: Sequence[GlossaryTermSpec] = TRACKED_GLOSSARY_TERMS,
) -> re.Pattern[str]:
    """Compile tracked glossary terms into a single prefix-grouped regex (longest-first per bucket)."""
    prefix = r"(?<![A-Za-z0-9_-])(?:"
    suffix = r")(?![A-Za-z0-9_-])"
    by_first: Dict[str, List[Tuple[int, str]]] = {}
    fallback: List[Tuple[int, str]] = []
    for idx, spec in enumerate(terms):
        pat = spec.pattern.pattern
        if pat.startswith(prefix) and pat.endswith(suffix):
            inner = pat[len(prefix) : -len(suffix)]
            if inner and inner[0].isalnum() and not (len(inner) > 1 and inner[1] in "?*+{"):
                by_first.setdefault(inner[0], []).append((idx, inner))
                continue
        fallback.append((idx, pat))
    parts: List[str] = []
    min_by_first_pat_len = (
        min(len(terms[idx].pattern.pattern) for items in by_first.values() for idx, _ in items)
        if by_first
        else 0
    )
    sorted_fallback = sorted(fallback, key=lambda item: (-len(item[1]), item[0]))
    if by_first:
        for idx, pat in sorted_fallback:
            if len(pat) > min_by_first_pat_len:
                parts.append(f"(?P<g{idx}>{pat})")
        grouped = [
            f"{re.escape(ch)}(?:{'|'.join(f'(?P<g{idx}>{inner[1:]})' for idx, inner in sorted(items, key=lambda item: (-len(item[1]), item[0])))})"
            for ch, items in sorted(by_first.items())
        ]
        parts.append(r"(?<![A-Za-z0-9_-])(?:" + "|".join(grouped) + r")(?![A-Za-z0-9_-])")
        for idx, pat in sorted_fallback:
            if len(pat) <= min_by_first_pat_len:
                parts.append(f"(?P<g{idx}>{pat})")
    else:
        for idx, pat in sorted_fallback:
            parts.append(f"(?P<g{idx}>{pat})")
    return re.compile("|".join(parts))


def _compile_glossary_bundle(
    terms: Tuple[GlossaryTermSpec, ...],
) -> Tuple[
    Tuple[GlossaryTermSpec, ...],
    re.Pattern[str],
    Dict[str, int],
    Tuple[Tuple[int, ...], ...],
]:
    combined = _build_combined_glossary_regex(terms)
    group_to_idx = {f"g{idx}": idx for idx in range(len(terms))}
    candidates = tuple(
        (idx,)
        + tuple(
            other_idx
            for other_idx, other_spec in enumerate(terms)
            if other_idx != idx and other_spec.pattern.search(spec.term)
        )
        for idx, spec in enumerate(terms)
    )
    return terms, combined, group_to_idx, candidates


_DEFAULT_GLOSSARY_BUNDLE = _compile_glossary_bundle(TRACKED_GLOSSARY_TERMS)
_TRACKED_GLOSSARY_COMBINED_RE = _DEFAULT_GLOSSARY_BUNDLE[1]
_REPO_GLOSSARY_BUNDLE_CACHE: Dict[
    str,
    Tuple[
        Tuple[GlossaryTermSpec, ...],
        re.Pattern[str],
        Dict[str, int],
        Tuple[Tuple[int, ...], ...],
    ],
] = {}


def _get_glossary_bundle_for_repo(
    repo_root: pathlib.Path,
) -> Tuple[
    Tuple[GlossaryTermSpec, ...],
    re.Pattern[str],
    Dict[str, int],
    Tuple[Tuple[int, ...], ...],
]:
    """Return the compiled glossary bundle bound to `repo_root / 'glossary.json'` (cached by content)."""
    manifest_path = repo_root / "glossary.json"
    if not snapshot_is_file(manifest_path):
        return _DEFAULT_GLOSSARY_BUNDLE
    raw = snapshot_read_text(manifest_path)
    cached = _REPO_GLOSSARY_BUNDLE_CACHE.get(raw)
    if cached is not None:
        return cached
    terms = load_tracked_glossary_terms(manifest_path)
    bundle = _compile_glossary_bundle(terms)
    _REPO_GLOSSARY_BUNDLE_CACHE[raw] = bundle
    return bundle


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
    if tracked_terms is None or combined_tracked_re is None:
        bundle_terms, bundle_re, _, _ = _get_glossary_bundle_for_repo(repo_root)
        if tracked_terms is None:
            tracked_terms = {spec.term for spec in bundle_terms}
        if combined_tracked_re is None:
            combined_tracked_re = bundle_re
    tracked: Set[str] = tracked_terms
    acro_files: Dict[str, List[str]] = defaultdict(list)
    bt_files: Dict[str, List[str]] = defaultdict(list)
    bt_glossed: Dict[str, bool] = {}
    mc_files: Dict[str, List[str]] = defaultdict(list)
    mc_glossed: Dict[str, bool] = {}
    sw_files: Dict[str, List[str]] = defaultdict(list)
    sw_glossed: Dict[str, bool] = {}

    for md_file in all_files:
        rel = pathlib.PurePosixPath((_s.rel_posix(md_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(md_file, repo_root)))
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
                        is_code_backtick_span(token)
                        or token in tracked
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
