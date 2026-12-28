"""First-use inline Arabic glossing verification for tracked technical acronyms."""

from __future__ import annotations

from collections import defaultdict
import pathlib
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

from verifier.core import (
    HTTP_URL_STRIP_RE,
    INLINE_BACKTICK_SPAN_RE,
    LINK_RE,
    is_course_track_markdown_path,
    snapshot_read_text,
    strip_fenced_blocks_for_links,
)
from verifier.core.shared_patterns import ARABIC_WORD_RE
from verifier.snapshot import RUST_WORKSPACE_ROOTS, snapshot_rel_posix

from .arabic_glossary_registry import (
    PROSE_ACRONYM_EXEMPTIONS,
    PROSE_MIXED_CASE_EXEMPTIONS,
    TRACKED_GLOSSARY_TERMS,
    load_glossary_manifest,
    normalize_arabic_diacritics,
    render_glossary_markdown,
)

_MD_LINK_TARGET_RE = re.compile(r"\]\([^)]+\)")
_FILE_PATH_RE = re.compile(r"(?:\.?/|\b[a-zA-Z0-9_-]+/)[a-zA-Z0-9_./-]+")
_ESCAPE_SEQ_RE = re.compile(r"\\[nrt0]")
_ARABIC_WORD_RE = ARABIC_WORD_RE
_GLOSS_PROXIMITY_RADIUS = 150
_SINGLE_FILE_GLOSS_RADIUS = 80
_CODE_LIKE_SPAN_RE = re.compile(
    r"[/:;()_=<>\\]|(?:^|\s)(?:cargo|rustup|rustc|git|curl)\s"
)
_SOURCES_LINE_RE = re.compile(r"^\s*\*\*المصادر:\*\*")
_LESSON_FILENAME_RE = re.compile(r"^0\d|advanced-hardening\.md$")
_GLOSSARY_ACRONYM_RE = re.compile(
    r"\b(?:[A-Z]{2,}(?:-[A-Z0-9]+)?|eBPF|mTLS|DPoP|SoA|AoS|gRPC|OAuth|WebAuthn|Argon2id|Miri|Ed25519)\b"
)
_PROSE_ACRONYM_RE = re.compile(r"\b[A-Z]{2,}(?:-[A-Z0-9]+)?\b")
_PAREN_BACKTICK_ACRONYM_RE = re.compile(r"\(\s*`([A-Z]{2,}(?:-[A-Z0-9]+)?)`\s*\)")
_BACKTICK_ACRONYM_EXEMPTIONS = frozenset(
    {"ACK", "ARP", "CA", "DSL", "GET", "GPS", "ILP", "NULL", "QPACK", "ROLLBACK", "RPC", "SAN"}
)
_PROSE_MIXED_CASE_TERM_RE = re.compile(
    r"\b(?:[a-z]+[A-Z][A-Za-z0-9]*|[A-Z][a-z]+[A-Z][A-Za-z0-9]*|[A-Z][a-z]+(?:-[A-Z][a-z]+)+)\b"
)
# Ubiquitous protocol/standard prefixes appearing inside multi-word glossary headings
# (e.g., `HTTP Request Smuggling`, `DNS Rebinding`, `DPoP (RFC 9449)`).
_GLOSSARY_PARITY_EXEMPT_TOKENS = frozenset({"DNS", "HTTP", "RFC"})
# Companion workspace READMEs subject to first-use Arabic glossing.
_COMPANION_DOC_DIRS = frozenset(RUST_WORKSPACE_ROOTS)

def _build_combined_glossary_regex() -> re.Pattern[str]:
    """Compile TRACKED_GLOSSARY_TERMS into a single prefix-grouped regex."""
    prefix = r"(?<![A-Za-z0-9_-])(?:"
    suffix = r")(?![A-Za-z0-9_-])"
    by_first: Dict[str, List[Tuple[int, str]]] = {}
    fallback: List[Tuple[int, str]] = []
    for idx, spec in enumerate(TRACKED_GLOSSARY_TERMS):
        pat = spec.pattern.pattern
        if pat.startswith(prefix) and pat.endswith(suffix):
            inner = pat[len(prefix) : -len(suffix)]
            if inner and inner[0].isalnum() and not (len(inner) > 1 and inner[1] in "?*+{"):
                by_first.setdefault(inner[0], []).append((idx, inner))
                continue
        fallback.append((idx, pat))
    parts: List[str] = []
    if by_first:
        grouped = [
            f"{re.escape(ch)}(?:{'|'.join(f'(?P<g{idx}>{inner[1:]})' for idx, inner in items)})"
            for ch, items in sorted(by_first.items())
        ]
        parts.append(r"(?<![A-Za-z0-9_-])(?:" + "|".join(grouped) + r")(?![A-Za-z0-9_-])")
    for idx, pat in fallback:
        parts.append(f"(?P<g{idx}>{pat})")
    return re.compile("|".join(parts))


_TRACKED_GLOSSARY_COMBINED_RE = _build_combined_glossary_regex()
_GROUP_TO_SPEC_INDEX: Dict[str, int] = {
    f"g{idx}": idx for idx in range(len(TRACKED_GLOSSARY_TERMS))
}
_SPEC_CANDIDATE_INDICES: Tuple[Tuple[int, ...], ...] = tuple(
    (idx,) + tuple(
        other_idx
        for other_idx, other_spec in enumerate(TRACKED_GLOSSARY_TERMS)
        if other_idx != idx and other_spec.pattern.search(spec.term)
    )
    for idx, spec in enumerate(TRACKED_GLOSSARY_TERMS)
)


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


def _verify_glossary_level_link_targets(
    repo_root: pathlib.Path,
    level_link: str,
    context_label: str,
    errors: List[str],
) -> None:
    """Verify every Markdown link target in `level_link` resolves to an existing file."""
    for target in LINK_RE.findall(level_link):
        target_path = target.split("#", 1)[0].strip()
        if not target_path or target_path.startswith(("http://", "https://")):
            continue
        if not (repo_root / target_path).is_file():
            errors.append(
                f"glossary.json: glossary-parity lint: {context_label} has broken level_link "
                f"target `{target_path}` (file does not exist)"
            )


def _verify_glossary_manifest_parity(
    repo_root: pathlib.Path,
    manifest: Dict[str, object],
    errors: List[str],
) -> None:
    """Verify tracked_terms coverage, duplicate rows, and level_link target/parity in glossary.json."""
    rows: List[Dict[str, str]] = []
    seen_displays: Set[str] = set()
    for section in manifest.get("sections", []):  # type: ignore[union-attr]
        if not isinstance(section, dict):
            continue
        for row in section.get("rows", []):
            if not isinstance(row, dict):
                continue
            display = str(row.get("display", "")).strip()
            level_link = str(row.get("level_link", "")).strip()
            if display in seen_displays:
                errors.append(
                    f"glossary.json: glossary-parity lint: duplicate row `{display}` in sections[*].rows"
                )
            else:
                seen_displays.add(display)
            if level_link:
                _verify_glossary_level_link_targets(
                    repo_root, level_link, f"row `{display}`", errors
                )
            rows.append({"display": display, "level_link": level_link})

    seen_tracked: Set[str] = set()
    for entry in manifest.get("tracked_terms", []):  # type: ignore[union-attr]
        if not isinstance(entry, dict):
            continue
        term = str(entry.get("term", "")).strip()
        if not term:
            continue
        if term in seen_tracked:
            errors.append(
                f"glossary.json: glossary-parity lint: duplicate tracked_terms entry `{term}`"
            )
            continue
        seen_tracked.add(term)
        term_re = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(term)}(?![A-Za-z0-9_])")
        matched_rows = [r for r in rows if term_re.search(r["display"])]
        if not matched_rows:
            errors.append(
                f"glossary.json: glossary-parity lint: tracked term `{term}` is missing from sections[*].rows"
            )
        tt_link = str(entry.get("level_link", "")).strip()
        if tt_link:
            _verify_glossary_level_link_targets(
                repo_root, tt_link, f"tracked term `{term}`", errors
            )
            if matched_rows and tt_link not in {r["level_link"] for r in matched_rows}:
                errors.append(
                    f"glossary.json: glossary-parity lint: tracked term `{term}` level_link "
                    f"`{tt_link}` does not match sections[*].rows"
                )


def verify_glossary_registry_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify GLOSSARY.md matches glossary.json, has no duplicate rows, and links/terms stay in parity."""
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
    manifest_path = repo_root / "glossary.json"
    if manifest_path.is_file():
        manifest = load_glossary_manifest(manifest_path)
        expected = render_glossary_markdown(manifest)
        if text != expected:
            errors.append(
                "GLOSSARY.md: glossary-parity lint: GLOSSARY.md is out of sync with glossary.json; "
                "regenerate with `python3 scripts/generate_glossary.py`"
            )
        _verify_glossary_manifest_parity(repo_root, manifest, errors)

    seen_md_rows: Dict[str, int] = {}
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.startswith("|"):
            continue
        cols = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cols) < 2 or cols[0].startswith("---") or "المصطلح" in cols[0]:
            continue
        term_cell = cols[0]
        if term_cell in seen_md_rows:
            errors.append(
                f"GLOSSARY.md:{line_no}: glossary-parity lint: duplicate glossary row `{term_cell}` "
                f"(first defined at line {seen_md_rows[term_cell]})"
            )
        else:
            seen_md_rows[term_cell] = line_no
        for token in _GLOSSARY_ACRONYM_RE.findall(term_cell):
            if token in _GLOSSARY_PARITY_EXEMPT_TOKENS:
                continue
            if token not in registered:
                errors.append(
                    f"GLOSSARY.md:{line_no}: glossary-parity lint: acronym `{token}` appears in "
                    "GLOSSARY.md but is missing from TRACKED_GLOSSARY_TERMS"
                )


def _strip_prose_for_acronym_scan(line: str) -> str:
    """Strip link URLs, bare URLs, inline code spans, escape sequences, and file paths for pure-prose scan."""
    cleaned = _MD_LINK_TARGET_RE.sub("]", line)
    cleaned = HTTP_URL_STRIP_RE.sub(" ", cleaned)
    cleaned = INLINE_BACKTICK_SPAN_RE.sub(" ", cleaned)
    cleaned = _ESCAPE_SEQ_RE.sub(" ", cleaned)
    return _FILE_PATH_RE.sub(" ", cleaned)


def _has_local_arabic_gloss(text: str, start: int, end: int) -> bool:
    """Return True if at least two Arabic words appear within `_SINGLE_FILE_GLOSS_RADIUS` chars of `[start, end)`."""
    win = text[max(0, start - _SINGLE_FILE_GLOSS_RADIUS) : min(len(text), end + _SINGLE_FILE_GLOSS_RADIUS)]
    return len(_ARABIC_WORD_RE.findall(win)) >= 2


def verify_prose_mixed_case_term_coverage(
    repo_root: pathlib.Path,
    all_files: Sequence[pathlib.Path],
    errors: List[str],
    *,
    min_files: int = 1,
) -> None:
    """Flag mixed-case English technical terms absent from glossary.json and exemptions.

    Terms recurring across `>= 2` files must be registered in `glossary.json` or
    `PROSE_MIXED_CASE_EXEMPTIONS`. Single-file terms (`min_files == 1`) must either be
    registered/exempted or carry an adjacent local Arabic gloss on their first-use line.
    """
    tracked_terms: Set[str] = {spec.term for spec in TRACKED_GLOSSARY_TERMS}
    token_files: Dict[str, List[str]] = defaultdict(list)
    token_locally_glossed: Dict[str, bool] = {}

    for md_file in all_files:
        rel = pathlib.PurePosixPath(snapshot_rel_posix(md_file, repo_root))
        if not _is_glossing_target(rel):
            continue
        rel_posix = rel.as_posix()
        text = snapshot_read_text(md_file)
        seen_in_file: Set[str] = set()
        for line_no, raw_line in strip_fenced_blocks_for_links(text):
            stripped = raw_line.lstrip()
            if stripped.startswith("# ") or _SOURCES_LINE_RE.match(stripped):
                continue
            prose = _strip_prose_for_acronym_scan(raw_line)
            for match in _PROSE_MIXED_CASE_TERM_RE.finditer(prose):
                token = match.group(0)
                if token in tracked_terms or token in PROSE_MIXED_CASE_EXEMPTIONS:
                    continue
                if _TRACKED_GLOSSARY_COMBINED_RE.fullmatch(token):
                    continue
                if token not in seen_in_file:
                    seen_in_file.add(token)
                    token_files[token].append(f"{rel_posix}:{line_no}")
                    if token not in token_locally_glossed:
                        token_locally_glossed[token] = _has_local_arabic_gloss(
                            prose, match.start(), match.end()
                        )

    for token, locations in sorted(token_files.items()):
        if len(locations) < min_files:
            continue
        if len(locations) == 1 and token_locally_glossed.get(token, False):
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


def verify_prose_acronym_coverage(
    repo_root: pathlib.Path,
    all_files: Sequence[pathlib.Path],
    errors: List[str],
    *,
    min_files: int = 1,
    min_backtick_files: int = 1,
    include_mixed_case: bool = True,
) -> None:
    """Flag prose acronyms absent from glossary.json and PROSE_ACRONYM_EXEMPTIONS."""
    tracked_terms: Set[str] = {spec.term for spec in TRACKED_GLOSSARY_TERMS}
    token_files: Dict[str, List[str]] = defaultdict(list)
    backtick_token_files: Dict[str, List[str]] = defaultdict(list)
    backtick_locally_glossed: Dict[str, bool] = {}

    for md_file in all_files:
        rel = pathlib.PurePosixPath(snapshot_rel_posix(md_file, repo_root))
        if not _is_glossing_target(rel):
            continue
        rel_posix = rel.as_posix()
        text = snapshot_read_text(md_file)
        seen_in_file: Set[str] = set()
        seen_backtick_in_file: Set[str] = set()
        for line_no, raw_line in strip_fenced_blocks_for_links(text):
            stripped = raw_line.lstrip()
            if stripped.startswith("# ") or _SOURCES_LINE_RE.match(stripped):
                continue
            prose = _strip_prose_for_acronym_scan(raw_line)
            for token in _PROSE_ACRONYM_RE.findall(prose):
                if token in tracked_terms or token in PROSE_ACRONYM_EXEMPTIONS:
                    continue
                if token not in seen_in_file:
                    seen_in_file.add(token)
                    token_files[token].append(f"{rel_posix}:{line_no}")
            for match in _PAREN_BACKTICK_ACRONYM_RE.finditer(raw_line):
                token = match.group(1)
                if (
                    token in tracked_terms
                    or token in PROSE_ACRONYM_EXEMPTIONS
                    or token in _BACKTICK_ACRONYM_EXEMPTIONS
                ):
                    continue
                if token not in seen_backtick_in_file:
                    seen_backtick_in_file.add(token)
                    backtick_token_files[token].append(f"{rel_posix}:{line_no}")
                    if token not in backtick_locally_glossed:
                        backtick_locally_glossed[token] = _has_local_arabic_gloss(
                            raw_line, match.start(), match.end()
                        )

    reported: Set[str] = set()
    for token, locations in sorted(token_files.items()):
        if len(locations) >= min_files:
            reported.add(token)
            sample = ", ".join(locations[:3])
            errors.append(
                f"glossary.json: prose-acronym-coverage lint: recurring prose acronym `{token}` "
                f"(found in {len(locations)} files, e.g. {sample}) is absent from both "
                "glossary.json and PROSE_ACRONYM_EXEMPTIONS"
            )
    for token, locations in sorted(backtick_token_files.items()):
        if token in reported or len(locations) < min_backtick_files:
            continue
        if len(locations) == 1 and backtick_locally_glossed.get(token, False):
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

    if include_mixed_case:
        verify_prose_mixed_case_term_coverage(repo_root, all_files, errors)


def _mask_non_term_prose(line: str) -> str:
    """Strip Markdown link URLs, bare URLs, and code-expression backtick spans.

    Preserves standalone technical terms wrapped in backticks (e.g. `` `gRPC` `` or
    `` `256-bit CSPRNG` ``) while ignoring Rust paths, CLI commands, and file paths.
    """
    cleaned = _MD_LINK_TARGET_RE.sub("]", line)
    cleaned = HTTP_URL_STRIP_RE.sub(" ", cleaned)

    def _replace_span(match: re.Match[str]) -> str:
        inner = match.group(1).strip()
        if not inner or _CODE_LIKE_SPAN_RE.search(inner):
            return " "
        return f" {inner} "

    return INLINE_BACKTICK_SPAN_RE.sub(_replace_span, cleaned)


def _is_first_use_glossed(
    idx: int,
    prose_lines: List[Tuple[int, str]],
    gloss_stems: Tuple[str, ...],
    *,
    term_pattern: Optional[re.Pattern[str]] = None,
    searchable_line: Optional[str] = None,
    proximity_radius: int = _GLOSS_PROXIMITY_RADIUS,
) -> bool:
    """Check whether a tracked acronym has an inline Arabic gloss within a bounded proximity window."""
    raw = prose_lines[idx][1]
    masked = searchable_line if searchable_line is not None else _mask_non_term_prose(raw)
    # If introduced in a heading, also inspect the first non-empty prose line immediately following it
    # (skipping blank lines, but stopping on any line-number gap from a fenced block or on another heading).
    if raw.lstrip().startswith("#"):
        window = masked
        j = idx + 1
        in_html_comment = False
        while j < len(prose_lines) and prose_lines[j][0] == prose_lines[j - 1][0] + 1:
            candidate = prose_lines[j][1]
            stripped = candidate.lstrip()
            if in_html_comment:
                if "-->" in stripped:
                    in_html_comment = False
                    after = stripped.split("-->", 1)[1].strip()
                    if after and not after.startswith("#"):
                        window = f"{window} {_mask_non_term_prose(after)[: proximity_radius * 2]}"
                        break
                j += 1
                continue
            if not stripped:
                j += 1
                continue
            if stripped.startswith("<!--"):
                if "-->" not in stripped:
                    in_html_comment = True
                    j += 1
                    continue
                after = stripped.split("-->", 1)[1].strip()
                if not after:
                    j += 1
                    continue
                candidate = after
                stripped = after
            if stripped.startswith("#"):
                break
            window = f"{window} {_mask_non_term_prose(candidate)[: proximity_radius * 2]}"
            break
        normalized_window = " ".join(normalize_arabic_diacritics(window).split())
        return any(normalize_arabic_diacritics(stem) in normalized_window for stem in gloss_stems)

    if term_pattern is not None:
        matches = list(term_pattern.finditer(masked))
        if matches:
            norm_stems = tuple(normalize_arabic_diacritics(stem) for stem in gloss_stems)
            for match in matches:
                win = masked[
                    max(0, match.start() - proximity_radius) : min(len(masked), match.end() + proximity_radius)
                ]
                norm_win = " ".join(normalize_arabic_diacritics(win).split())
                if any(stem in norm_win for stem in norm_stems):
                    return True
            return False

    normalized_window = " ".join(normalize_arabic_diacritics(masked).split())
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
    rel = pathlib.PurePosixPath(snapshot_rel_posix(file_path, repo_root))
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

    resolved_specs: Set[int] = set()
    pending_errors: List[Tuple[int, str]] = []
    for idx, line_no, raw_line, searchable in searchable_lines:
        for match in _TRACKED_GLOSSARY_COMBINED_RE.finditer(searchable):
            group_name = match.lastgroup
            if group_name is None:
                continue
            primary_idx = _GROUP_TO_SPEC_INDEX[group_name]
            for spec_idx in _SPEC_CANDIDATE_INDICES[primary_idx]:
                if spec_idx in resolved_specs:
                    continue
                spec = TRACKED_GLOSSARY_TERMS[spec_idx]
                if spec_idx != primary_idx and not spec.pattern.search(searchable):
                    continue
                if spec.exclude_context is not None and spec.exclude_context.search(raw_line):
                    continue
                resolved_specs.add(spec_idx)
                if not _is_first_use_glossed(
                    idx,
                    prose_lines,
                    spec.gloss_stems,
                    term_pattern=spec.pattern,
                    searchable_line=searchable,
                ):
                    pending_errors.append(
                        (
                            spec_idx,
                            f"{rel_posix}:{line_no}: first-use-glossing lint: technical acronym "
                            f"`{spec.term}` appears for the first time without an inline Arabic gloss; "
                            f"introduce it naturally (e.g. {spec.canonical_gloss})",
                        )
                    )
    for _, msg in sorted(pending_errors, key=lambda item: item[0]):
        errors.append(msg)
