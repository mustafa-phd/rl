"""First-use inline Arabic glossing verification for tracked technical acronyms."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

from verifier.core import (
    HTTP_URL_STRIP_RE,
    INLINE_BACKTICK_SPAN_RE,
    LINK_RE,
    snapshot_read_text,
    strip_fenced_blocks_for_links,
)
from verifier.snapshot import ParsedMarkdownDoc, is_course_lesson_path, snapshot_is_file, snapshot_rel_posix

from .arabic_glossary_registry import (
    BANNED_GENERIC_GLOSS_STEMS,
    GlossaryTermSpec,
    SLASH_ACRONYM_RE,
    TRACKED_GLOSSARY_TERMS,
    load_glossary_manifest,
    normalize_arabic_diacritics,
    render_glossary_markdown,
)
from .arabic_prose_coverage import (
    _MD_LINK_TARGET_RE,
    _SOURCES_LINE_RE,
    _TRACKED_GLOSSARY_COMBINED_RE,
    _get_glossary_bundle_for_repo,
    _has_local_arabic_gloss,
    _is_glossing_target,
    _strip_prose_for_acronym_scan,
    verify_prose_acronym_coverage,
    verify_prose_mixed_case_term_coverage,
    verify_prose_single_word_term_coverage,
)
from .short_fn_main import _OPTIONAL_APPENDIX_HEADING_RE

_GLOSS_PROXIMITY_RADIUS = 150
_LESSON_GLOSS_PROXIMITY_RADIUS = 60
_MIN_H1_RAW_ACRONYMS = 2
_CODE_LIKE_SPAN_RE = re.compile(
    r"[/:;()_=<>\\]|(?:^|\s)(?:cargo|rustup|rustc|git|curl)\s"
)
_SLASH_TERM_PAIR_RE = re.compile(
    r"^[A-Za-z][A-Za-z0-9-]*(?:/[A-Za-z][A-Za-z0-9-]*)+$"
)
_GLOSSARY_ACRONYM_RE = re.compile(
    r"\b(?:[A-Z]{2,}(?:-[A-Z0-9]+)?|eBPF|mTLS|DPoP|SoA|AoS|gRPC|OAuth|WebAuthn|Argon2id|Miri|Ed25519|seccomp|Seccomp|Landlock|Kani)\b"
)
# Ubiquitous protocol/standard prefixes appearing inside multi-word glossary headings
# (e.g., `HTTP Request Smuggling`, `DNS Rebinding`, `DPoP (RFC 9449)`).
_GLOSSARY_PARITY_EXEMPT_TOKENS = frozenset({"DNS", "HTTP", "RFC"})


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
        if not snapshot_is_file(repo_root / target_path):
            errors.append(
                f"glossary.json: glossary-parity lint: {context_label} has broken level_link "
                f"target `{target_path}` (file does not exist)"
            )


def _is_ascii_ident_char(ch: str) -> bool:
    return ch.isascii() and (ch.isalnum() or ch == "_")


def _contains_bounded_term(haystack: str, needle: str) -> bool:
    """Return True if `needle` appears in `haystack` bounded by non-`[A-Za-z0-9_]` characters."""
    needle_len = len(needle)
    haystack_len = len(haystack)
    start = 0
    while True:
        pos = haystack.find(needle, start)
        if pos == -1:
            return False
        left_ok = pos == 0 or not _is_ascii_ident_char(haystack[pos - 1])
        right_pos = pos + needle_len
        right_ok = right_pos == haystack_len or not _is_ascii_ident_char(haystack[right_pos])
        if left_ok and right_ok:
            return True
        start = pos + 1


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
        term_lower = term.lower()
        for raw_stem in entry.get("gloss_stems", []):
            norm_stem = normalize_arabic_diacritics(str(raw_stem)).strip()
            if norm_stem in BANNED_GENERIC_GLOSS_STEMS:
                errors.append(
                    f"glossary.json: glossary-parity lint: tracked term `{term}` uses banned generic "
                    f"gloss_stem `{raw_stem}`; replace with a domain-specific Arabic gloss phrase"
                )
            if _contains_bounded_term(norm_stem.lower(), term_lower):
                errors.append(
                    f"glossary.json: glossary-parity lint: tracked term `{term}` uses tautological "
                    f"gloss_stem `{raw_stem}` containing the English term itself; replace with a pure Arabic gloss phrase"
                )
        matched_rows = [r for r in rows if _contains_bounded_term(r["display"], term)]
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
    if not snapshot_is_file(glossary_path):
        return

    terms, _, _, _ = _get_glossary_bundle_for_repo(repo_root)
    registered = {spec.term: spec for spec in terms}
    for spec in terms:
        if not spec.gloss_stems:
            errors.append(
                f"GLOSSARY.md: glossary-parity lint: tracked term `{spec.term}` has empty gloss_stems"
            )

    text = snapshot_read_text(glossary_path)
    manifest_path = repo_root / "glossary.json"
    if snapshot_is_file(manifest_path):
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


__all__ = [
    "_has_local_arabic_gloss",
    "_strip_prose_for_acronym_scan",
    "verify_first_use_term_glossing",
    "verify_glossary_registry_parity",
    "verify_prose_acronym_coverage",
    "verify_prose_mixed_case_term_coverage",
    "verify_prose_single_word_term_coverage",
]


def _mask_non_term_prose(line: str) -> str:
    """Strip Markdown link URLs, bare URLs, and code-expression backtick spans.

    Preserves standalone technical terms wrapped in backticks (e.g. `` `gRPC` `` or
    `` `256-bit CSPRNG` ``) while ignoring Rust paths, CLI commands, and file paths.
    """
    cleaned = _MD_LINK_TARGET_RE.sub("]", line)
    cleaned = HTTP_URL_STRIP_RE.sub(" ", cleaned)

    def _replace_span(match: re.Match[str]) -> str:
        inner = match.group(1).strip()
        if not inner:
            return " "
        if SLASH_ACRONYM_RE.fullmatch(inner) or _SLASH_TERM_PAIR_RE.fullmatch(inner):
            return f" {inner.replace('/', ' ')} "
        if _CODE_LIKE_SPAN_RE.search(inner):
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
    require_local_gloss: bool = True,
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
                    if not require_local_gloss or _has_local_arabic_gloss(
                        masked, match.start(), match.end()
                    ):
                        return True
            return False

    normalized_window = " ".join(normalize_arabic_diacritics(masked).split())
    return any(normalize_arabic_diacritics(stem) in normalized_window for stem in gloss_stems)


def _collect_h1_unglossed_specs(
    prose_lines: Sequence[Tuple[int, str]],
    terms: Sequence[GlossaryTermSpec],
    combined_re: re.Pattern[str],
    group_to_idx: Dict[str, int],
    candidate_indices: Sequence[Tuple[int, ...]],
) -> Tuple[Optional[int], List[int]]:
    """Return `(h1_line_no, unglossed_spec_indices)` for tracked acronyms in a lesson's H1."""
    first_h2_line = next(
        (ln for ln, raw in prose_lines if raw.lstrip().startswith("## ")),
        None,
    )
    h1_entry = next(
        ((ln, raw) for ln, raw in prose_lines if raw.lstrip().startswith("# ")),
        None,
    )
    if h1_entry is None:
        return None, []
    h1_line_no, h1_raw = h1_entry
    opening_text = " ".join(
        _mask_non_term_prose(raw)
        for ln, raw in prose_lines
        if first_h2_line is None or ln < first_h2_line
    )
    norm_opening = " ".join(normalize_arabic_diacritics(opening_text).split())
    searchable_h1 = _mask_non_term_prose(h1_raw)
    seen: Set[int] = set()
    unglossed: List[int] = []
    for match in combined_re.finditer(searchable_h1):
        group_name = match.lastgroup
        if group_name is None:
            continue
        primary_idx = group_to_idx[group_name]
        for spec_idx in candidate_indices[primary_idx]:
            if spec_idx in seen:
                continue
            spec = terms[spec_idx]
            if spec_idx != primary_idx and not spec.pattern.search(searchable_h1):
                continue
            if spec.exclude_context is not None and spec.exclude_context.search(h1_raw):
                continue
            seen.add(spec_idx)
            if not any(normalize_arabic_diacritics(stem) in norm_opening for stem in spec.gloss_stems):
                unglossed.append(spec_idx)
    return h1_line_no, unglossed


def verify_first_use_term_glossing(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce an inline Arabic gloss on first prose appearance of each tracked technical acronym.

    Scans non-fenced prose in root `README.md`, `level-*/README.md`, and `level-*/*.md` lessons,
    enforcing H1 opening-gloss hygiene and rejecting tracked acronyms used in the main body
    before their first Arabic gloss in an appendix.
    """
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    if not _is_glossing_target(rel):
        return

    rel_posix = rel.as_posix()
    is_lesson = is_course_lesson_path(rel)
    proximity_radius = _LESSON_GLOSS_PROXIMITY_RADIUS if is_lesson else _GLOSS_PROXIMITY_RADIUS
    prose_lines = list(doc.non_fenced_lines) if doc is not None else list(strip_fenced_blocks_for_links(text))
    appendix_line = next(
        (ln for ln, raw in prose_lines if _OPTIONAL_APPENDIX_HEADING_RE.match(raw)),
        None,
    )
    searchable_lines: List[Tuple[int, int, str, str]] = []
    for idx, (line_no, raw_line) in enumerate(prose_lines):
        stripped = raw_line.lstrip()
        if stripped.startswith("# ") or _SOURCES_LINE_RE.match(stripped):
            continue
        searchable_lines.append((idx, line_no, raw_line, _mask_non_term_prose(raw_line)))

    terms, combined_re, group_to_idx, candidate_indices = _get_glossary_bundle_for_repo(repo_root)
    resolved_specs: Set[int] = set()
    body_glossed_specs: Set[int] = set()
    appendix_glossed_lines: Dict[int, int] = {}
    unglossed_first_uses: List[Tuple[int, int, bool]] = []

    for idx, line_no, raw_line, searchable in searchable_lines:
        in_appendix = appendix_line is not None and line_no >= appendix_line
        for match in combined_re.finditer(searchable):
            group_name = match.lastgroup
            if group_name is None:
                continue
            primary_idx = group_to_idx[group_name]
            for spec_idx in candidate_indices[primary_idx]:
                spec = terms[spec_idx]
                if spec_idx != primary_idx and not spec.pattern.search(searchable):
                    continue
                if spec.exclude_context is not None and spec.exclude_context.search(raw_line):
                    continue
                glossed = _is_first_use_glossed(
                    idx,
                    prose_lines,
                    spec.gloss_stems,
                    term_pattern=spec.pattern,
                    searchable_line=searchable,
                    proximity_radius=proximity_radius,
                    require_local_gloss=is_lesson,
                )
                if glossed:
                    if in_appendix:
                        appendix_glossed_lines.setdefault(spec_idx, line_no)
                    else:
                        body_glossed_specs.add(spec_idx)
                if spec_idx in resolved_specs:
                    continue
                resolved_specs.add(spec_idx)
                if not glossed:
                    unglossed_first_uses.append((spec_idx, line_no, not in_appendix))

    pending_errors: List[Tuple[int, str]] = []
    for spec_idx, line_no, in_main_body in unglossed_first_uses:
        spec = terms[spec_idx]
        if in_main_body and spec_idx in appendix_glossed_lines:
            app_ln = appendix_glossed_lines[spec_idx]
            pending_errors.append(
                (
                    spec_idx,
                    f"{rel_posix}:{line_no}: first-use-glossing lint: technical acronym "
                    f"`{spec.term}` appears in the main body before its first Arabic gloss in the "
                    f"appendix at line {app_ln}; introduce it naturally before first use "
                    f"(e.g. {spec.canonical_gloss})",
                )
            )
        else:
            pending_errors.append(
                (
                    spec_idx,
                    f"{rel_posix}:{line_no}: first-use-glossing lint: technical acronym "
                    f"`{spec.term}` appears for the first time without an inline Arabic gloss; "
                    f"introduce it naturally (e.g. {spec.canonical_gloss})",
                )
            )

    if is_lesson:
        h1_line_no, unglossed_h1 = _collect_h1_unglossed_specs(
            prose_lines, terms, combined_re, group_to_idx, candidate_indices
        )
        if h1_line_no is not None and unglossed_h1:
            if len(unglossed_h1) >= _MIN_H1_RAW_ACRONYMS:
                term_list = ", ".join(f"`{terms[s].term}`" for s in unglossed_h1)
                pending_errors.append(
                    (
                        -1,
                        f"{rel_posix}:{h1_line_no}: first-use-glossing lint: H1 title bundles "
                        f"{len(unglossed_h1)} raw undefined acronyms ({term_list}) without inline "
                        "Arabic glosses in the H1 or opening overview; rewrite the title or gloss "
                        "them in the opening overview before the first H2",
                    )
                )
            else:
                spec_idx = unglossed_h1[0]
                if spec_idx not in body_glossed_specs and spec_idx in appendix_glossed_lines:
                    spec = terms[spec_idx]
                    app_ln = appendix_glossed_lines[spec_idx]
                    pending_errors.append(
                        (
                            -1,
                            f"{rel_posix}:{h1_line_no}: first-use-glossing lint: H1 acronym "
                            f"`{spec.term}` has no Arabic gloss in the opening or main body "
                            f"(deferred to appendix at line {app_ln}); gloss it before the appendix",
                        )
                    )

    for _, msg in sorted(pending_errors, key=lambda item: item[0]):
        errors.append(msg)
