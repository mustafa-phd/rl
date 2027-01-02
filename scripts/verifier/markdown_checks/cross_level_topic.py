"""Submodule `cross_level_topic` for `verifier.markdown_checks`."""

from __future__ import annotations

import os
import pathlib
import re
import sys
import unicodedata
import urllib.parse
from typing import Dict, List, Optional, Sequence, Set, Tuple
from verifier.core import (
    BASIC_SYNTAX_RETEACH_RULES, CROSS_LEVEL_TOPIC_OWNERS, CrossLevelTopicOwnershipRule,
    INLINE_CODE_RE, LEVEL_DIR_NUM_RE, LINK_RE, Stats, collect_markdown_files, strip_fenced_blocks_for_links,
)
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import classify_block, strip_line_comments
from verifier.snapshot import (
    ParsedMarkdownDoc,
    get_active_snapshot,
    get_parsed_markdown_doc,
    snapshot_exists,
    snapshot_is_file,
    snapshot_read_text,
    snapshot_rel_posix,
    snapshot_resolve,
)

from .lesson_readme_backlink import (
    _check_basic_syntax_reteach, _format_topic_owners, _line_links_to_any_owner,
    _split_non_fenced_sections,
)
from .security_markdown_rules import has_local_black_box_disclaimer

try:
    import re._parser as _re_parser  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    _re_parser = None  # type: ignore[assignment]


def _extract_node_stems(items: Sequence[Tuple[object, object]]) -> Optional[Tuple[str, ...]]:
    """Derive a guaranteed lowercase literal stem tuple for a parsed regex sequence, or None."""
    if _re_parser is None:
        return None
    best_literal = ""
    current_chars: List[str] = []
    sub_stem_sets: List[Tuple[str, ...]] = []

    def _flush_chars() -> None:
        nonlocal best_literal
        if current_chars:
            run = "".join(current_chars).lower()
            if len(run) > len(best_literal):
                best_literal = run
            current_chars.clear()

    for op, av in items:
        if op == _re_parser.LITERAL:
            current_chars.append(chr(av))  # type: ignore[arg-type]
            continue
        _flush_chars()
        if op == _re_parser.SUBPATTERN:
            sub = _extract_node_stems(av[3])  # type: ignore[index]
            if sub:
                sub_stem_sets.append(sub)
        elif op == _re_parser.BRANCH:
            branch_stems: List[str] = []
            all_have_stems = True
            for branch in av[1]:  # type: ignore[index]
                stems = _extract_node_stems(branch)
                if not stems:
                    all_have_stems = False
                    break
                branch_stems.extend(stems)
            if all_have_stems and branch_stems:
                sub_stem_sets.append(tuple(dict.fromkeys(branch_stems)))
        elif op in (_re_parser.MAX_REPEAT, _re_parser.MIN_REPEAT):
            min_rep, _max_rep, sub_items = av  # type: ignore[misc]
            if min_rep >= 1:
                sub = _extract_node_stems(sub_items)
                if sub:
                    sub_stem_sets.append(sub)
    _flush_chars()
    if best_literal:
        return (best_literal,)
    if sub_stem_sets:
        return min(sub_stem_sets, key=len)
    return None


_DERIVED_TOPIC_STEMS_CACHE: Dict[str, Optional[Tuple[str, ...]]] = {}


def _derive_prose_stems(pattern: re.Pattern[str]) -> Optional[Tuple[str, ...]]:
    """Automatically derive guaranteed lowercase literal prefilter stems from a compiled regex."""
    key = pattern.pattern
    if key in _DERIVED_TOPIC_STEMS_CACHE:
        return _DERIVED_TOPIC_STEMS_CACHE[key]
    stems: Optional[Tuple[str, ...]] = None
    if _re_parser is not None:
        try:
            parsed = _re_parser.parse(pattern.pattern, pattern.flags)
            stems = _extract_node_stems(parsed)
        except re.error:
            stems = None
    _DERIVED_TOPIC_STEMS_CACHE[key] = stems
    return stems


def _check_domain_topic_ownership(
    rel: str,
    level_num: int,
    sections: Sequence[Tuple[int, int, str, List[Tuple[int, str]]]],
    rule: CrossLevelTopicOwnershipRule,
    errors: List[str],
    *,
    non_fenced_text: Optional[str] = None,
    headings_text: Optional[str] = None,
    non_fenced_lower: Optional[str] = None,
) -> None:
    if (
        level_num < rule.min_enforced_level
        or rel in rule.canonical_owners
        or rel in rule.allowed_bridge_files
    ):
        return
    if non_fenced_text is not None:
        has_heading = bool(
            rule.heading_pattern.search(headings_text if headings_text is not None else non_fenced_text)
        )
        if not has_heading:
            stems = _derive_prose_stems(rule.prose_signal_pattern)
            low = non_fenced_lower if non_fenced_lower is not None else non_fenced_text.lower()
            if stems is not None and not any(s in low for s in stems):
                return
            if not rule.prose_signal_pattern.search(non_fenced_text):
                return

    owners_desc = _format_topic_owners(rule.canonical_owners, rule.owner_labels)
    for heading_line, heading_level, heading_text, body_lines in sections:
        if heading_level >= 2 and rule.heading_pattern.search(heading_text):
            allowed_heading = any(
                ex_rel == rel and ex_sub in heading_text
                for ex_rel, ex_sub in rule.allowed_heading_substrings
            )
            if not allowed_heading:
                errors.append(
                    f"{rel}:{heading_line}: cross-level-topic-ownership lint: unauthorized "
                    f"'{rule.display_name}' ({rule.domain}) subsection heading in non-owner "
                    f"lesson; canonical owner is {owners_desc}"
                )
            continue

        signal_lines: List[int] = []
        for ln, raw_line in body_lines:
            stripped = raw_line.strip()
            if (
                not stripped
                or stripped.startswith("|")
                or "**خريطة الدرس:**" in stripped
                or "**المصادر:**" in stripped
                or _line_links_to_any_owner(stripped, rule.canonical_owners)
            ):
                continue
            if rule.prose_signal_pattern.search(stripped):
                signal_lines.append(ln)

        if len(signal_lines) >= rule.max_non_owner_section_signal_lines:
            errors.append(
                f"{rel}:{signal_lines[0]}: cross-level-topic-ownership lint: excessive "
                f"non-owner prose for '{rule.display_name}' ({rule.domain}: {len(signal_lines)} "
                f"signal lines >= {rule.max_non_owner_section_signal_lines} in one section); "
                f"keep only a concise bridge summary linking to canonical owner {owners_desc}"
            )


def verify_cross_level_topic_ownership(
    repo_root: pathlib.Path,
    errors: List[str],
    lesson_files: Optional[Sequence[pathlib.Path]] = None,
) -> None:
    """Enforce single-owner topic boundaries and forbid late-level basic syntax re-teaching.

    Checks Levels 5–12 against `BASIC_SYNTAX_RETEACH_RULES` (e.g. `Turbofish` / `::<T>`) and
    `CROSS_LEVEL_TOPIC_OWNERS` (GraphQL, Supply Chain/SBOM/SLSA, Linux Isolation, Tokens & Auth,
    Sealed Traits, and Hardware Keys / Secure Transport), allowing concise one-line contextual
    reminders, bridge links, and summary index tables.
    """
    if lesson_files is None:
        _, resolved_lessons = collect_markdown_files(repo_root)
    else:
        resolved_lessons = list(lesson_files)

    for md_file in resolved_lessons:
        if not snapshot_is_file(md_file):
            continue
        rel_path = pathlib.PurePosixPath((_s.rel_posix(md_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(md_file, repo_root)))
        if len(rel_path.parts) != 2 or rel_path.name == "README.md":
            continue
        lvl_m = LEVEL_DIR_NUM_RE.match(rel_path.parts[0])
        if not lvl_m:
            continue
        level_num = int(lvl_m.group(1))
        rel = rel_path.as_posix()
        text = snapshot_read_text(md_file)
        non_fenced = strip_fenced_blocks_for_links(text)
        non_fenced_text = "\n".join(raw_line for _, raw_line in non_fenced)
        non_fenced_lower = non_fenced_text.lower()
        sections = _split_non_fenced_sections(non_fenced)
        headings_text = "\n".join(
            heading_text for _, heading_level, heading_text, _ in sections if heading_level >= 2
        )

        for syntax_rule in BASIC_SYNTAX_RETEACH_RULES:
            _check_basic_syntax_reteach(rel, level_num, sections, syntax_rule, errors)

        mc_pkg = sys.modules.get("verifier.markdown_checks")
        topic_owners = (
            getattr(mc_pkg, "CROSS_LEVEL_TOPIC_OWNERS", CROSS_LEVEL_TOPIC_OWNERS)
            if mc_pkg is not None
            else CROSS_LEVEL_TOPIC_OWNERS
        )
        for domain_rule in topic_owners:
            _check_domain_topic_ownership(
                rel,
                level_num,
                sections,
                domain_rule,
                errors,
                non_fenced_text=non_fenced_text,
                headings_text=headings_text,
                non_fenced_lower=non_fenced_lower,
            )


_HASH_DOS_LOOKUP_O_N2_RE = re.compile(
    r"(?:البحث|lookup)[^\n]{0,60}(?:O\(\s*1\s*\)[^\n]{0,30})?(?:إلى|to|->|→)[^\n]{0,20}O\(\s*n\s*(?:²|\^2)\s*\)",
    re.I,
)


_HASH_DOS_SINGLE_LOOKUP_ON_RE = re.compile(r"O\(\s*n\s*\)", re.I)


_NESTED_NICHE_HARDCODED_RE = re.compile(
    r"Option\s*<\s*Option\s*<\s*bool\s*>\s*>[^\n]*(?:(?:`?2`?[^\n]{0,40}`?3`?)|(?:discriminant[^\n]{0,25}\b[23]\b))",
    re.I,
)


_NICHE_UNSPECIFIED_DISCLAIMER_RE = re.compile(
    r"(?:unspecified|not\s+guaranteed|layout\s+guarantee|غير\s+مضمون|غير\s+محد[ّ]?د|لا\s+يضمن|دون\s+ضمان)",
    re.I,
)


_BLACK_BOX_TOKEN_RE = re.compile(r"\bblack_box\b", re.I)


_BLACK_BOX_CT_CLAIM_RE = re.compile(
    r"(?:"
    r"بزمن\s+ثابت|ثابت(?:ة)?\s+الزمن|ثبات\s+الزمن|هجمات\s+التوقيت|هجمة\s+توقيت|"
    r"منع\s+المترجم\s+من\s+اختصار|"
    r"constant[\s-]*time|timing[\s-]*attack|timing\s+side[\s-]*channel|"
    r"stops?\s+the\s+compiler\s+from\s+short[\s-]*circuit"
    r")",
    re.I,
)


_BLACK_BOX_NON_CRYPTO_DISCLAIMER_RE = re.compile(
    r"(?:"
    r"بلا\s+ضمان|دون\s+ضمان|لا\s+يضمن|لا\s+يمنح[^\n]{0,25}ضمان|ليس(?:ت)?\s+ضمان|"
    r"لا\s+يقد[ّ]?م\s+ضمان|لا\s+كضمان|غير\s+تشفير|للتوضيح\s+التعليمي|"
    r"توضيح\s+تعليمي|وسيلة\s+إيضاح|يوض[ّ]?ح\s+مبدأ|تعليمي(?:ة)?\s+بالمكتبة\s+القياسية|"
    r"لا\s+`?black_box`?|قد\s+يحذفها\s+المحس[ّ]?ن|"
    r"no\s+(?:(?:cryptographic|compiler|constant[\s-]*time)\s+)+guarantee|"
    r"not\s+(?:a\s+)?(?:(?:cryptographic|compiler|constant[\s-]*time)\s+)+guarantee|"
    r"non[\s-]*cryptographic|pedagogical(?:\s+illustration|\s+only)?|"
    r"does\s+not\s+(?:guarantee|provide)\s+constant[\s-]*time"
    r")",
    re.I,
)


def verify_scientific_claims(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    exempt_files: Optional[frozenset[str]] = None,
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject scientifically inaccurate complexity, Rust layout, and `black_box` timing claims in Markdown prose:
    1. HashDoS single-lookup O(n²) phrasing without distinguishing O(n) per lookup vs O(n²) total.
    2. Unverified hardcoded nested niche discriminant claims for `Option<Option<bool>>` without
       stating that exact niche discriminants are unspecified by Rust layout guarantees.
    3. Claims that `std::hint::black_box` provides constant-time or timing-attack guarantees
       without an explicit non-cryptographic disclaimer."""
    rel = (rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root)))
    if exempt_files and rel in exempt_files:
        return

    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    for line_no, line in prose_lines:
        if _HASH_DOS_LOOKUP_O_N2_RE.search(line) and not _HASH_DOS_SINGLE_LOOKUP_ON_RE.search(line):
            errors.append(
                f"{rel}:{line_no}: scientific-accuracy lint: inaccurate HashDoS complexity "
                "phrasing claims lookup degrades from O(1) to O(n²); distinguish O(n) per "
                "single lookup vs O(n²) total cost for n colliding keys"
            )
        if _NESTED_NICHE_HARDCODED_RE.search(line) and not _NICHE_UNSPECIFIED_DISCLAIMER_RE.search(
            line
        ):
            errors.append(
                f"{rel}:{line_no}: scientific-accuracy lint: unverified hardcoded nested niche "
                "discriminant claim for Option<Option<bool>>; state that exact niche "
                "discriminants are unspecified by Rust layout guarantees"
            )
        if (
            _BLACK_BOX_TOKEN_RE.search(line)
            and _BLACK_BOX_CT_CLAIM_RE.search(line)
            and not _BLACK_BOX_NON_CRYPTO_DISCLAIMER_RE.search(line)
        ):
            errors.append(
                f"{rel}:{line_no}: scientific-accuracy lint: inaccurate `black_box` constant-time "
                "claim; `std::hint::black_box` provides no cryptographic or compiler constant-time "
                "guarantee — add an explicit non-cryptographic disclaimer and point production "
                "code to `subtle::ConstantTimeEq`"
            )

    if rel.startswith(("level-06-", "level-09-")) and not rel.endswith("/README.md") and "black_box(" in text:
        parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
        for block in parsed.rust_blocks:
            if classify_block(block)[0] == "compile_fail" or "// ❌" in block.body:
                continue
            if "black_box(" not in strip_line_comments(block.body):
                continue
            if not has_local_black_box_disclaimer(text, block):
                errors.append(
                    f"{rel}:{block.line_no}: scientific-accuracy lint: `black_box(` in security/crypto "
                    "lesson snippet requires a local non-cryptographic disclaimer (inside the same "
                    "section or `<details>` block) pointing to `subtle::ConstantTimeEq`"
                )


HEADING_RE = re.compile(r"^\s{0,3}#{1,6}[ \t]+(.+?)(?:[ \t]+#+[ \t]*)?$")


HTML_TAG_RE = re.compile(r"<[^>]+>")


_MD_HEADING_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")


def slugify_heading(heading_text: str) -> str:
    """Convert a Markdown heading to a GitHub-compatible anchor slug.

    Preserves Unicode letters (including Arabic), digits, combining marks,
    hyphens, and underscores; converts spaces to hyphens and strips other
    punctuation/symbols.
    """
    cleaned = _MD_HEADING_LINK_RE.sub(r"\1", heading_text)
    cleaned = HTML_TAG_RE.sub("", cleaned).strip().lower()
    out: List[str] = []
    for ch in cleaned:
        if ch in (" ", "\t"):
            out.append("-")
            continue
        if ch in ("-", "_"):
            out.append(ch)
            continue
        cat = unicodedata.category(ch)
        if cat[0] in ("L", "M", "N"):
            out.append(ch)
    return "".join(out)


def extract_markdown_heading_slugs(text: str) -> Set[str]:
    """Extract GitHub-compatible heading slugs outside fenced code blocks."""
    slugs: Set[str] = set()
    counts: Dict[str, int] = {}
    for _, line in strip_fenced_blocks_for_links(text):
        m = HEADING_RE.match(line)
        if not m:
            continue
        base = slugify_heading(m.group(1))
        if not base:
            continue
        if base not in counts:
            counts[base] = 0
            slug = base
        else:
            counts[base] += 1
            slug = f"{base}-{counts[base]}"
        while slug in slugs:
            counts[base] += 1
            slug = f"{base}-{counts[base]}"
        slugs.add(slug)
    return slugs


def _get_cached_heading_slugs(
    md_path: pathlib.Path,
    heading_cache: Dict[pathlib.Path, Set[str]],
    text: Optional[str] = None,
) -> Set[str]:
    cached = heading_cache.get(md_path)
    if cached is not None:
        return cached
    resolved = md_path if md_path.is_absolute() and ".." not in md_path.parts else snapshot_resolve(md_path)
    cached = heading_cache.get(resolved)
    if cached is not None:
        if isinstance(heading_cache, dict):
            heading_cache[md_path] = cached
        return cached
    content = text if text is not None else snapshot_read_text(resolved)
    slugs = extract_markdown_heading_slugs(content)
    if isinstance(heading_cache, dict):
        heading_cache[resolved] = slugs
        heading_cache[md_path] = slugs
    return slugs


def _resolve_relative_link_target(
    parent_dir: pathlib.Path,
    target_path: str,
    snap: Optional[object],
) -> Tuple[pathlib.Path, bool, bool]:
    """Return `(resolved_path, exists, is_file)` with snapshot-cached normpath fast-path."""
    if snap is not None:
        link_cache = snap.get_cache("resolved_links")  # type: ignore[attr-defined]
        key = (parent_dir, target_path)
        cached = link_cache.get(key)
        if cached is not None:
            return cached
        norm_p = pathlib.Path(os.path.normpath(os.path.join(str(parent_dir), target_path)))
        if norm_p in snap.path_to_rel:  # type: ignore[attr-defined]
            res = (norm_p, True, snap.has_file(norm_p))  # type: ignore[attr-defined]
            link_cache[key] = res
            return res
        resolved = snapshot_resolve(parent_dir / target_path)
        exists = snapshot_exists(resolved)
        res = (resolved, exists, snapshot_is_file(resolved) if exists else False)
        link_cache[key] = res
        return res
    resolved = snapshot_resolve(parent_dir / target_path)
    exists = snapshot_exists(resolved)
    return resolved, exists, (snapshot_is_file(resolved) if exists else False)


def verify_relative_links(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    stats: Stats,
    errors: List[str],
    heading_cache: Optional[Dict[pathlib.Path, Set[str]]] = None,
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    cache = heading_cache if heading_cache is not None else {}
    snap = get_active_snapshot(repo_root)
    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    for line_no, line in prose_lines:
        cleaned = INLINE_CODE_RE.sub("", line)
        for m in LINK_RE.finditer(cleaned):
            raw_target = m.group(1).strip()
            if not raw_target:
                continue
            # Strip optional Markdown link title: (path "title")
            target = raw_target.split()[0].strip("<>")
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            if "#" in target:
                raw_path, raw_fragment = target.split("#", 1)
            else:
                raw_path, raw_fragment = target, None
            target_path = urllib.parse.unquote(raw_path)
            fragment = urllib.parse.unquote(raw_fragment) if raw_fragment is not None else None

            if not target_path:
                if fragment is None:
                    continue
                stats.links_checked += 1
                slugs = _get_cached_heading_slugs(file_path, cache, text=text)
                if not fragment or fragment.lower() not in slugs:
                    errors.append(f"{rel}:{line_no}: broken anchor link '{target}'")
                continue

            stats.links_checked += 1
            resolved, exists, is_file = _resolve_relative_link_target(
                file_path.parent, target_path, snap
            )
            if not exists:
                errors.append(f"{rel}:{line_no}: broken relative link '{target}'")
                continue
            if fragment is not None and is_file and resolved.suffix.lower() == ".md":
                target_slugs = _get_cached_heading_slugs(resolved, cache)
                if not fragment or fragment.lower() not in target_slugs:
                    errors.append(f"{rel}:{line_no}: broken anchor link '{target}'")


def format_level_label(dir_name: str) -> str:
    m = LEVEL_DIR_NUM_RE.match(dir_name)
    if m:
        return f"Level {int(m.group(1))}"
    return dir_name


def parse_source_url_levels(raw: str) -> Set[str]:
    levels: Set[str] = set()
    for part in raw.split(","):
        tok = part.strip().lower()
        if not tok:
            continue
        if tok.isdigit():
            levels.add(f"level-{int(tok):02d}")
        elif tok.startswith("level-"):
            levels.add(tok)
        else:
            levels.add(tok)
    return levels
