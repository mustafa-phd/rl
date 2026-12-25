"""Markdown structure, LEN prose/table/bullet, links, and lesson governance checks."""

from __future__ import annotations

import argparse
import bisect
import concurrent.futures
import dataclasses
import difflib
import functools
import hashlib
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unicodedata
import urllib.parse
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.parsers import (  # noqa: E402
    CargoWorkspaceResolver,
    FeatureActivation,
    YamlParseError,
    collect_all_declared_dep_extra_features,
    expand_feature_activations,
    extract_markdown_http_link_urls,
    is_rust_fence_info,
    parse_fence_info_tokens,
    parse_yaml_workflow,
)
from verifier.rust_audit import (  # noqa: E402
    audit_ast_checks_via_audit,
    get_rust_symbol_index,
    symbol_index_via_audit,
)
from verifier.snapshot import (  # noqa: E402
    RepoSnapshot,
    get_active_snapshot,
    snapshot_iter_manifests,
    snapshot_iter_rs_files,
    snapshot_iter_sh_files,
    snapshot_read_text,
    use_snapshot,
)
from verifier.core import (  # noqa: E402
    BASIC_SYNTAX_RETEACH_RULES,
    BLOCKQUOTE_PREFIX_RE,
    BasicSyntaxReteachRule,
    COURSE_FORBIDDEN_GAMEDEV_RE,
    COURSE_FORBIDDEN_GUI_RE,
    COURSE_FORBIDDEN_MACOS_XNU_RE,
    COURSE_FORBIDDEN_ROADMAP_FRAMING_RE,
    COURSE_FORBIDDEN_RUSQLITE_RE,
    COURSE_FORBIDDEN_WASM_RE,
    COURSE_FORBIDDEN_WINDOWS_INTERNALS_RE,
    COURSE_FORBIDDEN_WORDPRESS_RE,
    CROSS_LEVEL_TOPIC_OWNERS,
    CodeBlock,
    CrossLevelTopicOwnershipRule,
    DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS,
    DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS,
    DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS,
    DEFAULT_MAX_CONSECUTIVE_RUST_LINES,
    DEFAULT_MAX_LESSON_BULLET_CHARS,
    DEFAULT_MAX_LESSON_PROSE_CHARS,
    DEFAULT_MAX_LESSON_TABLE_ROW_CHARS,
    DEFAULT_MAX_LIST_BLOCK_CHARS,
    DEFAULT_MAX_LIST_BLOCK_ITEMS,
    DEFAULT_MAX_README_TABLE_ROW_CHARS,
    DEFAULT_MAX_RUST_BLOCK_LINES,
    DEFAULT_MAX_RUST_LINE_CHARS,
    DEFAULT_MAX_SINGLE_LINE_ITEM_CHARS,
    DEFAULT_MAX_UNLINKED_SOURCE_CHARS,
    DEFAULT_MIN_INTERLEAVED_PROSE_LINES,
    DEFAULT_POST_TABLE_HIGH_MIN_SHARED_TOKENS,
    DEFAULT_POST_TABLE_HIGH_OVERLAP_THRESHOLD,
    DEFAULT_POST_TABLE_LOOKAHEAD_LINES,
    DEFAULT_POST_TABLE_MIN_SHARED_TOKENS,
    DEFAULT_POST_TABLE_OVERLAP_THRESHOLD,
    DEFAULT_SOURCE_URL_LEVELS,
    HARDENING_APPENDIX_HEADING_RE,
    HTML_DETAILS_SUMMARY_RE,
    HTML_WRAPPER_LINE_RE,
    HTTPS_MARKDOWN_LINK_RE,
    INLINE_CODE_RE,
    LABELED_SUMMARY_HEADING_RE,
    LESSON_FORBIDDEN_MACOS_DARWIN_RE,
    LESSON_FORBIDDEN_WINDOWS_PE_RE,
    LESSON_INCIDENTAL_MACHO_RE,
    LESSON_MACHO_TERM_RE,
    LEVEL_DIR_NUM_RE,
    LINK_RE,
    MARKDOWN_HEADING_RE,
    MARKDOWN_HR_RE,
    MARKDOWN_LIST_ITEM_RE,
    MARKDOWN_TABLE_SEP_RE,
    MAX_CLOSING_TAKEAWAYS,
    MIN_CLOSING_TAKEAWAYS,
    OPENING_META_ANNOUNCEMENT_RE,
    OVERLAP_STOPWORDS,
    OVERLAP_TOKEN_RE,
    README_OUT_OF_SCOPE_DISCLAIMER_RE,
    README_TABLE_ROW_GUARDRAIL_PATHS,
    REBUILT_APPENDIX_LEVELS,
    REBUILT_STRICT_NON_RUST_LINE_LEVELS,
    REBUILT_STRICT_RUST_LINE_LEVELS,
    REBUILT_WORKING_OPENING_LEVELS,
    REQUIRED_LEN_PATTERNS,
    RUST2024_LEGACY_ADDR_OF_MACRO_RE,
    SKIP_COMMENT_PREFIXES,
    SOURCE_BOILERPLATE_RE,
    STRICT_MAX_NON_RUST_LINE_CHARS,
    STRICT_MAX_RUST_LINE_CHARS,
    Stats,
    TOOLCHAIN_POLICY_PROSE_RULES,
    UNCODED_COMPILE_FAIL_MARKER_RE,
    _is_fence_close,
    _mask_rust_strings_and_comments,
    _parse_fence_open,
    _parse_workspace_members,
    classify_block,
    collect_markdown_files,
    extract_block_expected_error_codes,
    extract_fenced_blocks,
    should_skip_block,
    strip_fenced_blocks_for_links,
    strip_line_comments,
)



def verify_index_and_manifest_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify disk lessons and workspace crates match README indexes and Cargo manifests."""
    # 1. Lessons on disk vs root README.md and level-*/README.md
    level_dirs = [
        d for d in sorted(repo_root.glob("level-*")) if d.is_dir()
    ]
    all_lessons: List[pathlib.Path] = []
    lessons_by_level: Dict[pathlib.Path, List[pathlib.Path]] = {}
    for ldir in level_dirs:
        lvl_lessons = [
            p for p in sorted(ldir.glob("*.md")) if p.is_file() and p.name != "README.md"
        ]
        lessons_by_level[ldir] = lvl_lessons
        all_lessons.extend(lvl_lessons)

    root_readme = repo_root / "README.md"
    if all_lessons and root_readme.is_file():
        root_text = snapshot_read_text(root_readme)
        for lesson in all_lessons:
            rel_posix = lesson.relative_to(repo_root).as_posix()
            if rel_posix not in root_text:
                errors.append(
                    f"README.md: index-parity lint: missing link to lesson '{rel_posix}'"
                )
        for m in re.finditer(r"(\d+)\s+درسًا", root_text):
            declared = int(m.group(1))
            if declared != len(all_lessons):
                errors.append(
                    f"README.md: index-parity lint: declared lesson count ({declared}) "
                    f"does not match lessons on disk ({len(all_lessons)})"
                )
                break

    for ldir, lvl_lessons in lessons_by_level.items():
        level_readme = ldir / "README.md"
        if not lvl_lessons or not level_readme.is_file():
            continue
        lvl_rel = level_readme.relative_to(repo_root).as_posix()
        lvl_text = snapshot_read_text(level_readme)
        for lesson in lvl_lessons:
            if lesson.name not in lvl_text:
                errors.append(
                    f"{lvl_rel}: index-parity lint: missing link to lesson '{lesson.name}'"
                )
        heading_m = re.search(
            r"^##\s+المنهج المرتّب\s*\((\d+)\s+(?:دروس|درسًا|درس)\)",
            lvl_text,
            re.M,
        )
        if heading_m:
            declared_lvl = int(heading_m.group(1))
            if declared_lvl != len(lvl_lessons):
                errors.append(
                    f"{lvl_rel}: index-parity lint: declared level lesson count ({declared_lvl}) "
                    f"does not match lessons on disk ({len(lvl_lessons)})"
                )

    # 2. Cargo workspace manifests vs disk crate directories and workspace READMEs
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        manifest = ws_dir / "Cargo.toml"
        members = _parse_workspace_members(manifest)
        if members is None:
            continue
        manifest_rel = f"{ws_name}/Cargo.toml"
        member_set = set(members)

        for member in members:
            member_manifest = ws_dir / member / "Cargo.toml"
            if not member_manifest.is_file():
                errors.append(
                    f"{manifest_rel}: manifest-parity lint: workspace member '{member}' "
                    f"is missing '{ws_name}/{member}/Cargo.toml'"
                )

        disk_crates = [
            child.name
            for child in sorted(ws_dir.iterdir())
            if child.is_dir()
            and child.name not in ("target", ".git")
            and (child / "Cargo.toml").is_file()
        ]
        for crate_name in disk_crates:
            if crate_name not in member_set:
                errors.append(
                    f"{manifest_rel}: manifest-parity lint: crate directory '{ws_name}/{crate_name}' "
                    "is not listed in [workspace] members"
                )

        ws_readme = ws_dir / "README.md"
        if ws_readme.is_file():
            ws_readme_rel = f"{ws_name}/README.md"
            ws_readme_text = snapshot_read_text(ws_readme)
            if ws_name == "examples":
                from verifier.cargo_checks import INTERNAL_VERIFIER_HARNESS_CRATES

                readme_members = [
                    member
                    for member in members
                    if member.strip().rstrip("/") not in INTERNAL_VERIFIER_HARNESS_CRATES
                ]
            else:
                readme_members = members
            for member in readme_members:
                if not re.search(rf"\b{re.escape(member)}\b", ws_readme_text):
                    errors.append(
                        f"{ws_readme_rel}: index-parity lint: workspace member '{member}' "
                        f"from {manifest_rel} is not listed in {ws_readme_rel}"
                    )
            count_m = re.search(
                r"(?:الحزم\s+الـ\s*(\d+)|\((\d+)\s+حزم(?:ة|)\))",
                ws_readme_text,
            )
            if count_m:
                declared_crates = int(count_m.group(1) or count_m.group(2))
                if declared_crates != len(readme_members):
                    errors.append(
                        f"{ws_readme_rel}: index-parity lint: declared crate count ({declared_crates}) "
                        f"does not match [workspace] members in {manifest_rel} ({len(readme_members)})"
                    )

    # 3. مصادر.txt header counts and level headings vs disk level-* dirs and lessons
    sources_file = repo_root / "مصادر.txt"
    if all_lessons and sources_file.is_file():
        sources_text = snapshot_read_text(sources_file)
        first_line = sources_text.splitlines()[0] if sources_text.splitlines() else ""
        header_m = re.search(
            r"\((\d+)\s+مستو(?:ى|يان|يين|يات)\s*[—–-]\s*(\d+)\s+(?:درسًا|دروس|درس)\)",
            first_line,
        )
        if not header_m:
            errors.append(
                "مصادر.txt:1: index-parity lint: header is missing '(N مستوى — M درسًا)' level/lesson summary"
            )
        else:
            declared_levels = int(header_m.group(1))
            declared_lessons = int(header_m.group(2))
            if declared_levels != len(level_dirs):
                errors.append(
                    f"مصادر.txt:1: index-parity lint: declared level count ({declared_levels}) "
                    f"does not match level-* directories on disk ({len(level_dirs)})"
                )
            if declared_lessons != len(all_lessons):
                errors.append(
                    f"مصادر.txt:1: index-parity lint: declared lesson count ({declared_lessons}) "
                    f"does not match lessons on disk ({len(all_lessons)})"
                )

        expected_level_nums: List[int] = []
        for ldir in level_dirs:
            lm = re.match(r"^level-(\d+)(?:-|$)", ldir.name)
            if lm:
                expected_level_nums.append(int(lm.group(1)))
        found_level_nums: List[int] = []
        seen_level_nums: Set[int] = set()
        for line_no, sline in enumerate(sources_text.splitlines(), start=1):
            hm = re.match(r"^##\s+المستوى\s+(\d+)\s*:", sline.strip())
            if not hm:
                continue
            lvl_num = int(hm.group(1))
            if lvl_num in seen_level_nums:
                errors.append(
                    f"مصادر.txt:{line_no}: index-parity lint: duplicate heading for '## المستوى {lvl_num}:'"
                )
            seen_level_nums.add(lvl_num)
            found_level_nums.append(lvl_num)

        expected_set = set(expected_level_nums)
        for lvl_num in expected_level_nums:
            if lvl_num not in seen_level_nums:
                errors.append(
                    f"مصادر.txt: index-parity lint: missing level heading '## المستوى {lvl_num}:'"
                )
        for lvl_num in found_level_nums:
            if lvl_num not in expected_set:
                errors.append(
                    f"مصادر.txt: index-parity lint: unexpected level heading '## المستوى {lvl_num}:' "
                    "has no matching level-* directory on disk"
                )

    # 4. ex-05-web-db `pub mod` declarations vs level-05-web-and-databases/README.md
    __import__('verifier.exercise_checks', fromlist=['verify_ex05_module_readme_parity']).verify_ex05_module_readme_parity(repo_root, errors)



UNTRUSTED_MIRROR_DOMAINS: frozenset[str] = frozenset({"practice-rust.beatai.org"})

PLAIN_HTTP_URL_RE = re.compile(r"https?://[^\s<>)\]]+")



def normalize_source_url(url: str) -> str:
    """Normalize a source URL: lowercase scheme & host, strip trailing FQDN dots, `#fragment`, and trailing path slashes."""
    parsed = urllib.parse.urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if hostname:
        host_part = f"[{hostname}]" if ":" in hostname else hostname
        userinfo = ""
        if parsed.username is not None:
            userinfo = parsed.username
            if parsed.password is not None:
                userinfo += f":{parsed.password}"
            userinfo += "@"
        port_part = f":{parsed.port}" if parsed.port is not None else ""
        netloc = f"{userinfo}{host_part}{port_part}"
    else:
        netloc = parsed.netloc.lower()
    path = parsed.path.rstrip("/")
    return urllib.parse.urlunsplit((scheme, netloc, path, parsed.query, ""))



def _untrusted_mirror_domain(url: str) -> Optional[str]:
    """Return the matched untrusted mirror domain if `url` references a disallowed mirror, else None."""
    host = (urllib.parse.urlsplit(url.strip()).hostname or "").lower().rstrip(".")
    for domain in UNTRUSTED_MIRROR_DOMAINS:
        if host == domain or host.endswith(f".{domain}"):
            return domain
    return None



def verify_bibliography_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify every lesson `**المصادر:**` URL appears in `مصادر.txt` and reject untrusted mirror domains."""
    sources_file = repo_root / "مصادر.txt"
    has_sources_file = sources_file.is_file()
    bib_urls: Set[str] = set()

    if has_sources_file:
        sources_text = snapshot_read_text(sources_file)
        for line_no, line in enumerate(sources_text.splitlines(), start=1):
            for match in PLAIN_HTTP_URL_RE.finditer(line):
                raw_url = match.group(0).rstrip(".,;:")
                mirror = _untrusted_mirror_domain(raw_url)
                if mirror is not None:
                    errors.append(
                        f"مصادر.txt:{line_no}: bibliography-parity lint: untrusted mirror domain "
                        f"'{mirror}' in '{raw_url}'; replace with the official canonical URL"
                    )
                bib_urls.add(normalize_source_url(raw_url))

    for level_dir in sorted(repo_root.glob("level-*")):
        if not level_dir.is_dir():
            continue
        for md_file in sorted(level_dir.glob("*.md")):
            if not md_file.is_file() or md_file.name == "README.md":
                continue
            rel = md_file.relative_to(repo_root).as_posix()
            text = snapshot_read_text(md_file)
            for line_no, line in strip_fenced_blocks_for_links(text):
                if "**المصادر:**" not in line:
                    continue
                sources_segment = line.split("**المصادر:**", 1)[1]
                for raw_url in extract_markdown_http_link_urls(sources_segment):
                    mirror = _untrusted_mirror_domain(raw_url)
                    if mirror is not None:
                        errors.append(
                            f"{rel}:{line_no}: bibliography-parity lint: untrusted mirror domain "
                            f"'{mirror}' in '{raw_url}'; replace with the official canonical URL"
                        )
                    if has_sources_file and normalize_source_url(raw_url) not in bib_urls:
                        errors.append(
                            f"{rel}:{line_no}: bibliography-parity lint: lesson citation URL "
                            f"'{raw_url}' is missing from مصادر.txt"
                        )



def verify_lesson_readme_backlink(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Require every lesson under `level-*/*.md` (when sibling `README.md` exists) to link to `./README.md` or `README.md`."""
    rel = file_path.relative_to(repo_root)
    if not _is_lesson_file(rel):
        return
    if not (file_path.parent / "README.md").is_file():
        return

    for _line_no, line in strip_fenced_blocks_for_links(text):
        cleaned = INLINE_CODE_RE.sub("", line)
        for m in LINK_RE.finditer(cleaned):
            raw_target = m.group(1).strip()
            if not raw_target:
                continue
            target = raw_target.split()[0].strip("<>")
            raw_path = target.split("#", 1)[0]
            if raw_path in ("./README.md", "README.md"):
                return

    errors.append(
        f"{rel}: nav-parity lint: lesson is missing a relative back-link to './README.md' "
        "(level syllabus guide)"
    )



_LESSON_INLINE_UNCODED_MARKER_RE = re.compile(
    r"^//\s*verify:\s*uncoded-compile-fail\b",
    re.IGNORECASE,
)



def _format_missing_safety_site(detail: str) -> str:
    """Return an accurate Rust 2024 site label for a missing `// SAFETY:` diagnostic."""
    if "#[unsafe(" in detail:
        return "`#[unsafe(...)]` attribute"
    if "unsafe extern" in detail:
        return "`unsafe extern` block"
    if "unsafe impl" in detail:
        return "`unsafe impl`"
    return "`unsafe {`"


def _append_lesson_safety_finding(
    errors: List[str],
    rel: pathlib.Path,
    block_line_no: int,
    label: str,
    finding: Dict[str, object],
) -> None:
    inner_line = finding.get("line", 1)
    if finding.get("kind") == "missing_safety_comment":
        site_desc = _format_missing_safety_site(str(finding.get("detail", "")))
        errors.append(
            f"{rel}:{block_line_no} (block line {inner_line}): "
            f"lesson-governance lint: {label} contains "
            f"{site_desc} without a preceding '// SAFETY:' comment"
        )
    else:
        kind = finding.get("kind", "audit_error")
        detail = finding.get("detail", "audit error")
        errors.append(
            f"{rel}:{block_line_no} (block line {inner_line}): "
            f"lesson-governance lint: {label} "
            f"failed safety audit ({kind}: {detail})"
        )


def _has_lesson_uncoded_compile_fail_marker(
    text_lines: Sequence[str],
    block: CodeBlock,
) -> bool:
    """Return True if a lesson `compile_fail` block is explicitly exempted from E#### pinning."""
    # 1) HTML or plain `verify: uncoded-compile-fail` marker immediately above the opening fence.
    prev_idx = block.line_no - 2
    while prev_idx >= 0 and not text_lines[prev_idx].strip():
        prev_idx -= 1
    if prev_idx >= 0 and UNCODED_COMPILE_FAIL_MARKER_RE.fullmatch(text_lines[prev_idx].strip()):
        return True
    # 2) Leading `// verify: uncoded-compile-fail` comment inside the block body.
    first_nonempty = next((ln.strip() for ln in block.body.splitlines() if ln.strip()), "")
    return bool(_LESSON_INLINE_UNCODED_MARKER_RE.match(first_nonempty))



def verify_no_duplicate_compile_fail_blocks(
    repo_root: pathlib.Path,
    errors: List[str],
    lesson_files: Optional[Sequence[pathlib.Path]] = None,
) -> None:
    """Ensure no two lessons across the curriculum share an identical `compile_fail` near-miss block."""
    if lesson_files is None:
        _, resolved_lessons = collect_markdown_files(repo_root)
    else:
        resolved_lessons = list(lesson_files)

    seen: Dict[str, Tuple[str, int]] = {}
    for md_file in resolved_lessons:
        if not md_file.is_file():
            continue
        rel = md_file.relative_to(repo_root).as_posix()
        text = snapshot_read_text(md_file)
        for block in extract_fenced_blocks(md_file, text):
            tokens = block.info_tokens
            if not tokens or tokens[0] != "rust":
                continue
            if should_skip_block(block) is not None:
                continue
            expectation, _ = classify_block(block)
            if expectation != "compile_fail":
                continue
            normalized = "\n".join(
                line.strip() for line in block.body.splitlines() if line.strip()
            )
            if not normalized:
                continue
            prev = seen.get(normalized)
            if prev is not None and prev[0] != rel:
                prev_rel, prev_line = prev
                errors.append(
                    f"{rel}:{block.line_no}: duplicate-nearmiss lint: identical `compile_fail` "
                    f"near-miss block duplicates {prev_rel}:{prev_line}; each lesson must "
                    "demonstrate a distinct near-miss"
                )
            elif prev is None:
                seen[normalized] = (rel, block.line_no)



_POSITIVE_BLOCK_TOKEN_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*|[0-9]+|::|->|=>|&&|\|\||[{}()\[\];,.:=<>+\-*/!&|^%?]"
)



DEFAULT_CROSS_LEVEL_DUP_MIN_LINES = 25
DEFAULT_CROSS_LEVEL_DUP_SIMILARITY = 0.75


def normalize_rust_block_lines(body: str) -> List[str]:
    """Strip Rust comments/string contents, collapse whitespace, and drop empty lines."""
    masked = _mask_rust_strings_and_comments(body)
    return [" ".join(line.split()) for line in masked.splitlines() if line.strip()]


def verify_no_cross_level_duplicate_rust_blocks(
    repo_root: pathlib.Path,
    errors: List[str],
    lesson_files: Optional[Sequence[pathlib.Path]] = None,
    *,
    min_normalized_lines: int = DEFAULT_CROSS_LEVEL_DUP_MIN_LINES,
    similarity_threshold: float = DEFAULT_CROSS_LEVEL_DUP_SIMILARITY,
    _skip_pairs: Optional[Set[Tuple[str, int, str, int]]] = None,
) -> None:
    """Detect identical or near-identical long Rust fenced blocks (>= 25 normalized lines)
    repeated across different curriculum levels (`level-XX-*`).

    Scans all Rust fenced blocks (including external/ignored snippets) so duplicated
    security or architectural engines cannot drift silently across levels while keeping
    short idiomatic teaching snippets (< 25 normalized lines) free of false positives.
    """
    if lesson_files is None:
        _, resolved_lessons = collect_markdown_files(repo_root)
    else:
        resolved_lessons = list(lesson_files)

    entries: List[Tuple[str, str, int, int, str, Set[Tuple[str, ...]]]] = []
    for md_file in resolved_lessons:
        if not md_file.is_file():
            continue
        rel_path = md_file.relative_to(repo_root)
        if len(rel_path.parts) != 2 or not rel_path.parts[0].startswith("level-"):
            continue
        if rel_path.name == "README.md":
            continue
        level_dir = rel_path.parts[0]
        rel = rel_path.as_posix()
        text = snapshot_read_text(md_file)
        for block in extract_fenced_blocks(md_file, text):
            tokens = block.info_tokens
            if not tokens or tokens[0] != "rust":
                continue
            norm_lines = normalize_rust_block_lines(block.body)
            if len(norm_lines) < min_normalized_lines:
                continue
            norm_text = "\n".join(norm_lines)
            digest = hashlib.sha256(norm_text.encode("utf-8")).hexdigest()
            code_tokens = _POSITIVE_BLOCK_TOKEN_RE.findall(norm_text)
            shingles = (
                {tuple(code_tokens[k : k + 5]) for k in range(len(code_tokens) - 4)}
                if len(code_tokens) >= 5
                else set()
            )
            entries.append((level_dir, rel, block.line_no, len(norm_lines), digest, shingles))

    skip = _skip_pairs or set()
    for i in range(len(entries)):
        lvl_a, rel_a, line_a, count_a, hash_a, shingles_a = entries[i]
        for j in range(i + 1, len(entries)):
            lvl_b, rel_b, line_b, count_b, hash_b, shingles_b = entries[j]
            if lvl_a == lvl_b:
                continue
            if (rel_a, line_a, rel_b, line_b) in skip or (rel_b, line_b, rel_a, line_a) in skip:
                continue
            if hash_a == hash_b:
                errors.append(
                    f"{rel_b}:{line_b}: cross-level-duplicate-rust lint: normalized Rust block "
                    f"({count_b} lines >= {min_normalized_lines}) is identical to "
                    f"{rel_a}:{line_a} ({lvl_a}); consolidate shared engines into a workspace crate "
                    "and link across levels"
                )
                continue
            if not shingles_a or not shingles_b:
                continue
            inter = len(shingles_a & shingles_b)
            if inter == 0:
                continue
            sim = inter / len(shingles_a | shingles_b)
            if sim >= similarity_threshold:
                errors.append(
                    f"{rel_b}:{line_b}: cross-level-duplicate-rust lint: normalized Rust block "
                    f"({count_b} lines >= {min_normalized_lines}) is {sim:.0%} similar to "
                    f"{rel_a}:{line_a} ({lvl_a}); consolidate shared engines into a workspace crate "
                    "and link across levels"
                )


def verify_no_near_duplicate_positive_blocks(
    repo_root: pathlib.Path,
    errors: List[str],
    lesson_files: Optional[Sequence[pathlib.Path]] = None,
    *,
    min_lines: int = 10,
    min_tokens: int = 25,
    similarity_threshold: float = 0.65,
) -> None:
    """Detect copied or near-duplicate positive Rust lesson blocks across distinct lessons
    using comment/string-masked 5-gram token Jaccard similarity."""
    if lesson_files is None:
        _, resolved_lessons = collect_markdown_files(repo_root)
    else:
        resolved_lessons = list(lesson_files)

    indexed: List[Tuple[str, int, Set[Tuple[str, ...]]]] = []
    for md_file in resolved_lessons:
        if not md_file.is_file():
            continue
        rel = md_file.relative_to(repo_root).as_posix()
        text = snapshot_read_text(md_file)
        for block in extract_fenced_blocks(md_file, text):
            tokens = block.info_tokens
            if not tokens or tokens[0] != "rust" or "ignore" in tokens:
                continue
            if should_skip_block(block) is not None:
                continue
            expectation, _ = classify_block(block)
            if expectation not in ("positive", "positive_norun"):
                continue
            masked = _mask_rust_strings_and_comments(block.body)
            non_empty_lines = [ln.strip() for ln in masked.splitlines() if ln.strip()]
            if len(non_empty_lines) < min_lines:
                continue
            code_tokens = _POSITIVE_BLOCK_TOKEN_RE.findall(masked)
            if len(code_tokens) < min_tokens:
                continue
            shingles = {
                tuple(code_tokens[i : i + 5]) for i in range(len(code_tokens) - 4)
            }
            if not shingles:
                continue
            indexed.append((rel, block.line_no, shingles))

    flagged_pairs: Set[Tuple[str, int, str, int]] = set()
    for i in range(len(indexed)):
        rel_a, line_a, shingles_a = indexed[i]
        for j in range(i + 1, len(indexed)):
            rel_b, line_b, shingles_b = indexed[j]
            if rel_a == rel_b:
                continue
            inter = len(shingles_a & shingles_b)
            if inter == 0:
                continue
            union = len(shingles_a | shingles_b)
            sim = inter / union
            if sim >= similarity_threshold:
                flagged_pairs.add((rel_a, line_a, rel_b, line_b))
                errors.append(
                    f"{rel_b}:{line_b}: near-duplicate-positive lint: positive Rust block "
                    f"is {sim:.0%} similar to {rel_a}:{line_a}; deduplicate or differentiate "
                    "cross-lesson teaching examples to prevent security/pedagogical drift"
                )

    verify_no_cross_level_duplicate_rust_blocks(
        repo_root,
        errors,
        lesson_files=resolved_lessons,
        _skip_pairs=flagged_pairs,
    )
    verify_cross_level_topic_ownership(
        repo_root,
        errors,
        lesson_files=resolved_lessons,
    )


def _format_topic_owners(owners: Sequence[str], labels: Sequence[str]) -> str:
    if len(owners) == len(labels):
        return ", ".join(f"{path} ({lbl})" for path, lbl in zip(owners, labels))
    return ", ".join(owners)


def _line_links_to_any_owner(line: str, owners: Sequence[str]) -> bool:
    for owner in owners:
        owner_name = owner.rsplit("/", 1)[-1]
        if owner in line or owner_name in line:
            return True
    return False


def _is_contextual_one_line_reminder(line: str, owners: Sequence[str]) -> bool:
    stripped = line.strip()
    if stripped.startswith(("*(تذكير سريع", "> **تذكير سريع", "**تذكير سريع")):
        return True
    return _line_links_to_any_owner(stripped, owners)


def _split_non_fenced_sections(
    non_fenced: Sequence[Tuple[int, str]],
) -> List[Tuple[int, int, str, List[Tuple[int, str]]]]:
    """Split non-fenced Markdown lines into sections delimited by headings or horizontal rules.

    Returns tuples of `(heading_line_no, heading_level, heading_text, body_lines)`.
    """
    sections: List[Tuple[int, int, str, List[Tuple[int, str]]]] = [(0, 0, "", [])]
    for line_no, raw_line in non_fenced:
        stripped = raw_line.strip()
        if MARKDOWN_HR_RE.match(stripped):
            sections.append((line_no, 0, "", []))
            continue
        hm = re.match(r"^(#{1,6})\s+(.+?)\s*$", stripped)
        if hm:
            sections.append((line_no, len(hm.group(1)), hm.group(2), []))
            continue
        sections[-1][3].append((line_no, raw_line))
    return sections


def _check_basic_syntax_reteach(
    rel: str,
    level_num: int,
    sections: Sequence[Tuple[int, int, str, List[Tuple[int, str]]]],
    rule: BasicSyntaxReteachRule,
    errors: List[str],
) -> None:
    if level_num < rule.min_enforced_level or rel in rule.canonical_owners:
        return

    owners_desc = _format_topic_owners(rule.canonical_owners, rule.owner_labels)
    for heading_line, heading_level, heading_text, body_lines in sections:
        is_legacy_exempt_section = any(
            ex_rel == rel and ex_sub in heading_text
            for ex_rel, ex_sub in rule.legacy_heading_exemptions
        )
        if heading_level >= 2 and rule.heading_pattern.search(heading_text):
            if not is_legacy_exempt_section:
                errors.append(
                    f"{rel}:{heading_line}: cross-level-topic-ownership lint: dedicated "
                    f"'{rule.display_name}' heading in Level {level_num} re-teaches foundational "
                    f"syntax; replace with a concise one-line contextual reminder linking to {owners_desc}"
                )
            continue

        if is_legacy_exempt_section:
            continue

        # Scan contiguous non-empty, non-table prose/bullet blocks for multi-line re-teaching.
        block_lines: List[Tuple[int, str]] = []

        def _flush_block(lines_buf: List[Tuple[int, str]]) -> None:
            if len(lines_buf) < rule.multiline_teaching_min_lines:
                return
            non_reminder_hits = [
                (ln, ln_text)
                for ln, ln_text in lines_buf
                if rule.teaching_prose_pattern.search(ln_text)
                and not _is_contextual_one_line_reminder(ln_text, rule.canonical_owners)
            ]
            if not non_reminder_hits:
                return
            first_ln = non_reminder_hits[0][0]
            errors.append(
                f"{rel}:{first_ln}: cross-level-topic-ownership lint: multi-line "
                f"'{rule.display_name}' teaching block ({len(lines_buf)} lines) in Level {level_num} "
                f"re-teaches foundational syntax; replace with a concise one-line contextual "
                f"reminder linking to {owners_desc}"
            )

        for ln, raw_line in body_lines:
            stripped = raw_line.strip()
            if (
                not stripped
                or stripped.startswith("|")
                or "**خريطة الدرس:**" in stripped
                or "**المصادر:**" in stripped
            ):
                _flush_block(block_lines)
                block_lines = []
                continue
            block_lines.append((ln, stripped))
        _flush_block(block_lines)


def _check_domain_topic_ownership(
    rel: str,
    level_num: int,
    sections: Sequence[Tuple[int, int, str, List[Tuple[int, str]]]],
    rule: CrossLevelTopicOwnershipRule,
    errors: List[str],
) -> None:
    if (
        level_num < rule.min_enforced_level
        or rel in rule.canonical_owners
        or rel in rule.allowed_bridge_files
    ):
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
        if not md_file.is_file():
            continue
        rel_path = md_file.relative_to(repo_root)
        if len(rel_path.parts) != 2 or rel_path.name == "README.md":
            continue
        lvl_m = LEVEL_DIR_NUM_RE.match(rel_path.parts[0])
        if not lvl_m:
            continue
        level_num = int(lvl_m.group(1))
        rel = rel_path.as_posix()
        text = snapshot_read_text(md_file)
        non_fenced = strip_fenced_blocks_for_links(text)
        sections = _split_non_fenced_sections(non_fenced)

        for syntax_rule in BASIC_SYNTAX_RETEACH_RULES:
            _check_basic_syntax_reteach(rel, level_num, sections, syntax_rule, errors)

        for domain_rule in CROSS_LEVEL_TOPIC_OWNERS:
            _check_domain_topic_ownership(rel, level_num, sections, domain_rule, errors)



_HASH_DOS_LOOKUP_O_N2_RE = re.compile(
    r"(?:البحث|lookup)[^\n]{0,60}O\(\s*1\s*\)[^\n]{0,30}(?:إلى|to|->|→)[^\n]{0,20}O\(\s*n\s*(?:²|\^2)\s*\)",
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



def verify_scientific_claims(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    exempt_files: Optional[frozenset[str]] = None,
) -> None:
    """Reject scientifically inaccurate complexity and Rust layout claims in Markdown prose:
    1. HashDoS single-lookup O(n²) phrasing without distinguishing O(n) per lookup vs O(n²) total.
    2. Unverified hardcoded nested niche discriminant claims for `Option<Option<bool>>` without
       stating that exact niche discriminants are unspecified by Rust layout guarantees."""
    rel = file_path.relative_to(repo_root).as_posix()
    if exempt_files and rel in exempt_files:
        return

    for line_no, line in strip_fenced_blocks_for_links(text):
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



HEADING_RE = re.compile(r"^\s{0,3}#{1,6}[ \t]+(.+?)(?:[ \t]+#+[ \t]*)?$")

HTML_TAG_RE = re.compile(r"<[^>]+>")



def slugify_heading(heading_text: str) -> str:
    """Convert a Markdown heading to a GitHub-compatible anchor slug.

    Preserves Unicode letters (including Arabic), digits, combining marks,
    hyphens, and underscores; converts spaces to hyphens and strips other
    punctuation/symbols.
    """
    cleaned = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", heading_text)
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
    resolved = md_path.resolve()
    cached = heading_cache.get(resolved)
    if cached is not None:
        return cached
    content = text if text is not None else snapshot_read_text(resolved)
    slugs = extract_markdown_heading_slugs(content)
    heading_cache[resolved] = slugs
    return slugs



def verify_relative_links(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    stats: Stats,
    errors: List[str],
    heading_cache: Optional[Dict[pathlib.Path, Set[str]]] = None,
) -> None:
    rel = file_path.relative_to(repo_root)
    cache = heading_cache if heading_cache is not None else {}
    for line_no, line in strip_fenced_blocks_for_links(text):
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
            resolved = (file_path.parent / target_path).resolve()
            if not resolved.exists():
                errors.append(f"{rel}:{line_no}: broken relative link '{target}'")
                continue
            if fragment is not None and resolved.is_file() and resolved.suffix.lower() == ".md":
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



def verify_source_urls(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    strict_all: bool = False,
    enforced_levels: Optional[Set[str]] = None,
) -> None:
    rel = file_path.relative_to(repo_root)
    if len(rel.parts) != 2 or not rel.parts[0].startswith("level-") or rel.suffix != ".md":
        return
    if not strict_all:
        active_levels = (
            enforced_levels if enforced_levels is not None else set(DEFAULT_SOURCE_URL_LEVELS)
        )
        if not any(rel.parts[0].startswith(prefix) for prefix in active_levels):
            return
    level_label = format_level_label(rel.parts[0])
    for line_no, line in strip_fenced_blocks_for_links(text):
        if "**المصادر:**" not in line:
            continue
        sources_segment = line.split("**المصادر:**", 1)[1].split("|", 1)[0]
        if not HTTPS_MARKDOWN_LINK_RE.search(sources_segment):
            errors.append(
                f"{rel}:{line_no}: {level_label} '**المصادر:**' line must include at least one clickable https:// Markdown link before '|'"
            )
            continue
        if strict_all:
            without_links = HTTPS_MARKDOWN_LINK_RE.sub(" ", sources_segment)
            remaining = SOURCE_BOILERPLATE_RE.sub(" ", without_links).strip()
            if len(remaining) > DEFAULT_MAX_UNLINKED_SOURCE_CHARS:
                errors.append(
                    f"{rel}:{line_no}: {level_label} '**المصادر:**' line has {len(remaining)} chars "
                    f"of unlinked citation text ('{remaining}') exceeding strict limit of "
                    f"{DEFAULT_MAX_UNLINKED_SOURCE_CHARS} chars; convert plain-text references into "
                    "clickable https:// Markdown links"
                )



def describe_exclusion_scope(rel: pathlib.Path) -> str:
    if (
        len(rel.parts) == 2
        and rel.parts[0].startswith("level-")
        and rel.suffix == ".md"
        and rel.name != "README.md"
    ):
        return f"{format_level_label(rel.parts[0])} lesson"
    return str(rel)



def verify_course_exclusions(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    rel = file_path.relative_to(repo_root)
    scope_label = describe_exclusion_scope(rel)
    is_root_readme = rel == pathlib.Path("README.md")

    for line_no, line in enumerate(text.splitlines(), 1):
        allow_readme_out_of_scope_disclaimer = is_root_readme and bool(
            README_OUT_OF_SCOPE_DISCLAIMER_RE.match(line)
        )
        for m_wasm in COURSE_FORBIDDEN_WASM_RE.finditer(line):
            if allow_readme_out_of_scope_disclaimer and m_wasm.group(0).lower() == "webassembly":
                continue
            errors.append(
                f"{rel}:{line_no}: forbidden WebAssembly reference '{m_wasm.group(0)}' in {scope_label}"
            )
        for m_game in COURSE_FORBIDDEN_GAMEDEV_RE.finditer(line):
            errors.append(
                f"{rel}:{line_no}: forbidden Game Development reference '{m_game.group(0)}' in {scope_label}"
            )
        for m_gui in COURSE_FORBIDDEN_GUI_RE.finditer(line):
            errors.append(
                f"{rel}:{line_no}: forbidden Desktop GUI reference '{m_gui.group(0)}' in {scope_label}"
            )
        for m_rusqlite in COURSE_FORBIDDEN_RUSQLITE_RE.finditer(line):
            errors.append(
                f"{rel}:{line_no}: forbidden rusqlite reference '{m_rusqlite.group(0)}' in {scope_label}"
            )
        for m_win in COURSE_FORBIDDEN_WINDOWS_INTERNALS_RE.finditer(line):
            if (
                allow_readme_out_of_scope_disclaimer
                and re.sub(r"\s+", " ", m_win.group(0).lower()) == "windows internals"
            ):
                continue
            errors.append(
                f"{rel}:{line_no}: forbidden Windows Internals reference '{m_win.group(0)}' in {scope_label}"
            )
        for m_mac in COURSE_FORBIDDEN_MACOS_XNU_RE.finditer(line):
            if (
                allow_readme_out_of_scope_disclaimer
                and re.sub(r"\s+", " ", m_mac.group(0).lower()) == "macos xnu"
            ):
                continue
            errors.append(
                f"{rel}:{line_no}: forbidden macOS XNU reference '{m_mac.group(0)}' in {scope_label}"
            )



def verify_standalone_framing(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject roadmap-only or non-standalone framing phrases in lessons and READMEs."""
    rel = file_path.relative_to(repo_root)
    scope_label = describe_exclusion_scope(rel)
    for line_no, line in strip_fenced_blocks_for_links(text):
        for m in COURSE_FORBIDDEN_ROADMAP_FRAMING_RE.finditer(line):
            errors.append(
                f"{rel}:{line_no}: forbidden non-standalone roadmap framing '{m.group(0)}' in {scope_label}"
            )



def verify_toolchain_policy_prose(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject stale pre-1.100.1 MSRV fallback advice, resolver = "2" baseline framing,
    stale rustc 1.8x+/1.9x+ toolchain pins, and leaked prompt-meta labels across
    Markdown prose and fenced code comments.
    """
    rel = file_path.relative_to(repo_root)
    scope_label = describe_exclusion_scope(rel)
    for line_no, line in enumerate(text.splitlines(), start=1):
        for pattern, reason in TOOLCHAIN_POLICY_PROSE_RULES:
            for m in pattern.finditer(line):
                errors.append(
                    f"{rel}:{line_no}: {reason} '{m.group(0)}' in {scope_label}"
                )



def verify_companion_crate_links(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Require every lesson under level-*/*.md (excluding README.md) to contain
    at least one valid relative Markdown link outside fenced code blocks whose
    resolved path exists inside examples/ or exercises/.
    """
    rel = file_path.relative_to(repo_root)
    if (
        len(rel.parts) != 2
        or not rel.parts[0].startswith("level-")
        or rel.suffix != ".md"
        or rel.name == "README.md"
    ):
        return

    resolved_root = repo_root.resolve()
    for _, line in strip_fenced_blocks_for_links(text):
        cleaned = INLINE_CODE_RE.sub("", line)
        for m in LINK_RE.finditer(cleaned):
            raw_target = m.group(1).strip()
            if not raw_target:
                continue
            target = raw_target.split()[0].strip("<>")
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            raw_path = target.split("#", 1)[0]
            target_path = urllib.parse.unquote(raw_path)
            if not target_path:
                continue
            resolved = (file_path.parent / target_path).resolve()
            if not resolved.exists():
                continue
            try:
                resolved_rel = resolved.relative_to(resolved_root)
            except ValueError:
                continue
            if resolved_rel.parts and resolved_rel.parts[0] in ("examples", "exercises"):
                return

    errors.append(
        f"{rel}: lesson must include at least one valid relative link to 'examples/' or 'exercises/' outside fenced code blocks"
    )



_STARTER_LAB_FACADE_MARKER_RE = re.compile(r"(?:\bStarter Lab\b|مختبر)")


def verify_starter_lab_no_facade_links(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject Starter Lab links targeting zero-`todo!()` `exercises/.../src/*.rs` facades.

    Inspects Starter Lab callouts/bullets (`Starter Lab` or `مختبر`, including multi-line
    bullet/blockquote continuations) across all 12 levels. Explicitly allows `drills/*.rs`
    and any `exercises/.../src/.../*.rs` file that contains at least one `todo!()` stub.
    """
    rel = file_path.relative_to(repo_root)
    if (
        len(rel.parts) != 2
        or not rel.parts[0].startswith("level-")
        or rel.suffix != ".md"
        or rel.name == "README.md"
    ):
        return

    resolved_root = repo_root.resolve()
    lines = strip_fenced_blocks_for_links(text)
    n = len(lines)
    reported: Set[Tuple[int, str]] = set()
    todo_cache: Dict[pathlib.Path, bool] = {}

    def _has_todo_stub(rs_path: pathlib.Path) -> bool:
        cached = todo_cache.get(rs_path)
        if cached is not None:
            return cached
        sym_idx = get_rust_symbol_index(rs_path)
        result = any(fn.has_todo_or_unimplemented for fn in sym_idx.functions)
        todo_cache[rs_path] = result
        return result

    def _check_line(line_no: int, line_text: str) -> bool:
        found_exercise_link = False
        cleaned = INLINE_CODE_RE.sub("", line_text)
        for m in LINK_RE.finditer(cleaned):
            raw_target = m.group(1).strip()
            if not raw_target:
                continue
            target = raw_target.split()[0].strip("<>")
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            raw_path = target.split("#", 1)[0]
            target_path = urllib.parse.unquote(raw_path)
            if not target_path:
                continue
            resolved = (file_path.parent / target_path).resolve()
            if not resolved.is_file():
                continue
            try:
                resolved_rel = resolved.relative_to(resolved_root)
            except ValueError:
                continue
            parts = resolved_rel.parts
            if not parts or parts[0] != "exercises":
                continue
            found_exercise_link = True
            if "drills" in parts:
                continue
            if len(parts) < 4 or parts[2] != "src" or resolved_rel.suffix != ".rs":
                continue
            if not _has_todo_stub(resolved):
                rel_target = resolved_rel.as_posix()
                key = (line_no, rel_target)
                if key not in reported:
                    reported.add(key)
                    errors.append(
                        f"{rel}:{line_no}: starter-lab-facade lint: Starter Lab links to "
                        f"`{rel_target}` which contains zero `todo!()` stubs (module re-export "
                        "facade); link directly to the concrete exercise submodule containing "
                        "`todo!()` stubs"
                    )
        return found_exercise_link

    for idx, (line_no, line) in enumerate(lines):
        if not _STARTER_LAB_FACADE_MARKER_RE.search(line):
            continue
        has_inline_ex = _check_line(line_no, line)
        stripped_end = line.rstrip()
        is_multiline_header = (
            not has_inline_ex
            or stripped_end.endswith(":")
            or stripped_end.endswith(":**")
        )
        if not is_multiline_header:
            continue

        saw_continuation = False
        j = idx + 1
        while j < n:
            sub_line_no, sub_line = lines[j]
            sub_stripped = sub_line.strip()
            if not sub_stripped:
                if saw_continuation:
                    break
                j += 1
                continue
            if (
                MARKDOWN_HEADING_RE.match(sub_stripped)
                or MARKDOWN_HR_RE.match(sub_stripped)
                or HTML_DETAILS_SUMMARY_RE.match(sub_stripped)
            ):
                break
            is_bullet_or_quote = bool(
                MARKDOWN_LIST_ITEM_RE.match(sub_line)
                or BLOCKQUOTE_PREFIX_RE.match(sub_line)
            )
            if not is_bullet_or_quote:
                break
            saw_continuation = True
            _check_line(sub_line_no, sub_line)
            j += 1


def verify_rust_block_length(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
    max_lines: int = DEFAULT_MAX_RUST_BLOCK_LINES,
) -> None:
    """Enforce the len code-wall guardrail on fenced Rust blocks in lessons."""
    if max_lines <= 0:
        return
    rel = block.file_path.relative_to(repo_root)
    line_count = len(block.body.splitlines())
    if line_count > max_lines:
        errors.append(
            f"{rel}:{block.line_no}: rust code block has {line_count} lines "
            f"(exceeds len guardrail limit of {max_lines} lines); split into smaller "
            "progressive chunks interleaved with explanations"
        )


SINGLE_LINE_RUST_ITEM_RE = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?(?:impl|struct)\b.*\{(.+)\}\s*$"
)
SINGLE_LINE_RETURN_GUARD_RE = re.compile(
    r"^(?:else\s+)?if\b.+\{\s*return\b[^}]*\}\s*$"
)
LEVEL_09_NO_SINGLE_LINE_GUARD_FILES = frozenset(
    {
        "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
        "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md",
        "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
        "level-09-networking-crypto-and-pqc/03-quantum-threats-and-post-quantum-crypto.md",
        "level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md",
        "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
    }
)

_MULTI_IMPL_DECL_RE = re.compile(r"(?:^|[};\]])\s*(?:unsafe\s+)?impl\b")
_MULTI_PUB_FIELD_RE = re.compile(
    r"\bpub(?:\s*\([^)]*\))?\s+"
    r"(?!const\b|static\b|fn\b|struct\b|enum\b|trait\b|type\b|mod\b|use\b|unsafe\b|async\b|extern\b)"
    r"[a-z_][a-z0-9_]*\s*:(?!:)"
)
_HTML_COMMENT_INLINE_RE = re.compile(r"<!--.*?-->")


def _strip_trailing_rust_line_comment(line: str) -> str:
    """Strip a trailing `// ...` comment outside double-quoted string literals."""
    in_str = False
    escaped = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "/" and i + 1 < n and line[i + 1] == "/":
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def verify_rust_block_line_length(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_RUST_LINE_CHARS,
    max_single_line_item_chars: int = DEFAULT_MAX_SINGLE_LINE_ITEM_CHARS,
) -> None:
    """Enforce jammed-line, multi-declaration, and single-line `impl`/`struct` guardrails."""
    if max_chars <= 0 and max_single_line_item_chars <= 0:
        return
    rel = block.file_path.relative_to(repo_root)
    is_strict_line_level = bool(rel.parts and rel.parts[0] in REBUILT_STRICT_RUST_LINE_LEVELS)
    strict_max_chars = (
        min(max_chars, STRICT_MAX_RUST_LINE_CHARS)
        if (is_strict_line_level and max_chars > 0)
        else 0
    )
    raw_lines = block.body.splitlines()
    masked_lines = _mask_rust_strings_and_comments(block.body).splitlines()
    for offset, raw_line in enumerate(raw_lines, start=1):
        code = _strip_trailing_rust_line_comment(raw_line)
        line_no = block.line_no + offset
        full_line_len = len(raw_line.rstrip())
        if strict_max_chars > 0 and full_line_len > strict_max_chars:
            errors.append(
                f"{rel}:{line_no}: jammed-rust-line lint: Rust line has {full_line_len} chars "
                f"(exceeds strict rebuilt-level guardrail limit of {strict_max_chars} chars); "
                "wrap code and comments to <= 100 chars"
            )
            continue
        if max_chars > 0 and len(code) > max_chars:
            errors.append(
                f"{rel}:{line_no}: jammed-rust-line lint: Rust code line has {len(code)} chars "
                f"(exceeds guardrail limit of {max_chars} chars); wrap across readable lines"
            )
            continue
        masked_line = masked_lines[offset - 1] if offset - 1 < len(masked_lines) else ""
        impl_decls = _MULTI_IMPL_DECL_RE.findall(masked_line)
        if len(impl_decls) >= 2:
            errors.append(
                f"{rel}:{line_no}: jammed-rust-line lint: Rust code line packs "
                f"{len(impl_decls)} `impl` declarations onto one line; place each `impl` on "
                "its own readable line"
            )
            continue
        pub_fields = _MULTI_PUB_FIELD_RE.findall(masked_line)
        if len(pub_fields) >= 2:
            errors.append(
                f"{rel}:{line_no}: jammed-rust-line lint: Rust code line packs "
                f"{len(pub_fields)} `pub` struct fields onto one line; place each field on "
                "its own readable line"
            )
            continue
        stripped = code.strip()
        if max_single_line_item_chars > 0 and len(stripped) > max_single_line_item_chars:
            m = SINGLE_LINE_RUST_ITEM_RE.match(stripped)
            if m and m.group(1).strip():
                errors.append(
                    f"{rel}:{line_no}: jammed-rust-line lint: single-line `impl`/`struct` block "
                    f"has {len(stripped)} chars (exceeds {max_single_line_item_chars} chars); "
                    "format across multiple readable lines"
                )
                continue
        if SINGLE_LINE_RETURN_GUARD_RE.match(masked_line.strip()):
            rel_posix = rel.as_posix()
            if rel_posix in LEVEL_09_NO_SINGLE_LINE_GUARD_FILES:
                errors.append(
                    f"{rel}:{line_no}: jammed-rust-line lint: single-line `if ... {{ return ... }}` "
                    "guard is disallowed in Level 9 refactored lessons; format across multiple "
                    "readable lines"
                )
            elif (
                max_single_line_item_chars > 0
                and len(stripped) > max_single_line_item_chars
            ):
                errors.append(
                    f"{rel}:{line_no}: jammed-rust-line lint: single-line `if ... {{ return ... }}` "
                    f"guard has {len(stripped)} chars (exceeds {max_single_line_item_chars} chars); "
                    "format across multiple readable lines"
                )


def verify_lesson_rust_line_lengths(
    file_path: pathlib.Path,
    rust_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_RUST_LINE_CHARS,
    max_single_line_item_chars: int = DEFAULT_MAX_SINGLE_LINE_ITEM_CHARS,
) -> None:
    """Run jammed-line checks across a lesson's Rust blocks unconditionally."""
    if max_chars <= 0 and max_single_line_item_chars <= 0:
        return
    for block in rust_blocks:
        verify_rust_block_line_length(
            block,
            repo_root,
            errors,
            max_chars=max_chars,
            max_single_line_item_chars=max_single_line_item_chars,
        )



def _count_substantive_prose_lines(
    lines: List[str],
    prev_end_line: int,
    next_start_line: int,
) -> int:
    """Count substantive non-empty prose lines strictly between two fenced blocks.

    Ignores blank lines, bare Markdown headings, horizontal rules, HTML
    <details>/<summary> wrappers, Markdown table delimiter rows, and lines
    inside non-Rust fenced code blocks.
    """
    if next_start_line <= prev_end_line + 1:
        return 0
    count = 0
    in_fence = False
    fence_char = ""
    fence_len = 0
    for raw_line in lines[prev_end_line : next_start_line - 1]:
        if not in_fence:
            opened = _parse_fence_open(raw_line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                continue
        else:
            if _is_fence_close(raw_line, fence_char, fence_len):
                in_fence = False
            continue
        stripped = raw_line.strip()
        if not stripped:
            continue
        if MARKDOWN_HEADING_RE.match(stripped):
            continue
        if MARKDOWN_HR_RE.match(stripped):
            continue
        if MARKDOWN_TABLE_SEP_RE.match(stripped):
            continue
        if HTML_DETAILS_SUMMARY_RE.match(stripped):
            continue
        count += 1
    return count



def verify_consecutive_rust_block_walls(
    file_path: pathlib.Path,
    text: str,
    rust_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
    max_lines: int = DEFAULT_MAX_CONSECUTIVE_RUST_LINES,
    min_prose_lines: int = DEFAULT_MIN_INTERLEAVED_PROSE_LINES,
) -> None:
    """Reject back-to-back fenced Rust blocks that form a stacked code wall.

    Adjacent Rust blocks separated by fewer than `min_prose_lines` substantive
    prose lines are grouped into a run. Any multi-block run whose combined body
    lines exceed `max_lines` fails verification.
    """
    if max_lines <= 0 or len(rust_blocks) < 2:
        return

    lines = text.splitlines()
    rel = file_path.relative_to(repo_root)

    def _block_end(block: CodeBlock) -> int:
        if block.end_line > 0:
            return block.end_line
        return block.line_no + len(block.body.splitlines()) + 1

    def _flush_run(run: List[CodeBlock]) -> None:
        if len(run) < 2:
            return
        total_lines = sum(len(b.body.splitlines()) for b in run)
        if total_lines > max_lines:
            run_start = run[0].line_no
            run_end = _block_end(run[-1])
            errors.append(
                f"{rel}:{run_start}-{run_end}: consecutive rust code blocks "
                f"({len(run)} blocks, {total_lines} lines) exceed len guardrail limit "
                f"of {max_lines} lines with fewer than {min_prose_lines} substantive "
                "prose lines between blocks; extract scaffolding to a companion crate "
                "or interleave mental-model checkpoints"
            )

    current_run: List[CodeBlock] = [rust_blocks[0]]
    for block in rust_blocks[1:]:
        prev_end = _block_end(current_run[-1])
        prose_count = _count_substantive_prose_lines(lines, prev_end, block.line_no)
        if prose_count < min_prose_lines:
            current_run.append(block)
        else:
            _flush_run(current_run)
            current_run = [block]
    _flush_run(current_run)



def _count_adjacent_block_separator_lines(
    lines: List[str],
    prev_end_line: int,
    next_start_line: int,
) -> int:
    """Count substantive prose or Markdown heading lines strictly between two fenced blocks."""
    if next_start_line <= prev_end_line + 1:
        return 0
    count = 0
    for raw_line in lines[prev_end_line : next_start_line - 1]:
        stripped = raw_line.strip()
        if not stripped:
            continue
        if MARKDOWN_HR_RE.match(stripped):
            continue
        if MARKDOWN_TABLE_SEP_RE.match(stripped):
            continue
        if HTML_DETAILS_SUMMARY_RE.match(stripped):
            continue
        count += 1
    return count



def verify_adjacent_fenced_blocks(
    file_path: pathlib.Path,
    text: str,
    all_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject any pair of adjacent fenced code blocks (any language) in lessons
    that have zero substantive prose or heading lines between them.
    """
    if len(all_blocks) < 2:
        return

    lines = text.splitlines()
    rel = file_path.relative_to(repo_root).as_posix()

    def _block_end(block: CodeBlock) -> int:
        if block.end_line > 0:
            return block.end_line
        return block.line_no + len(block.body.splitlines()) + 1

    for prev_block, next_block in zip(all_blocks, all_blocks[1:]):
        prev_end = _block_end(prev_block)
        if _count_adjacent_block_separator_lines(lines, prev_end, next_block.line_no) == 0:
            prev_lang = prev_block.info_tokens[0] if prev_block.info_tokens else "plain"
            next_lang = next_block.info_tokens[0] if next_block.info_tokens else "plain"
            next_end = _block_end(next_block)
            errors.append(
                f"{rel}:{prev_block.line_no}-{next_end}: adjacent fenced code blocks "
                f"({prev_lang} -> {next_lang}) have zero substantive prose or heading lines "
                "between them; add a concise transition line explaining the next block"
            )



def _check_table_row_lengths(
    rel_posix: str,
    text: str,
    errors: List[str],
    max_chars: int,
    label: str,
) -> None:
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        if not in_fence:
            opened = _parse_fence_open(raw_line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                continue
        else:
            if _is_fence_close(raw_line, fence_char, fence_len):
                in_fence = False
            continue
        stripped = raw_line.lstrip()
        if stripped.startswith("|") and len(raw_line) > max_chars:
            errors.append(
                f"{rel_posix}:{line_no}: {label} table row has {len(raw_line)} chars "
                f"(exceeds len guardrail limit of {max_chars} chars); condense cell content"
            )



def _is_readme_table_row_target(rel: pathlib.Path) -> bool:
    rel_posix = rel.as_posix()
    if rel_posix in README_TABLE_ROW_GUARDRAIL_PATHS:
        return True
    return (
        len(rel.parts) == 3
        and rel.parts[0] in ("examples", "exercises")
        and rel.name == "README.md"
    )



def verify_readme_table_row_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_README_TABLE_ROW_CHARS,
) -> None:
    """Enforce the len table-row width ceiling on top-level/workspace and sub-crate README files."""
    if max_chars <= 0:
        return
    rel = file_path.relative_to(repo_root)
    if not _is_readme_table_row_target(rel):
        return
    _check_table_row_lengths(rel.as_posix(), text, errors, max_chars, "README")



def verify_lesson_table_row_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_LESSON_TABLE_ROW_CHARS,
) -> None:
    """Enforce the len table-row width ceiling on all level-* lessons and level-*/README.md."""
    if max_chars <= 0:
        return
    rel = file_path.relative_to(repo_root)
    if len(rel.parts) != 2 or not rel.parts[0].startswith("level-") or rel.suffix != ".md":
        return
    label = "level README" if rel.name == "README.md" else "lesson"
    _check_table_row_lengths(rel.as_posix(), text, errors, max_chars, label)



def _is_lesson_file(rel: pathlib.Path) -> bool:
    return (
        len(rel.parts) == 2
        and rel.parts[0].startswith("level-")
        and rel.suffix == ".md"
        and rel.name != "README.md"
    )



def _course_doc_label(rel: pathlib.Path) -> Optional[str]:
    if _is_lesson_file(rel):
        return "lesson"
    rel_posix = rel.as_posix()
    if rel_posix in README_TABLE_ROW_GUARDRAIL_PATHS:
        return "README"
    if len(rel.parts) == 2 and rel.parts[0].startswith("level-") and rel.name == "README.md":
        return "level README"
    if len(rel.parts) == 3 and rel.parts[0] in ("examples", "exercises") and rel.name == "README.md":
        return "README"
    return None



def _iter_logical_list_blocks(text: str) -> List[List[Tuple[int, int, str]]]:
    """Parse non-fenced Markdown lines into contiguous list blocks of logical list items.

    Indented continuation lines immediately following a list item are joined into
    that logical item. A contiguous list block is broken by fenced code blocks,
    headings, tables, horizontal rules, blockquotes, HTML wrapper lines,
    `**المصادر:**` lines, or non-indented prose lines.
    """
    blocks: List[List[Tuple[int, int, str]]] = []
    cur_block: List[Tuple[int, int, str]] = []
    cur_item: Optional[Tuple[int, int, List[str]]] = None
    prev_line_no: Optional[int] = None

    def _flush_item() -> None:
        nonlocal cur_item
        if cur_item is None:
            return
        start_ln, end_ln, parts = cur_item
        if len(parts) == 1:
            logical = parts[0]
        else:
            logical = parts[0].rstrip() + " " + " ".join(p.strip() for p in parts[1:])
        cur_block.append((start_ln, end_ln, logical))
        cur_item = None

    def _flush_block() -> None:
        nonlocal cur_block
        _flush_item()
        if cur_block:
            blocks.append(cur_block)
            cur_block = []

    for line_no, raw_line in strip_fenced_blocks_for_links(text):
        if prev_line_no is not None and line_no > prev_line_no + 1:
            _flush_block()
        prev_line_no = line_no
        stripped = raw_line.strip()
        if not stripped:
            _flush_item()
            continue
        if (
            "**المصادر:**" in raw_line
            or stripped.startswith("|")
            or stripped.startswith(">")
            or MARKDOWN_HEADING_RE.match(stripped)
            or MARKDOWN_HR_RE.match(stripped)
            or HTML_WRAPPER_LINE_RE.match(raw_line)
        ):
            _flush_block()
            continue
        if MARKDOWN_LIST_ITEM_RE.match(raw_line):
            _flush_item()
            cur_item = (line_no, line_no, [raw_line])
        elif cur_item is not None and (raw_line.startswith(" ") or raw_line.startswith("\t")):
            start_ln, _, parts = cur_item
            parts.append(raw_line)
            cur_item = (start_ln, line_no, parts)
        else:
            _flush_block()

    _flush_block()
    return blocks



def verify_lesson_bullet_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_LESSON_BULLET_CHARS,
) -> None:
    """Enforce the len bullet-length ceiling on logical list items in lessons and READMEs."""
    if max_chars <= 0:
        return
    rel = file_path.relative_to(repo_root)
    label = _course_doc_label(rel)
    if label is None:
        return
    rel_posix = rel.as_posix()
    for block in _iter_logical_list_blocks(text):
        for start_ln, end_ln, logical_item in block:
            char_len = len(logical_item)
            if char_len > max_chars:
                loc = f"{rel_posix}:{start_ln}" if start_ln == end_ln else f"{rel_posix}:{start_ln}-{end_ln}"
                errors.append(
                    f"{loc}: {label} bullet has {char_len} chars "
                    f"(exceeds len guardrail limit of {max_chars} chars); split into nested "
                    "sub-bullets with bold lead-ins or a concise table"
                )



def verify_list_block_limits(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_LIST_BLOCK_CHARS,
    max_items: int = DEFAULT_MAX_LIST_BLOCK_ITEMS,
) -> None:
    """Enforce len volume and item-count ceilings on uninterrupted list blocks."""
    if max_chars <= 0 and max_items <= 0:
        return
    rel = file_path.relative_to(repo_root)
    label = _course_doc_label(rel)
    if label is None:
        return
    rel_posix = rel.as_posix()
    for block in _iter_logical_list_blocks(text):
        start_ln = block[0][0]
        end_ln = block[-1][1]
        loc = f"{rel_posix}:{start_ln}" if start_ln == end_ln else f"{rel_posix}:{start_ln}-{end_ln}"
        item_count = len(block)
        total_chars = sum(len(item_text) for _, _, item_text in block)
        if max_chars > 0 and total_chars > max_chars:
            errors.append(
                f"{loc}: {label} list block has {total_chars} chars across {item_count} items "
                f"(exceeds len guardrail limit of {max_chars} chars); break up with crisp "
                "subheadings, a comparison table, or a code checkpoint"
            )
        if max_items > 0 and item_count > max_items:
            errors.append(
                f"{loc}: {label} list block has {item_count} items "
                f"(exceeds len guardrail limit of {max_items} items); split into smaller "
                "grouped lists separated by subheadings or a table"
            )



def verify_lesson_prose_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_LESSON_PROSE_CHARS,
) -> None:
    """Enforce the len prose-length ceiling on logical prose paragraphs in lessons and READMEs."""
    if max_chars <= 0:
        return
    rel = file_path.relative_to(repo_root)
    label = _course_doc_label(rel)
    if label is None:
        return
    rel_posix = rel.as_posix()

    para_lines: List[Tuple[int, str]] = []
    prev_line_no: Optional[int] = None

    def _flush_paragraph() -> None:
        nonlocal para_lines
        if not para_lines:
            return
        if len(para_lines) == 1:
            start_ln, raw = para_lines[0]
            char_len = len(raw)
            loc = f"{rel_posix}:{start_ln}"
        else:
            start_ln = para_lines[0][0]
            end_ln = para_lines[-1][0]
            joined = " ".join(line.strip() for _, line in para_lines)
            char_len = len(joined)
            loc = f"{rel_posix}:{start_ln}-{end_ln}"
        if char_len > max_chars:
            errors.append(
                f"{loc}: {label} prose paragraph has {char_len} chars "
                f"(exceeds len guardrail limit of {max_chars} chars); split into crisp "
                "2-3 sentence paragraphs or structured bullets"
            )
        para_lines = []

    for line_no, raw_line in strip_fenced_blocks_for_links(text):
        stripped = raw_line.strip()
        is_excluded = (
            not stripped
            or "**المصادر:**" in raw_line
            or stripped.startswith("|")
            or stripped.startswith(">")
            or MARKDOWN_HEADING_RE.match(stripped)
            or MARKDOWN_HR_RE.match(stripped)
            or MARKDOWN_LIST_ITEM_RE.match(raw_line)
            or HTML_WRAPPER_LINE_RE.match(raw_line)
        )
        if is_excluded:
            _flush_paragraph()
            continue
        if para_lines and prev_line_no is not None and line_no != prev_line_no + 1:
            _flush_paragraph()
        para_lines.append((line_no, raw_line))
        prev_line_no = line_no
    _flush_paragraph()



def verify_blockquote_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_line_chars: int = DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS,
    max_bullet_chars: int = DEFAULT_MAX_LESSON_BULLET_CHARS,
    max_block_chars: int = DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS,
) -> None:
    """Enforce len ceilings on blockquote lines, quoted bullets, and contiguous blocks."""
    if max_line_chars <= 0 and max_bullet_chars <= 0 and max_block_chars <= 0:
        return
    rel = file_path.relative_to(repo_root)
    label = _course_doc_label(rel)
    if label is None:
        return
    rel_posix = rel.as_posix()

    block_parts: List[str] = []
    block_start_line: Optional[int] = None
    block_end_line: Optional[int] = None
    prev_bq_line: Optional[int] = None
    in_quoted_fence = False
    q_fence_char = ""
    q_fence_len = 0

    def _flush_block() -> None:
        nonlocal block_parts, block_start_line, block_end_line, in_quoted_fence, q_fence_char, q_fence_len
        if block_parts and max_block_chars > 0 and block_start_line is not None and block_end_line is not None:
            joined = " ".join(block_parts)
            if len(joined) > max_block_chars:
                loc = (
                    f"{rel_posix}:{block_start_line}"
                    if block_start_line == block_end_line
                    else f"{rel_posix}:{block_start_line}-{block_end_line}"
                )
                errors.append(
                    f"{loc}: {label} blockquote block has {len(joined)} chars "
                    f"(exceeds len guardrail limit of {max_block_chars} chars); shorten "
                    "callout or convert into structured bullets or a compact table"
                )
        block_parts = []
        block_start_line = None
        block_end_line = None
        in_quoted_fence = False
        q_fence_char = ""
        q_fence_len = 0

    for line_no, raw_line in strip_fenced_blocks_for_links(text):
        stripped = raw_line.strip()
        if not stripped.startswith(">"):
            _flush_block()
            prev_bq_line = None
            continue

        if prev_bq_line is not None and line_no != prev_bq_line + 1:
            _flush_block()
        prev_bq_line = line_no

        inner = BLOCKQUOTE_PREFIX_RE.sub("", raw_line)
        inner_stripped = inner.strip()

        if in_quoted_fence:
            if _is_fence_close(inner, q_fence_char, q_fence_len):
                in_quoted_fence = False
                q_fence_char = ""
                q_fence_len = 0
            continue

        opened = _parse_fence_open(inner)
        if opened is not None:
            q_fence_char, q_fence_len, _ = opened
            in_quoted_fence = True
            continue

        if not inner_stripped:
            continue

        if (
            "**المصادر:**" in raw_line
            or inner_stripped.startswith("|")
            or MARKDOWN_HEADING_RE.match(inner_stripped)
            or MARKDOWN_HR_RE.match(inner_stripped)
            or HTML_WRAPPER_LINE_RE.match(inner)
        ):
            continue

        if MARKDOWN_LIST_ITEM_RE.match(inner):
            if max_bullet_chars > 0 and len(raw_line) > max_bullet_chars:
                errors.append(
                    f"{rel_posix}:{line_no}: {label} quoted bullet has {len(raw_line)} chars "
                    f"(exceeds len guardrail limit of {max_bullet_chars} chars); convert to "
                    "unquoted structured bullets or split into concise items"
                )
        else:
            if max_line_chars > 0 and len(raw_line) > max_line_chars:
                errors.append(
                    f"{rel_posix}:{line_no}: {label} blockquote line has {len(raw_line)} chars "
                    f"(exceeds len guardrail limit of {max_line_chars} chars); tighten callout "
                    "or convert multi-point note to bullets or a table"
                )

        if block_start_line is None:
            block_start_line = line_no
        block_end_line = line_no
        block_parts.append(inner_stripped)

    _flush_block()



def verify_closing_takeaway_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS,
) -> None:
    """Enforce the len closing-takeaway ceiling on bullets between the final `---` and `**المصادر:**`."""
    if max_chars <= 0:
        return
    rel = file_path.relative_to(repo_root)
    if not _is_lesson_file(rel):
        return
    rel_posix = rel.as_posix()
    non_fenced = strip_fenced_blocks_for_links(text)
    sources_line: Optional[int] = None
    for line_no, raw_line in non_fenced:
        if "**المصادر:**" in raw_line:
            sources_line = line_no
    if sources_line is None:
        return
    last_hr_line: Optional[int] = None
    for line_no, raw_line in non_fenced:
        if line_no < sources_line and MARKDOWN_HR_RE.match(raw_line.strip()):
            last_hr_line = line_no
    if last_hr_line is None:
        return
    for line_no, raw_line in non_fenced:
        if not (last_hr_line < line_no < sources_line):
            continue
        if MARKDOWN_LIST_ITEM_RE.match(raw_line) and len(raw_line) > max_chars:
            errors.append(
                f"{rel_posix}:{line_no}: closing takeaway bullet has {len(raw_line)} chars "
                f"(exceeds len guardrail limit of {max_chars} chars); split into 2-4 crisp "
                "takeaways and place companion crate links in a callout above '---'"
            )



def _tokenize_for_overlap(line: str) -> Set[str]:
    """Extract normalized Arabic/Latin/alphanumeric tokens for table-to-bullet overlap checks."""
    cleaned = re.sub(r"\]\([^)]+\)", "]", line)
    return {
        tok.lower()
        for tok in OVERLAP_TOKEN_RE.findall(cleaned)
        if len(tok) >= 2 and tok.lower() not in OVERLAP_STOPWORDS
    }



def verify_post_table_duplication(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    enabled: bool = True,
    lookahead_lines: int = DEFAULT_POST_TABLE_LOOKAHEAD_LINES,
) -> None:
    """Flag bullets within `lookahead_lines` below a Markdown table that duplicate table rows."""
    if not enabled:
        return
    rel = file_path.relative_to(repo_root)
    if not _is_lesson_file(rel):
        return
    rel_posix = rel.as_posix()
    lines = text.splitlines()
    non_fenced_map: Dict[int, str] = dict(strip_fenced_blocks_for_links(text))
    n = len(lines)
    idx = 1
    while idx <= n:
        if idx in non_fenced_map and non_fenced_map[idx].lstrip().startswith("|"):
            tbl_rows: List[str] = []
            while idx <= n and idx in non_fenced_map and non_fenced_map[idx].lstrip().startswith("|"):
                row = non_fenced_map[idx]
                if not MARKDOWN_TABLE_SEP_RE.match(row.strip()):
                    tbl_rows.append(row)
                idx += 1
            tbl_end = idx - 1
            body_rows = tbl_rows[1:] if len(tbl_rows) > 1 else tbl_rows
            if not body_rows:
                continue
            table_tokens: Set[str] = set()
            for row in body_rows:
                table_tokens |= _tokenize_for_overlap(row)
            if not table_tokens:
                continue
            for b_idx in range(tbl_end + 1, min(n, tbl_end + lookahead_lines) + 1):
                if b_idx not in non_fenced_map:
                    break
                b_line = non_fenced_map[b_idx]
                b_stripped = b_line.strip()
                if MARKDOWN_HEADING_RE.match(b_stripped) or MARKDOWN_HR_RE.match(b_stripped):
                    break
                if not MARKDOWN_LIST_ITEM_RE.match(b_line):
                    continue
                bullet_tokens = _tokenize_for_overlap(b_line)
                if not bullet_tokens:
                    continue
                shared_count = len(bullet_tokens & table_tokens)
                overlap = shared_count / len(bullet_tokens)
                is_high_overlap = (
                    len(bullet_tokens) >= 8
                    and shared_count >= DEFAULT_POST_TABLE_HIGH_MIN_SHARED_TOKENS
                    and overlap >= DEFAULT_POST_TABLE_HIGH_OVERLAP_THRESHOLD
                )
                is_substantive_overlap = (
                    len(bullet_tokens) >= 12
                    and shared_count >= DEFAULT_POST_TABLE_MIN_SHARED_TOKENS
                    and overlap >= DEFAULT_POST_TABLE_OVERLAP_THRESHOLD
                )
                if is_high_overlap or is_substantive_overlap:
                    errors.append(
                        f"{rel_posix}:{b_idx}: post-table bullet duplicates preceding table "
                        f"({shared_count}/{len(bullet_tokens)} tokens, {overlap:.0%} overlap); "
                        "split dense table rows cleanly or reference an existing subsection "
                        "instead of repeating table cells"
                    )
        else:
            idx += 1



def verify_heading_table_spacing(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject any non-fenced Markdown heading immediately followed by a pipe-delimited table row."""
    rel_posix = file_path.relative_to(repo_root).as_posix()
    in_fence = False
    fence_char = ""
    fence_len = 0
    prev_was_heading = False
    prev_line_no = 0
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        if not in_fence:
            opened = _parse_fence_open(raw_line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                prev_was_heading = False
                continue
        else:
            if _is_fence_close(raw_line, fence_char, fence_len):
                in_fence = False
                prev_was_heading = False
            continue
        stripped = raw_line.lstrip()
        if prev_was_heading and stripped.startswith("|"):
            errors.append(
                f"{rel_posix}:{prev_line_no}-{line_no}: Markdown heading is immediately followed "
                "by a pipe-delimited table row with zero blank lines; insert a blank line between them"
            )
        prev_was_heading = bool(MARKDOWN_HEADING_RE.match(stripped))
        prev_line_no = line_no



def _is_commonmark_whitespace(ch: Optional[str]) -> bool:
    """Return True if ch is None (line boundary) or CommonMark 0.31.2 Unicode whitespace."""
    if ch is None:
        return True
    return ch in (" ", "\t", "\n", "\r", "\f") or unicodedata.category(ch) == "Zs"



def _is_commonmark_punctuation(ch: Optional[str]) -> bool:
    """Return True if ch is CommonMark 0.31.2 Unicode punctuation (P* or S* categories)."""
    if ch is None:
        return False
    return unicodedata.category(ch)[0] in ("P", "S")



def verify_markdown_bold_delimiters(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Detect glued bold delimiters that cannot open strong emphasis under CommonMark 0.31.2 §6.2.

    Under CommonMark §6.2, a `**` delimiter run followed by Unicode punctuation/symbol
    (such as a backtick, quote, or parenthesis) is only left-flanking when preceded by
    whitespace or punctuation. Gluing a letter directly before `**` (e.g. Arabic `و**`
    before `` `code` ``) prevents strong emphasis from opening and renders literal `**`.
    """
    rel = file_path.relative_to(repo_root).as_posix()
    for line_no, line in strip_fenced_blocks_for_links(text):
        n = len(line)
        i = 0
        in_bold = False
        while i < n:
            ch = line[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "`":
                j = i
                while j < n and line[j] == "`":
                    j += 1
                tick_len = j - i
                pos = j
                found_close = -1
                while pos < n:
                    if line[pos] == "`":
                        k = pos
                        while k < n and line[k] == "`":
                            k += 1
                        if k - pos == tick_len:
                            found_close = k
                            break
                        pos = k
                    else:
                        pos += 1
                i = found_close if found_close != -1 else j
                continue
            if ch == "*":
                j = i
                while j < n and line[j] == "*":
                    j += 1
                run_len = j - i
                if run_len >= 2:
                    prev_ch = line[i - 1] if i > 0 else None
                    next_ch = line[j] if j < n else None
                    prev_ws = _is_commonmark_whitespace(prev_ch)
                    next_ws = _is_commonmark_whitespace(next_ch)
                    prev_punct = _is_commonmark_punctuation(prev_ch)
                    next_punct = _is_commonmark_punctuation(next_ch)
                    left_flanking = (not next_ws) and ((not next_punct) or prev_ws or prev_punct)
                    right_flanking = (not prev_ws) and ((not prev_punct) or next_ws or next_punct)
                    if not in_bold:
                        if left_flanking:
                            in_bold = True
                        elif (not prev_ws) and (not prev_punct) and next_punct:
                            snippet = line[max(0, i - 4) : min(n, j + 16)]
                            errors.append(
                                f"{rel}:{line_no}: glued bold delimiter '{snippet}' cannot open "
                                "strong emphasis under CommonMark 0.31.2 §6.2 "
                                "(insert a space before '**')"
                            )
                            # Track as opened so its paired closing '**' (even if followed by
                            # punctuation like '؛' or '،') resets state cleanly for later spans.
                            in_bold = True
                    else:
                        if right_flanking:
                            in_bold = False
                        elif prev_punct and (not next_ws) and (not next_punct):
                            snippet = line[max(0, i - 16) : min(n, j + 6)]
                            errors.append(
                                f"{rel}:{line_no}: glued closing bold delimiter '{snippet}' "
                                "cannot close strong emphasis under CommonMark 0.31.2 §6.2 "
                                "(insert a space after '**')"
                            )
                            in_bold = False
                        elif left_flanking:
                            in_bold = True
                i = j
                continue
            i += 1



def verify_len_structure(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    strict_source_urls: bool = False,
    source_url_levels: Optional[Set[str]] = None,
) -> None:
    rel = file_path.relative_to(repo_root)
    for label, pattern in REQUIRED_LEN_PATTERNS:
        if not pattern.search(text):
            errors.append(f"{rel}: missing required len section '{label}'")
    roadmap_idx = text.find("**خريطة الدرس:**")
    if roadmap_idx != -1:
        opening_preamble = text[:roadmap_idx]
    else:
        first_h2 = re.search(r"^##\s+", text, re.M)
        opening_preamble = text[: first_h2.start()] if first_h2 else text
    if OPENING_META_ANNOUNCEMENT_RE.search(opening_preamble):
        errors.append(
            f"{rel}: opening meta-announcement 'في هذا الدرس' before lesson roadmap "
            "violates len direct-entry rule; start directly with the core concept or roadmap"
        )
    non_fenced = strip_fenced_blocks_for_links(text)
    sources_line: Optional[int] = None
    for line_no, raw_line in non_fenced:
        stripped = raw_line.strip()
        if LABELED_SUMMARY_HEADING_RE.match(stripped):
            errors.append(
                f"{rel}:{line_no}: labeled summary heading '{stripped}' violates len "
                "unlabeled closing-takeaways rule; use 2-4 crisp takeaways under '---' instead"
            )
        if "**المصادر:**" in raw_line:
            sources_line = line_no
    if sources_line is not None:
        last_hr_line: Optional[int] = None
        for line_no, raw_line in non_fenced:
            if line_no < sources_line and MARKDOWN_HR_RE.match(raw_line.strip()):
                last_hr_line = line_no
        if last_hr_line is None:
            errors.append(
                f"{rel}: missing closing '---' separator with {MIN_CLOSING_TAKEAWAYS}-"
                f"{MAX_CLOSING_TAKEAWAYS} takeaway bullets before '**المصادر:**'"
            )
        else:
            takeaway_count = sum(
                1
                for line_no, raw_line in non_fenced
                if last_hr_line < line_no < sources_line
                and MARKDOWN_LIST_ITEM_RE.match(raw_line)
            )
            if not (MIN_CLOSING_TAKEAWAYS <= takeaway_count <= MAX_CLOSING_TAKEAWAYS):
                errors.append(
                    f"{rel}: closing takeaways section between final '---' and '**المصادر:**' "
                    f"has {takeaway_count} bullet(s) (expected {MIN_CLOSING_TAKEAWAYS}-"
                    f"{MAX_CLOSING_TAKEAWAYS})"
                )
    verify_source_urls(
        file_path,
        text,
        repo_root,
        errors,
        strict_all=strict_source_urls,
        enforced_levels=source_url_levels,
    )
    verify_lesson_line_count(file_path, text, repo_root, errors)
    verify_level05_03_regression_guards(file_path, text, repo_root, errors)
    verify_level08_regression_guards(file_path, text, repo_root, errors)


DEFAULT_MAX_LESSON_LINES = 700

LEGACY_MAX_LESSON_LINES_RATCHET: Dict[str, int] = {}


def verify_lesson_line_count(
    md_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    max_lines: int = DEFAULT_MAX_LESSON_LINES,
) -> None:
    """Flag single lesson files that exceed the bounded line-count ceiling without splitting."""
    if max_lines <= 0:
        return
    rel = md_file.relative_to(repo_root).as_posix()
    if rel.endswith("/README.md") or not LEVEL_DIR_NUM_RE.match(rel):
        return
    effective_max = (
        max(max_lines, LEGACY_MAX_LESSON_LINES_RATCHET.get(rel, 0))
        if max_lines == DEFAULT_MAX_LESSON_LINES
        else max_lines
    )
    line_count = len(text.splitlines())
    if line_count > effective_max:
        errors.append(
            f"{rel}: lesson-bloat lint: lesson has {line_count} lines "
            f"(exceeds ceiling of {effective_max} lines; split into focused lessons)"
        )


def _unsafe_fn_has_safety_doc(lines: Sequence[str], start_line_1based: int) -> bool:
    """Return True if an `unsafe fn` at `start_line_1based` has a `/// # Safety` or `// SAFETY:` comment.

    In `syn` 2, outer doc comments (`/// ...`) are parsed as `#[doc = ...]` attributes on the
    `ItemFn`, so `start_line_1based` begins at the first doc-comment/attribute line. We therefore
    scan both forward from `start_line_1based` through contiguous comment/attribute lines up to
    the `fn` header and backward immediately above `start_line_1based`.
    """
    n = len(lines)
    idx = max(0, start_line_1based - 1)
    while idx < n:
        stripped = lines[idx].strip()
        if stripped.startswith(("//", "/*", "*")):
            lower = stripped.lower()
            if "safety:" in lower or "# safety" in lower:
                return True
            idx += 1
            continue
        if stripped.startswith("#[") or not stripped:
            idx += 1
            continue
        break

    idx = start_line_1based - 2
    while idx >= 0:
        stripped = lines[idx].strip()
        if not stripped:
            return False
        if stripped.startswith("#["):
            idx -= 1
            continue
        if stripped.startswith(("//", "/*", "*")):
            lower = stripped.lower()
            if "safety:" in lower or "# safety" in lower:
                return True
            idx -= 1
            continue
        return False
    return False


def verify_lesson_code_block_governance(
    md_file: pathlib.Path,
    text: str,
    rust_blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce lesson Rust code block governance across all lessons."""
    rel = md_file.relative_to(repo_root).as_posix()
    text_lines = text.splitlines()

    for block in rust_blocks:
        tokens = block.info_tokens
        if not tokens or tokens[0] != "rust":
            continue

        expectation, _ = classify_block(block)
        if expectation != "compile_fail":
            masked_body = _mask_rust_strings_and_comments(block.body)
            for match in RUST2024_LEGACY_ADDR_OF_MACRO_RE.finditer(masked_body):
                inner_line = masked_body.count("\n", 0, match.start()) + 1
                macro_name = re.sub(r"\s+", "", match.group(0))
                errors.append(
                    f"{rel}:{block.line_no} (block line {inner_line}): "
                    f"lesson-governance lint: legacy Rust 2021 macro `{macro_name}` "
                    "is forbidden in Rust 2024 code blocks; use `&raw const` / `&raw mut` instead"
                )

        if "ignore" in tokens:
            first_nonempty = next(
                (line.strip() for line in block.body.splitlines() if line.strip()),
                "",
            )
            if not any(first_nonempty.startswith(prefix) for prefix in SKIP_COMMENT_PREFIXES):
                allowed = ", ".join(SKIP_COMMENT_PREFIXES)
                errors.append(
                    f"{rel}:{block.line_no}: lesson-governance lint: untagged `rust,ignore` "
                    f"fence must start with an approved skip-reason tag ({allowed})"
                )
            if expectation in ("positive", "positive_norun") and strip_line_comments(block.body).strip():
                sym_idx = symbol_index_via_audit(block.body)
                if not sym_idx.parse_ok:
                    errors.append(
                        f"{rel}:{block.line_no}: lesson-governance lint: positive `rust,ignore` "
                        "block failed `syn` 2 Rust syntax audit; fix syntax errors so ignored "
                        "positive examples remain valid Rust 2024"
                    )
                else:
                    if "unsafe" in block.body:
                        for finding in audit_ast_checks_via_audit(
                            block.body, ["safety"], repo_root=repo_root
                        ):
                            inner_line = finding.get("line", 1)
                            if finding.get("kind") == "missing_safety_comment":
                                errors.append(
                                    f"{rel}:{block.line_no} (block line {inner_line}): "
                                    "lesson-governance lint: positive `rust,ignore` block "
                                    "contains `unsafe {` without a preceding '// SAFETY:' comment"
                                )
                            else:
                                kind = finding.get("kind", "audit_error")
                                detail = finding.get("detail", "audit error")
                                errors.append(
                                    f"{rel}:{block.line_no} (block line {inner_line}): "
                                    "lesson-governance lint: positive `rust,ignore` block "
                                    f"failed safety audit ({kind}: {detail})"
                                )
                        body_lines = block.body.splitlines()
                        for fn_sym in sym_idx.functions:
                            if fn_sym.is_unsafe and not _unsafe_fn_has_safety_doc(
                                body_lines, fn_sym.start_line
                            ):
                                errors.append(
                                    f"{rel}:{block.line_no} (block line {fn_sym.start_line}): "
                                    "lesson-governance lint: positive `rust,ignore` block "
                                    f"declares `unsafe fn {fn_sym.name}` without a preceding "
                                    "'/// # Safety' or '// SAFETY:' comment"
                                )
            elif (
                (expectation == "compile_fail" or "❌" in block.body)
                and strip_line_comments(block.body).strip()
            ):
                sym_idx = symbol_index_via_audit(block.body)
                if not sym_idx.parse_ok:
                    errors.append(
                        f"{rel}:{block.line_no}: lesson-governance lint: near-miss `rust,ignore` "
                        "block with `// ❌` failed `syn` 2 Rust syntax audit; fix syntax errors so "
                        "ignored near-miss examples remain valid Rust 2024 syntax"
                    )
            continue

        skip_reason = should_skip_block(block)
        if skip_reason is not None:
            first_nonempty = next(
                (line.strip() for line in block.body.splitlines() if line.strip()),
                "",
            )
            if (
                expectation in ("positive", "positive_norun")
                and "❌" not in block.body
                and strip_line_comments(block.body).strip()
            ):
                is_verus_or_nightly_dsl = first_nonempty.startswith("// [ليلي:") or (
                    first_nonempty.startswith("// [أداة:")
                    and "verus" in first_nonempty.lower()
                )
                sym_idx = symbol_index_via_audit(block.body)
                if not is_verus_or_nightly_dsl and not sym_idx.parse_ok:
                    errors.append(
                        f"{rel}:{block.line_no}: lesson-governance lint: skipped positive "
                        "Rust block failed `syn` 2 Rust syntax audit (parse_error); fix syntax errors so "
                        "skipped positive examples remain valid Rust 2024"
                    )
                elif sym_idx.parse_ok and "unsafe" in block.body:
                    label = (
                        "conceptual `no_std` positive Rust block"
                        if first_nonempty.startswith("// [no_std:")
                        else "skipped positive Rust block"
                    )
                    for finding in audit_ast_checks_via_audit(
                        block.body, ["safety"], repo_root=repo_root
                    ):
                        _append_lesson_safety_finding(
                            errors, rel, block.line_no, label, finding
                        )
                    body_lines = block.body.splitlines()
                    for fn_sym in sym_idx.functions:
                        if fn_sym.is_unsafe and not _unsafe_fn_has_safety_doc(
                            body_lines, fn_sym.start_line
                        ):
                            errors.append(
                                f"{rel}:{block.line_no} (block line {fn_sym.start_line}): "
                                f"lesson-governance lint: {label} "
                                f"declares `unsafe fn {fn_sym.name}` without a preceding "
                                "'/// # Safety' or '// SAFETY:' comment"
                            )
            continue

        if expectation in ("positive", "positive_norun"):
            if "unsafe" in block.body:
                for finding in audit_ast_checks_via_audit(
                    block.body, ["safety"], repo_root=repo_root
                ):
                    _append_lesson_safety_finding(
                        errors, rel, block.line_no, "compiled positive Rust block", finding
                    )
                sym_idx = symbol_index_via_audit(block.body)
                if sym_idx.parse_ok:
                    body_lines = block.body.splitlines()
                    for fn_sym in sym_idx.functions:
                        if (
                            fn_sym.is_unsafe
                            and not fn_sym.in_trait_impl
                            and not _unsafe_fn_has_safety_doc(body_lines, fn_sym.start_line)
                        ):
                            errors.append(
                                f"{rel}:{block.line_no} (block line {fn_sym.start_line}): "
                                "lesson-governance lint: compiled positive Rust block "
                                f"declares `unsafe fn {fn_sym.name}` without a preceding "
                                "'/// # Safety' or '// SAFETY:' comment"
                            )

        if expectation == "compile_fail":
            expected_codes = extract_block_expected_error_codes(block)
            if not expected_codes and not _has_lesson_uncoded_compile_fail_marker(
                text_lines, block
            ):
                errors.append(
                    f"{rel}:{block.line_no}: lesson-governance lint: `compile_fail` block "
                    "must pin an explicit E#### error code (e.g. ```rust,compile_fail,E0308) "
                    "or declare `<!-- verify: uncoded-compile-fail -->` immediately above the fence"
                )


_EXTERNAL_RUST_KEYWORDS: frozenset[str] = frozenset(
    {
        "as", "async", "await", "box", "break", "const", "continue", "crate", "dyn",
        "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let",
        "loop", "macro_rules", "match", "mod", "move", "mut", "pub", "ref", "return",
        "self", "Self", "static", "struct", "super", "trait", "true", "type", "unsafe",
        "use", "where", "while", "yield",
    }
)

_EXTERNAL_STD_PRELUDE_FNS: frozenset[str] = frozenset({"drop"})

_EXTERNAL_TOPLEVEL_ITEM_START_RE = re.compile(
    r"^(?:"
    r"#!?\["
    r"|pub(?:\s*\([^)]*\))?\s+"
    r"|(?:async\s+|unsafe\s+|const\s+|default\s+|auto\s+|extern(?:\s+\"[^\"]*\")?\s+)*"
    r"(?:fn|struct|enum|trait|impl|type|mod|const|static|union|use|extern)\b"
    r"|macro_rules!\s"
    r"|[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*\s*!"
    r")"
)

_EXTERNAL_ITEM_HEADER_START_RE = re.compile(
    r"^(?:pub(?:\s*\([^)]*\))?\s+)?"
    r"(?:async\s+|unsafe\s+|const\s+|default\s+|auto\s+|extern(?:\s+\"[^\"]*\")?\s+)*"
    r"(?:fn|struct|enum|trait|impl|type|const|static|union|use|mod)\b"
)

_EXTERNAL_FN_DEF_RE = re.compile(r"\bfn\s+([a-z_][a-z0-9_]*)\b")
_EXTERNAL_LET_BIND_RE = re.compile(r"\b(?:let|for)\s+(?:mut\s+|ref\s+)?([a-z_][a-z0-9_]*)\b")
_EXTERNAL_PATTERN_BIND_RE = re.compile(r"\b(?:Some|Ok|Err)\s*\(\s*(?:mut\s+)?([a-z_][a-z0-9_]*)\s*\)")
_EXTERNAL_PARAM_RE = re.compile(r"\b([a-z_][a-z0-9_]*)\s*:")
_EXTERNAL_CLOSURE_PARAM_RE = re.compile(r"\|([^|\n]+)\|")
_EXTERNAL_USE_STMT_RE = re.compile(r"\buse\s+[^;]+;")
_EXTERNAL_ATTR_RE = re.compile(r"#!?\[[^\]]*\]")
_EXTERNAL_FREE_CALL_RE = re.compile(
    r"(?<![.\w:])([a-z][a-z0-9_]*)\s*(?:::<[^>]*>)?\s*\("
)
_EXTERNAL_MACRO_RULES_RE = re.compile(r"\bmacro_rules!\s+[A-Za-z_]\w*\s*[\{\(\[]")


def _strip_macro_rules_bodies(masked: str) -> str:
    """Replace `macro_rules! name { ... }` bodies with spaces to avoid false positives."""
    out = list(masked)
    pairs = {"{": "}", "(": ")", "[": "]"}
    for m in _EXTERNAL_MACRO_RULES_RE.finditer(masked):
        opener = masked[m.end() - 1]
        closer = pairs[opener]
        end = _skip_balanced(masked, m.end() - 1, opener, closer)
        if end > m.end() - 1:
            for idx in range(m.end() - 1, end):
                if out[idx] != "\n":
                    out[idx] = " "
    return "".join(out)


def _check_balanced_delimiters(masked: str) -> Optional[str]:
    """Return an error detail if `()`, `[]`, or `{}` are unbalanced in masked Rust source."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    closers = {")", "]", "}"}
    stack: List[str] = []
    for ch in masked:
        if ch in pairs:
            stack.append(ch)
        elif ch in closers:
            if not stack or pairs[stack[-1]] != ch:
                return f"unexpected closing delimiter `{ch}`"
            stack.pop()
    if stack:
        return f"unclosed delimiter(s) {''.join(stack)!r}"
    return None


_EXTERNAL_SAFE_GLOB_USE_RE = re.compile(
    r"(?:::prelude::\*|Error::\{[^}]*\*\})"
)
_EXTERNAL_MULTIPART_CHUNK_RE = re.compile(r"الجزء\s+\d+/\d+")


def verify_external_snippet_hygiene(
    md_file: pathlib.Path,
    rust_blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Validate structural hygiene of every `// [خارجي: ...]` fenced Rust block in `level-*/**/*.md`.

    Checks:
    1. Balanced `()`, `[]`, and `{}` delimiters.
    2. No bare executable top-level statements outside a `fn`/item/macro block
       (exempting pure short `rust,ignore` inline excerpts tagged `مقتطف` with no item declarations).
    3. No undefined local `snake_case` helper function calls within each block's own scope
       (only explicitly tagged multi-part file chunks `الجزء N/M` share sibling definitions, and
       only known safe prelude/enum-variant glob imports bypass undefined-helper checks).
    """
    rel = md_file.relative_to(repo_root)
    if not (rel.parts and rel.parts[0].startswith("level-") and rel.suffix == ".md"):
        return

    multipart_fn_defs: Set[str] = set()
    for blk in rust_blocks:
        sym_idx = symbol_index_via_audit(blk.body)
        if sym_idx.parse_ok:
            multipart_fn_defs.update(fn.name for fn in sym_idx.functions)
        blk_masked = _mask_rust_strings_and_comments(blk.body)
        for fm in _EXTERNAL_FN_DEF_RE.finditer(blk_masked):
            multipart_fn_defs.add(fm.group(1))

    for block in rust_blocks:
        if "// [خارجي:" not in block.body:
            continue
        if "// ❌" in block.body or "compile_fail" in block.info_tokens:
            continue

        loc = f"{rel}:{block.line_no}"
        masked = _mask_rust_strings_and_comments(block.body)

        # 1. Balanced delimiters
        delim_err = _check_balanced_delimiters(masked)
        if delim_err is not None:
            errors.append(
                f"{loc}: external-snippet lint: unbalanced delimiters in `// [خارجي: ...]` "
                f"Rust block ({delim_err})"
            )
            continue

        # 2. No bare executable top-level statements
        first_comment = ""
        for raw_line in block.body.splitlines():
            stripped_raw = raw_line.strip()
            if stripped_raw.startswith("// [خارجي:"):
                first_comment = stripped_raw
                break
        is_ignore_excerpt = (
            "ignore" in block.info_tokens
            and "مقتطف" in first_comment
            and not any(
                _EXTERNAL_ITEM_HEADER_START_RE.match(ln.strip())
                for ln in masked.splitlines()
                if ln.strip()
            )
        )

        if not is_ignore_excerpt:
            depth = 0
            in_item_header = False
            for ln_off, line in enumerate(masked.splitlines()):
                stripped = line.strip()
                if depth == 0 and stripped:
                    if in_item_header:
                        pass
                    elif _EXTERNAL_TOPLEVEL_ITEM_START_RE.match(stripped):
                        if _EXTERNAL_ITEM_HEADER_START_RE.match(stripped):
                            in_item_header = True
                    elif stripped.startswith(("where", "}", ")", "]")):
                        pass
                    else:
                        raw_off = block.body.splitlines()[ln_off].strip()
                        errors.append(
                            f"{loc}: external-snippet lint: bare executable top-level statement "
                            f"outside a `fn`/item/macro block: `{raw_off[:80]}`"
                        )
                        break

                for ch in line:
                    if ch in "([{":
                        if depth == 0 and ch == "{":
                            in_item_header = False
                        depth += 1
                    elif ch in ")]}":
                        depth = max(0, depth - 1)
                    elif ch == ";" and depth == 0:
                        in_item_header = False

        # 3. No undefined local helper calls (block-local scope; narrowed glob exemption)
        block_fn_defs: Set[str] = set()
        sym_idx = symbol_index_via_audit(block.body)
        if sym_idx.parse_ok:
            block_fn_defs.update(fn.name for fn in sym_idx.functions)
        for fm in _EXTERNAL_FN_DEF_RE.finditer(masked):
            block_fn_defs.add(fm.group(1))

        defined: Set[str] = set(_EXTERNAL_RUST_KEYWORDS) | set(_EXTERNAL_STD_PRELUDE_FNS) | block_fn_defs
        if _EXTERNAL_MULTIPART_CHUNK_RE.search(first_comment):
            defined |= multipart_fn_defs

        has_safe_glob_use = False
        has_unsafe_glob_use = False
        for um in _EXTERNAL_USE_STMT_RE.finditer(masked):
            utext = um.group(0)
            if "*" in utext:
                if _EXTERNAL_SAFE_GLOB_USE_RE.search(utext):
                    has_safe_glob_use = True
                else:
                    has_unsafe_glob_use = True
            for ident in re.findall(r"\b([a-z_][a-z0-9_]*)\b", utext):
                defined.add(ident)

        if has_safe_glob_use and not has_unsafe_glob_use:
            continue

        cleaned = _EXTERNAL_ATTR_RE.sub(" ", _strip_macro_rules_bodies(masked))
        for m in _EXTERNAL_LET_BIND_RE.finditer(cleaned):
            defined.add(m.group(1))
        for m in _EXTERNAL_PATTERN_BIND_RE.finditer(cleaned):
            defined.add(m.group(1))
        for m in _EXTERNAL_PARAM_RE.finditer(cleaned):
            defined.add(m.group(1))
        for m in _EXTERNAL_CLOSURE_PARAM_RE.finditer(cleaned):
            for ident in re.findall(r"\b([a-z_][a-z0-9_]*)\b", m.group(1)):
                defined.add(ident)

        undefined_helpers: List[str] = []
        for cm in _EXTERNAL_FREE_CALL_RE.finditer(cleaned):
            name = cm.group(1)
            prefix = cleaned[max(0, cm.start() - 16) : cm.start()]
            if re.search(r"\bfn\s+$", prefix):
                continue
            if name in defined:
                continue
            if name not in undefined_helpers:
                undefined_helpers.append(name)

        if undefined_helpers:
            errors.append(
                f"{loc}: external-snippet lint: undefined local helper call(s) "
                f"{undefined_helpers} in `// [خارجي: ...]` block; define or import via `use`"
            )


_BINCODE_WORD_RE = re.compile(r"\bbincode\b", re.I)

_BINCODE_ADVISORY_RE = re.compile(
    r"(?:"
    r"RUSTSEC-2025-0141"
    r"|\b(?:deprecated|abandoned|unmaintained|archived|sunset|avoid|do\s+not\s+use|don't\s+use|replaced\s+by|instead\s+of)\b"
    r"|لا\s+تستخدم"
    r"|تجن[ّ]?ب"
    r"|متوق[ّ]?ف"
    r"|توق[ّ]?ف\s+تطويره"
    r"|بدل\s+`?bincode"
    r"|بدلًا\s+من"
    r"|مهجور"
    r"|محظور"
    r")",
    re.I,
)


def verify_bincode_ban_markdown(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ban recommendations of archived/sunset `bincode` in `README.md` and `level-*/**/*.md`.

    Mentions in explicit advisory/warning contexts (e.g., citing `RUSTSEC-2025-0141`,
    deprecated/abandoned, or `لا تستخدم`/`تجنّب`) or inside explicit anti-pattern blocks
    (`// ❌` / `# ❌`) are allowed.
    """
    rel = file_path.relative_to(repo_root)
    is_target = rel == pathlib.Path("README.md") or (
        bool(rel.parts) and rel.parts[0].startswith("level-") and rel.suffix == ".md"
    )
    if not is_target:
        return
    if not _BINCODE_WORD_RE.search(text):
        return

    lines = text.splitlines()
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_is_antipattern = False
    fence_lines: List[Tuple[int, str]] = []

    def _flush_fence() -> None:
        if fence_is_antipattern:
            return
        for lno, fline in fence_lines:
            if _BINCODE_WORD_RE.search(fline) and not _BINCODE_ADVISORY_RE.search(fline):
                errors.append(
                    f"{rel}:{lno}: sunset-crate lint: `bincode` is archived/unmaintained "
                    "(RUSTSEC-2025-0141); recommend `postcard`, `rkyv`, or `borsh` instead "
                    "unless explicitly framed as an advisory/warning"
                )

    for line_no, line in enumerate(lines, 1):
        stripped = line.lstrip()
        if not in_fence:
            fm = re.match(r"^(`{3,}|~{3,})", stripped)
            if fm:
                in_fence = True
                fence_char = fm.group(1)[0]
                fence_len = len(fm.group(1))
                fence_is_antipattern = False
                fence_lines = []
                continue
            if _BINCODE_WORD_RE.search(line) and not _BINCODE_ADVISORY_RE.search(line):
                errors.append(
                    f"{rel}:{line_no}: sunset-crate lint: `bincode` is archived/unmaintained "
                    "(RUSTSEC-2025-0141); recommend `postcard`, `rkyv`, or `borsh` instead "
                    "unless explicitly framed as an advisory/warning"
                )
        else:
            if _is_fence_close(line, fence_char, fence_len):
                _flush_fence()
                in_fence = False
                fence_lines = []
                continue
            if "// ❌" in line or "# ❌" in line:
                fence_is_antipattern = True
            fence_lines.append((line_no, line))

    if in_fence:
        _flush_fence()


_CLIPPY_RESTRICTION_LINTS_RE = re.compile(
    r"\b(unwrap_used|module_name_repetitions)\b"
)
_CLIPPY_PEDANTIC_RE = re.compile(r"\b(?:clippy::)?pedantic\b", re.I)
_CLIPPY_RESTRICTION_QUALIFIER_RE = re.compile(
    r"(?:"
    r"\b(?:clippy::)?restriction\b"
    r"|\bnot\s+(?:in|part\s+of|under)\s+(?:clippy::)?pedantic\b"
    r"|ليس(?:ت)?\s+(?:من|ضمن|تحت)\s+`?(?:clippy::)?pedantic"
    r"|لا\s+(?:ينتمي|تنتمي)\s+(?:إلى|لـ)\s+`?(?:clippy::)?pedantic"
    r")",
    re.I,
)
_CLAUSE_SPLIT_RE = re.compile(r"(?<=[.؟؛])\s+|\|")


def verify_clippy_lint_group_accuracy(
    md_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure `unwrap_used` and `module_name_repetitions` are never misclassified under `clippy::pedantic`.

    Both lints belong to `clippy::restriction`, not `clippy::pedantic`.
    """
    rel = md_file.relative_to(repo_root)
    if not (rel.parts and rel.parts[0].startswith("level-") and rel.suffix == ".md"):
        return
    if not _CLIPPY_RESTRICTION_LINTS_RE.search(text):
        return

    for line_no, line in enumerate(text.splitlines(), 1):
        if not _CLIPPY_RESTRICTION_LINTS_RE.search(line):
            continue
        if not _CLIPPY_PEDANTIC_RE.search(line):
            continue
        for clause in _CLAUSE_SPLIT_RE.split(line):
            lint_match = _CLIPPY_RESTRICTION_LINTS_RE.search(clause)
            if not lint_match:
                continue
            if _CLIPPY_PEDANTIC_RE.search(clause) and not _CLIPPY_RESTRICTION_QUALIFIER_RE.search(
                clause
            ):
                errors.append(
                    f"{rel}:{line_no}: clippy-group lint: `{lint_match.group(1)}` belongs to "
                    "`clippy::restriction`, not `clippy::pedantic`"
                )
                break


_LEVEL_01_README_REL = "level-01-foundations/README.md"
_LESSON_01_TARGET_REL = "level-01-foundations/01-cargo-variables-and-types.md"
_LESSON_02_TARGET_REL = "level-01-foundations/02-functions-and-control-flow.md"
_LESSON_03_TARGET_REL = "level-01-foundations/03-memory-model-and-ownership.md"
_LESSON_04_TARGET_REL = "level-01-foundations/04-borrowing-and-slices.md"
_LESSON_05_TARGET_REL = "level-01-foundations/05-lifetimes.md"
_LESSON_06_TARGET_REL = "level-01-foundations/06-utf8-strings-and-os-paths.md"
_LESSON_07_TARGET_REL = "level-01-foundations/07-day-one-tooling-and-debugging.md"
_LESSON_08_TARGET_REL = "level-01-foundations/08-lifetime-variance.md"
DEFAULT_LESSON_01_MAX_FIRST_BLOCK_LINES = 10
DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES = 25

_PEDAGOGICAL_COMPOUND_ASSIGN_RE = re.compile(
    r"(?:\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<=|>>=)"
)
_PEDAGOGICAL_L1_1_PREMATURE_PROSE_TYPE_RE = re.compile(
    r"`(?:u8|u16|u32|u64|u128|i8|i16|i32|i64|i128|usize|isize|f32|f64|bool|char|&str|\[u8;\s*\d+\]|Vec<[^>]*>|String)`"
)
_PEDAGOGICAL_L1_1_NUMERIC_SUFFIX_RE = re.compile(
    r"(?<!\w)-?\d+(?:_\d+)*(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize|f32|f64)\b"
)
_PEDAGOGICAL_L1_1_VISUAL_UNDERSCORE_RE = re.compile(r"\b\d+_\d+(?:_\d+)*\b")
_PEDAGOGICAL_L1_1_PREMATURE_CODE_TYPE_RE = re.compile(
    r"(?::\s*(?:u8|u16|u32|u64|u128|i8|i16|i32|i64|i128|usize|isize|f32|f64|bool|char|&str)\b)"
)
_PEDAGOGICAL_L1_1_PREMATURE_CONST_STATIC_RE = re.compile(
    r"(?:\bconst\s+[A-Z_]|\bstatic\s+[A-Z_])"
)
_PEDAGOGICAL_L1_1_PREMATURE_TURBOFISH_RE = re.compile(r"::<")
_PEDAGOGICAL_L1_1_FN_MAIN_RE = re.compile(r"\bfn\s+main\s*\(")
_PEDAGOGICAL_SHORT_FN_MAIN_RE = re.compile(r"\bfn\s+main\s*\(\s*\)\s*\{")
_PEDAGOGICAL_L1_1_ASSERT_RE = re.compile(r"\bassert(?:_eq)?!")
_PEDAGOGICAL_L1_1_PRINTLN_RE = re.compile(r"\bprintln!")
_PEDAGOGICAL_L1_1_AS_CAST_RE = re.compile(r"\bas\b")

_PEDAGOGICAL_L1_1_FORBIDDEN_CODE_RE = re.compile(
    r"(?:\bstruct\s+\w+|\benum\s+\w+|\bimpl\b|\btrait\s+\w+|\bdyn\s+\w+|#\[\s*derive\b"
    r"|\bmod\s+\w+|\bpub\b|\buse\s+\w"
    r"|\bAtomic(?:Usize|Isize|Bool|U\d+|I\d+)\b|\bMutex\b|\bOnceLock\b|\bOrdering::"
    r"|\*(?:const|mut)\s+\w+"
    r"|\bVec(?:\s*::|\s*<)|\bvec!|\bString\b)"
)
_PEDAGOGICAL_L1_1_OPTION_RESULT_RE = re.compile(
    r"(?:\b(?:Option|Result|Some|None|Ok|Err|try_from|checked_add|unwrap_or)\b|!=)"
)
_PEDAGOGICAL_L1_1_FORBIDDEN_PROSE_RE = re.compile(
    r"(?:\bAtomic(?:Usize|Isize|Bool|U\d+|I\d+)\b|\bMutex\b|\bOnceLock\b|\bOrdering::Relaxed\b"
    r"|\*const\s+u8\b|\bVec(?:\s*::<\w+|\s*<))"
)

_PEDAGOGICAL_L1_2_FORBIDDEN_CODE_RE = re.compile(
    r"(?:\bstruct\s+\w+|\benum\s+\w+|\bimpl\b|\btrait\s+\w+|\bdyn\s+\w+|#\[\s*derive\b"
    r"|\bmod\s+\w+|\bpub\b"
    r"|\bAtomic(?:Usize|Isize|Bool|U\d+|I\d+)\b|\bMutex\b|\bOnceLock\b|\bOrdering::"
    r"|\*(?:const|mut)\s+\w+"
    r"|\bVec(?:\s*::|\s*<)|\bvec!|\bString\b)"
)
_PEDAGOGICAL_L1_2_STATIC_LIFETIME_RE = re.compile(r"'static\b")
_PEDAGOGICAL_L1_2_MUT_REF_RE = re.compile(r"&\s*mut\b")
_PEDAGOGICAL_L1_2_FOR_REF_RE = re.compile(r"\bfor\b[^\{\n]*\bin\s*&")
_PEDAGOGICAL_L1_2_UNARY_DEREF_RE = re.compile(
    r"(?:^|[\(\[\{,;=!&|+\-<>:]|\b(?:if|while|return|break|in|let|match)\s+)\s*\*\s*[a-zA-Z_]"
)
_PEDAGOGICAL_L1_2_CLOSURE_RE = re.compile(
    r"(?:(?:\(|,\s*|=\s*|\bmove\s+)\s*\|[^|\n]{0,40}\|)"
)
_PEDAGOGICAL_L1_2_MATCH_RE = re.compile(r"\bmatch\b")
_PEDAGOGICAL_L1_2_OPTION_RESULT_RE = re.compile(
    r"(?:\b(?:Option|Result|Some|None|Ok|Err)\b|\.(?:unwrap_or|ok_or)\s*\()"
)

_PEDAGOGICAL_LEVEL_01_PREMATURE_L2_L7_RE = re.compile(
    r"(?:\bstruct\s+\w+|\benum\s+\w+|\bimpl\b|\btrait\s+\w+|\bdyn\s+\w+|#\[\s*derive\b"
    r"|\bUnsafeCell\b|\bPhantomData\b|\bPhantomPinned\b"
    r"|\*(?:const|mut)\s+\w+|&raw\s+(?:const|mut)\b"
    r"|\bBox(?:\s*::|\s*<)|\bRefCell\b|\bCell(?:\s*::|\s*<)"
    r"|\bFn(?:Mut|Once)?\s*\(|\bwhere\b)"
)
_PEDAGOGICAL_LEVEL_01_CHEAT_SHEET_HEADING_RE = re.compile(
    r"^#{2,3}\s+.*(?:تمهيد ذاتي|مفاتيح الصياغة|تمهيد سريع)", re.I
)
_PEDAGOGICAL_LEVEL_01_README_CHEAT_SHEET_RE = re.compile(
    r"(?:تمهيد\s+`?(?:struct|enum|trait)|مفاتيح الصياغة)", re.I
)
_PREDICT_OUTPUT_HEADING_RE = re.compile(r"^##\s+.*توق[ّ]?ع النتيجة")


@dataclasses.dataclass(frozen=True)
class _PedagogyConstructRule:
    pattern: re.Pattern[str]
    message_template: str


@dataclasses.dataclass(frozen=True)
class _PedagogyGatedRule:
    heading_key: str
    pattern: re.Pattern[str]
    message_template: str
    check_code: bool = True
    check_prose: bool = False


@dataclasses.dataclass(frozen=True)
class _PedagogySectionOrderRule:
    before_key: str
    after_key: str
    message: str


@dataclasses.dataclass(frozen=True)
class _LessonPedagogySpec:
    headings: Dict[str, re.Pattern[str]]
    section_orders: Tuple[_PedagogySectionOrderRule, ...] = ()
    forbidden_code: Tuple[_PedagogyConstructRule, ...] = ()
    forbidden_prose: Tuple[_PedagogyConstructRule, ...] = ()
    gated_rules: Tuple[_PedagogyGatedRule, ...] = ()
    max_first_block_lines: Optional[int] = None
    first_block_forbidden: Tuple[_PedagogyConstructRule, ...] = ()
    require_println_prose_before_code: bool = False
    require_println_output_comments: bool = False
    ban_cheat_sheet_headings: bool = False
    ban_short_fn_main_max_lines: Optional[int] = None


_LEVEL_01_LATER_LESSON_FORBIDDEN_CODE: Tuple[_PedagogyConstructRule, ...] = (
    _PedagogyConstructRule(
        _PEDAGOGICAL_LEVEL_01_PREMATURE_L2_L7_RE,
        "premature Level 2/7 construct `{match}` must not be used in Level 1 code; use Level 1 primitives/functions/references and cross-link to Level 2 or 7",
    ),
    _PedagogyConstructRule(
        _PEDAGOGICAL_L1_2_CLOSURE_RE,
        "closure syntax `{match}` must not be used in Level 1 before Closures (2.4)",
    ),
)


LEVEL_01_PEDAGOGY_TABLE: Dict[str, _LessonPedagogySpec] = {
    _LEVEL_01_README_REL: _LessonPedagogySpec(
        headings={},
        forbidden_prose=(
            _PedagogyConstructRule(
                _PEDAGOGICAL_LEVEL_01_README_CHEAT_SHEET_RE,
                "Level 1 README must not reference upfront syntax cheat sheets (`{match}`)",
            ),
        ),
    ),
    _LESSON_01_TARGET_REL: _LessonPedagogySpec(
        headings={
            "types": re.compile(
                r"^##\s+.*(?:الأنواع الأساسية|الأنواع البدائية|Primitive)", re.I
            ),
            "suffix": re.compile(
                r"^#{2,3}\s+.*(?:اللواحق النوعية|اللاحقة النوعية|Type Suffix)", re.I
            ),
            "const_static": re.compile(r"^##\s+.*(?:const|static|الثوابت)", re.I),
            "arrays": re.compile(r"^#{2,3}\s+.*(?:المصفوفات|Arrays)", re.I),
            "tuples": re.compile(r"^#{2,3}\s+.*(?:الصفوف|الصفّ|Tuples)", re.I),
            "turbofish": re.compile(r"^##\s+.*(?:Turbofish|::<)", re.I),
            "cargo_run": re.compile(
                r"^##\s+.*(?:كيف تشغ[ّ]?ل|تشغيل أول برنامج)", re.I
            ),
        },
        section_orders=(
            _PedagogySectionOrderRule(
                "const_static",
                "arrays",
                "Arrays section must appear AFTER the const/static section in Lesson 1.1",
            ),
            _PedagogySectionOrderRule(
                "const_static",
                "tuples",
                "Tuples section must appear AFTER the const/static section in Lesson 1.1",
            ),
            _PedagogySectionOrderRule(
                "arrays",
                "tuples",
                "Tuples section must appear AFTER the Arrays section in Lesson 1.1",
            ),
        ),
        forbidden_code=(
            _PedagogyConstructRule(
                _PEDAGOGICAL_COMPOUND_ASSIGN_RE,
                "compound assignment `{match}` used in Lesson 1.1 before operators are taught in Lesson 1.2",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_1_FORBIDDEN_CODE_RE,
                "forbidden Level 2+ or later-Level-1 construct `{match}` used in Lesson 1.1",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_1_OPTION_RESULT_RE,
                "unintroduced Lesson 1.2 construct `{match}` used in Lesson 1.1 code",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_1_ASSERT_RE,
                "`{match}` must not be used in Lesson 1.1; use `println!` with `// ...` output comments and introduce `assert!`/`assert_eq!` in Lesson 1.2",
            ),
        ),
        forbidden_prose=(
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_1_FORBIDDEN_PROSE_RE,
                "Lesson 1.1 prose must not dump advanced/later-level construct `{match}`",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_1_OPTION_RESULT_RE,
                "Lesson 1.1 prose must not reference unintroduced Lesson 1.2 construct `{match}`",
            ),
        ),
        gated_rules=(
            _PedagogyGatedRule(
                "types",
                _PEDAGOGICAL_L1_1_PREMATURE_PROSE_TYPE_RE,
                "prose mentions unintroduced type {match} before the Primitive Types section",
                check_code=False,
                check_prose=True,
            ),
            _PedagogyGatedRule(
                "types",
                _PEDAGOGICAL_L1_1_PREMATURE_CODE_TYPE_RE,
                "explicit type syntax `{match}` used before the Primitive Types section",
                check_code=True,
                check_prose=False,
            ),
            _PedagogyGatedRule(
                "suffix",
                _PEDAGOGICAL_L1_1_NUMERIC_SUFFIX_RE,
                "numeric literal type suffix `{match}` used before the Suffixes section",
                check_code=True,
                check_prose=True,
            ),
            _PedagogyGatedRule(
                "suffix",
                _PEDAGOGICAL_L1_1_VISUAL_UNDERSCORE_RE,
                "visual digit separator `{match}` used before the Suffixes section",
                check_code=True,
                check_prose=True,
            ),
            _PedagogyGatedRule(
                "const_static",
                _PEDAGOGICAL_L1_1_PREMATURE_CONST_STATIC_RE,
                "`{match}` used before the const/static section",
                check_code=True,
                check_prose=False,
            ),
            _PedagogyGatedRule(
                "turbofish",
                _PEDAGOGICAL_L1_1_PREMATURE_TURBOFISH_RE,
                "`{match}` used before the Turbofish section",
                check_code=True,
                check_prose=False,
            ),
            _PedagogyGatedRule(
                "cargo_run",
                _PEDAGOGICAL_L1_1_FN_MAIN_RE,
                "Lesson 1.1 early concept snippet wraps code in `fn main()` before the closing Cargo run section; omit `fn main()` boilerplate and rely on background auto-wrapping",
                check_code=True,
                check_prose=False,
            ),
        ),
        max_first_block_lines=DEFAULT_LESSON_01_MAX_FIRST_BLOCK_LINES,
        first_block_forbidden=(
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_1_AS_CAST_RE,
                "first Lesson 1.1 Rust block uses `as` casting before type conversion is taught",
            ),
        ),
        require_println_prose_before_code=True,
        require_println_output_comments=True,
        ban_cheat_sheet_headings=True,
    ),
    _LESSON_02_TARGET_REL: _LessonPedagogySpec(
        headings={
            "operators": re.compile(
                r"^##\s+.*(?:العوامل|الإسناد المركّب|Operators)", re.I
            ),
            "match": re.compile(r"^##\s+.*(?:\bmatch\b|مطابقة الأنماط)", re.I),
            "option_result": re.compile(r"^##\s+.*(?:Option|Result)", re.I),
            "named_blocks": re.compile(
                r"^##\s+.*(?:الحلقات المُسمّاة|الكتل المُسمّاة)", re.I
            ),
        },
        section_orders=(
            _PedagogySectionOrderRule(
                "operators",
                "match",
                "`match` section must appear AFTER the Operators section in Lesson 1.2",
            ),
            _PedagogySectionOrderRule(
                "match",
                "option_result",
                "`Option`/`Result` section must appear AFTER the `match` section in Lesson 1.2",
            ),
            _PedagogySectionOrderRule(
                "option_result",
                "named_blocks",
                "Named blocks section must appear AFTER the `Option`/`Result` section in Lesson 1.2",
            ),
        ),
        forbidden_code=(
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_FORBIDDEN_CODE_RE,
                "forbidden Level 2+ or Lesson 1.3 construct `{match}` used in Lesson 1.2",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_STATIC_LIFETIME_RE,
                "unintroduced lifetime `{match}` used in Lesson 1.2 before Lifetimes (1.5)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_MUT_REF_RE,
                "unintroduced mutable reference `{match}` used in Lesson 1.2 before Borrowing (1.4)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_FOR_REF_RE,
                "unintroduced reference loop `{match}` used in Lesson 1.2 before Borrowing (1.4)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_UNARY_DEREF_RE,
                "unintroduced unary dereference `{match}` used in Lesson 1.2 before Borrowing (1.4)",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L1_2_CLOSURE_RE,
                "closure syntax `{match}` must not be used in Lesson 1.2 before Closures (2.4)",
            ),
        ),
        gated_rules=(
            _PedagogyGatedRule(
                "operators",
                _PEDAGOGICAL_COMPOUND_ASSIGN_RE,
                "compound assignment `{match}` used before the Operators section",
                check_code=True,
                check_prose=False,
            ),
            _PedagogyGatedRule(
                "match",
                _PEDAGOGICAL_L1_2_MATCH_RE,
                "`{match}` used before the `match` section in Lesson 1.2",
                check_code=True,
                check_prose=False,
            ),
            _PedagogyGatedRule(
                "option_result",
                _PEDAGOGICAL_L1_2_OPTION_RESULT_RE,
                "`{match}` used before the `Option`/`Result` section in Lesson 1.2",
                check_code=True,
                check_prose=False,
            ),
        ),
        ban_cheat_sheet_headings=True,
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES,
    ),
    _LESSON_03_TARGET_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=_LEVEL_01_LATER_LESSON_FORBIDDEN_CODE,
        ban_cheat_sheet_headings=True,
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES,
    ),
    _LESSON_04_TARGET_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=_LEVEL_01_LATER_LESSON_FORBIDDEN_CODE,
        ban_cheat_sheet_headings=True,
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES,
    ),
    _LESSON_05_TARGET_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=_LEVEL_01_LATER_LESSON_FORBIDDEN_CODE,
        ban_cheat_sheet_headings=True,
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES,
    ),
    _LESSON_06_TARGET_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=_LEVEL_01_LATER_LESSON_FORBIDDEN_CODE,
        ban_cheat_sheet_headings=True,
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES,
    ),
    _LESSON_07_TARGET_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=_LEVEL_01_LATER_LESSON_FORBIDDEN_CODE,
        ban_cheat_sheet_headings=True,
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES,
    ),
    _LESSON_08_TARGET_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=_LEVEL_01_LATER_LESSON_FORBIDDEN_CODE,
        ban_cheat_sheet_headings=True,
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_01_SHORT_FN_MAIN_MAX_LINES,
    ),
}

DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES = 15

_L2_01_REL = "level-02-domain-and-abstractions/01-structs-enums-and-adts.md"
_L2_02_REL = "level-02-domain-and-abstractions/02-generics-and-trait-bounds.md"
_L2_03_REL = "level-02-domain-and-abstractions/03-associated-types-and-trait-objects.md"
_L2_04_REL = "level-02-domain-and-abstractions/04-smart-pointers-and-interior-mutability.md"
_L2_05_REL = "level-02-domain-and-abstractions/05-iterators-and-closures.md"
_L2_06_REL = "level-02-domain-and-abstractions/06-typestate-and-invariants.md"
_L2_06B_REL = (
    "level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md"
)
_L2_07_REL = "level-02-domain-and-abstractions/07-collections-complexity-and-hashing.md"

_PEDAGOGICAL_L2_TRAIT_RE = re.compile(r"\btrait\b")
_PEDAGOGICAL_L2_IMPL_FROM_RE = re.compile(r"\bimpl\s+(?:std::convert::)?From\b")
_PEDAGOGICAL_L2_DERIVE_RE = re.compile(r"#\[\s*derive\b")
_PEDAGOGICAL_L2_DYN_RE = re.compile(r"\bdyn\s+")
_PEDAGOGICAL_L2_ASSOC_ERROR_RE = re.compile(r"\btype\s+Error\b")
_PEDAGOGICAL_L2_SMART_PTR_RE = re.compile(r"\b(?:Box|Rc|RefCell)\b")
_PEDAGOGICAL_L2_PHANTOM_RE = re.compile(r"\bPhantomData\b")

_L2_FORBID_SMART_PTR = _PedagogyConstructRule(
    _PEDAGOGICAL_L2_SMART_PTR_RE,
    "smart pointer `{match}` used before Lesson 2.4 (Smart Pointers & Interior Mutability)",
)
_L2_FORBID_PHANTOM = _PedagogyConstructRule(
    _PEDAGOGICAL_L2_PHANTOM_RE,
    "`{match}` used before Lesson 2.6 (Typestate & Invariants)",
)
_L2_FORBID_DYN = _PedagogyConstructRule(
    _PEDAGOGICAL_L2_DYN_RE,
    "trait object `{match}` used before Lesson 2.3 (Associated Types & Trait Objects)",
)

LEVEL_02_PEDAGOGY_TABLE: Dict[str, _LessonPedagogySpec] = {
    _L2_01_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(
            _PedagogyConstructRule(
                _PEDAGOGICAL_L2_TRAIT_RE,
                "`{match}` used in Lesson 2.1 before Traits are taught in Lesson 2.2",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L2_IMPL_FROM_RE,
                "`{match}` used in Lesson 2.1 before `From`/`Into` are taught in Lesson 2.2",
            ),
            _PedagogyConstructRule(
                _PEDAGOGICAL_L2_DERIVE_RE,
                "`{match}` used in Lesson 2.1 before `#[derive]` is taught in Lesson 2.2",
            ),
            _L2_FORBID_DYN,
            _L2_FORBID_SMART_PTR,
            _L2_FORBID_PHANTOM,
        ),
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES,
    ),
    _L2_02_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(
            _L2_FORBID_DYN,
            _PedagogyConstructRule(
                _PEDAGOGICAL_L2_ASSOC_ERROR_RE,
                "associated type `{match}` used in Lesson 2.2 before Associated Types are taught in Lesson 2.3",
            ),
            _L2_FORBID_SMART_PTR,
            _L2_FORBID_PHANTOM,
        ),
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES,
    ),
    _L2_03_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(
            _L2_FORBID_SMART_PTR,
            _L2_FORBID_PHANTOM,
        ),
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES,
    ),
    _L2_04_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(_L2_FORBID_PHANTOM,),
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES,
    ),
    _L2_05_REL: _LessonPedagogySpec(
        headings={},
        forbidden_code=(_L2_FORBID_PHANTOM,),
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES,
    ),
    _L2_06_REL: _LessonPedagogySpec(
        headings={},
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES,
    ),
    _L2_06B_REL: _LessonPedagogySpec(
        headings={},
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES,
    ),
    _L2_07_REL: _LessonPedagogySpec(
        headings={},
        ban_short_fn_main_max_lines=DEFAULT_LEVEL_02_SHORT_FN_MAIN_MAX_LINES,
    ),
}

PEDAGOGY_TABLES: Dict[str, _LessonPedagogySpec] = {
    **LEVEL_01_PEDAGOGY_TABLE,
    **LEVEL_02_PEDAGOGY_TABLE,
}


def _has_trailing_output_comment(raw_body: str) -> bool:
    """Return True if the last non-empty line is a non-error `// ...` output comment."""
    non_empty = [ln.strip() for ln in raw_body.splitlines() if ln.strip()]
    if not non_empty:
        return False
    last = non_empty[-1]
    if not last.startswith("//"):
        return False
    comment_text = last[2:].strip()
    return bool(comment_text) and not comment_text.startswith("❌")


def verify_pedagogical_ordering(
    md_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    max_first_block_lines: Optional[int] = None,
) -> None:
    """Enforce unified curriculum-ordered pedagogical checks across registered levels (Levels 1 & 2).

    Driven declaratively by `PEDAGOGY_TABLES` (`LEVEL_01_PEDAGOGY_TABLE`,
    `LEVEL_02_PEDAGOGY_TABLE`, and future level tables):
    - Bans premature constructs in code (comments/strings masked) and prose.
    - Bans upfront patch cheat-sheet headings across Level 1 lessons and cheat-sheet references in README.
    - Bans unnecessary `fn main()` wrappers in short snippets (exempting `fn main() -> ...`).
    - Gates constructs behind their designated section headings (missing headings fail
      checks rather than silently skipping them).
    - Enforces intra-lesson section ordering.
    - Enforces Lesson 1.1 first-block compactness and trailing `// ...` output comments
      on every non-error instructional `println!` block.
    """
    from verifier.concept_manifest import extract_level_number, verify_cross_level_concepts

    rel_posix = md_file.relative_to(repo_root).as_posix()
    spec = PEDAGOGY_TABLES.get(rel_posix)
    level_num = extract_level_number(rel_posix)
    is_level_lesson = level_num is not None and not rel_posix.endswith("/README.md")
    if spec is None and not is_level_lesson:
        return

    lines = text.splitlines()
    heading_lines: Dict[str, Optional[int]] = {k: None for k in (spec.headings if spec else {})}
    println_prose_line: Optional[int] = None

    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_is_rust = False
    fence_start_line = 0
    fence_body: List[str] = []
    # (fence_start_line, body, in_predict_section)
    rust_blocks: List[Tuple[int, str, bool]] = []
    prose_lines: List[Tuple[int, str]] = []
    in_predict_section = False

    for line_no, line in enumerate(lines, 1):
        if not in_fence:
            opened = _parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, info = opened
                in_fence = True
                fence_is_rust = is_rust_fence_info(info)
                fence_start_line = line_no
                fence_body = []
                continue
            if spec is not None:
                if line.startswith("##"):
                    if _PREDICT_OUTPUT_HEADING_RE.match(line):
                        in_predict_section = True
                    elif line.startswith("## "):
                        in_predict_section = False
                if (
                    spec.require_println_prose_before_code
                    and println_prose_line is None
                    and _PEDAGOGICAL_L1_1_PRINTLN_RE.search(line)
                ):
                    println_prose_line = line_no
                for key, pattern in spec.headings.items():
                    if heading_lines[key] is None and pattern.match(line):
                        heading_lines[key] = line_no
                prose_lines.append((line_no, line))
        else:
            if _is_fence_close(line, fence_char, fence_len):
                if fence_is_rust:
                    rust_blocks.append(
                        (fence_start_line, "\n".join(fence_body), in_predict_section)
                    )
                in_fence = False
                fence_is_rust = False
                fence_body = []
                continue
            fence_body.append(line)

    # 0. Cross-level concept dependency manifest (Levels 1-12)
    if is_level_lesson:
        verify_cross_level_concepts(
            rel_posix,
            [(start, body) for start, body, _ in rust_blocks],
            _mask_rust_strings_and_comments,
            errors,
        )

    if spec is None:
        return

    # 1. Required section ordering checks
    for order_rule in spec.section_orders:
        before_ln = heading_lines.get(order_rule.before_key)
        after_ln = heading_lines.get(order_rule.after_key)
        if before_ln is not None and after_ln is not None and before_ln > after_ln:
            errors.append(
                f"{rel_posix}:{after_ln}: pedagogical-ordering lint: {order_rule.message}"
            )

    # 2. Prose checks (forbidden + gated prose rules + upfront cheat-sheet heading ban)
    for line_no, line in prose_lines:
        if spec.ban_cheat_sheet_headings and _PEDAGOGICAL_LEVEL_01_CHEAT_SHEET_HEADING_RE.match(
            line
        ):
            errors.append(
                f"{rel_posix}:{line_no}: pedagogical-ordering lint: upfront patch cheat-sheet "
                f"heading `{line.strip()}` is forbidden in Level 1; teach concepts organically without forward-reference cheat sheets"
            )
        for rule in spec.forbidden_prose:
            for m in rule.pattern.finditer(line):
                errors.append(
                    f"{rel_posix}:{line_no}: pedagogical-ordering lint: "
                    + rule.message_template.format(match=m.group(0).strip())
                )
        if line_no > 1:
            for g_rule in spec.gated_rules:
                if not g_rule.check_prose:
                    continue
                gate_line = heading_lines.get(g_rule.heading_key)
                if gate_line is None or line_no < gate_line:
                    for m in g_rule.pattern.finditer(line):
                        errors.append(
                            f"{rel_posix}:{line_no}: pedagogical-ordering lint: "
                            + g_rule.message_template.format(match=m.group(0).strip())
                        )

    # 3. First Rust block compactness & purity checks
    first_limit = (
        max_first_block_lines
        if max_first_block_lines is not None
        else spec.max_first_block_lines
    )
    if rust_blocks and first_limit is not None:
        first_start, first_body, _ = rust_blocks[0]
        non_empty = [ln for ln in first_body.splitlines() if ln.strip()]
        if len(non_empty) > first_limit:
            errors.append(
                f"{rel_posix}:{first_start}: pedagogical-ordering lint: first Rust block "
                f"has {len(non_empty)} non-empty lines (exceeds limit of {first_limit}); "
                "keep the opening example tiny and focused"
            )
        first_masked = _mask_rust_strings_and_comments(first_body)
        for fb_rule in spec.first_block_forbidden:
            m = fb_rule.pattern.search(first_masked)
            if m:
                errors.append(
                    f"{rel_posix}:{first_start}: pedagogical-ordering lint: "
                    + fb_rule.message_template.format(match=m.group(0).strip())
                )

    # 4. Per-block Rust code checks (comments and string literals masked)
    for block_start, body, block_in_predict in rust_blocks:
        masked_body = _mask_rust_strings_and_comments(body)
        masked_lines = masked_body.splitlines()
        block_has_println = False
        is_error_block = "// ❌" in body
        non_empty_count = sum(1 for ln in body.splitlines() if ln.strip())

        if (
            spec.ban_short_fn_main_max_lines is not None
            and non_empty_count <= spec.ban_short_fn_main_max_lines
            and _PEDAGOGICAL_SHORT_FN_MAIN_RE.search(masked_body)
        ):
            errors.append(
                f"{rel_posix}:{block_start}: pedagogical-ordering lint: short Rust "
                f"snippet ({non_empty_count} non-empty lines) wraps code in `fn main()`; "
                "omit `fn main()` boilerplate and rely on background auto-wrapping"
            )

        for offset, code_line in enumerate(masked_lines, 1):
            abs_line = block_start + offset
            for rule in spec.forbidden_code:
                for m in rule.pattern.finditer(code_line):
                    errors.append(
                        f"{rel_posix}:{abs_line}: pedagogical-ordering lint: "
                        + rule.message_template.format(match=m.group(0).strip())
                    )
            for g_rule in spec.gated_rules:
                if not g_rule.check_code:
                    continue
                gate_line = heading_lines.get(g_rule.heading_key)
                if gate_line is None or abs_line < gate_line:
                    for m in g_rule.pattern.finditer(code_line):
                        errors.append(
                            f"{rel_posix}:{abs_line}: pedagogical-ordering lint: "
                            + g_rule.message_template.format(match=m.group(0).strip())
                        )
            if _PEDAGOGICAL_L1_1_PRINTLN_RE.search(code_line):
                block_has_println = True
                if spec.require_println_prose_before_code:
                    if println_prose_line is None or abs_line < println_prose_line:
                        errors.append(
                            f"{rel_posix}:{abs_line}: pedagogical-ordering lint: `println!` used "
                            "in code before being explained in prose in Lesson 1.1"
                        )

        if (
            spec.require_println_output_comments
            and block_has_println
            and not is_error_block
            and not block_in_predict
            and not _has_println_output_comment(body)
        ):
            errors.append(
                f"{rel_posix}:{block_start}: pedagogical-ordering lint: Lesson 1.1 `println!` "
                "Rust block must end with trailing `// ...` expected output comment(s)"
            )


_POST_CODE_SYNTAX_BREAKDOWN_RE = re.compile(
    r"^#{2,3}\s+(?:\d+\.\s+)?(?:تفكيك صياغة|تشريح تراكيب|تشريح سمات|تفكيك التواقيع)\b"
)
_FNV1A_BAN_RE = re.compile(
    r"(?:\bfnv1a(?:_[a-z0-9_]+)?\b|\bfnv64\b|0xcbf29ce484222325|0x100000001b3|0x811c9dc5|0x01000193)",
    re.I,
)
_LEVEL_06_FNV1A_BAN_RE = _FNV1A_BAN_RE
_FNV1A_BENIGN_ALLOWLIST = frozenset(
    {
        "level-02-domain-and-abstractions/07-collections-complexity-and-hashing.md",
    }
)
_L1_1_PREMATURE_CARGO_RE = re.compile(
    r"(?:\bCargo\.toml\b|\bcargo\s+(?:new|run|build|check|clippy|doc|fmt|test)\b)",
    re.I,
)
_L1_1_CARGO_CLOSING_HEADING_RE = re.compile(
    r"^##\s+.*(?:كيف تشغ[ّ]?ل|تشغيل|Cargo)", re.I
)
_L1_1_CLEAN_CAST_HEADING_RE = re.compile(
    r"^#{2,3}\s+.*(?:ما هو تحويل الأنواع|تحويل الأنواع)", re.I
)
_L1_1_CAST_PITFALL_HEADING_RE = re.compile(
    r"^#{2,3}\s+.*(?:فخاخ\s+`?as`?|Truncation|اقتطاع)", re.I
)

DEFAULT_CURRICULUM_SHORT_FN_MAIN_MAX_LINES = 45
_SHORT_FN_MAIN_EXEMPT_FENCE_TOKENS = frozenset({"lib", "ignore", "test", "nostd_lib"})
_ALL_LEVEL_PREFIXES = tuple(f"level-{n:02d}-" for n in range(1, 13))
_L10_L12_LEVEL_PREFIXES = _ALL_LEVEL_PREFIXES
_LEVEL_QUALITY_ENFORCED_PREFIXES = _ALL_LEVEL_PREFIXES
_TYPESTATE_ALLOW_PRAGMA_RE = re.compile(r"//\s*typestate-lint:\s*allow\b", re.I)
_SECURITY_DRIFT_ALLOW_PRAGMA_RE = re.compile(r"//\s*security-drift-lint:\s*allow\b", re.I)
# Verified educational vulnerable demo (intentional unsealed typestate bypass in L2.6b).
_TYPESTATE_ALLOW_PRAGMA_EDUCATIONAL_ALLOWLIST = frozenset(
    {
        "level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md",
    }
)
_PRINTLN_MACRO_RE = re.compile(r"\bprintln!\s*\(")
_PREDICT_SECTION_HEADING_RE = re.compile(r"^#{2,3}\s+.*توقّع النتيجة")
_JAMMED_MULTI_FN_RE = re.compile(
    r"\}\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:unsafe\s+)?(?:async\s+)?"
    r"(?:extern\s+(?:\"[^\"]*\"\s+)?)?fn\b"
)

# Monotonic per-lesson baseline for remaining curriculum-wide pedagogy violations
# (concept-first opening + expanded post-code breakdown headings + short `fn main()`
# wrappers <= 15 non-empty lines). Empty by default so all 77/77 lessons across
# Levels 1–12 enforce a strict 0-violation limit immediately. Both growth (> baseline)
# and stale baselines (< baseline) fail verification so debt can only ratchet downward to 0.
CURRICULUM_PEDAGOGY_RATCHET: Dict[str, int] = {}


_LEVEL_10_DIR_NAME = "level-10-os-nostd-and-ebpf"
_ARABIC_PROSE_CHAR_RE = re.compile(r"[\u0600-\u06FF]")
_L10_RUST_IDENT_RE = re.compile(r"\b[a-z_][a-z0-9_]*\b")
_L10_PROSE_BACKTICK_FN_RE = re.compile(
    r"`([a-z][a-z0-9_]*)\(\)`|`([a-z][a-z0-9_]*(?:_[a-z0-9]+)+)`"
)
_L10_CRATE_SRC_DIRS: Tuple[str, ...] = (
    "examples/level-10-nostd/src",
    "exercises/ex-10-nostd-mmio/src",
    "examples/stack-buf-primitives/src",
)
# Standard library, Rust built-ins, Linux kernel / DMA / seccomp / Landlock / eBPF /
# embedded-hal / hardware / protocol identifiers legitimately discussed in Level 10 prose
# without being defined locally in the lesson's Rust snippets or Level 10 crates.
_L10_EXTERNAL_AND_KERNEL_SYMBOLS: frozenset[str] = frozenset(
    {
        # Rust core / std / attributes
        "main",
        "unwrap",
        "write_volatile",
        "read_volatile",
        "compare_exchange",
        "fetch_add",
        "no_std",
        "panic_handler",
        "no_mangle",
        "export_name",
        "link_section",
        "unsafe_code",
        # embedded-hal trait methods / SPI control concepts
        "write_read",
        "delay_ms",
        "delay_ns",
        "delay_us",
        "cs_low",
        "cs_high",
        # Linux DMA, syscalls, seccomp, Landlock, seccompiler
        "dma_rmb",
        "dma_wmb",
        "dma_alloc_coherent",
        "dma_sync_single_for_device",
        "io_uring",
        "pivot_root",
        "clock_gettime",
        "linux_raw",
        "instruction_pointer",
        "siginfo_t",
        "seccomp_data",
        "copy_from_user",
        "rt_sigreturn",
        "handled_access_fs",
        "landlock_create_ruleset",
        "landlock_add_rule",
        "landlock_restrict_self",
        "memfd_create",
        "execve",
        "exit_group",
        "apply_filter_all_threads",
        # Linux eBPF / XDP / kernel structs / fields / architectures
        "bpf_get_current_pid_tgid",
        "bpf_loop",
        "linux_binprm",
        "payload_length",
        "total_length",
        "sched_ext",
        "scx_lavd",
        "scx_rusty",
        "sk_buff",
        "sys_enter_openat",
        "task_struct",
        "virtio_net",
        "x86_64",
        "xdp_exception",
        "xdp_md",
    }
)


def verify_concept_first_opening(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce concept-first lesson openings across all 12 levels and anti-regression invariants.

    Checks:
    1. Levels 1–12 (all lesson files AND all `level-*/README.md`): substantive plain-Arabic
       prose MUST precede every opening fenced code or diagram block after any heading
       (even when separated by blank lines or HTML comments like `<!-- verify: ... -->`).
    2. Levels 1–12: no post-hoc syntax breakdown heading (`تفكيك صياغة`, `تشريح تراكيب`,
       `تشريح سمات`, `تفكيك التواقيع`) after the first Rust code block.
    3. Levels 1–12: opening Rust snippet stays focused (<=10 non-empty lines in Lesson 1.1;
       <=15 non-empty lines in Lessons 1.2–12).
    4. Lesson 1.1: no `Cargo.toml`/`cargo new`/`cargo clippy`/`cargo doc` before the closing
       how-to-run section, and clean `as` type conversion MUST precede `as` casting pitfalls.
    5. Level 6 security lessons: bans non-cryptographic FNV-1a inside Rust code blocks.
    """
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if len(rel.parts) != 2 or rel.suffix != ".md":
        return
    level_dir = rel.parts[0]
    if not level_dir.startswith("level-"):
        return
    is_readme = rel.name == "README.md"

    is_l1_1 = rel_posix == _LESSON_01_TARGET_REL
    enforce_working_opening = (not is_readme) and (level_dir in REBUILT_WORKING_OPENING_LEVELS)
    enforce_fnv1a_ban = rel_posix not in _FNV1A_BENIGN_ALLOWLIST
    max_first_lines = 10 if is_l1_1 else 15

    lines = text.splitlines()
    in_fence = False
    in_html_comment = False
    fence_char = ""
    fence_len = 0
    fence_is_rust = False
    first_rust_start: Optional[int] = None
    first_rust_lines = 0
    counting_first_rust = False
    arabic_prose_since_heading = 0
    seen_any_heading = False
    reported_pre_rust_table = False
    reported_pre_rust_fence = False
    cargo_closing_line: Optional[int] = None
    clean_cast_line: Optional[int] = None
    cast_pitfall_line: Optional[int] = None

    for line_no, line in enumerate(lines, 1):
        if not in_fence:
            opened = _parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, info = opened
                in_fence = True
                fence_is_rust = is_rust_fence_info(info)
                if fence_is_rust and not is_readme:
                    is_first_rust = first_rust_start is None
                    if is_first_rust:
                        first_rust_start = line_no
                        first_rust_lines = 0
                        counting_first_rust = True
                    if seen_any_heading and arabic_prose_since_heading == 0:
                        block_label = "first Rust code block" if is_first_rust else "Rust code block"
                        errors.append(
                            f"{rel_posix}:{line_no}: concept-first lint: {block_label} "
                            "appears immediately after a heading with zero preceding explanation; "
                            "explain the concept in plain Arabic BEFORE showing code"
                        )
                else:
                    fence_kind = info.strip().split()[0] if info.strip() else "diagram/code"
                    if (
                        enforce_working_opening
                        and first_rust_start is None
                        and not reported_pre_rust_fence
                        and fence_kind.lower() not in _PRE_RUST_CONTRACT_FENCE_LANGS
                    ):
                        reported_pre_rust_fence = True
                        errors.append(
                            f"{rel_posix}:{line_no}: working-opening lint: fenced `{fence_kind}` "
                            "block appears before the opening Rust program; open with a short "
                            "working Rust program (<= 15 lines) before any table or diagram"
                        )
                    if seen_any_heading and arabic_prose_since_heading == 0:
                        errors.append(
                            f"{rel_posix}:{line_no}: concept-first lint: fenced `{fence_kind}` block "
                            "appears immediately after a heading with zero preceding Arabic prose; "
                            "introduce the concept in plain Arabic BEFORE showing code or diagrams"
                        )
                continue

            if in_html_comment:
                if "-->" in line:
                    line = line.split("-->", 1)[1]
                    in_html_comment = False
                else:
                    continue

            visible_line = _HTML_COMMENT_INLINE_RE.sub("", line)
            if "<!--" in visible_line:
                visible_line = visible_line.split("<!--", 1)[0]
                in_html_comment = True

            stripped = visible_line.strip()
            if (
                enforce_working_opening
                and first_rust_start is None
                and not reported_pre_rust_table
                and MARKDOWN_TABLE_SEP_RE.match(stripped)
            ):
                reported_pre_rust_table = True
                errors.append(
                    f"{rel_posix}:{line_no}: working-opening lint: Markdown table appears before "
                    "the opening Rust program; open with a short working Rust program (<= 15 lines) "
                    "before any table or diagram"
                )
            if visible_line.startswith("#"):
                seen_any_heading = True
                arabic_prose_since_heading = 0
                if (
                    not is_readme
                    and first_rust_start is not None
                    and _POST_CODE_SYNTAX_BREAKDOWN_RE.match(visible_line)
                ):
                    errors.append(
                        f"{rel_posix}:{line_no}: concept-first lint: post-code syntax breakdown "
                        f"heading `{stripped}` appears after the first Rust code block; "
                        "explain concepts BEFORE showing code"
                    )
                if is_l1_1:
                    if cargo_closing_line is None and _L1_1_CARGO_CLOSING_HEADING_RE.match(visible_line):
                        cargo_closing_line = line_no
                    if clean_cast_line is None and _L1_1_CLEAN_CAST_HEADING_RE.match(visible_line):
                        clean_cast_line = line_no
                    if cast_pitfall_line is None and _L1_1_CAST_PITFALL_HEADING_RE.match(visible_line):
                        cast_pitfall_line = line_no
            elif stripped and not stripped.startswith("#"):
                if _ARABIC_PROSE_CHAR_RE.search(stripped):
                    arabic_prose_since_heading += 1

            if is_l1_1 and cargo_closing_line is None and line_no > 1:
                m_cargo = _L1_1_PREMATURE_CARGO_RE.search(line)
                if m_cargo:
                    errors.append(
                        f"{rel_posix}:{line_no}: concept-first lint: Lesson 1.1 mentions "
                        f"`{m_cargo.group(0)}` before the closing how-to-run section; "
                        "do not introduce Cargo tooling at the start of Lesson 1.1"
                    )
        else:
            if _is_fence_close(line, fence_char, fence_len):
                if counting_first_rust:
                    if first_rust_lines > max_first_lines:
                        errors.append(
                            f"{rel_posix}:{first_rust_start}: concept-first lint: opening Rust code "
                            f"block has {first_rust_lines} non-empty lines (exceeds limit of "
                            f"{max_first_lines}); break into smaller concept-first micro-sections"
                        )
                    counting_first_rust = False
                in_fence = False
                fence_is_rust = False
                continue
            if counting_first_rust and line.strip():
                first_rust_lines += 1
            if enforce_fnv1a_ban and fence_is_rust:
                m_fnv = _FNV1A_BAN_RE.search(line)
                if m_fnv:
                    errors.append(
                        f"{rel_posix}:{line_no}: concept-first lint: non-cryptographic FNV-1a "
                        f"(`{m_fnv.group(0)}`) is forbidden in lesson Rust code; use a typed "
                        "HMAC-SHA256 / SHA-256 abstraction or exact canonical matching instead"
                    )

    if is_l1_1 and cast_pitfall_line is not None:
        if clean_cast_line is None or cast_pitfall_line <= clean_cast_line:
            errors.append(
                f"{rel_posix}:{cast_pitfall_line}: concept-first lint: Lesson 1.1 explains `as` "
                "casting pitfalls before teaching basic `as` type conversion"
            )


def _collect_level10_crate_fn_symbols(repo_root: pathlib.Path) -> Set[str]:
    """Collect `fn <name>` symbols defined across Level 10 workspace crates via AST `symbol_index`."""
    symbols: Set[str] = set()
    for rel_dir in _L10_CRATE_SRC_DIRS:
        src_dir = repo_root / rel_dir
        if not src_dir.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(src_dir):
            if not rs_file.is_file():
                continue
            sym_idx = get_rust_symbol_index(rs_file)
            symbols.update(fn.name for fn in sym_idx.functions)
    return symbols


def verify_level10_prose_function_parity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    crate_fn_symbols: Optional[Set[str]] = None,
) -> None:
    """Verify backticked function names promised in Level 10 lesson prose exist in code or Level 10 crates.

    Checks all Level 10 lesson files (`level-10-os-nostd-and-ebpf/0*.md`) so local function names
    cited in prose (e.g., `xdp_guard_udp_amp`, `strip_vlan_tags`, `parse_ipv4`) actually exist in
    the lesson's masked Rust code blocks or referenced Level 10 crate modules, while ignoring
    well-known stdlib, Linux kernel, eBPF, and `embedded-hal` external APIs.
    """
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if (
        len(rel.parts) != 2
        or rel.parts[0] != _LEVEL_10_DIR_NAME
        or rel.name == "README.md"
        or rel.suffix != ".md"
    ):
        return

    code_idents: Set[str] = set()
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        masked_body = _mask_rust_strings_and_comments(block.body)
        code_idents.update(_L10_RUST_IDENT_RE.findall(masked_body))

    crate_fns = (
        crate_fn_symbols
        if crate_fn_symbols is not None
        else _collect_level10_crate_fn_symbols(repo_root)
    )
    known_symbols = code_idents | crate_fns | _L10_EXTERNAL_AND_KERNEL_SYMBOLS

    reported: Set[str] = set()
    for line_no, line in strip_fenced_blocks_for_links(text):
        for match in _L10_PROSE_BACKTICK_FN_RE.finditer(line):
            sym = match.group(1) or match.group(2)
            if not sym or sym in known_symbols or sym in reported:
                continue
            reported.add(sym)
            errors.append(
                f"{rel_posix}:{line_no}: level10-symbol-parity lint: prose references "
                f"function `{sym}` which is not defined in this lesson's Rust code blocks "
                "or Level 10 crate modules"
            )


def verify_short_fn_main_wrappers(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    max_lines: int = DEFAULT_CURRICULUM_SHORT_FN_MAIN_MAX_LINES,
) -> None:
    """Flag short Rust lesson snippets (<= max_lines non-empty lines) wrapped in `fn main()`.

    Applies across all 12 levels (Levels 1.1–12), aligning exemptions with
    `prepare_rust_block_source` in `scripts/verifier/core.py`:
    - skips `test` (`#[test]` / `test` fence), `nostd_lib` (`#![no_std]` / `nostd_lib` fence),
      `lib`, and `ignore` blocks,
    - skips `fn main() -> ...` (e.g., `ExitCode` or `Result<...>`),
    - skips Lesson 1.1 closing `cargo_run` section blocks.
    """
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if len(rel.parts) != 2 or rel.name == "README.md" or rel.suffix != ".md":
        return
    if not rel.parts[0].startswith("level-"):
        return

    is_l1_1 = rel_posix == _LESSON_01_TARGET_REL
    cargo_closing_line: Optional[int] = None
    if is_l1_1:
        in_fence = False
        fence_char = ""
        fence_len = 0
        for line_no, line in enumerate(text.splitlines(), 1):
            if not in_fence:
                opened = _parse_fence_open(line)
                if opened is not None:
                    fence_char, fence_len, _ = opened
                    in_fence = True
                    continue
                if line.startswith("##") and _L1_1_CARGO_CLOSING_HEADING_RE.match(line):
                    cargo_closing_line = line_no
                    break
            elif _is_fence_close(line, fence_char, fence_len):
                in_fence = False

    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        lowered_tokens = {tok.lower() for tok in block.info_tokens}
        if lowered_tokens & _SHORT_FN_MAIN_EXEMPT_FENCE_TOKENS:
            continue
        _, compile_mode = classify_block(block)
        if compile_mode != "bin":
            continue
        if is_l1_1 and cargo_closing_line is not None and block.line_no >= cargo_closing_line:
            continue

        non_empty_count = sum(1 for ln in block.body.splitlines() if ln.strip())
        if non_empty_count > max_lines:
            continue

        sym_idx = symbol_index_via_audit(block.body)
        if sym_idx.parse_ok:
            if (
                any(fn.is_test for fn in sym_idx.functions)
                or sym_idx.crate_attrs.no_std
                or sym_idx.crate_attrs.cfg_attr_no_std
            ):
                continue
            main_fns = [
                fn for fn in sym_idx.functions if fn.name == "main" and not fn.in_fn_body
            ]
            if not main_fns:
                continue
            raw_lines = block.body.splitlines()
            has_plain_unit_main = False
            for fn in main_fns:
                fn_start = max(0, fn.start_line - 1)
                fn_end = min(len(raw_lines), max(fn.end_line, fn.start_line + 2))
                sig_start = fn_start
                for idx in range(fn_start, fn_end):
                    if "fn" in raw_lines[idx] and "main" in raw_lines[idx]:
                        sig_start = idx
                        break
                decl_window = "\n".join(
                    raw_lines[sig_start : min(fn_end, sig_start + 3)]
                )
                if _PEDAGOGICAL_SHORT_FN_MAIN_RE.search(decl_window):
                    has_plain_unit_main = True
                    break
            if has_plain_unit_main:
                errors.append(
                    f"{rel_posix}:{block.line_no}: short-fn-main lint: short Rust snippet "
                    f"({non_empty_count} non-empty lines <= {max_lines}) wraps code in `fn main()`; "
                    "omit `fn main()` boilerplate and rely on background auto-wrapping"
                )
            continue

        if _PEDAGOGICAL_SHORT_FN_MAIN_RE.search(strip_line_comments(block.body)):
            errors.append(
                f"{rel_posix}:{block.line_no}: short-fn-main lint: short Rust snippet "
                f"({non_empty_count} non-empty lines <= {max_lines}) wraps code in `fn main()`; "
                "omit `fn main()` boilerplate and rely on background auto-wrapping"
            )


def _has_println_output_comment(raw_body: str) -> bool:
    """Return True if an instructional `println!` block includes a non-error `// ...` output comment.

    Accepts either:
    - an inline `// ...` comment on any `println!` line,
    - a standalone `// ...` comment line immediately following the last `println!` line, or
    - a trailing `// ...` comment at the end of the block.
    """
    if _has_trailing_output_comment(raw_body):
        return True
    lines = raw_body.splitlines()
    last_println_idx: Optional[int] = None
    for idx, line in enumerate(lines):
        masked_line = _mask_rust_strings_and_comments(line)
        if _PRINTLN_MACRO_RE.search(masked_line):
            last_println_idx = idx
            comment_pos = line.find("//", len(masked_line.rstrip()))
            if comment_pos != -1:
                comment_text = line[comment_pos + 2 :].strip()
                if comment_text and not comment_text.startswith("❌"):
                    return True
    if last_println_idx is not None:
        for next_line in lines[last_println_idx + 1 :]:
            stripped = next_line.strip()
            if not stripped:
                continue
            if stripped.startswith("//"):
                comment_text = stripped[2:].strip()
                if comment_text and not comment_text.startswith("❌"):
                    return True
            break
    return False


def _is_jammed_multi_statement_line(masked_line: str) -> bool:
    """Return True when a comment/string-masked Rust line jams multiple statements or items.

    Uses a balanced-delimiter stack so semicolons inside nested array types/repeats
    (e.g., `[&[u16]; 5]`, `[[0u8; 4]; 2]`) or macro token groups `(...)` never trigger
    false positives, while jammed statements at top level or inside `{...}` are caught.
    """
    cleaned = masked_line.strip()
    if not cleaned:
        return False
    if _JAMMED_MULTI_FN_RE.search(cleaned):
        return True
    stack: List[str] = []
    for idx, ch in enumerate(cleaned):
        if ch in "[{(":
            stack.append(ch)
        elif ch in "]})":
            if stack:
                stack.pop()
        elif ch == ";":
            if stack and stack[-1] in ("[", "("):
                continue
            after = cleaned[idx + 1 :].lstrip()
            if after and after[0] not in ("}", ")", ","):
                return True
    return False


def verify_level_quality_guardrails(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce rebuilt-level Rust snippet quality guardrails (scoped to enforced levels).

    Checks:
    1. Instructional `println!` blocks must include an explicit `// ...` expected output comment
       (exempts `توقّع النتيجة` predict sections, Near-Miss blocks, `ignore`/external/lib/test blocks).
    2. Near-Miss Rust blocks must not contain an empty `fn main() {}` stub.
    3. Rust code blocks must not jam multiple statements or items onto a single line.
    """
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if len(rel.parts) != 2 or rel.name == "README.md" or rel.suffix != ".md":
        return
    if not rel.parts[0].startswith(_LEVEL_QUALITY_ENFORCED_PREFIXES):
        return

    predict_lines: set[int] = set()
    in_predict = False
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line_no, line in enumerate(text.splitlines(), 1):
        if not in_fence:
            opened = _parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                if in_predict:
                    predict_lines.add(line_no)
                continue
            if line.startswith("##"):
                in_predict = bool(_PREDICT_SECTION_HEADING_RE.match(line))
        else:
            if _is_fence_close(line, fence_char, fence_len):
                in_fence = False

    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        lowered_tokens = {tok.lower() for tok in block.info_tokens}
        expectation, compile_mode = classify_block(block)
        masked_body = _mask_rust_strings_and_comments(block.body)

        if expectation in ("compile_fail", "runtime_fail"):
            sym_idx = symbol_index_via_audit(block.body)
            if sym_idx.parse_ok and any(
                fn.name == "main" and not fn.in_fn_body and fn.is_empty_body
                for fn in sym_idx.functions
            ):
                errors.append(
                    f"{rel_posix}:{block.line_no}: empty-nearmiss-stub lint: Near-Miss Rust block "
                    "contains an empty `fn main() {}` stub; omit `fn main()` boilerplate and "
                    "demonstrate the exact bug directly"
                )

        body_l = block.body.lstrip()
        is_external = any(body_l.startswith(prefix) for prefix in SKIP_COMMENT_PREFIXES)
        if (
            compile_mode == "bin"
            and expectation == "positive"
            and not (lowered_tokens & _SHORT_FN_MAIN_EXEMPT_FENCE_TOKENS)
            and not is_external
            and block.line_no not in predict_lines
            and _PRINTLN_MACRO_RE.search(masked_body)
            and not _has_println_output_comment(block.body)
        ):
            errors.append(
                f"{rel_posix}:{block.line_no}: println-output-comment lint: instructional "
                "`println!` Rust block must include an explicit `// ...` expected output comment"
            )

        for offset, masked_line in enumerate(masked_body.splitlines(), 1):
            if _is_jammed_multi_statement_line(masked_line):
                errors.append(
                    f"{rel_posix}:{block.line_no + offset}: jammed-line lint: multiple Rust "
                    "statements or items jammed onto one line; format one statement/item per line"
                )


def verify_rebuilt_non_rust_line_lengths(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = STRICT_MAX_NON_RUST_LINE_CHARS,
) -> None:
    """Enforce strict `<= 110`-char line width on non-Rust fenced blocks across all 12 levels."""
    if max_chars <= 0:
        return
    rel = file_path.relative_to(repo_root)
    if len(rel.parts) != 2 or rel.name == "README.md" or rel.suffix != ".md":
        return
    if rel.parts[0] not in REBUILT_STRICT_NON_RUST_LINE_LEVELS:
        return
    rel_posix = rel.as_posix()
    for block in extract_fenced_blocks(file_path, text):
        if is_rust_fence_info(block.info):
            continue
        fence_kind = block.info.strip().split()[0] if block.info.strip() else "text"
        for offset, raw_line in enumerate(block.body.splitlines(), start=1):
            line_len = len(raw_line.rstrip())
            if line_len > max_chars:
                errors.append(
                    f"{rel_posix}:{block.line_no + offset}: strict-non-rust-line lint: "
                    f"`{fence_kind}` fence line has {line_len} chars (exceeds strict "
                    f"rebuilt-level guardrail limit of {max_chars} chars); wrap to <= {max_chars} chars"
                )


_REBUILT_OPENING_MAX_NON_EMPTY_LINES = 15
_DEFERRED_WAVE2C_OPENING_CRATES_RE = re.compile(
    r"\b(?:tonic|async_graphql|async-graphql)\b"
)


def verify_rebuilt_level_guardrails(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce rebuilt-level structural guardrails (working opening <= 15 lines, 4-step flow, appendix, non-Rust line width).

    Scoped to `REBUILT_WORKING_OPENING_LEVELS`, `REBUILT_APPENDIX_LEVELS`, and
    `REBUILT_STRICT_NON_RUST_LINE_LEVELS` across rebuilt applied levels.
    """
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if len(rel.parts) != 2 or rel.name == "README.md" or rel.suffix != ".md":
        return
    level_dir = rel.parts[0]
    prose_lines = list(strip_fenced_blocks_for_links(text))
    appendix_line_no: Optional[int] = next(
        (
            line_no
            for line_no, raw_line in prose_lines
            if HARDENING_APPENDIX_HEADING_RE.match(raw_line)
        ),
        None,
    )

    if level_dir in REBUILT_WORKING_OPENING_LEVELS:
        rust_blocks = [
            b for b in extract_fenced_blocks(file_path, text) if is_rust_fence_info(b.info)
        ]
        if not rust_blocks:
            errors.append(
                f"{rel_posix}:1: working-opening lint: rebuilt lesson has no opening Rust program; "
                "add a short runnable Rust program (<= 15 lines) before any table or diagram"
            )
        else:
            first_block = rust_blocks[0]
            non_empty_lines = [ln for ln in first_block.body.splitlines() if ln.strip()]
            if len(non_empty_lines) > _REBUILT_OPENING_MAX_NON_EMPTY_LINES:
                errors.append(
                    f"{rel_posix}:{first_block.line_no}: working-opening lint: opening Rust block "
                    f"has {len(non_empty_lines)} non-empty lines (exceeds strict limit of "
                    f"{_REBUILT_OPENING_MAX_NON_EMPTY_LINES} lines); tighten the opening program"
                )
            if rel.name != "99-ext-typestate.md":
                # 4-step structure guard: concept-first prose before opening block, opening block
                # before hardening appendix.
                has_pre_opening_prose = any(
                    line_no < first_block.line_no
                    and raw_line.strip()
                    and not raw_line.lstrip().startswith("#")
                    for line_no, raw_line in prose_lines
                )
                if not has_pre_opening_prose:
                    errors.append(
                        f"{rel_posix}:{first_block.line_no}: rebuilt-4step lint: rebuilt lesson "
                        "must introduce the concept/mental model in Arabic prose before the "
                        "opening Rust block"
                    )
                if appendix_line_no is not None and first_block.line_no > appendix_line_no:
                    errors.append(
                        f"{rel_posix}:{first_block.line_no}: rebuilt-4step lint: opening Rust "
                        "block must appear before the `## ملحق:` hardening appendix"
                    )
            lowered_tokens = {tok.lower() for tok in first_block.info_tokens}
            expectation, _ = classify_block(first_block)
            if "ignore" in lowered_tokens:
                errors.append(
                    f"{rel_posix}:{first_block.line_no}: working-opening lint: opening Rust block "
                    "must be compiled and runnable, not marked `ignore`"
                )
            elif expectation != "positive":
                errors.append(
                    f"{rel_posix}:{first_block.line_no}: working-opening lint: opening Rust block "
                    "must be a runnable positive program, not a compile-fail, runtime-fail, or `no_run` snippet"
                )
            else:
                skip_reason = should_skip_block(first_block)
                if skip_reason is not None:
                    first_nonempty = next(
                        (ln.strip() for ln in first_block.body.splitlines() if ln.strip()),
                        "",
                    )
                    if (
                        skip_reason == "comment-only block"
                        or first_nonempty.startswith(("// [أداة:", "// [ليلي:", "// [no_std:"))
                    ):
                        errors.append(
                            f"{rel_posix}:{first_block.line_no}: working-opening lint: opening Rust "
                            f"block is skipped ({skip_reason}) instead of a compiled working program"
                        )
                    else:
                        from verifier.cargo_checks import (
                            LEVEL10_HOST_EXTERNAL_CRATES,
                            classify_external_rust_block,
                        )

                        ext_crate_type = classify_external_rust_block(
                            first_block,
                            available_externs=set(LEVEL10_HOST_EXTERNAL_CRATES),
                        )
                        if ext_crate_type is None:
                            sym_idx = symbol_index_via_audit(first_block.body)
                            has_top_main = sym_idx.parse_ok and any(
                                fn.name == "main" and not fn.in_fn_body
                                for fn in sym_idx.functions
                            )
                            is_deferred_l05_extern = (
                                level_dir == "level-05-web-and-databases"
                                and first_nonempty.startswith("// [خارجي:")
                                and has_top_main
                                and bool(
                                    _DEFERRED_WAVE2C_OPENING_CRATES_RE.search(first_block.body)
                                )
                            )
                            if not is_deferred_l05_extern:
                                errors.append(
                                    f"{rel_posix}:{first_block.line_no}: working-opening lint: "
                                    f"opening Rust block is silently uncompiled/skipped ({skip_reason}); "
                                    "use a compiled std or workspace-backed opening program"
                                )

    if level_dir in REBUILT_APPENDIX_LEVELS and rel.name != "99-ext-typestate.md":
        if appendix_line_no is None:
            errors.append(
                f"{rel_posix}:1: hardening-appendix lint: rebuilt lesson is missing a dedicated "
                "`## ملحق:` hardening appendix heading for advanced internals"
            )

    if level_dir in REBUILT_STRICT_NON_RUST_LINE_LEVELS:
        verify_rebuilt_non_rust_line_lengths(file_path, text, repo_root, errors)

    if (
        level_dir == "level-06-web-and-application-security"
        and re.match(r"^0\d", rel.name)
    ):
        for block in extract_fenced_blocks(file_path, text):
            if not is_rust_fence_info(block.info):
                continue
            if appendix_line_no is not None and block.line_no >= appendix_line_no:
                continue
            line_count = len(block.body.splitlines())
            if line_count > _REBUILT_OPENING_MAX_NON_EMPTY_LINES:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level06-core-budget lint: core Rust block "
                    f"before `## ملحق:` has {line_count} lines (exceeds Level 6 budget of "
                    f"<= {_REBUILT_OPENING_MAX_NON_EMPTY_LINES} lines)"
                )


def verify_curriculum_pedagogy(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    strict_all: bool = False,
    ratchet_table: Optional[Dict[str, int]] = None,
    max_short_fn_main_lines: int = DEFAULT_CURRICULUM_SHORT_FN_MAIN_MAX_LINES,
) -> None:
    """Enforce curriculum-wide concept-first and short `fn main()` rules with a monotonic ratchet.

    When `strict_all=True` (via `--strict-pedagogy-all`), bypasses the ratchet table and
    reports every remaining violation across all 12 levels. Otherwise:
    - fails if a lesson exceeds its recorded baseline (growth),
    - fails if a baselined lesson now has fewer violations than recorded (stale baseline),
    - enforces a strict 0-violation limit for all lessons not in `ratchet_table`.
    """
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if len(rel.parts) != 2 or rel.name == "README.md" or rel.suffix != ".md":
        return
    if not rel.parts[0].startswith("level-"):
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

    table = CURRICULUM_PEDAGOGY_RATCHET if ratchet_table is None else ratchet_table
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


def verify_l10_l12_no_typestate_allow_pragmas(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ban `// typestate-lint: allow` and `// security-drift-lint: allow` pragmas across all 12 levels."""
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if len(rel.parts) != 2 or rel.name == "README.md" or rel.suffix != ".md":
        return
    if not rel.parts[0].startswith(_ALL_LEVEL_PREFIXES):
        return

    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        for offset, code_line in enumerate(block.body.splitlines(), 1):
            if (
                rel_posix not in _TYPESTATE_ALLOW_PRAGMA_EDUCATIONAL_ALLOWLIST
                and _TYPESTATE_ALLOW_PRAGMA_RE.search(code_line)
            ):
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


def verify_let_underscore_drop_myth(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject claims in `.md` lessons/READMEs or `.rs` comments that `let _ = <ident>;` drops `<ident>` immediately.

    Distinguishes:
    - Bare local bindings (`let _ = permit;`) from temporary expressions (`let _ = expr();` / `let _ = sem.acquire().await;`).
    - Accurate myth-busting explanations that explicitly state `let _ = <ident>;` does NOT drop immediately.
    """
    rel_posix = file_path.relative_to(repo_root).as_posix()
    suffix = file_path.suffix.lower()
    if suffix == ".md":
        for line_no, line in strip_fenced_blocks_for_links(text):
            _check_let_underscore_drop_myth_line(rel_posix, line_no, line, errors)
        for block in extract_fenced_blocks(file_path, text):
            if not is_rust_fence_info(block.info):
                continue
            for unit_line_no, unit_text in _iter_rust_comment_units(
                block.body.splitlines(), start_line_no=block.line_no + 1
            ):
                _check_let_underscore_drop_myth_line(
                    rel_posix, unit_line_no, unit_text, errors
                )
    elif suffix == ".rs":
        for unit_line_no, unit_text in _iter_rust_comment_units(
            text.splitlines(), start_line_no=1
        ):
            _check_let_underscore_drop_myth_line(
                rel_posix, unit_line_no, unit_text, errors
            )


_GARBLED_ARABIC_RANDOMIZE_RE = re.compile(r"[يتم]ُ?عشوائي")
_ARABIC_REACTOR_TERM_RE = re.compile(
    r"(?:^|[^\u0621-\u064A])(?:[وفبك]?ال|لل|[وفبكل])?مفاعل(?:ه|ها|ات)?(?=$|[^\u0621-\u064A])"
)


def verify_arabic_terminology_hygiene(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Flag garbled Arabic `يُعشوائي`/`تُعشوائي`/`مُعشوائي` and confusing `مفاعل` (use `Reactor`) across all repo `.md` files (skipping fenced code blocks)."""
    rel = file_path.relative_to(repo_root)
    if rel.suffix.lower() != ".md":
        return
    rel_posix = rel.as_posix()
    for line_no, line in strip_fenced_blocks_for_links(text):
        m_rand = _GARBLED_ARABIC_RANDOMIZE_RE.search(line)
        if m_rand:
            errors.append(
                f"{rel_posix}:{line_no}: arabic-terminology lint: garbled Arabic term "
                f"`{m_rand.group(0)}`; use natural Arabic phrasing (e.g. `يختار عشوائيًا`)"
            )
        m_reactor = _ARABIC_REACTOR_TERM_RE.search(line)
        if m_reactor:
            term = m_reactor.group(0).strip()
            errors.append(
                f"{rel_posix}:{line_no}: arabic-terminology lint: confusing Arabic term "
                f"`{term}`; use the English technical term `Reactor` instead"
            )


_LEVEL_09_DIR_NAME = "level-09-networking-crypto-and-pqc"
_LEVEL_09_CRATE_REF_RE = re.compile(
    r"(?:examples/)?(level-09-crypto-pqc|token-primitives|secret-primitives|level-09-fuzz)\b"
)
_LEVEL_09_EXTERNAL_MARKER_RE = re.compile(r"//\s*\[خارجي:")
_LEVEL_09_NON_CRATE_PROSE_SYMBOLS = frozenset(
    {
        # Standard JOSE/JWT/PASETO/serde/CPU terms appearing alongside crate citations.
        "JOSE",
        "MAC",
        "Claims",
        "maps_duplicate_key_is_error",
        "Ak",
        "Ek",
        "SIGFPE",
        "x86_64",
        "idiv",
    }
)


def _collect_level09_self_contained_fn_defs(
    file_path: pathlib.Path, text: str
) -> Set[str]:
    """Collect `fn` definitions from a lesson's own self-contained Rust blocks via AST `symbol_index`."""
    fn_defs: Set[str] = set()
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        if _LEVEL_09_EXTERNAL_MARKER_RE.search(block.body):
            continue
        sym_idx = symbol_index_via_audit(block.body)
        fn_defs.update(fn.name for fn in sym_idx.functions)
    return fn_defs


def verify_level09_crate_symbol_parity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    example_symbols_cache: Optional[Dict[str, object]] = None,
) -> None:
    """Verify Rust symbols cited in Level 9 lessons alongside `level-09-crypto-pqc` or `token-primitives`.

    Unlike `verify_example_link_symbol_parity`, this check:
    1. Covers both relative Markdown links AND plain backticked paths/crate names
       (as well as sections whose heading names `level-09-crypto-pqc` or `token-primitives`).
    2. Validates cited symbols strictly against the target crate's public, non-deprecated API
       without letting external inline snippets mask stale crate claims (such as
       `VerifyingKey::verify_strict`).
    """
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if (
        len(rel.parts) != 2
        or rel.parts[0] != _LEVEL_09_DIR_NAME
        or rel.name == "README.md"
        or rel.suffix != ".md"
    ):
        return

    from verifier.cargo_checks import (
        CrateSymbolIndex,
        _NON_CRATE_EXAMPLE_PROSE_SYMBOLS,
        _extract_candidate_rust_symbols,
        _get_example_crate_symbols,
        _symbol_exists_in_crate,
    )

    non_crate = _NON_CRATE_EXAMPLE_PROSE_SYMBOLS | _LEVEL_09_NON_CRATE_PROSE_SYMBOLS
    inline_fn_defs = _collect_level09_self_contained_fn_defs(file_path, text)
    section_crates: List[str] = []

    for line_no, line in strip_fenced_blocks_for_links(text):
        stripped = line.strip()
        if stripped.startswith("#"):
            section_crates = sorted(set(_LEVEL_09_CRATE_REF_RE.findall(line)))
        elif stripped == "---":
            section_crates = []

        line_crates = _LEVEL_09_CRATE_REF_RE.findall(line)
        target_crates = sorted(set(line_crates) | set(section_crates))
        if not target_crates:
            continue

        allowed_syms = CrateSymbolIndex()
        for crate_name in target_crates:
            allowed_syms.merge(
                _get_example_crate_symbols(repo_root, crate_name, example_symbols_cache)  # type: ignore[arg-type]
            )
        crate_label = ", ".join(target_crates)

        for sym in _extract_candidate_rust_symbols(line, extra_non_crate=non_crate):
            if "::" not in sym and sym in inline_fn_defs:
                continue
            if not _symbol_exists_in_crate(sym, allowed_syms, strict_visibility=True):
                errors.append(
                    f"{rel_posix}:{line_no}: level09-crate-symbol-parity lint: prose cites "
                    f"`{sym}` alongside `{crate_label}`, but that symbol is missing, private-only, "
                    "deprecated, or has an invalid enum variant in the companion crate"
                )


_LEVEL_09_NUMBERED_H2_RE = re.compile(r"^##\s+(\d+)\.\s+")
_LEVEL_09_STUB_IN_RUST_RE = re.compile(
    r"\b(?:todo|unimplemented)!\s*\(|//\s*TODO\b|/\*\s*TODO\b"
)
_LEVEL_09_REQUIRED_SECTIONS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("## مثال عملي", re.compile(r"^##\s+(?:\d+\.\s+)?مثال عملي", re.M)),
    ("## لماذا يعمل هكذا ومتى يتوقف؟", re.compile(r"^##\s+لماذا يعمل هكذا ومتى يتوقف؟", re.M)),
    ("## خطأ شائع", re.compile(r"^##\s+خطأ شائع", re.M)),
    ("## توقّع النتيجة", re.compile(r"^##\s+توقّع النتيجة", re.M)),
    ("## تحدي", re.compile(r"^##\s+تحدي", re.M)),
    ("## ملحق", HARDENING_APPENDIX_HEADING_RE),
)


def verify_level09_structure_and_anti_stub_guardrails(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Level 9 sequential `## N.` headings, 4-step section structure, and anti-stub guards."""
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if (
        len(rel.parts) != 2
        or rel.parts[0] != _LEVEL_09_DIR_NAME
        or not re.match(r"^0\d", rel.name)
        or rel.suffix != ".md"
    ):
        return

    # 1. Sequential `## N.` heading numbering (`1, 2, 3, ...`).
    numbered_headings: List[Tuple[int, int, str]] = []
    for line_no, raw_line in strip_fenced_blocks_for_links(text):
        m = _LEVEL_09_NUMBERED_H2_RE.match(raw_line.strip())
        if m:
            numbered_headings.append((line_no, int(m.group(1)), raw_line.strip()))
    if not numbered_headings:
        errors.append(
            f"{rel_posix}:1: level09-heading-sequence lint: lesson has no numbered `## N.` sections"
        )
    else:
        for expected_num, (line_no, actual_num, heading_text) in enumerate(numbered_headings, 1):
            if actual_num != expected_num:
                errors.append(
                    f"{rel_posix}:{line_no}: level09-heading-sequence lint: expected "
                    f"`## {expected_num}.` but found `{heading_text}`"
                )
                break

    # 2. 4-step section structure (all required pedagogical sections + hardening appendix).
    for label, pattern in _LEVEL_09_REQUIRED_SECTIONS:
        if not pattern.search(text):
            errors.append(
                f"{rel_posix}:1: level09-4step-structure lint: missing required Level 9 "
                f"section `{label}`"
            )

    # 3. Anti-stub guards in compiled positive Rust blocks.
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        expectation, _ = classify_block(block)
        if expectation != "positive" or should_skip_block(block) is not None:
            continue
        m_stub = _LEVEL_09_STUB_IN_RUST_RE.search(block.body)
        if m_stub:
            errors.append(
                f"{rel_posix}:{block.line_no}: level09-anti-stub lint: compiled positive Rust "
                f"block contains stub placeholder `{m_stub.group(0).strip()}`"
            )


_LEVEL_10_DIR_NAME = "level-10-os-nostd-and-ebpf"
_LEVEL_10_BIDI_RANGE_RE = re.compile(r"U\+202A\.\.=U\+202E|U\+2066\.\.=U\+2069")
_LEVEL_10_REQUIRED_BIDI_TOKENS = ("U+061C", "U+200E", "U+200F")
_LEVEL_10_README_DOCTEST_COUNT_RE = re.compile(
    r"(?:\*\*\s*(\d+)\s+اختبار\s+توثيق|اختبارات\s+التوثيق\s+الـ\s*(\d+))"
)
_LEVEL_10_COMPILE_FAIL_DOC_RE = re.compile(r"^\s*///\s*```(?:rust,)?compile_fail\b", re.M)


def verify_level10_parity_guardrails(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Level 10 Bidi list parity, XDP parity (`ICMP_MIN_HLEN = 8`, `seen_fragment`),
    and `level-10-os-nostd-and-ebpf/README.md` doc-test count parity."""
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if len(rel.parts) != 2 or rel.parts[0] != _LEVEL_10_DIR_NAME or rel.suffix != ".md":
        return

    if rel.name == "README.md":
        ex10_src = repo_root / "exercises" / "ex-10-nostd-mmio" / "src"
        if ex10_src.is_dir():
            actual_doctests = 0
            for rs_file in sorted(ex10_src.glob("*.rs")):
                actual_doctests += len(
                    _LEVEL_10_COMPILE_FAIL_DOC_RE.findall(snapshot_read_text(rs_file))
                )
            for line_no, raw_line in strip_fenced_blocks_for_links(text):
                for m in _LEVEL_10_README_DOCTEST_COUNT_RE.finditer(raw_line):
                    claimed = int(m.group(1) or m.group(2))
                    if claimed != actual_doctests:
                        errors.append(
                            f"{rel_posix}:{line_no}: level10-readme-doctest-parity lint: "
                            f"README claims {claimed} compile_fail doctests, but "
                            f"exercises/ex-10-nostd-mmio/src/ has {actual_doctests}"
                        )
        return

    # 1. Bidi control-character list parity (`U+061C`, `U+200E`, `U+200F`).
    for line_no, raw_line in strip_fenced_blocks_for_links(text):
        if _LEVEL_10_BIDI_RANGE_RE.search(raw_line):
            missing_bidi = [
                tok for tok in _LEVEL_10_REQUIRED_BIDI_TOKENS if tok not in raw_line
            ]
            if missing_bidi:
                errors.append(
                    f"{rel_posix}:{line_no}: level10-bidi-parity lint: Bidi control-character "
                    f"list omits {', '.join(missing_bidi)}"
                )

    # 2. XDP parity in Lesson 10.4 (`ICMP_MIN_HLEN = 8`, `seen_fragment`, `is_more_fragments`).
    if rel.name == "04-ebpf-kernel-observability-aya.md":
        if "ICMP_MIN_HLEN = 8" not in text and "ICMP_MIN_HLEN: usize = 8" not in text:
            errors.append(
                f"{rel_posix}:1: level10-xdp-parity lint: missing `ICMP_MIN_HLEN = 8` parity"
            )
        if "seen_fragment" not in text:
            errors.append(
                f"{rel_posix}:1: level10-xdp-parity lint: missing `seen_fragment` duplicate-fragment guard"
            )
        if "is_more_fragments" not in text:
            errors.append(
                f"{rel_posix}:1: level10-xdp-parity lint: missing `is_more_fragments` UDP length guard"
            )
        for stale, label in (
            ("ICMP_MIN_HLEN = 4", "stale `ICMP_MIN_HLEN = 4`"),
            ("(8B/20B/4B)", "stale `(8B/20B/4B)` ICMP header size in diagram"),
            ("l4.len() >= 4", "stale `l4.len() >= 4` ICMP check"),
        ):
            if stale in text:
                errors.append(
                    f"{rel_posix}:1: level10-xdp-parity lint: contains {label} (expected 8 bytes)"
                )


_PRE_RUST_CONTRACT_FENCE_LANGS = frozenset({"protobuf", "proto"})

_L05_03_REL_POSIX = "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md"
_L08_02_REL_POSIX = "level-08-performance-profiling-simd/02-profiling-and-benchmarking.md"
_L08_04_REL_POSIX = "level-08-performance-profiling-simd/04-simd-vectorization-and-intrinsics.md"

_NUMBERED_H2_RE = re.compile(r"^##\s+(\d+)\.\s+")
_UNIX_TS_TOKEN_RE = re.compile(r"\b1(?:_?\d){9}\b")
_EXPIRED_2023_2024_TS_MIN = 1_672_531_200  # 2023-01-01T00:00:00Z
_EXPIRED_2023_2024_TS_MAX = 1_735_689_599  # 2024-12-31T23:59:59Z
_TAUTOLOGICAL_ASSERT_TRUE_RE = re.compile(r"\bassert!\s*\(\s*true\s*\)")
_TAUTOLOGICAL_ASSERT_EQ_RE = re.compile(r"\bassert_eq!\s*\(\s*([^,;()]+?)\s*,\s*([^,;()]+?)\s*\)")
_TAUTOLOGICAL_SQLI_ASSERT_RE = re.compile(
    r"""\bassert!\s*\([^\n;]*\.contains\s*\(\s*"[^"]*(?:OR\s+1\s*=\s*1|'\s*OR\s*'1'\s*=\s*'1|UNION\s+SELECT)[^"]*"\s*\)""",
    re.I,
)
_L08_02_MACOS_PROFILER_RE = re.compile(
    r"\b(?:macOS|Apple|Xcode|Instruments|Time\s+Profiler|dtrace|xcrun|kdebug|apple-darwin)\b",
    re.I,
)
_L08_04_ADD_AVX2_FN_RE = re.compile(r"\bfn\s+(add_avx2|add_slices_i32_avx2)\s*\(")
_L08_04_NEXT_FN_RE = re.compile(r"\bfn\s+[A-Za-z_]\w*\s*(?:<[^>]*>)?\s*\(")
_L08_04_TAIL_HANDLING_RE = re.compile(
    r"\b(?:ar|a_rem|rem|tail|add_slices_i32_scalar)\b",
)


def verify_excluded_platform_domains(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject excluded Windows PE/COFF & MSVC, macOS/XNU/apple-darwin/Mach-O, and WordPress terms across lessons, READMEs, and مصادر.txt."""
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    is_root_readme = rel == pathlib.Path("README.md")

    in_fence = False
    fence_char = ""
    fence_len = 0
    for line_no, line in enumerate(text.splitlines(), 1):
        if not in_fence:
            opened = _parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                continue
        elif _is_fence_close(line, fence_char, fence_len):
            in_fence = False
            continue

        allow_readme_out_of_scope_disclaimer = is_root_readme and bool(
            README_OUT_OF_SCOPE_DISCLAIMER_RE.match(line)
        )

        for m_win in LESSON_FORBIDDEN_WINDOWS_PE_RE.finditer(line):
            errors.append(
                f"{rel_posix}:{line_no}: excluded-platform-domain lint: forbidden Windows "
                f"PE/COFF or MSVC reference `{m_win.group(0)}` in {rel_posix}; keep binary analysis "
                "focused on Linux ELF / portable Rust"
            )
        for m_mac in LESSON_FORBIDDEN_MACOS_DARWIN_RE.finditer(line):
            if allow_readme_out_of_scope_disclaimer and m_mac.group(0).lower() == "xnu":
                continue
            errors.append(
                f"{rel_posix}:{line_no}: excluded-platform-domain lint: forbidden macOS/XNU/Darwin "
                f"reference `{m_mac.group(0)}` in {rel_posix}"
            )
        if LESSON_MACHO_TERM_RE.search(line):
            stripped = line.strip()
            is_incidental = (
                not in_fence
                and not stripped.startswith("#")
                and bool(LESSON_INCIDENTAL_MACHO_RE.search(line))
            )
            if not is_incidental:
                errors.append(
                    f"{rel_posix}:{line_no}: excluded-platform-domain lint: forbidden Mach-O "
                    f"teaching content in {rel_posix}; keep binary format instruction focused on Linux ELF"
                )
        for m_wp in COURSE_FORBIDDEN_WORDPRESS_RE.finditer(line):
            errors.append(
                f"{rel_posix}:{line_no}: excluded-platform-domain lint: forbidden WordPress "
                f"reference `{m_wp.group(0)}` in {rel_posix}"
            )


def verify_level05_03_regression_guards(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Permanent anti-regression gate for Level 5.3 (`03-auth-oauth2-oidc-jwt-paseto.md`):
    1. Numbered H2 headings (`## N. ...`) must increment consecutively without skips.
    2. No hardcoded expired 2023/2024 Unix timestamps in non-test token examples.
    3. No tautological assertions or tautological SQLi string-containment assertions.
    """
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if rel_posix != _L05_03_REL_POSIX:
        return

    # 1. Sequential numbered H2 headings (no skipped numbers)
    expected_num = 1
    for line_no, raw_line in strip_fenced_blocks_for_links(text):
        m_h2 = _NUMBERED_H2_RE.match(raw_line.strip())
        if not m_h2:
            continue
        actual_num = int(m_h2.group(1))
        if actual_num != expected_num:
            errors.append(
                f"{rel_posix}:{line_no}: level05-03-regression lint: numbered H2 heading "
                f"`## {actual_num}.` breaks consecutive numbering (expected `## {expected_num}.`)"
            )
        expected_num = actual_num + 1

    # 2 & 3. Expired 2023/2024 Unix timestamps & tautological SQLi assertions in Rust blocks
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        tokens = block.info_tokens
        if "compile_fail" in tokens or "// ❌" in block.body:
            continue
        code_no_comments = strip_line_comments(block.body)
        if not code_no_comments.strip():
            continue

        is_det_test = (
            "deterministic-clock-test" in block.body
            or "#[test]" in code_no_comments
            or "#[cfg(test)]" in code_no_comments
        )
        if not is_det_test:
            for m_ts in _UNIX_TS_TOKEN_RE.finditer(code_no_comments):
                ts_val = int(m_ts.group(0).replace("_", ""))
                if _EXPIRED_2023_2024_TS_MIN <= ts_val <= _EXPIRED_2023_2024_TS_MAX:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level05-03-regression lint: hardcoded "
                        f"expired 2023/2024 Unix timestamp `{m_ts.group(0)}` in token example; "
                        "compute live timestamps via `SystemTime::now()`"
                    )
                    break

        if _TAUTOLOGICAL_ASSERT_TRUE_RE.search(code_no_comments):
            errors.append(
                f"{rel_posix}:{block.line_no}: level05-03-regression lint: tautological "
                "`assert!(true)` in Level 5.3 example"
            )
        for m_eq in _TAUTOLOGICAL_ASSERT_EQ_RE.finditer(code_no_comments):
            lhs = " ".join(m_eq.group(1).split())
            rhs = " ".join(m_eq.group(2).split())
            if lhs == rhs:
                errors.append(
                    f"{rel_posix}:{block.line_no}: level05-03-regression lint: tautological "
                    f"`assert_eq!({lhs}, {rhs})` compares identical expressions"
                )
        m_sqli = _TAUTOLOGICAL_SQLI_ASSERT_RE.search(code_no_comments)
        if m_sqli:
            errors.append(
                f"{rel_posix}:{block.line_no}: level05-03-regression lint: tautological SQLi "
                "string-containment assertion; demonstrate parameterized binding instead"
            )


def verify_level08_regression_guards(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Permanent anti-regression gate for Level 8 SIMD & profiling lessons:
    1. L8.2 (`02-profiling-and-benchmarking.md`): no macOS/Apple profiler references.
    2. L8.4 (`04-simd-vectorization-and-intrinsics.md`): no broken `add_avx2` tail-skip pattern.
    """
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()

    if rel_posix == _L08_02_REL_POSIX:
        for line_no, line in enumerate(text.splitlines(), 1):
            for m_mac in _L08_02_MACOS_PROFILER_RE.finditer(line):
                errors.append(
                    f"{rel_posix}:{line_no}: level08-02-regression lint: forbidden macOS/Apple "
                    f"profiler reference `{m_mac.group(0)}` in Level 8.2; keep profiling tools "
                    "focused on Linux (`perf`, `samply`, `valgrind`, `llvm-mca`)"
                )
        return

    if rel_posix == _L08_04_REL_POSIX:
        for block in extract_fenced_blocks(file_path, text):
            if not is_rust_fence_info(block.info):
                continue
            tokens = block.info_tokens
            if "compile_fail" in tokens or "// ❌" in block.body:
                continue
            code = strip_line_comments(block.body)
            for m_fn in _L08_04_ADD_AVX2_FN_RE.finditer(code):
                fn_name = m_fn.group(1)
                after_sig = code[m_fn.end() :]
                next_fn = _L08_04_NEXT_FN_RE.search(after_sig)
                fn_slice = after_sig[: next_fn.start()] if next_fn else after_sig
                chunks_pos = fn_slice.find("as_chunks")
                if chunks_pos == -1:
                    continue
                pre_chunks = fn_slice[:chunks_pos]
                post_chunks = fn_slice[chunks_pos:]
                has_three_slice_clamp = pre_chunks.count(".min(") >= 2
                has_tail_handling = bool(_L08_04_TAIL_HANDLING_RE.search(post_chunks))
                if not has_three_slice_clamp or not has_tail_handling:
                    errors.append(
                        f"{rel_posix}:{block.line_no}: level08-04-regression lint: `{fn_name}` "
                        "uses `as_chunks` without clamping all three slices via "
                        "`a.len().min(b.len()).min(out.len())` and handling the remainder tail "
                        "(prevents silent tail-skip bug on mismatched slice lengths)"
                    )






