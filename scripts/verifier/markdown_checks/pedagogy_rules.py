"""Domain rule pack: Markdown pedagogy, uncompiled-snippet, and scientific/API myth guards."""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional, Sequence

from verifier.core import CodeBlock, strip_fenced_blocks_for_links
from verifier.rust_audit import strip_line_comments
from verifier.security_checks import is_vulnerable_demo_block
from verifier.snapshot import (
    ParsedMarkdownDoc,
    get_active_snapshot,
    get_parsed_markdown_doc,
    is_course_lesson_path,
    snapshot_rel_posix,
)

_TWO_256_RE = re.compile(
    r"(?:2\s*(?:\^|\*\*)\s*\{?\s*256\s*\}?|2²⁵⁶|\b256[- ]?(?:bit|بت)\b)",
    re.IGNORECASE,
)
_UNIVERSE_ATOMS_RE = re.compile(
    r"(?:(?:ذرّ?ات|ذرّ?ة)[^\n]{0,35}الكون|atoms[^\n]{0,35}universe)",
    re.IGNORECASE,
)
_EXCEEDS_CLAIM_RE = re.compile(
    r"(?:يفوق|أكبر\s+من|أكثر\s+من|يتجاوز|تتجاوز|يزيد\s+على|"
    r"\bexceeds\b|\bgreater\s+than\b|\bmore\s+than\b|\blarger\s+than\b|"
    r"\boutnumbers\b|\bsurpasses\b|>\s*~?\s*10\^?\{?80\}?)",
    re.IGNORECASE,
)
_ATOMS_MYTH_NEGATION_RE = re.compile(
    r"(?:لا\s+يفوق|ليس\s+أكبر|أقلّ?\s+من|أصغر\s+من|خرافة|مغلوط|غير\s+دقيق|"
    r"\bdoes\s+not\s+exceed\b|\bdoesn't\s+exceed\b|\bnot\s+greater\s+than\b|"
    r"\bsmaller\s+than\b|\bless\s+than\b|\bmyth\b)",
    re.IGNORECASE,
)
_DATALOADER_NEW_RE = re.compile(r"\bDataLoader\s*::\s*new\b")
_DATALOADER_NEW_CALL_RE = re.compile(r"\bDataLoader\s*::\s*new\s*\(")
_DATALOADER_CACHING_CLAIM_RE = re.compile(
    r"(?:يُ?خزّ?ن|تُ?خزّ?ن|(?:ال)?تخزين\s+(?:ال)?مؤقّ?ت|(?:ال)?كاش|(?:ال)?مخبأ|"
    r"\bcaches\b|\bcaching\b|\bcached\b|\bdeduplicates\s+across\s+calls\b)",
    re.IGNORECASE,
)
_DATALOADER_NOCACHE_CLARIFICATION_RE = re.compile(
    r"(?:\bNoCache\b|لا\s+يُ?خزّ?ن|بلا\s+تخزين|بدون\s+تخزين|دون\s+تخزين|دون\s+كاش|"
    r"لا\s+يفعّ?ل|على\s+عكس|\bdoes\s+not\s+cache\b|\bdoesn't\s+cache\b|"
    r"\bno\s+cache\b|\bwithout\s+caching\b|\bnot\s+cached\b|\buncached\b)",
    re.IGNORECASE,
)


def verify_l5_l6_l11_analogy_and_walkthrough_guards(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Compatibility hook retained after relaxing rigid 4-step walkthrough/analogy templates."""
    _ = (file_path, text, repo_root, errors, rel_posix, doc)


def verify_no_uncompiled_ignore_or_no_run_regressions(
    file_path: pathlib.Path,
    rust_blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Prevent new `rust,ignore` or `rust,no_run` regressions on host-compilable lesson snippets."""
    rel = pathlib.PurePosixPath(
        rel_posix
        or (
            _s.rel_posix(file_path)
            if (_s := get_active_snapshot(repo_root)) is not None
            else snapshot_rel_posix(file_path, repo_root)
        )
    )
    if not is_course_lesson_path(rel):
        return
    rel_posix = rel.as_posix()
    for block in rust_blocks:
        lowered = {tok.lower() for tok in block.info_tokens}
        if "ignore" in lowered or "no_run" in lowered:
            bad_tags = ", ".join(sorted(lowered & {"ignore", "no_run"}))
            errors.append(
                f"{rel_posix}:{block.line_no}: uncompiled-snippet lint: lesson Rust fence uses "
                f"disallowed `{bad_tags}` tag (`{block.info}`); host-compilable snippets "
                "(including Aya eBPF via `aya_ebpf` shim and runnable `build.rs`) must compile "
                "without `ignore`/`no_run`"
            )


def verify_256bit_atoms_myth(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject prose claiming `2^256` exceeds the number of atoms in the observable universe."""
    rel = rel_posix or snapshot_rel_posix(file_path, repo_root)
    prose_lines = doc.non_fenced_lines if doc is not None else strip_fenced_blocks_for_links(text)
    for line_no, line in prose_lines:
        if (
            _TWO_256_RE.search(line)
            and _UNIVERSE_ATOMS_RE.search(line)
            and _EXCEEDS_CLAIM_RE.search(line)
            and not _ATOMS_MYTH_NEGATION_RE.search(line)
        ):
            errors.append(
                f"{rel}:{line_no}: scientific-accuracy lint: inaccurate claim that 2^256 "
                "exceeds the number of atoms in the observable universe "
                "(2^256 ≈ 1.15×10^77 < ~10^80); clarify it is slightly smaller than ~10^80 "
                "yet still infeasible to brute-force"
            )


def verify_dataloader_new_caching_myth(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject prose or non-vulnerable Rust snippets claiming `DataLoader::new` caches results."""
    rel = rel_posix or snapshot_rel_posix(file_path, repo_root)
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)

    for line_no, line in parsed.non_fenced_lines:
        if (
            _DATALOADER_NEW_RE.search(line)
            and _DATALOADER_CACHING_CLAIM_RE.search(line)
            and not _DATALOADER_NOCACHE_CLARIFICATION_RE.search(line)
        ):
            errors.append(
                f"{rel}:{line_no}: dataloader-cache-myth lint: `DataLoader::new` uses "
                "`NoCache` by default and does not cache results across calls; clarify "
                "`NoCache` or use `DataLoader::with_cache(..., HashMapCache::default())`"
            )

    for block in parsed.rust_blocks:
        if is_vulnerable_demo_block(block):
            continue
        code = strip_line_comments(block.body)
        if _DATALOADER_NEW_CALL_RE.search(code) and not _DATALOADER_NOCACHE_CLARIFICATION_RE.search(
            block.body
        ):
            errors.append(
                f"{rel}:{block.line_no}: dataloader-cache-myth lint: non-vulnerable Rust "
                "snippet calls `DataLoader::new(...)` without clarifying `NoCache`; use "
                "`DataLoader::with_cache(..., HashMapCache::default())` for per-request caching"
            )
