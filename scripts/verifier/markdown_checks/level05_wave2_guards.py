"""Generalized 12-level anti-regression guards from the Level 5 external review.

Enforces two accuracy guardrails across all Markdown files in the repository:
1. `2^256` Universe-Atoms Myth Guard: rejects prose claiming `2^256` exceeds or is
   greater than the number of atoms in the observable universe (`2^256 ≈ 1.15×10^77 < ~10^80`),
   while allowing accurate comparisons stating it is slightly smaller than `~10^80`.
2. `DataLoader::new` Caching Myth Guard: rejects prose or non-vulnerable Rust snippets
   claiming `DataLoader::new` caches results across calls without `with_cache`
   (e.g. `HashMapCache`), since `DataLoader::new` defaults to `NoCache`.
"""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional

from verifier.core import extract_fenced_blocks, strip_fenced_blocks_for_links
from verifier.rust_audit import strip_line_comments
from verifier.parsers import is_rust_fence_info
from verifier.security_checks import is_vulnerable_demo_block
from verifier.snapshot import snapshot_rel_posix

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

_L05_03_REL = "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md"
_ROTATE_USED_CONTAINS_RE = re.compile(r"\bused\s*\.\s*contains\s*\(")
_ROTATE_CURRENT_CHECK_RE = re.compile(
    r"(?:\b[a-z_]\w*\s*!=\s*cur\b|\bcur\s*!=\s*[a-z_]\w*\b|\b[a-z_]\w*\s*==\s*cur\b)"
)
_INVALID_TOKEN_LIT_RE = re.compile(r'"invalid_token"')


def verify_level05_03_refresh_token_rotation_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Reject refresh-token rotation snippets that accept forged tokens without checking
    `p != cur` and returning `\"invalid_token\"`."""
    if "used.contains" not in text and "rotate" not in text:
        return
    rel = (rel_posix or snapshot_rel_posix(file_path, repo_root))
    for block in extract_fenced_blocks(file_path, text, repo_root=repo_root):
        if not is_rust_fence_info(block.info):
            continue
        if is_vulnerable_demo_block(block):
            continue
        code = strip_line_comments(block.body)
        if not (
            _ROTATE_USED_CONTAINS_RE.search(code)
            and '"rotated"' in code
            and ("cur" in code or rel == _L05_03_REL)
        ):
            continue
        if not (_ROTATE_CURRENT_CHECK_RE.search(code) and _INVALID_TOKEN_LIT_RE.search(code)):
            errors.append(
                f"{rel}:{block.line_no}: level05-refresh-rotation lint: refresh-token rotation "
                "must reject forged tokens with an explicit `p != cur` guard returning "
                '`"invalid_token"` before rotating `cur`'
            )



def verify_256bit_atoms_myth(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Reject prose claiming `2^256` exceeds the number of atoms in the observable universe."""
    rel = (rel_posix or snapshot_rel_posix(file_path, repo_root))
    for line_no, line in strip_fenced_blocks_for_links(text):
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
) -> None:
    """Reject prose or non-vulnerable Rust snippets claiming `DataLoader::new` caches results."""
    rel = (rel_posix or snapshot_rel_posix(file_path, repo_root))

    for line_no, line in strip_fenced_blocks_for_links(text):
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

    for block in extract_fenced_blocks(file_path, text, repo_root=repo_root):
        if not is_rust_fence_info(block.info):
            continue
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


_L05_TOWER_LESSONS = frozenset(
    {
        "level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md",
        "level-05-web-and-databases/advanced-hardening.md",
    }
)
_L05_DIR_PREFIX = "level-05-web-and-databases/"
_TIMEOUT_BUFFER_CONCURRENCY_PROSE_RE = re.compile(
    r"TimeoutLayer[^\n]{0,30}BufferLayer[^\n]{0,30}ConcurrencyLimitLayer"
)
_LOADSHED_CONCURRENCY_TIMEOUT_PROSE_RE = re.compile(
    r"LoadShedLayer[^\n]{0,30}ConcurrencyLimitLayer[^\n]{0,30}TimeoutLayer"
)
_UNBUFFERED_TIMEOUT_CONCURRENCY_CHAIN_RE = re.compile(
    r"\.\s*layer\s*\(\s*TimeoutLayer\s*::\s*new\s*\([^)]*\)\s*\)\s*\.\s*layer\s*\(\s*ConcurrencyLimitLayer\s*::\s*new\b",
    re.S,
)
_INNER_TIMEOUT_ALWAYS_BUG_RE = re.compile(
    r"(?:TimeoutLayer[^\n]{0,40}ConcurrencyLimitLayer[^\n]{0,40}(?:دائمًا\s+خطأ|خطأ\s+دائمًا|always\s+a\s+bug))",
    re.IGNORECASE,
)


def verify_level05_tower_middleware_ordering(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Guard Level 5 Tower middleware ordering (`TimeoutLayer -> BufferLayer -> ConcurrencyLimitLayer`
    and `LoadShedLayer -> ConcurrencyLimitLayer -> TimeoutLayer`)."""
    rel = rel_posix or snapshot_rel_posix(file_path, repo_root)
    if not rel.startswith(_L05_DIR_PREFIX):
        return

    if rel in _L05_TOWER_LESSONS:
        if not _TIMEOUT_BUFFER_CONCURRENCY_PROSE_RE.search(text):
            errors.append(
                f"{rel}:1: level05-tower-middleware lint: missing canonical bounded-queue "
                "pattern `TimeoutLayer -> BufferLayer -> ConcurrencyLimitLayer`"
            )
        if not _LOADSHED_CONCURRENCY_TIMEOUT_PROSE_RE.search(text):
            errors.append(
                f"{rel}:1: level05-tower-middleware lint: missing canonical load-shedding "
                "pattern `LoadShedLayer -> ConcurrencyLimitLayer -> TimeoutLayer`"
            )

    for line_no, line in strip_fenced_blocks_for_links(text):
        if _INNER_TIMEOUT_ALWAYS_BUG_RE.search(line) and "LoadShedLayer" not in line:
            errors.append(
                f"{rel}:{line_no}: level05-tower-middleware lint: inner `TimeoutLayer` is valid "
                "under `LoadShedLayer -> ConcurrencyLimitLayer -> TimeoutLayer`; do not claim it "
                "is always a bug"
            )

    for block in extract_fenced_blocks(file_path, text, repo_root=repo_root):
        if not is_rust_fence_info(block.info) or is_vulnerable_demo_block(block):
            continue
        code = strip_line_comments(block.body)
        if _UNBUFFERED_TIMEOUT_CONCURRENCY_CHAIN_RE.search(code):
            errors.append(
                f"{rel}:{block.line_no}: level05-tower-middleware lint: direct "
                "`.layer(TimeoutLayer::new(...)).layer(ConcurrencyLimitLayer::new(...))` without "
                "an intervening `BufferLayer` leaves permit waiting untimed"
            )
