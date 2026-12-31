"""Semantic `.with_replacements()` and `.with_strip_tokio_main()` gate for `rl-snippet-harness`."""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

# Level 6 is owned by a separate migration wave; all other tracks strictly ban `.with_strip_tokio_main()`.
LEGACY_STRIP_TOKIO_MAIN_EXEMPT_CRATES = frozenset({"examples/level-06-web-security"})

_STRIP_TOKIO_MAIN_RE = re.compile(r"\.with_strip_tokio_main\s*\(\s*\)")
_WITH_REPLACEMENTS_RE = re.compile(r"\.with_replacements\s*\(\s*&?\s*\[")
_PUB_VIS_RE = re.compile(r"\bpub(?:\s*\(\s*crate\s*\))?\s+")
_ALLOWED_STRIPPED_LINE_RE = re.compile(
    r"^(?:"
    r"#!\[(?:no_std|forbid\(unsafe_code\)|cfg_attr\([^]]+\))\]"
    r"|#\[(?:test|tokio::main|unsafe\(no_mangle\))\]"
    r"|#\[cfg\(feature\s*=\s*\"alloc\"\)\]"
    r"|extern\s+crate\s+alloc;"
    r")$"
)
_FN_ENTRYPOINT_FROM_RE = re.compile(
    r"^(?:#\[test\]\s+)?(?:async\s+)?fn\s+[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*\)(?:\s*->\s*[^{]+)?\s*\{?$"
)
_FN_ENTRYPOINT_TO_RE = re.compile(
    r"^pub(?:\s*\(\s*crate\s*\))?\s+(?:async\s+)?fn\s+[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*\)(?:\s*->\s*[^{]+)?\s*\{?$"
)
_IMPORT_RE = re.compile(r"(?:\buse\s+[A-Za-z0-9_:{}*,\s]+|::\s*\{)")
_RETURN_ADAPTER_PREFIXES = ("println!(", "assert!(", "assert_eq!(", "assert_ne!(", "dealloc(")


def _parse_rust_string(src: str, pos: int) -> Tuple[Optional[str], int]:
    """Parse a standard or raw Rust string literal starting at `pos`."""
    n = len(src)
    while pos < n and src[pos].isspace():
        pos += 1
    if pos >= n:
        return None, pos
    if src[pos] == '"':
        pos += 1
        out: List[str] = []
        escapes = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "'": "'", "0": "\0"}
        while pos < n:
            ch = src[pos]
            if ch == "\\" and pos + 1 < n:
                nxt = src[pos + 1]
                out.append(escapes.get(nxt, nxt))
                pos += 2
                continue
            if ch == '"':
                return "".join(out), pos + 1
            out.append(ch)
            pos += 1
        return None, pos
    if src[pos] == "r":
        j = pos + 1
        hashes = 0
        while j < n and src[j] == "#":
            hashes += 1
            j += 1
        if j < n and src[j] == '"':
            j += 1
            closing = '"' + ("#" * hashes)
            end = src.find(closing, j)
            if end != -1:
                return src[j:end], end + len(closing)
    return None, pos


def _extract_replacement_pairs(build_text: str) -> List[Tuple[int, str, str]]:
    """Extract `(line_no, from_str, to_str)` pairs from all `.with_replacements(&[...])` calls."""
    pairs: List[Tuple[int, str, str]] = []
    n = len(build_text)
    for match in _WITH_REPLACEMENTS_RE.finditer(build_text):
        pos = match.end()
        while pos < n:
            while pos < n and build_text[pos] in " \t\r\n,":
                pos += 1
            if pos >= n or build_text[pos] == "]":
                break
            if build_text[pos] != "(":
                pos += 1
                continue
            line_no = build_text[:pos].count("\n") + 1
            pos += 1
            from_lit, pos = _parse_rust_string(build_text, pos)
            while pos < n and build_text[pos] in " \t\r\n,":
                pos += 1
            to_lit, pos = _parse_rust_string(build_text, pos)
            while pos < n and build_text[pos] != ")":
                pos += 1
            pos = min(pos + 1, n)
            if from_lit is not None and to_lit is not None:
                pairs.append((line_no, from_lit, to_lit))
    return pairs


def _is_pure_visibility_upgrade(from_str: str, to_str: str) -> bool:
    if len(to_str) < len(from_str):
        return False
    return _PUB_VIS_RE.sub("", to_str) == _PUB_VIS_RE.sub("", from_str)


def _is_allowed_attr_strip(from_str: str, to_str: str) -> bool:
    if to_str.strip() != "":
        return False
    lines = [ln.strip() for ln in from_str.splitlines() if ln.strip()]
    return bool(lines) and all(_ALLOWED_STRIPPED_LINE_RE.match(ln) for ln in lines)


def _is_allowed_entrypoint_rename(from_str: str, to_str: str) -> bool:
    return bool(
        _FN_ENTRYPOINT_FROM_RE.match(from_str.strip())
        and _FN_ENTRYPOINT_TO_RE.match(to_str.strip())
    )


def _is_allowed_return_adapter(from_str: str, to_str: str) -> bool:
    stripped_from = from_str.strip()
    if not stripped_from.startswith(_RETURN_ADAPTER_PREFIXES):
        return False
    return bool(to_str.strip())


def classify_replacement_violation(from_str: str, to_str: str) -> Optional[str]:
    """Return a violation reason if `(from_str, to_str)` is a forbidden semantic rewrite, else `None`."""
    if _is_pure_visibility_upgrade(from_str, to_str):
        return None
    if _is_allowed_attr_strip(from_str, to_str):
        return None
    if _is_allowed_entrypoint_rename(from_str, to_str):
        return None
    if _is_allowed_return_adapter(from_str, to_str):
        return None
    if _IMPORT_RE.search(from_str):
        return "import deletion or mutation"
    return "semantic expression or code mutation"


def verify_snippet_replacements(
    crate_rel: str,
    test_rel: str,
    build_masked: str,
    errors: List[str],
) -> None:
    """Reject non-visibility `.with_replacements()` rewrites and `.with_strip_tokio_main()` wiring drops."""
    if crate_rel not in LEGACY_STRIP_TOKIO_MAIN_EXEMPT_CRATES:
        strip_hits = list(_STRIP_TOKIO_MAIN_RE.finditer(build_masked))
        if strip_hits:
            errors.append(
                f"{test_rel}:1: snippet-harness-coverage lint: `.with_strip_tokio_main()` drops "
                f"reader-visible `async fn main()` wiring in `{crate_rel}` ({len(strip_hits)} occurrence(s)); "
                "strip only `#[tokio::main]` or rename `async fn main()` so full wiring compiles in-process"
            )

    for line_no, from_str, to_str in _extract_replacement_pairs(build_masked):
        violation = classify_replacement_violation(from_str, to_str)
        if violation is not None:
            errors.append(
                f"{crate_rel}/build.rs:{line_no}: snippet-harness-coverage lint: forbidden "
                f"`.with_replacements()` {violation}: `{from_str!r}` -> `{to_str!r}` "
                "(only pure `pub(crate)` visibility upgrades, crate/test attribute stripping, "
                "and non-destructive entrypoint renames are allowed)"
            )
