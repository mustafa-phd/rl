"""Submodule `strip_fenced_blocks` for `verifier.core`."""

from __future__ import annotations

import functools
import pathlib
import re
from typing import List, Optional, Tuple
from verifier.rust_audit import lex_rust2024_via_audit
from verifier.snapshot import snapshot_read_text

from .constants_and_patterns import TEST_ATTR_NAME_RE
from .basic_syntax_reteach_rule import CARGO_TOML_PACKAGE_NAME_RE
from .code_block import _is_fence_close, _parse_fence_open
from .is_miri_compile import _FN_DECL_RE, _FN_QUALIFIER_WORDS, _find_matching_brace


def _has_test_attribute(
    code: str,
    decl_start: int,
    literal_ranges: List[Tuple[int, int]],
) -> bool:
    """Return True if the function declaration at `decl_start` is preceded by a `#[test]` attribute."""
    def _in_literal(pos: int) -> bool:
        for start, end in literal_ranges:
            if start <= pos < end:
                return True
            if start > pos:
                break
        return False

    idx = decl_start
    while idx > 0:
        while idx > 0 and code[idx - 1].isspace():
            idx -= 1
        if idx == 0:
            break

        if code[idx - 1] == "]":
            depth = 1
            scan = idx - 2
            while scan >= 0 and depth > 0:
                if not _in_literal(scan):
                    if code[scan] == "]":
                        depth += 1
                    elif code[scan] == "[":
                        depth -= 1
                scan -= 1
            if depth != 0:
                break
            open_bracket = scan + 1
            hash_pos = open_bracket - 1
            while hash_pos >= 0 and code[hash_pos].isspace():
                hash_pos -= 1
            if hash_pos < 0 or code[hash_pos] != "#":
                break
            attr_body = code[open_bracket + 1 : idx - 1]
            if TEST_ATTR_NAME_RE.match(attr_body):
                return True
            idx = hash_pos
            continue

        if code[idx - 1] == ")":
            depth = 1
            scan = idx - 2
            while scan >= 0 and depth > 0:
                if not _in_literal(scan):
                    if code[scan] == ")":
                        depth += 1
                    elif code[scan] == "(":
                        depth -= 1
                scan -= 1
            if depth != 0:
                break
            before_paren = scan + 1
            while before_paren > 0 and code[before_paren - 1].isspace():
                before_paren -= 1
            if (
                before_paren >= 3
                and code[before_paren - 3 : before_paren] == "pub"
                and (
                    before_paren == 3
                    or not (code[before_paren - 4].isalnum() or code[before_paren - 4] == "_")
                )
            ):
                idx = before_paren - 3
                continue
            break

        if code[idx - 1] == '"':
            matched_lit = None
            for start, end in literal_ranges:
                if end == idx:
                    matched_lit = start
                    break
            if matched_lit is not None:
                idx = matched_lit
                continue
            break

        matched_qual = False
        for kw in _FN_QUALIFIER_WORDS:
            kw_len = len(kw)
            if idx >= kw_len and code[idx - kw_len : idx] == kw:
                before = idx - kw_len - 1
                if before < 0 or not (code[before].isalnum() or code[before] == "_"):
                    idx -= kw_len
                    matched_qual = True
                    break
        if matched_qual:
            continue

        break

    return False


_FN_SIG_DELIM_RE = re.compile(r"[()\[\]<>;{]")


@functools.lru_cache(maxsize=2048)
def _extract_fn_decl_and_body_spans_cached(
    code: str,
) -> Tuple[Tuple[str, int, int, int], ...]:
    """Cached immutable implementation of `_extract_fn_decl_and_body_spans`."""
    masked = lex_rust2024_via_audit(code).masked_code
    n = len(masked)
    sig_search = _FN_SIG_DELIM_RE.search

    spans: List[Tuple[str, int, int, int]] = []
    for m in _FN_DECL_RE.finditer(masked):
        fn_name = m.group(1)
        scan = m.end()
        paren_depth = 0
        angle_depth = 0
        bracket_depth = 0
        saw_params = False
        brace_idx: Optional[int] = None
        while scan < n:
            sm = sig_search(masked, scan)
            if sm is None:
                break
            tok_start = sm.start()
            tok_end = sm.end()
            ch = masked[tok_start]
            if ch == "(":
                paren_depth += 1
                saw_params = True
                scan = tok_end
            elif ch == ")":
                if paren_depth > 0:
                    paren_depth -= 1
                scan = tok_end
            elif ch == "[":
                bracket_depth += 1
                scan = tok_end
            elif ch == "]":
                if bracket_depth > 0:
                    bracket_depth -= 1
                scan = tok_end
            elif ch == "<":
                if paren_depth == 0 and bracket_depth == 0:
                    angle_depth += 1
                scan = tok_end
            elif ch == ">":
                if paren_depth == 0 and bracket_depth == 0:
                    if tok_start > 0 and masked[tok_start - 1] == "-":
                        pass
                    elif angle_depth > 0:
                        angle_depth -= 1
                scan = tok_end
            elif ch == ";":
                if paren_depth == 0 and bracket_depth == 0 and angle_depth == 0 and saw_params:
                    break
                scan = tok_end
            elif ch == "{":
                if paren_depth == 0 and bracket_depth == 0 and angle_depth == 0 and saw_params:
                    brace_idx = tok_start
                    break
                scan = tok_end
        if brace_idx is not None:
            close_idx = _find_matching_brace(code, brace_idx)
            if close_idx is not None:
                spans.append((fn_name, m.start(), brace_idx, close_idx + 1))
    return tuple(spans)


def _extract_fn_decl_and_body_spans(code: str) -> List[Tuple[str, int, int, int]]:
    """Extract `(fn_name, decl_start, body_start, body_end)` spans for Rust function definitions."""
    return list(_extract_fn_decl_and_body_spans_cached(code))


def _extract_fn_body_spans(code: str) -> List[Tuple[str, int, int]]:
    """Extract `(fn_name, body_start, body_end)` spans for Rust function definitions in comment-stripped code."""
    return [
        (fn_name, body_start, body_end)
        for fn_name, _, body_start, body_end in _extract_fn_decl_and_body_spans(code)
    ]


def _mask_spans(text: str, spans: List[Tuple[int, int]]) -> str:
    """Replace non-newline characters in the given `(start, end)` spans with spaces."""
    if not spans:
        return text
    masked = list(text)
    for start, end in spans:
        for idx in range(start, end):
            if masked[idx] != "\n":
                masked[idx] = " "
    return "".join(masked)


def _skip_balanced_delims(code: str, start_idx: int, open_ch: str, close_ch: str) -> Optional[int]:
    """Return index immediately after matching `close_ch` for `open_ch` at `start_idx`, or None."""
    if start_idx >= len(code) or code[start_idx] != open_ch:
        return None
    depth = 0
    for idx in range(start_idx, len(code)):
        ch = code[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return idx + 1
    return None


def _split_top_level_commas(body: str) -> List[str]:
    """Split a struct field list by top-level commas (ignoring commas inside `<>`, `()`, `[]`, `{}`)."""
    parts: List[str] = []
    depth_angle = 0
    depth_paren = 0
    depth_bracket = 0
    depth_brace = 0
    start = 0
    for idx, ch in enumerate(body):
        if ch == "<":
            depth_angle += 1
        elif ch == ">" and depth_angle > 0:
            depth_angle -= 1
        elif ch == "(":
            depth_paren += 1
        elif ch == ")" and depth_paren > 0:
            depth_paren -= 1
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]" and depth_bracket > 0:
            depth_bracket -= 1
        elif ch == "{":
            depth_brace += 1
        elif ch == "}" and depth_brace > 0:
            depth_brace -= 1
        elif (
            ch == ","
            and depth_angle == 0
            and depth_paren == 0
            and depth_bracket == 0
            and depth_brace == 0
        ):
            parts.append(body[start:idx])
            start = idx + 1
    parts.append(body[start:])
    return parts


def _extract_brace_body(code: str, open_brace_idx: int) -> Optional[str]:
    """Return the substring inside balanced `{ ... }` starting at `open_brace_idx`."""
    close_idx = _find_matching_brace(code, open_brace_idx)
    if close_idx is None:
        return None
    return code[open_brace_idx + 1 : close_idx]


def _crate_package_name(crate_dir: pathlib.Path) -> str:
    """Return `[package] name` from `crate_dir/Cargo.toml`, falling back to `crate_dir.name`."""
    manifest = crate_dir / "Cargo.toml"
    if manifest.is_file():
        text = snapshot_read_text(manifest)
        pkg_section = re.search(r"(?ms)^\[package\]\s*(.*?)(?:^\[|\Z)", text)
        if pkg_section:
            m = CARGO_TOML_PACKAGE_NAME_RE.search(pkg_section.group(1))
            if m:
                return m.group(1)
    return crate_dir.name


def _parse_workspace_members(manifest_path: pathlib.Path) -> Optional[List[str]]:
    """Parse `[workspace] members = [...]` from a Cargo.toml manifest using stdlib regex."""
    if not manifest_path.is_file():
        return None
    text = snapshot_read_text(manifest_path)
    ws_section = re.search(r"(?ms)^\[workspace\]\s*(.*?)(?:^\[|\Z)", text)
    if not ws_section:
        return None
    members_m = re.search(r"(?s)\bmembers\s*=\s*\[(.*?)\]", ws_section.group(1))
    if not members_m:
        return None
    body = re.sub(r"#[^\n]*", "", members_m.group(1))
    return re.findall(r'"([^"]+)"', body)


ROOT_MANIFEST_PARENT_RE = re.compile(r"--manifest-path(?:\s+|=)\.\./")


PARENT_EXAMPLES_SCRIPT_RE = re.compile(r"(?:^|[\s`&;|(])\.\./examples/[^\s`'\")]+\.sh\b")


LEVEL_CD_INSTRUCTION_RE = re.compile(r"\bcd\s+level-\d{2}(?:-[A-Za-z0-9_-]+)?\b")


TEST_ATTR_LINE_RE = re.compile(
    r"^\s*#\[\s*(?:::)?(?:[A-Za-z_][A-Za-z0-9_]*::)*test\s*(?:\([^)]*\))?\s*\]",
    re.M,
)


ARABIC_EXERCISE_COUNT_RE = re.compile(r"(\d+)\s+(?:تمرينًا|تمارين|تمرين|اختبارًا|اختبارات|اختبار)")


ADDITIVE_AFTER_COUNT_RE = re.compile(
    r"^\s*\+\s*[^|)\n]*(?:\bdrills\b|\bmilestone\b)", re.IGNORECASE
)


ADDITIVE_CLAUSE_LINE_RE = re.compile(
    r"(?:(?:إضافةً|بالإضافة)\s+إلى[^\n]*(?:\bmilestone\b|\bdrills\b|مشروع المرحلة)"
    r"|الاختبارات\s+الـ\s*\d+\s+واختبارات\s+مشروع\s+المرحلة)",
    re.IGNORECASE,
)


ZERO_DEPENDENCY_CLAIM_RE = re.compile(
    r"(?:صفر\s+تبعيات|بدون\s+تبعيات|zero[- ]dependenc(?:y|ies))", re.IGNORECASE
)


ZERO_DEP_RUNTIME_SCOPE_RE = re.compile(
    r"(?:وقت\s+التشغيل|\[dependencies\]|runtime\s+(?:zero[- ]dependenc|dependenc|\[dependencies\])|zero\s+runtime\s+dependenc)",
    re.IGNORECASE,
)


ZERO_DEP_DEFAULT_SCOPE_RE = re.compile(
    r"(?:وقت\s+التشغيل|\[dependencies\]|runtime\s+(?:zero[- ]dependenc|dependenc|\[dependencies\])|zero\s+runtime\s+dependenc"
    r"|افتراضي|الوضع الافتراضي|default\s+(?:mode|build|offline)|cfg\(loom\)|--cfg(?:=|\s+)loom|\bloom\b)",
    re.IGNORECASE,
)


EX_CRATE_NAME_RE = re.compile(r"\bex-\d{2}-[A-Za-z0-9_-]+\b")


ALL_MILESTONE_COVERAGE_RE = re.compile(
    r"(?:جميع\s+(?:الحزم|المختبرات)|كل\s+(?:الحزم|المختبرات)|all\s+\d+\s+(?:exercise\s+)?crates)",
    re.IGNORECASE,
)


EX_CRATE_LEVEL_RE = re.compile(r"^ex-(\d{2})-")


CARGO_PACKAGE_ARG_RE = re.compile(r"(?:^|\s)(?:-p|--package)(?:\s+|=)([A-Za-z0-9_-]+)")


MARKDOWN_LINK_TARGET_SUB_RE = re.compile(r"\]\([^)]*\)")


_WAVE2_STATE_BOUND_RE = re.compile(
    r":\s*[^,>{;]*\b(?:[A-Za-z_][A-Za-z0-9_]*State|(?:sealed|private)::Sealed)\b"
)


def _find_matching_angle(code: str, open_lt_idx: int) -> Optional[int]:
    """Return index of matching `>` for `code[open_lt_idx] == '<'`, ignoring `->` arrows."""
    n = len(code)
    if open_lt_idx < 0 or open_lt_idx >= n or code[open_lt_idx] != "<":
        return None
    depth = 1
    i = open_lt_idx + 1
    while i < n:
        ch = code[i]
        if ch == "<":
            depth += 1
        elif ch == ">":
            if i > 0 and code[i - 1] == "-":
                i += 1
                continue
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _find_matching_paren_end(masked: str, open_paren_idx: int) -> Optional[int]:
    """Return index immediately after the matching `)` for `masked[open_paren_idx] == '('`."""
    depth = 0
    n = len(masked)
    i = open_paren_idx
    while i < n:
        ch = masked[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _mask_rust_strings_and_comments(code: str) -> str:
    """Replace Rust comments, string literals, and char literals with spaces (preserving newlines)."""
    return lex_rust2024_via_audit(code).masked_code


def strip_fenced_blocks_for_links(text: str) -> List[Tuple[int, str]]:
    """Return (line_no, line_text) pairs outside fenced code blocks."""
    result: List[Tuple[int, str]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for idx, line in enumerate(text.splitlines(), 1):
        if not in_fence:
            opened = _parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                continue
            result.append((idx, line))
        else:
            if _is_fence_close(line, fence_char, fence_len):
                in_fence = False
    return result


RUSTC_ERROR_CODE_RE = re.compile(r"\bE\d{4}\b")


RUSTC_EMITTED_ERROR_CODE_RE = re.compile(r"error\[(E\d{4})\]")


DOCTEST_FN_MAIN_RE = re.compile(r"^\s*(?:pub\s+)?(?:async\s+)?fn\s+main\s*\(", re.M)
