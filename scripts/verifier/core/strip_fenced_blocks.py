"""Submodule `strip_fenced_blocks` for `verifier.core`."""

from __future__ import annotations

import pathlib
import re
from typing import Callable, List, Optional, Tuple, TypeVar
from verifier.snapshot import get_active_snapshot, snapshot_is_file, snapshot_read_text

from .basic_syntax_reteach_rule import CARGO_TOML_PACKAGE_NAME_RE
from .code_block import is_fence_close, parse_fence_open
from .constants_and_patterns import TEST_ATTR_NAME_RE
from .is_miri_compile import FN_QUALIFIER_WORDS

LEVEL06_SHARED_CRATE_HINTS: Tuple[str, ...] = (
    "authority-primitives",
    "graphql-guard-primitives",
    "idempotency-primitives",
    "media-primitives",
    "redact-primitives",
    "secret-primitives",
    "session-primitives",
    "token-primitives",
    "ttl-store",
)


def has_test_attribute(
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
        for kw in FN_QUALIFIER_WORDS:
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


def mask_spans(text: str, spans: List[Tuple[int, int]]) -> str:
    """Replace non-newline characters in the given `(start, end)` spans with spaces."""
    if not spans:
        return text
    masked = list(text)
    for start, end in spans:
        for idx in range(start, end):
            if masked[idx] != "\n":
                masked[idx] = " "
    return "".join(masked)


def skip_balanced_delims(code: str, start_idx: int, open_ch: str, close_ch: str) -> Optional[int]:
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


def split_top_level_commas(body: str, *, track_angles: bool = True) -> List[str]:
    """Split `body` on commas at delimiter depth 0 (`()`, `[]`, `{}`, and optionally `<>`)."""
    parts: List[str] = []
    depth_angle = 0
    depth_paren = 0
    depth_bracket = 0
    depth_brace = 0
    start = 0
    for idx, ch in enumerate(body):
        if track_angles and ch == "<":
            depth_angle += 1
        elif track_angles and ch == ">":
            if idx > 0 and body[idx - 1] == "-":
                continue
            if depth_angle > 0:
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


def split_top_level_commas_paired(
    raw: str,
    masked: str,
    *,
    track_angles: bool = False,
) -> List[Tuple[str, str]]:
    """Split `(raw, masked)` on top-level commas respecting balanced delimiters in `masked`."""
    parts: List[Tuple[str, str]] = []
    start = 0
    depth_angle = depth_paren = depth_bracket = depth_brace = 0
    for idx, ch in enumerate(masked):
        if track_angles and ch == "<":
            depth_angle += 1
        elif track_angles and ch == ">":
            if idx > 0 and masked[idx - 1] == "-":
                continue
            if depth_angle > 0:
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
            parts.append((raw[start:idx].strip(), masked[start:idx].strip()))
            start = idx + 1
    tail_r, tail_m = raw[start:].strip(), masked[start:].strip()
    if tail_r or tail_m:
        parts.append((tail_r, tail_m))
    return parts


def crate_package_name(crate_dir: pathlib.Path) -> str:
    """Return `[package] name` from `crate_dir/Cargo.toml`, falling back to `crate_dir.name`."""
    manifest = crate_dir / "Cargo.toml"
    if snapshot_is_file(manifest):
        text = snapshot_read_text(manifest)
        pkg_section = re.search(r"(?ms)^\[package\]\s*(.*?)(?:^\[|\Z)", text)
        if pkg_section:
            m = CARGO_TOML_PACKAGE_NAME_RE.search(pkg_section.group(1))
            if m:
                return m.group(1)
    return crate_dir.name


def parse_workspace_members(manifest_path: pathlib.Path) -> Optional[List[str]]:
    """Parse `[workspace] members = [...]` from a Cargo.toml manifest using stdlib regex."""
    if not snapshot_is_file(manifest_path):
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


WAVE2_STATE_BOUND_RE = re.compile(
    r":\s*[^,>{;]*\b(?:[A-Za-z_][A-Za-z0-9_]*State|(?:sealed|private)::Sealed)\b"
)


def find_matching_angle(code: str, open_lt_idx: int) -> Optional[int]:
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


def find_matching_paren_end(masked: str, open_paren_idx: int) -> Optional[int]:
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


def _strip_fenced_blocks_raw(text: str) -> Tuple[Tuple[int, str], ...]:
    """Parse non-fenced `(line_no, line_text)` pairs into an immutable tuple."""
    result: List[Tuple[int, str]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for idx, line in enumerate(text.splitlines(), 1):
        if not in_fence:
            opened = parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                continue
            result.append((idx, line))
        else:
            if is_fence_close(line, fence_char, fence_len):
                in_fence = False
    return tuple(result)


def strip_fenced_blocks_for_links(text: str, *, is_markdown: bool = True) -> List[Tuple[int, str]]:
    """Return (line_no, line_text) pairs outside fenced code blocks."""
    if not is_markdown:
        return list(enumerate(text.splitlines(), 1))
    if "```" not in text and "~~~" not in text:
        return list(enumerate(text.splitlines(), 1))
    snap = get_active_snapshot()
    if snap is not None:
        return list(snap.get_parsed_markdown_for_text(text).non_fenced_lines)
    return list(_strip_fenced_blocks_raw(text))


RUSTC_ERROR_CODE_RE = re.compile(r"\bE\d{4}\b")


RUSTC_EMITTED_ERROR_CODE_RE = re.compile(r"error\[(E\d{4})\]")


_BlockItemT = TypeVar("_BlockItemT")


def flush_block_buffer(
    buf: List[_BlockItemT],
    on_flush: Callable[[List[_BlockItemT]], None],
) -> None:
    """Invoke `on_flush(list(buf))` when `buf` is non-empty, then clear `buf` in place."""
    if buf:
        items = list(buf)
        buf.clear()
        on_flush(items)


DOCTEST_FN_MAIN_RE = re.compile(r"^\s*(?:pub\s+)?(?:async\s+)?fn\s+main\s*\(", re.M)
