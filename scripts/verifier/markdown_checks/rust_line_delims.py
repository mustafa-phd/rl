"""Delimiter and `macro_rules!` matcher-span helpers for `verifier.markdown_checks`."""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

_SINGLE_LINE_MACRO_RULES_PREFIX_RE = re.compile(r"^macro_rules!\s+[A-Za-z_]\w*")


def _find_matching_delim(text: str, start: int, open_ch: str, close_ch: str) -> int:
    """Find matching closing delimiter index starting at `text[start] == open_ch`."""
    depth = 0
    for idx in range(start, len(text)):
        ch = text[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return idx
    return -1


def _find_top_level_brace_span(text: str, start: int) -> Optional[Tuple[int, int]]:
    """Find the first `{ ... }` span at `()`/`[]`/`<>` depth 0 starting at `start`."""
    depths = [0, 0, 0]
    for i in range(start, len(text)):
        ch = text[i]
        if ch in "([<":
            depths["([<".index(ch)] += 1
        elif ch in ")]>":
            if ch == ">" and i > 0 and text[i - 1] in ("-", "="):
                continue
            k = ")]>".index(ch)
            depths[k] = max(0, depths[k] - 1)
        elif ch == "{" and depths == [0, 0, 0]:
            close_idx = _find_matching_delim(text, i, "{", "}")
            return (i, close_idx) if close_idx > i else None
        elif ch == ";" and depths == [0, 0, 0]:
            return None
    return None


def _find_macro_matcher_spans(s: str) -> List[Tuple[int, int]]:
    """Return `(start, end)` spans of `macro_rules!` delimited token matchers preceding `=>`."""
    if "=>" not in s:
        return []
    spans: List[Tuple[int, int]] = []
    close_for = {"(": ")", "[": "]", "{": "}"}
    m_mac = _SINGLE_LINE_MACRO_RULES_PREFIX_RE.match(s)
    if not m_mac:
        pos = len(s) - len(s.lstrip())
        if pos < len(s) and s[pos] in close_for:
            m_end = _find_matching_delim(s, pos, s[pos], close_for[s[pos]])
            if m_end > pos and s[m_end + 1 :].lstrip().startswith("=>"):
                spans.append((pos, m_end + 1))
        return spans
    pos = m_mac.end() + (len(s[m_mac.end() :]) - len(s[m_mac.end() :].lstrip()))
    if pos >= len(s) or s[pos] not in close_for:
        return spans
    body_end = _find_matching_delim(s, pos, s[pos], close_for[s[pos]])
    idx = pos + 1
    while idx < body_end:
        while idx < body_end and s[idx].isspace():
            idx += 1
        if idx >= body_end or s[idx] not in close_for:
            break
        m_end = _find_matching_delim(s, idx, s[idx], close_for[s[idx]])
        after = m_end + 1
        while after < body_end and s[after].isspace():
            after += 1
        if m_end <= idx or m_end >= body_end or s[after : after + 2] != "=>":
            break
        spans.append((idx, m_end + 1))
        after += 2
        while after < body_end and s[after].isspace():
            after += 1
        if after >= body_end or s[after] not in close_for:
            break
        t_end = _find_matching_delim(s, after, s[after], close_for[s[after]])
        idx = (t_end + 1) if t_end > after else body_end
        while idx < body_end and (s[idx].isspace() or s[idx] == ";"):
            idx += 1
    return spans


SINGLE_LINE_RETURN_GUARD_RE = re.compile(
    r"^(?:else\s+)?if\b.+\{\s*(?:return\b|break\b|continue\b|[^}]*(?:;|(?<![=!<>])=(?![=>])|[+\-*/%&|^]=|<<=|>>=))[^}]*\}\s*$"
)
_SINGLE_LINE_IF_PREFIX_RE = re.compile(r"^(?:else\s+)?if\b")
_SINGLE_LINE_IF_CONTROL_RE = re.compile(r"\b(?:return|break|continue)\b")
_SINGLE_LINE_IF_ASSIGN_RE = re.compile(r"(?:<<=|>>=|[+\-*/%&|^]=|(?<![=!<>])=(?![=>]))")
_CHAINED_ASSERT_PREFIX_RE = re.compile(r"\b(debug_assert!|assert!)\s*([(\[{])")


def _find_if_brace_span(s: str, start: int) -> Optional[Tuple[int, int]]:
    """Find the first `{ ... }` block at `()`/`[]` depth 0 (ignoring comparison `<`/`>`)."""
    paren = bracket = 0
    i = start
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "{" and paren == 0 and bracket == 0:
            close = _find_matching_delim(s, i, "{", "}")
            if close > i:
                return (i, close)
            return None
        i += 1
    return None


def _detect_single_line_if_statement(s: str) -> Optional[str]:
    """Reject single-line `if` statements containing return/control-flow, assignments, mutations, or statements."""
    m_if = _SINGLE_LINE_IF_PREFIX_RE.match(s)
    if not m_if:
        return None
    span = _find_if_brace_span(s, m_if.end())
    if span is None:
        if SINGLE_LINE_RETURN_GUARD_RE.match(s):
            return (
                "single-line `if` statement with assignment, mutation, or statement expression is disallowed; "
                "format across multiple readable lines"
            )
        return None
    bodies: List[str] = [s[span[0] + 1 : span[1]]]
    tail = s[span[1] + 1 :].strip()
    if tail:
        if tail.startswith("else"):
            else_span = _find_if_brace_span(tail, 4)
            if else_span is None:
                return None
            bodies.append(tail[else_span[0] + 1 : else_span[1]])
            if tail[else_span[1] + 1 :].strip():
                return None
        else:
            return None
    for body in bodies:
        stripped_body = body.strip()
        if not stripped_body:
            continue
        if re.search(r"\breturn\b", stripped_body):
            return (
                "single-line `if ... { return ... }` guard is disallowed; "
                "format across multiple readable lines"
            )
        if (
            _SINGLE_LINE_IF_CONTROL_RE.search(stripped_body)
            or _SINGLE_LINE_IF_ASSIGN_RE.search(stripped_body)
            or ";" in stripped_body
        ):
            return (
                "single-line `if` statement with assignment, mutation, or statement expression is disallowed; "
                "format across multiple readable lines"
            )
    return None


def _detect_chained_assert_conditions(s: str) -> Optional[str]:
    """Reject single-line `assert!` / `debug_assert!` combining three or more conditions with `&&`."""
    for m in _CHAINED_ASSERT_PREFIX_RE.finditer(s):
        macro_name = m.group(1)
        open_ch = m.group(2)
        close_ch = {"(": ")", "[": "]", "{": "}"}[open_ch]
        open_delim = m.end() - 1
        close_delim = _find_matching_delim(s, open_delim, open_ch, close_ch)
        if close_delim <= open_delim:
            continue
        inner = s[open_delim + 1 : close_delim]
        depths = [0, 0, 0]
        and_count = 0
        i = 0
        n = len(inner)
        while i < n:
            ch = inner[i]
            if ch in "([{":
                depths["([{".index(ch)] += 1
            elif ch in ")]}":
                k = ")]}".index(ch)
                depths[k] = max(0, depths[k] - 1)
            elif depths == [0, 0, 0]:
                if ch == ",":
                    break
                if ch == "&" and i + 1 < n and inner[i + 1] == "&":
                    and_count += 1
                    i += 2
                    continue
            i += 1
        if and_count >= 2:
            return (
                f"chained `{macro_name}` combining {and_count + 1} conditions with `&&` on one line "
                "is disallowed; split into separate assertions or multiple readable lines"
            )
    return None


COHESION_MAX_MONOLITH_LINES = 60


def _verify_rust_block_cohesion_impl(
    file_path: "pathlib.Path",
    text: str,
    repo_root: "pathlib.Path",
    errors: "list[str]",
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Flag main-body Rust fences > 60 lines that combine multiple top-level types, impls, and fns."""
    import pathlib
    from verifier.rust_audit import classify_block, symbol_index_via_audit
    from verifier.snapshot import get_parsed_markdown_doc, is_course_lesson_path, snapshot_rel_posix
    from .short_fn_main import _OPTIONAL_APPENDIX_HEADING_RE, _compute_details_line_flags

    rel = pathlib.PurePosixPath(rel_posix or snapshot_rel_posix(file_path, repo_root))
    if not is_course_lesson_path(rel):
        return
    parsed = get_parsed_markdown_doc(file_path, text)
    appendix_line = next(
        (ln for ln, raw in parsed.non_fenced_lines if _OPTIONAL_APPENDIX_HEADING_RE.match(raw)),
        None,
    )
    in_details = _compute_details_line_flags(parsed.lines)
    for block in parsed.rust_blocks:
        if appendix_line is not None and block.line_no >= appendix_line:
            continue
        if in_details.get(block.line_no, False):
            continue
        expectation, _ = classify_block(block)
        if expectation in ("compile_fail", "runtime_fail"):
            continue
        total_lines = len(block.body.splitlines())
        if total_lines <= COHESION_MAX_MONOLITH_LINES:
            continue
        sym = symbol_index_via_audit(block.body)
        if not sym.parse_ok:
            continue
        t_cnt = len(sym.structs) + len(sym.enums) + len(sym.traits)
        i_cnt = len(sym.impls)
        f_cnt = len(sym.functions)
        if (t_cnt + i_cnt + f_cnt) >= 3 and (t_cnt >= 1 or f_cnt >= 3):
            errors.append(
                f"{rel.as_posix()}:{block.line_no}: rust-block-cohesion lint: main-body Rust block "
                f"({total_lines} lines, {t_cnt} types, {i_cnt} impls, {f_cnt} fns) bundles multiple "
                "top-level concerns past 60 lines; split along natural concept boundaries with "
                "interleaved Arabic prose (no 15-line cap)"
            )


