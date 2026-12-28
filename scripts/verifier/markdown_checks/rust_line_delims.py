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
