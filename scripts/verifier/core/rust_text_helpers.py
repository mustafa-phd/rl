"""Shared balanced-delimiter Rust text helpers, level normalization, and demo markers."""

from __future__ import annotations

import re
from typing import Iterable, List, Optional, Set, Tuple

from .basic_syntax_reteach_rule import SECURITY_DRIFT_LINT_ALLOW_RE
from .shared_patterns import VULNERABLE_DEMO_MARKER_RE
from .strip_fenced_blocks import split_top_level_commas

_LEVEL_PREFIX_NORM_RE = re.compile(r"^(?:level-)?(\d+)(?:-.*)?$")
_LEADING_VULNERABLE_COMMENT_RE = VULNERABLE_DEMO_MARKER_RE
_STRUCT_DECL_RE = re.compile(r"\bstruct\s+([A-Za-z_]\w*)\b")
_PUB_FIELD_PREFIX_RE = re.compile(r"^pub(?:\s*\([^)]*\)\s*|\s+)")
_COPY_CLONE_DERIVE_RE = re.compile(
    r"(?:#\s*\[\s*|,\s*)derive\s*\([^)]*\b(?:Copy|Clone)\b[^)]*\)",
    re.S,
)
_CLOSING_DELIM = {"(": ")", "[": "]", "{": "}", "<": ">"}


def skip_balanced(text: str, pos: int, open_ch: str, close_ch: str) -> int:
    """Return index after matching `close_ch` starting at `pos` (`text[pos] == open_ch`), or -1."""
    depth = 0
    for idx in range(pos, len(text)):
        ch = text[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch and not (close_ch == ">" and idx > 0 and text[idx - 1] == "-"):
            depth -= 1
            if depth == 0:
                return idx + 1
    return -1


def extract_braced_span(text: str, start: int) -> Optional[str]:
    """Return the brace-balanced `{ ... }` block starting at or after `start`, or None."""
    brace_open = text.find("{", start)
    if brace_open == -1:
        return None
    end = skip_balanced(text, brace_open, "{", "}")
    return text[brace_open:end] if end != -1 else None


def extract_fn_sig_and_body(masked: str, fn_end: int) -> Tuple[Optional[str], Optional[str]]:
    """From end of `fn <name>`, skip optional `<...>` generics, return `(params, body_or_None)`."""
    n, idx = len(masked), fn_end
    while idx < n and masked[idx].isspace():
        idx += 1
    if idx < n and masked[idx] == "<":
        idx = skip_balanced(masked, idx, "<", ">")
        if idx == -1:
            return None, None
        while idx < n and masked[idx].isspace():
            idx += 1
    if idx >= n or masked[idx] != "(":
        return None, None
    p_end = skip_balanced(masked, idx, "(", ")")
    if p_end == -1:
        return None, None
    params, p_d, b_d, a_d = masked[idx + 1 : p_end - 1], 0, 0, 0
    for cur in range(p_end, n):
        ch = masked[cur]
        if ch in "([<":
            p_d, b_d, a_d = p_d + (ch == "("), b_d + (ch == "["), a_d + (ch == "<")
        elif ch in ")]>" and not (ch == ">" and cur > 0 and masked[cur - 1] == "-"):
            p_d = max(0, p_d - (ch == ")"))
            b_d = max(0, b_d - (ch == "]"))
            a_d = max(0, a_d - (ch == ">"))
        elif p_d == 0 and b_d == 0 and a_d == 0 and ch in ";{":
            return params, (extract_braced_span(masked, cur) if ch == "{" else None)
    return params, None


def extract_all_fn_bodies(masked: str, fn_name: str) -> List[str]:
    """Extract all `{ ... }` bodies of `fn <fn_name>(...)` from masked Rust source."""
    return [
        body
        for m in re.finditer(rf"\bfn\s+{re.escape(fn_name)}\b", masked)
        if (body := extract_fn_sig_and_body(masked, m.end())[1]) is not None
    ]


def normalize_level_prefixes(levels: Iterable[str]) -> Set[str]:
    """Normalize level tokens (`10`, `level-10`, `level-10-os-nostd-and-ebpf`) to `level-NN`."""
    normalized: Set[str] = set()
    for raw in levels:
        tok = raw.strip().lower()
        if not tok:
            continue
        m = _LEVEL_PREFIX_NORM_RE.match(tok)
        normalized.add(f"level-{int(m.group(1)):02d}" if m else tok)
    return normalized


def has_leading_vulnerable_marker(body: str, *, include_allow_comment: bool = False) -> bool:
    """Return True if leading header comments mark a near-miss or vulnerable demo block."""
    for raw_line in body.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if not stripped.startswith("//"):
            return False
        if _LEADING_VULNERABLE_COMMENT_RE.match(stripped):
            return True
        if include_allow_comment and SECURITY_DRIFT_LINT_ALLOW_RE.match(stripped):
            return True
    return False


def strip_leading_rust_attrs(field_text: str) -> str:
    s = field_text.lstrip()
    while s.startswith("#["):
        end = skip_balanced(s, 1, "[", "]")
        if end == -1:
            break
        s = s[end:].lstrip()
    return s


_strip_leading_rust_attrs = strip_leading_rust_attrs


def _field_has_pub_visibility(field_text: str) -> bool:
    s = _strip_leading_rust_attrs(field_text)
    if not s:
        return False
    return bool(_PUB_FIELD_PREFIX_RE.match(s))


def find_struct_pub_fields(
    masked: str,
    target_names: Optional[Set[str]] = None,
    *,
    tuple_only: bool = False,
) -> List[Tuple[str, str, str]]:
    """Find structs in masked Rust that expose any `pub` / `pub(...)` field.

    Handles `pub`, `pub(crate)`, and private structs, generic `<T>` parameters,
    nested tuples, unit types `()`, and `pub(crate)[T; N]` field syntax.
    Returns `(struct_name, kind, body_inner)` where `kind` is `'tuple'` or `'braced'`.
    """
    hits: List[Tuple[str, str, str]] = []
    n = len(masked)
    for m in _STRUCT_DECL_RE.finditer(masked):
        name = m.group(1)
        if target_names is not None and name not in target_names:
            continue
        pos = m.end()
        while pos < n and masked[pos].isspace():
            pos += 1
        if pos < n and masked[pos] == "<":
            pos = skip_balanced(masked, pos, "<", ">")
            if pos == -1:
                continue
            while pos < n and masked[pos].isspace():
                pos += 1
        if pos >= n:
            continue
        if masked[pos] == "(":
            end = skip_balanced(masked, pos, "(", ")")
            if end == -1:
                continue
            inner = masked[pos + 1 : end - 1]
            if any(_field_has_pub_visibility(f) for f in split_top_level_commas(inner)):
                hits.append((name, "tuple", inner))
            continue
        if tuple_only:
            continue
        # Skip optional `where ...` clause before `{`
        if masked[pos:].startswith("where") and (pos + 5 == n or not masked[pos + 5].isalnum()):
            p_d = b_d = a_d = 0
            cur = pos + 5
            while cur < n:
                ch = masked[cur]
                if ch in "([<":
                    p_d, b_d, a_d = p_d + (ch == "("), b_d + (ch == "["), a_d + (ch == "<")
                elif ch in ")]>" and not (ch == ">" and cur > 0 and masked[cur - 1] == "-"):
                    p_d, b_d, a_d = max(0, p_d - (ch == ")")), max(0, b_d - (ch == "]")), max(0, a_d - (ch == ">"))
                elif p_d == 0 and b_d == 0 and a_d == 0 and ch in "{;":
                    pos = cur
                    break
                cur += 1
        if pos < n and masked[pos] == "{":
            end = skip_balanced(masked, pos, "{", "}")
            if end == -1:
                continue
            inner = masked[pos + 1 : end - 1]
            if any(_field_has_pub_visibility(f) for f in split_top_level_commas(inner)):
                hits.append((name, "braced", inner))
    return hits


def has_copy_or_clone(masked: str, sym_idx: object, type_name: str) -> bool:
    """Return True if `type_name` implements or derives `Copy` or `Clone` outside `#[cfg(test)]`."""
    if any(
        not imp.in_cfg_test
        and imp.trait_name in ("Copy", "Clone")
        and imp.self_ty.split("<", 1)[0].rsplit("::", 1)[-1].strip() == type_name
        for imp in sym_idx.impls
    ):
        return True
    attr_pat = re.compile(
        rf"((?:#\s*\[[^\]]*\]\s*)+)(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+{re.escape(type_name)}\b",
        re.S,
    )
    return any(_COPY_CLONE_DERIVE_RE.search(m.group(1)) for m in attr_pat.finditer(masked))


def has_public_fields(sym_idx: object, type_name: str) -> bool:
    """Return True if any non-`#[cfg(test)]` struct named `type_name` has a non-private field."""
    return any(
        f.visibility != "private"
        for st in sym_idx.structs
        if not st.in_cfg_test and st.name == type_name
        for f in st.fields
    )


def scan_to_top_level_semi(masked: str, start: int) -> int:
    """Return the index of the first `;` at `()`/`[]`/`{}` depth 0 from `start`, or `len(masked)`."""
    dp = db = dc = 0
    for idx in range(start, len(masked)):
        ch = masked[idx]
        if ch == "(":
            dp += 1
        elif ch == ")" and dp > 0:
            dp -= 1
        elif ch == "[":
            db += 1
        elif ch == "]" and db > 0:
            db -= 1
        elif ch == "{":
            dc += 1
        elif ch == "}" and dc > 0:
            dc -= 1
        elif ch == ";" and dp == 0 and db == 0 and dc == 0:
            return idx
    return len(masked)


def find_matching_delim(
    text: str,
    start: int,
    open_ch: str,
    close_ch: Optional[str] = None,
) -> int:
    """Return index of matching `close_ch` starting at `text[start] == open_ch`, or -1."""
    closing = close_ch if close_ch is not None else _CLOSING_DELIM[open_ch]
    depth = 0
    for idx in range(start, len(text)):
        ch = text[idx]
        if ch == open_ch:
            depth += 1
        elif ch == closing:
            depth -= 1
            if depth == 0:
                return idx
    return -1


def preceding_attr_block(code: str, item_start: int) -> str:
    """Return the contiguous `#[...]` attribute text immediately preceding `item_start`."""
    last_nl = code.rfind("\n", 0, item_start)
    same_line_prefix = code[last_nl + 1 : item_start]
    sep_pos = max(same_line_prefix.rfind(";"), same_line_prefix.rfind("}"))
    if sep_pos != -1:
        return same_line_prefix[sep_pos + 1 :]
    prefix_lines = code[:item_start].splitlines()
    if last_nl != item_start - 1 and prefix_lines:
        prefix_lines = prefix_lines[:-1]
    collected: List[str] = []
    for line in reversed(prefix_lines):
        stripped = line.strip()
        if not stripped:
            continue
        if (
            (stripped.startswith("#[") or stripped.startswith("]"))
            and not stripped.endswith(";")
            and not stripped.endswith("}")
        ):
            collected.append(stripped)
            continue
        if collected and not stripped.endswith(";") and not stripped.endswith("}"):
            collected.append(stripped)
            continue
        break
    return "\n".join(reversed(collected)) + "\n" + same_line_prefix

