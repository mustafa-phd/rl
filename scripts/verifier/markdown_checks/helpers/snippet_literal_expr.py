"""Recursive pure-literal and constant arithmetic/bitwise expression recognizer."""

from __future__ import annotations

import re
from typing import Optional, Tuple

__all__ = ["is_pure_literal_expr"]

_PURE_LITERAL_RE = re.compile(
    r"^(?:"
    r"true|false|\(\s*\)"
    r"|-?\d[\d_]*(?:\.[\d_]+)?(?:[eE][+-]?\d+)?(?:[iu](?:8|16|32|64|128|size)|f(?:32|64))?"
    r"|0[xXoObB][0-9a-fA-F_]+(?:[iu](?:8|16|32|64|128|size))?"
    r'|b?"(?:\\.|[^"\\])*"'
    r"|b?'(?:\\.|[^'\\])*'"
    r'|r#*"[\s\S]*?"#*'
    r")$"
)
_CONST_BINOPS_2 = ("<<", ">>")
_CONST_BINOPS_1 = ("+", "-", "*", "/", "%", "&", "|", "^")


def _strip_outer_parens(expr: str) -> str:
    s = " ".join(expr.split())
    while len(s) >= 2 and s[0] == "(" and s[-1] == ")":
        depth = 0
        wraps = True
        for i, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i != len(s) - 1:
                    wraps = False
                    break
        if wraps and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _split_top_level_const_binop(s: str) -> Optional[Tuple[str, str]]:
    """Split `s` on the first top-level constant arithmetic/bitwise binary operator."""
    dp = db = dc = 0
    in_str = False
    n = len(s)
    i = 0
    while i < n:
        ch = s[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            i += 1
            continue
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
        elif dp == 0 and db == 0 and dc == 0 and i > 0:
            two = s[i : i + 2]
            if two in _CONST_BINOPS_2 and (i + 2 >= n or s[i + 2] != "="):
                lhs, rhs = s[:i].strip(), s[i + 2 :].strip()
                if lhs and rhs:
                    return lhs, rhs
            elif ch in _CONST_BINOPS_1:
                prev_ch = s[i - 1]
                next_ch = s[i + 1] if i + 1 < n else ""
                if (
                    next_ch in ("=", ch, ">")
                    or prev_ch in ("=", "!", "<", ">", "+", "-", "*", "/", "%", "&", "|", "^", "e", "E")
                ):
                    i += 1
                    continue
                lhs, rhs = s[:i].strip(), s[i + 1 :].strip()
                if lhs and rhs:
                    return lhs, rhs
        i += 1
    return None


def _split_top_level_items(inner: str) -> list[str]:
    parts: list[str] = []
    start = dp = db = dc = 0
    for idx, ch in enumerate(inner):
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
        elif ch == "," and dp == 0 and db == 0 and dc == 0:
            parts.append(inner[start:idx].strip())
            start = idx + 1
    tail = inner[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def is_pure_literal_expr(expr: str) -> bool:
    """Return True if `expr` is a pure literal or constant unary/binary/tuple/array expression over literals."""
    s = _strip_outer_parens(expr)
    if not s:
        return True
    if _PURE_LITERAL_RE.fullmatch(s):
        return True
    if s.startswith("&mut ") and is_pure_literal_expr(s[5:]):
        return True
    if s[0] in ("!", "-", "+", "&", "*") and len(s) > 1 and is_pure_literal_expr(s[1:]):
        return True
    split = _split_top_level_const_binop(s)
    if split is not None:
        return is_pure_literal_expr(split[0]) and is_pure_literal_expr(split[1])
    if (s.startswith("[") and s.endswith("]")) or (s.startswith("(") and s.endswith(")")):
        inner = s[1:-1].strip()
        if not inner:
            return True
        items = _split_top_level_items(inner)
        if items and all(is_pure_literal_expr(it) for it in items):
            return True
    return False
