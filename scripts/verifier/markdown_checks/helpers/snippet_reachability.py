"""AST-aligned reachability filtering, negated tautology detection, and module-path keys for snippet assertions."""

from __future__ import annotations

import re
from typing import List, Optional, Sequence, Tuple

from verifier.core import skip_balanced_delims, split_top_level_commas_paired

from .snippet_literal_expr import is_pure_literal_expr as _is_pure_literal_expr

__all__ = [
    "blank_unreachable_body_spans",
    "check_bool_expr_tautology",
    "compute_fn_mod_paths",
    "normalize_ws",
    "strip_outer_parens",
]

_DELIM_CLOSE = {"(": ")", "[": "]", "{": "}"}
_MATCHES_MACRO_RE = re.compile(r"\bmatches\s*!\s*([(\[{])")
_MOD_BLOCK_RE = re.compile(r"\bmod\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
_IF_FALSE_RE = re.compile(r"\bif\s+(?:\(\s*)*(?:false|!\s*true)(?:\s*\))*\s*\{")
_IF_TRUE_RE = re.compile(r"\bif\s+(?:\(\s*)*(?:true|!\s*false)(?:\s*\))*\s*\{")
_WHILE_FALSE_RE = re.compile(r"\bwhile\s+(?:\(\s*)*(?:false|!\s*true)(?:\s*\))*\s*\{")
_ELSE_KW_RE = re.compile(r"\s*else\b")
_ELSE_IF_RE = re.compile(r"\s*if\b")
_LET_CLOSURE_RE = re.compile(
    r"\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=;{}]+)?=\s*"
    r"(?:(?:async|move|static)\s+)*\|[^|]*\|(?:\s*->\s*[^{;]+)?"
)
_LET_DISCARD_ASYNC_RE = re.compile(r"\blet\s+_\s*(?::[^=;{}]+)?=\s*async(?:\s+move)?\s*\{")
_BARE_CLOSURE_STMT_RE = re.compile(
    r"(?:^|[;{}])\s*(?:(?:async|move|static)\s+)*\|[^|]*\|(?:\s*->\s*[^{;]+)?\s*\{"
)
_RETURN_KW_RE = re.compile(r"\breturn\b")


def normalize_ws(expr: str) -> str:
    return " ".join(expr.split())


def strip_outer_parens(expr: str) -> str:
    s = expr.strip()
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


def _split_top_level_binop(raw: str, masked: str, op: str) -> Optional[Tuple[str, str, str, str]]:
    """Split a binary op `lhs <op> rhs` at top-level delimiter depth."""
    dp = db = dc = i = 0
    op_len, n = len(op), len(masked)
    while i <= n - op_len:
        ch = masked[i]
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
        elif dp == 0 and db == 0 and dc == 0 and masked[i : i + op_len] == op:
            prev_ch = masked[i - 1] if i > 0 else " "
            next_ch = masked[i + op_len] if i + op_len < n else " "
            if op == "==" and (prev_ch in "=!<>:" or next_ch in "=>"):
                i += 1
                continue
            if op in ("<", ">") and (prev_ch in "=<->:" or next_ch in "=<>"):
                i += 1
                continue
            return (
                raw[:i].strip(),
                raw[i + op_len :].strip(),
                masked[:i].strip(),
                masked[i + op_len :].strip(),
            )
        i += 1
    return None


def _check_bool_expr_contradiction(raw_expr: str, masked_expr: str) -> Tuple[bool, str]:
    """Return `(True, reason)` when `raw_expr` is an always-false / constant-only negated expression."""
    raw_expr = strip_outer_parens(normalize_ws(raw_expr))
    masked_expr = strip_outer_parens(normalize_ws(masked_expr))
    if raw_expr in ("false", "!true"):
        return True, f"trivial contradiction `{raw_expr}`"
    if _is_pure_literal_expr(raw_expr):
        return True, f"constant-only expression `{raw_expr}`"
    or_split = _split_top_level_binop(raw_expr, masked_expr, "||")
    if or_split is not None:
        lhs_r, rhs_r, lhs_m, rhs_m = or_split
        l_c, _ = _check_bool_expr_contradiction(lhs_r, lhs_m)
        r_c, _ = _check_bool_expr_contradiction(rhs_r, rhs_m)
        if l_c and r_c:
            return True, f"disjunctive contradiction `{raw_expr}`"
        return False, ""
    and_split = _split_top_level_binop(raw_expr, masked_expr, "&&")
    if and_split is not None:
        lhs_r, rhs_r, lhs_m, rhs_m = and_split
        l_c, _ = _check_bool_expr_contradiction(lhs_r, lhs_m)
        r_c, _ = _check_bool_expr_contradiction(rhs_r, rhs_m)
        if l_c or r_c:
            return True, f"conjunctive contradiction `{raw_expr}`"
        return False, ""
    for op in ("==", "!=", "<=", ">=", "<", ">"):
        split = _split_top_level_binop(raw_expr, masked_expr, op)
        if split is not None:
            lhs, rhs = strip_outer_parens(split[0]), strip_outer_parens(split[1])
            if op in ("!=", "<", ">") and lhs == rhs:
                return True, f"reflexive contradiction `{lhs} {op} {rhs}`"
            if _is_pure_literal_expr(lhs) and _is_pure_literal_expr(rhs):
                return True, f"constant-only comparison `{lhs} {op} {rhs}`"
            return False, ""
    if raw_expr.startswith("!") and masked_expr.startswith("!"):
        is_taut, reason = check_bool_expr_tautology(raw_expr[1:], masked_expr[1:])
        if is_taut:
            return True, f"negated tautology `{raw_expr}` ({reason})"
    return False, ""


def check_bool_expr_tautology(raw_expr: str, masked_expr: str) -> Tuple[bool, str]:
    """Check whether a boolean expression in `assert!(...)` is a tautology (including negated contradictions)."""
    raw_expr = strip_outer_parens(normalize_ws(raw_expr))
    masked_expr = strip_outer_parens(normalize_ws(masked_expr))
    if raw_expr in ("true", "!false"):
        return True, f"trivial tautology `assert!({raw_expr})`"
    if _is_pure_literal_expr(raw_expr):
        return True, f"constant-only assertion `assert!({raw_expr})`"
    or_split = _split_top_level_binop(raw_expr, masked_expr, "||")
    if or_split is not None:
        lhs_r, rhs_r, lhs_m, rhs_m = or_split
        l_taut, _ = check_bool_expr_tautology(lhs_r, lhs_m)
        r_taut, _ = check_bool_expr_tautology(rhs_r, rhs_m)
        if l_taut or r_taut:
            return True, f"disjunctive tautology `assert!({raw_expr})`"
        return False, ""
    and_split = _split_top_level_binop(raw_expr, masked_expr, "&&")
    if and_split is not None:
        lhs_r, rhs_r, lhs_m, rhs_m = and_split
        l_taut, _ = check_bool_expr_tautology(lhs_r, lhs_m)
        r_taut, _ = check_bool_expr_tautology(rhs_r, rhs_m)
        if l_taut and r_taut:
            return True, f"conjunctive tautology `assert!({raw_expr})`"
        return False, ""
    for op in ("==", "!=", "<=", ">=", "<", ">"):
        split = _split_top_level_binop(raw_expr, masked_expr, op)
        if split is not None:
            lhs, rhs = strip_outer_parens(split[0]), strip_outer_parens(split[1])
            if op in ("==", "<=", ">=") and lhs == rhs:
                return True, f"reflexive tautology `assert!({lhs} {op} {rhs})`"
            if _is_pure_literal_expr(lhs) and _is_pure_literal_expr(rhs):
                return True, f"constant-only comparison `assert!({lhs} {op} {rhs})`"
            return False, ""
    m_match = _MATCHES_MACRO_RE.match(masked_expr)
    if m_match:
        open_idx = m_match.end() - 1
        open_ch = m_match.group(1)
        end_after = skip_balanced_delims(masked_expr, open_idx, open_ch, _DELIM_CLOSE[open_ch])
        if end_after is not None:
            inner_r = raw_expr[open_idx + 1 : end_after - 1]
            inner_m = masked_expr[open_idx + 1 : end_after - 1]
            m_parts = split_top_level_commas_paired(inner_r, inner_m)
            if len(m_parts) >= 2:
                scrutinee, pattern = m_parts[0][0], m_parts[1][0]
                if strip_outer_parens(pattern) == "_":
                    return True, f"wildcard tautology `assert!(matches!({scrutinee}, _))`"
                if _is_pure_literal_expr(scrutinee):
                    return True, f"constant-only `matches!` on `{scrutinee}`"
    if raw_expr.startswith("!") and masked_expr.startswith("!"):
        is_contra, _ = _check_bool_expr_contradiction(raw_expr[1:], masked_expr[1:])
        if is_contra:
            return True, f"negated contradiction tautology `assert!({raw_expr})`"
    return False, ""


def _scan_to_top_level_semi(masked: str, start: int) -> int:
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


def _apply_blank_ranges(text: str, ranges: Sequence[Tuple[int, int]]) -> str:
    if not ranges:
        return text
    chars = list(text)
    n = len(chars)
    for start, end in ranges:
        for idx in range(max(0, start), min(end, n)):
            if chars[idx] not in ("\n", "\r"):
                chars[idx] = " "
    return "".join(chars)


def _collect_dead_else_chain(masked: str, pos: int, ranges: List[Tuple[int, int]]) -> None:
    """Blank all `else { ... }` / `else if ... { ... }` branches starting at `pos`."""
    n = len(masked)
    while pos < n:
        em = _ELSE_KW_RE.match(masked, pos)
        if em is None:
            return
        cur = em.end()
        while cur < n and masked[cur].isspace():
            cur += 1
        if cur < n and masked[cur] == "{":
            end_after = skip_balanced_delims(masked, cur, "{", "}")
            if end_after is None:
                return
            ranges.append((cur + 1, end_after - 1))
            return
        if _ELSE_IF_RE.match(masked, cur):
            brace = masked.find("{", cur)
            if brace == -1:
                return
            end_after = skip_balanced_delims(masked, brace, "{", "}")
            if end_after is None:
                return
            ranges.append((brace + 1, end_after - 1))
            pos = end_after
            continue
        return


def _collect_after_return_ranges(masked: str, block_open: int, block_close: int, ranges: List[Tuple[int, int]]) -> None:
    """Recursively collect spans after unconditional statement-level `return ...;` inside `{ ... }`."""
    idx = block_open + 1
    dp = db = 0
    last_sig = "{"
    while idx < block_close:
        ch = masked[idx]
        if ch.isspace():
            idx += 1
            continue
        if ch == "(":
            dp += 1
            last_sig = "("
            idx += 1
            continue
        if ch == ")" and dp > 0:
            dp -= 1
            last_sig = ")"
            idx += 1
            continue
        if ch == "[":
            db += 1
            last_sig = "["
            idx += 1
            continue
        if ch == "]" and db > 0:
            db -= 1
            last_sig = "]"
            idx += 1
            continue
        if ch == "{":
            end_after = skip_balanced_delims(masked, idx, "{", "}")
            if end_after is None or end_after > block_close + 1:
                return
            _collect_after_return_ranges(masked, idx, end_after - 1, ranges)
            last_sig = "}"
            idx = end_after
            continue
        if dp == 0 and db == 0 and last_sig in ("{", ";", "}") and masked.startswith("return", idx):
            m = _RETURN_KW_RE.match(masked, idx)
            if m is not None:
                semi = _scan_to_top_level_semi(masked, m.end())
                if semi < block_close:
                    ranges.append((semi + 1, block_close))
                    return
        last_sig = ch
        idx += 1


def blank_unreachable_body_spans(raw_body: str, masked_body: str) -> Tuple[str, str]:
    """Blank dead branches (`if false`, `while false`, `if true ... else`), uncalled closures, and post-`return` code."""
    ranges: List[Tuple[int, int]] = []
    n = len(masked_body)

    for pat in (_IF_FALSE_RE, _WHILE_FALSE_RE):
        for m in pat.finditer(masked_body):
            open_b = m.end() - 1
            end_after = skip_balanced_delims(masked_body, open_b, "{", "}")
            if end_after is not None:
                ranges.append((open_b + 1, end_after - 1))

    for m in _IF_TRUE_RE.finditer(masked_body):
        open_b = m.end() - 1
        end_after = skip_balanced_delims(masked_body, open_b, "{", "}")
        if end_after is not None:
            _collect_dead_else_chain(masked_body, end_after, ranges)

    for m in _LET_CLOSURE_RE.finditer(masked_body):
        binding = m.group(1)
        semi = _scan_to_top_level_semi(masked_body, m.end())
        if semi >= n:
            continue
        if binding == "_" or not re.search(rf"\b{re.escape(binding)}\b", masked_body[semi + 1 :]):
            ranges.append((m.end(), semi))

    for m in _LET_DISCARD_ASYNC_RE.finditer(masked_body):
        open_b = m.end() - 1
        end_after = skip_balanced_delims(masked_body, open_b, "{", "}")
        if end_after is not None:
            tail = masked_body[end_after:].lstrip()
            if tail.startswith(";"):
                ranges.append((open_b + 1, end_after - 1))

    for m in _BARE_CLOSURE_STMT_RE.finditer(masked_body):
        open_b = m.end() - 1
        end_after = skip_balanced_delims(masked_body, open_b, "{", "}")
        if end_after is not None and masked_body[end_after:].lstrip().startswith(";"):
            ranges.append((open_b + 1, end_after - 1))

    first_brace = masked_body.find("{")
    if first_brace != -1:
        end_after = skip_balanced_delims(masked_body, first_brace, "{", "}")
        if end_after is not None:
            _collect_after_return_ranges(masked_body, first_brace, end_after - 1, ranges)

    if not ranges:
        return raw_body, masked_body
    return _apply_blank_ranges(raw_body, ranges), _apply_blank_ranges(masked_body, ranges)


def compute_fn_mod_paths(
    masked_text: str,
    spans: Sequence[Tuple[str, int, int, int]],
) -> List[Tuple[str, str, int, int, int]]:
    """Attach enclosing inline `mod` path to each `(fn_name, decl_s, body_s, body_e)` span."""
    mod_spans: List[Tuple[int, int, str]] = []
    for m in _MOD_BLOCK_RE.finditer(masked_text):
        end_after = skip_balanced_delims(masked_text, m.end() - 1, "{", "}")
        if end_after is not None:
            mod_spans.append((m.start(), end_after, m.group(1)))
    result: List[Tuple[str, str, int, int, int]] = []
    for fn_name, decl_s, body_s, body_e in spans:
        enclosing = [name for ms, me, name in mod_spans if ms < decl_s < me]
        result.append(("::".join(enclosing), fn_name, decl_s, body_s, body_e))
    return result
