"""Helper utilities for Level 6 appendix OTP binding tracking and cookie-guard reachability."""

from __future__ import annotations

import re
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

from verifier.rust_audit import extract_fn_decl_and_body_spans

__all__ = [
    "collect_otp_local_bindings",
    "has_raw_otp_eq",
    "reachable_fn_body_spans",
]

_OTP_SEED_RE = re.compile(r"\b(?:self\.(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+)(?!\s*\()|expected_otp)\b")
_LET_ASSIGN_RE = re.compile(r"\blet\s+(?:mut\s+)?([^=;{}]+?)(?:\s*:[^=;{}]*)?=\s*([^;{}]+);")
_PAT_SKIP_WORDS = frozenset({"mut", "ref", "Some", "Ok", "Err"})
_OTP_CONV = r"(?:\s*\.\s*(?:as_bytes|as_str)\s*\(\s*\))?"
_RAW_OTP_ALLOWED_RHS = frozenset({"true", "false", "None", "0", "Self"})


def _build_otp_eq_re(target_pattern: str) -> re.Pattern[str]:
    return re.compile(
        rf"&?\b{target_pattern}(?:\[\.\.\])?{_OTP_CONV}\s*(?:==|!=)\s*(?:&?\*?[A-Za-z_][A-Za-z0-9_]*{_OTP_CONV})(?!\s*\.\s*len\s*\()"
        rf"|&?\*?[A-Za-z_][A-Za-z0-9_]*{_OTP_CONV}\s*(?:==|!=)\s*&?\b{target_pattern}(?:\[\.\.\])?{_OTP_CONV}(?!\s*\.\s*len\s*\()"
        rf"|\b{target_pattern}(?:\[\.\.\])?{_OTP_CONV}\s*\.\s*(?:eq|ne)\s*\("
        rf"|\.\s*(?:eq|ne)\s*\(\s*&?\s*{target_pattern}\b"
        rf"|\b(?:(?:core|std)::cmp::)?PartialEq::(?:eq|ne)\s*\([^;)]*\b{target_pattern}\b"
    )


def has_raw_otp_eq(code: str, base_re: re.Pattern[str]) -> bool:
    """Return True if `code` compares `self.<field>`, `expected_otp`, or local aliases via `==`/`!=`/`.eq`/`.ne`/`PartialEq`."""
    patterns: List[re.Pattern[str]] = [base_re]
    local_vars = collect_otp_local_bindings(code)
    if local_vars:
        var_alt = "(?:" + "|".join(re.escape(v) for v in sorted(local_vars)) + ")"
        patterns.append(_build_otp_eq_re(var_alt))
    for pat in patterns:
        for m in pat.finditer(code):
            matched = m.group(0)
            if "PartialEq::" in matched or (
                (".eq" in matched or ".ne" in matched) and "==" not in matched and "!=" not in matched
            ):
                return True
            lhs, rhs = re.split(r"==|!=", matched, maxsplit=1)
            if lhs.strip().lstrip("&*") in _RAW_OTP_ALLOWED_RHS or rhs.strip().lstrip("&*") in _RAW_OTP_ALLOWED_RHS:
                continue
            return True
    return False


def collect_otp_local_bindings(code: str) -> Set[str]:
    """Return local `let`-bound identifiers transitively initialized from `self.<field>` or `expected_otp`."""
    stmts: List[Tuple[List[str], str]] = []
    for m in _LET_ASSIGN_RE.finditer(code):
        pat = m.group(1)
        rhs = m.group(2)
        lhs_idents = [
            tok
            for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", pat)
            if tok != "_" and tok not in _PAT_SKIP_WORDS
        ]
        if lhs_idents:
            stmts.append((lhs_idents, rhs))

    tracked: Set[str] = set()
    changed = True
    while changed:
        changed = False
        for lhs_idents, rhs in stmts:
            rhs_tainted = bool(_OTP_SEED_RE.search(rhs)) or any(
                re.search(rf"\b{re.escape(var)}\b(?!\s*\()", rhs) for var in tracked
            )
            if rhs_tainted:
                for var in lhs_idents:
                    if var not in tracked:
                        tracked.add(var)
                        changed = True
    return tracked


def reachable_fn_body_spans(
    masked: str,
    roots: FrozenSet[str],
) -> Optional[List[Tuple[int, int]]]:
    """Return body spans `(start, end)` of functions reachable from `roots`, or `None` if no `fn` items exist."""
    spans = extract_fn_decl_and_body_spans(masked, already_masked=True)
    if not spans:
        return None
    fn_bodies: Dict[str, List[Tuple[int, int]]] = {}
    for fn_name, _decl_s, body_s, body_e in spans:
        fn_bodies.setdefault(fn_name, []).append((body_s, body_e))
    active_roots = [name for name in fn_bodies if name in roots]
    if not active_roots:
        return []
    reachable: Set[str] = set(active_roots)
    queue = list(active_roots)
    while queue:
        cur = queue.pop()
        for body_s, body_e in fn_bodies.get(cur, ()):
            body = masked[body_s:body_e]
            for candidate in fn_bodies:
                if candidate not in reachable and re.search(
                    rf"(?<!\bfn\s)\b{re.escape(candidate)}\b", body
                ):
                    reachable.add(candidate)
                    queue.append(candidate)
    return [span for name in reachable for span in fn_bodies.get(name, ())]
