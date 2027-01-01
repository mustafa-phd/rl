"""Helpers for `PolicyAuthority` capability hardening and pre-auth error alias resolution."""

from __future__ import annotations

import re
from typing import Dict, FrozenSet, List, Optional, Tuple

from verifier.core import RUST_IDENT_CAPTURE_RE, skip_balanced_delims
from verifier.core.shared_patterns import DEAD_FALSE_BRANCH_RE as _DEAD_FALSE_BRANCH_RE
from verifier.rust_audit import lex_rust2024_via_audit, strip_cfg_test_via_audit

__all__ = [
    "collect_preauth_heap_aliases",
    "contains_raw_bool_type",
    "extract_struct_fields_body",
    "find_manual_policy_authority_copy_clone_impls",
    "has_non_recursive_evaluate_abac_delegation",
    "strip_dead_false_branches",
]

_MANUAL_POLICY_AUTHORITY_IMPL_RE = re.compile(
    r"\bimpl\b(?:\s*<[^>]*>)?\s+"
    r"(?:(?:core|std)::(?:marker|clone)::)?(Copy|Clone)\s+for\s+"
    r"(?:[A-Za-z_]\w*::)*PolicyAuthority\b"
)
_LET_CLOSURE_DECL_RE = re.compile(
    r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(?:async\s+)?(?:move\s+)?\|[^|]*\|\s*(?:->[^{;]+)?"
)
_STMT_CLOSURE_RE = re.compile(
    r"(?:^|[;{}])\s*(?:async\s+)?(?:move\s+)?\|[^|]*\|\s*(?:->[^{;]+)?\{"
)
_EVALUATE_ABAC_CALL_RE = re.compile(r"\bevaluate_abac\s*\(")
_USE_STMT_RE = re.compile(r"\buse\s+([^;]+);")
_USE_AS_ITEM_RE = re.compile(r"(?:[A-Za-z_]\w*::)*([A-Za-z_]\w*)\s+as\s+([A-Za-z_]\w*)")
_TYPE_ALIAS_RE = re.compile(r"\btype\s+([A-Za-z_]\w*)(?:\s*<[^>]*>)?\s*=\s*([^;]+);")

_BOOL_REF_PREFIX = r"&\s*(?:'(?:[A-Za-z_]\w*|_)\s+)?(?:mut\s+)?"
_QUAL_BOOL = r"(?:(?:core|std)::primitive::)?bool\b"
_NAMED_RAW_BOOL_RE = re.compile(
    rf":\s*(?:{_BOOL_REF_PREFIX})*(?:(?:(?:core|std)::option::)?Option\s*<\s*(?:{_BOOL_REF_PREFIX})*{_QUAL_BOOL}\s*>|{_QUAL_BOOL})"
)
_TUPLE_RAW_BOOL_RE = re.compile(
    rf"(?:^|[(,])\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:{_BOOL_REF_PREFIX})*(?:(?:(?:core|std)::option::)?Option\s*<\s*(?:{_BOOL_REF_PREFIX})*{_QUAL_BOOL}\s*>|{_QUAL_BOOL})"
)


def extract_struct_fields_body(code: str, start_idx: int) -> Optional[Tuple[str, bool]]:
    """Return `(body, is_tuple)` for named `{ ... }` or tuple `( ... )` struct fields after the struct name."""
    n = len(code)
    angle = 0
    idx = start_idx
    while idx < n:
        ch = code[idx]
        if ch == "<":
            angle += 1
        elif ch == ">" and angle > 0 and (idx == 0 or code[idx - 1] != "-"):
            angle -= 1
        elif angle == 0:
            if ch == "{":
                end_after = skip_balanced_delims(code, idx, "{", "}")
                return (code[idx + 1 : end_after - 1], False) if end_after is not None else None
            if ch == "(":
                end_after = skip_balanced_delims(code, idx, "(", ")")
                return (code[idx + 1 : end_after - 1], True) if end_after is not None else None
            if ch == ";":
                return None
        idx += 1
    return None


def contains_raw_bool_type(body: str, *, is_tuple: bool = False) -> bool:
    """Return True if a named or tuple struct field body contains a raw `bool` (including `core::primitive::bool`)."""
    return bool((_TUPLE_RAW_BOOL_RE if is_tuple else _NAMED_RAW_BOOL_RE).search(body))


def find_manual_policy_authority_copy_clone_impls(code: str) -> List[str]:
    """Return trait names (`Copy`/`Clone`) manually implemented for `PolicyAuthority` outside `#[cfg(test)]`."""
    non_test = strip_cfg_test_via_audit(code)
    masked = lex_rust2024_via_audit(non_test).masked_code
    found: List[str] = []
    for m in _MANUAL_POLICY_AUTHORITY_IMPL_RE.finditer(masked):
        trait_name = m.group(1)
        if trait_name not in found:
            found.append(trait_name)
    return found


def _strip_uncalled_closure_decoys(masked_body: str) -> str:
    """Blank out uncalled `let _f = || ...;` / unused local closures and standalone closure statements."""
    cur = masked_body
    # 1) `let name = [async] [move] |...| { ... };` where `name` starts with `_` or is never called.
    pos = 0
    while True:
        m = _LET_CLOSURE_DECL_RE.search(cur, pos)
        if m is None:
            break
        var_name = m.group(1)
        rhs_start = m.end()
        if rhs_start < len(cur) and cur[rhs_start] == "{":
            end_after = skip_balanced_delims(cur, rhs_start, "{", "}")
        else:
            semi = cur.find(";", rhs_start)
            end_after = (semi + 1) if semi != -1 else None
        if end_after is None:
            pos = m.end()
            continue
        is_invoked_here = cur[end_after:].lstrip().startswith("(")
        rest = cur[: m.start()] + (" " * (end_after - m.start())) + cur[end_after:]
        is_called_later = (
            not var_name.startswith("_")
            and bool(re.search(rf"\b{re.escape(var_name)}\s*\(", rest))
        )
        if not is_invoked_here and not is_called_later:
            cur = rest
            pos = m.start()
        else:
            pos = end_after
    # 2) Standalone uncalled closure statements `[async] [move] |...| { ... };`
    pos = 0
    while True:
        m = _STMT_CLOSURE_RE.search(cur, pos)
        if m is None:
            return cur
        brace_idx = m.end() - 1
        end_after = skip_balanced_delims(cur, brace_idx, "{", "}")
        if end_after is None:
            return cur
        tail = cur[end_after:].lstrip()
        if tail.startswith(";"):
            blank_start = m.start() + (1 if cur[m.start()] in ";{}" else 0)
            cur = cur[:blank_start] + (" " * (end_after - blank_start)) + cur[end_after:]
            pos = blank_start
        else:
            pos = end_after


def strip_dead_false_branches(masked_body: str) -> str:
    """Replace dead `if false { ... }` / `while false { ... }` blocks and uncalled closure decoys with spaces."""
    cur = masked_body
    while True:
        m = _DEAD_FALSE_BRANCH_RE.search(cur)
        if m is None:
            break
        brace_idx = m.end() - 1
        end_after = skip_balanced_delims(cur, brace_idx, "{", "}")
        if end_after is None:
            break
        cur = cur[: m.start()] + (" " * (end_after - m.start())) + cur[end_after:]
    return _strip_uncalled_closure_decoys(cur)


def has_non_recursive_evaluate_abac_delegation(
    masked_body: str,
    owner: Optional[str],
) -> bool:
    """Return True if `masked_body` calls `evaluate_abac(...)` without self-recursing on `self`/`Self`/`owner`."""
    for m in _EVALUATE_ABAC_CALL_RE.finditer(masked_body):
        before = masked_body[: m.start()].rstrip()
        if re.search(r"\bself\s*\.$", before):
            continue
        if re.search(r"\bSelf\s*::$", before):
            continue
        if owner and re.search(rf"\b{re.escape(owner)}\s*::$", before):
            continue
        return True
    return False


def collect_preauth_heap_aliases(
    code_no_attrs: str,
    base_types: FrozenSet[str],
) -> Dict[str, str]:
    """Collect transitive `use ... as Alias` and `type Alias = ...` aliases for `base_types`."""
    aliases: Dict[str, str] = {}
    use_pairs = [
        (src, alias)
        for m in _USE_STMT_RE.finditer(code_no_attrs)
        for src, alias in _USE_AS_ITEM_RE.findall(m.group(1))
        if alias != "_"
    ]
    type_aliases = _TYPE_ALIAS_RE.findall(code_no_attrs)
    changed = True
    while changed:
        changed = False
        for src, alias in use_pairs:
            if alias in aliases or alias in base_types:
                continue
            target = src if src in base_types else aliases.get(src)
            if target is not None:
                aliases[alias] = target
                changed = True
        for alias, rhs in type_aliases:
            if alias in aliases or alias in base_types:
                continue
            for ident_m in RUST_IDENT_CAPTURE_RE.finditer(rhs):
                ident = ident_m.group(1)
                target = ident if ident in base_types else aliases.get(ident)
                if target is not None:
                    aliases[alias] = target
                    changed = True
                    break
    return aliases
