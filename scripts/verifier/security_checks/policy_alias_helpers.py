"""Helpers for `PolicyAuthority` capability hardening and pre-auth error alias resolution."""

from __future__ import annotations

import re
from typing import Dict, FrozenSet, List, Optional

from verifier.core import RUST_IDENT_CAPTURE_RE, skip_balanced_delims
from verifier.rust_audit import lex_rust2024_via_audit, strip_cfg_test_via_audit

__all__ = [
    "collect_preauth_heap_aliases",
    "find_manual_policy_authority_copy_clone_impls",
    "has_non_recursive_evaluate_abac_delegation",
    "strip_dead_false_branches",
]

_MANUAL_POLICY_AUTHORITY_IMPL_RE = re.compile(
    r"\bimpl\b(?:\s*<[^>]*>)?\s+"
    r"(?:(?:core|std)::(?:marker|clone)::)?(Copy|Clone)\s+for\s+"
    r"(?:[A-Za-z_]\w*::)*PolicyAuthority\b"
)
_DEAD_FALSE_BRANCH_RE = re.compile(r"\b(?:if|while)\s*(?:\(\s*)*false(?:\s*\))*\s*\{")
_EVALUATE_ABAC_CALL_RE = re.compile(r"\bevaluate_abac\s*\(")
_USE_STMT_RE = re.compile(r"\buse\s+([^;]+);")
_USE_AS_ITEM_RE = re.compile(r"(?:[A-Za-z_]\w*::)*([A-Za-z_]\w*)\s+as\s+([A-Za-z_]\w*)")
_TYPE_ALIAS_RE = re.compile(r"\btype\s+([A-Za-z_]\w*)(?:\s*<[^>]*>)?\s*=\s*([^;]+);")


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


def strip_dead_false_branches(masked_body: str) -> str:
    """Replace dead `if false { ... }` / `while false { ... }` blocks with spaces while preserving `else`."""
    cur = masked_body
    while True:
        m = _DEAD_FALSE_BRANCH_RE.search(cur)
        if m is None:
            return cur
        brace_idx = m.end() - 1
        end_after = skip_balanced_delims(cur, brace_idx, "{", "}")
        if end_after is None:
            return cur
        cur = cur[: m.start()] + (" " * (end_after - m.start())) + cur[end_after:]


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
