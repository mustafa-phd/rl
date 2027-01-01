"""AST-backed helpers for `PolicyAuthority` capability hardening and alias resolution."""

from __future__ import annotations

from typing import Dict, FrozenSet, List, Optional, Tuple

from verifier.core import skip_balanced_delims
from verifier.rust_audit import (
    AstPrewarmContract,
    audit_ast_checks_via_audit,
    register_ast_prewarm_contract,
    symbol_index_via_audit,
)

register_ast_prewarm_contract(
    AstPrewarmContract(
        name="auth_boundary:policy_authority_impls",
        checks=("auth_boundary",),
        skip_cfg_test=True,
        source_any_substrings=("PolicyAuthority",),
    )
)

__all__ = [
    "collect_preauth_heap_aliases",
    "contains_raw_bool_type",
    "extract_struct_fields_body",
    "find_manual_policy_authority_copy_clone_impls",
    "has_non_recursive_evaluate_abac_delegation",
    "strip_dead_false_branches",
]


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
    """Return True if a named or tuple struct field body contains a raw `bool` (via `ex-guard-audit` AST)."""
    stripped = body.strip()
    if is_tuple:
        if stripped.startswith("(") and stripped.endswith(")"):
            src = f"pub struct CacheKeyPolicy{stripped};"
        else:
            src = f"pub struct CacheKeyPolicy({stripped});"
    else:
        src = f"pub struct CacheKeyPolicy {{ {stripped} }}"
    findings = audit_ast_checks_via_audit(src, ["auth_boundary"])
    return any(f.get("kind") == "cache_key_policy_raw_bool" for f in findings)


def find_manual_policy_authority_copy_clone_impls(code: str) -> List[str]:
    """Return trait names (`Copy`/`Clone`) manually implemented for `PolicyAuthority` outside `#[cfg(test)]`."""
    findings = audit_ast_checks_via_audit(code, ["auth_boundary"], skip_cfg_test=True)
    out: List[str] = []
    for f in findings:
        if f.get("kind") == "policy_authority_copy_clone_impl":
            name = str(f.get("item_name", ""))
            if name and name not in out:
                out.append(name)
    return out


def strip_dead_false_branches(masked_body: str) -> str:
    """Identity pass-through: dead `if false` / `while false` and uncalled closure decoys are pruned in `ex-guard-audit` AST."""
    return masked_body


def has_non_recursive_evaluate_abac_delegation(
    masked_body: str,
    owner: Optional[str],
) -> bool:
    """Return True if `masked_body` delegates to `evaluate_abac(...)` without self-recursion (via `ex-guard-audit` AST)."""
    owner_name = owner or "PolicyAuthority"
    src = f"impl {owner_name} {{ fn evaluate_abac(&self) {{ {masked_body} }} }}"
    findings = audit_ast_checks_via_audit(src, ["auth_boundary"])
    if any(f.get("kind") == "parse_error" for f in findings):
        return False
    return not any(f.get("kind") == "evaluate_abac_missing_ct_verify" for f in findings)


def _iter_ident_tokens(text: str) -> List[str]:
    tokens: List[str] = []
    cur: List[str] = []
    for ch in text:
        if ch.isalnum() or ch == "_":
            cur.append(ch)
        elif cur:
            tokens.append("".join(cur))
            cur.clear()
    if cur:
        tokens.append("".join(cur))
    return tokens


def _extract_use_as_pairs(tree: str) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    parts = tree.replace("{", ",").replace("}", ",").split(",")
    for part in parts:
        chunk = part.strip()
        if " as " not in chunk:
            continue
        lhs, rhs = chunk.rsplit(" as ", 1)
        src = lhs.strip().rsplit("::", 1)[-1].strip()
        alias = rhs.strip().rstrip(";").strip()
        if src and alias and alias != "_":
            pairs.append((src, alias))
    return pairs


def _extract_type_alias_pairs(code: str) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    for stmt in code.split(";"):
        s = stmt.strip()
        idx = s.find("type ")
        if idx == -1:
            continue
        if idx > 0 and (s[idx - 1].isalnum() or s[idx - 1] == "_"):
            continue
        rest = s[idx + 5 :].strip()
        if "=" not in rest:
            continue
        lhs, rhs = rest.split("=", 1)
        alias = lhs.split("<", 1)[0].strip()
        if alias and (alias[0].isalpha() or alias[0] == "_"):
            pairs.append((alias, rhs.strip()))
    return pairs


def collect_preauth_heap_aliases(
    code_no_attrs: str,
    base_types: FrozenSet[str],
) -> Dict[str, str]:
    """Collect transitive `use ... as Alias` and `type Alias = ...` aliases for `base_types` via AST `SymbolIndex`."""
    aliases: Dict[str, str] = {}
    sym_idx = symbol_index_via_audit(code_no_attrs)
    use_pairs: List[Tuple[str, str]] = []
    if sym_idx.parse_ok:
        for u in sym_idx.uses:
            if not u.in_cfg_test:
                use_pairs.extend(_extract_use_as_pairs(u.tree))
    else:
        for stmt in code_no_attrs.split(";"):
            s = stmt.strip()
            if s.startswith(("use ", "pub use ", "pub(")):
                use_pairs.extend(_extract_use_as_pairs(s))
    type_aliases = _extract_type_alias_pairs(code_no_attrs)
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
            for ident in _iter_ident_tokens(rhs):
                target = ident if ident in base_types else aliases.get(ident)
                if target is not None:
                    aliases[alias] = target
                    changed = True
                    break
    return aliases
