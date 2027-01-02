"""Reusable `ex-guard-audit` AST / `symbol_index` query helpers for verifier modules.

Replaces brittle regex-based Rust syntax matching (`fn`, `struct`, `impl`, `enum`)
across `markdown_checks/`, `exercise_checks/`, and `cargo_checks/` with cached
`syn` 2 AST queries backed by `symbol_index_via_audit`.
"""

from __future__ import annotations

import re
from typing import Iterable, List, Optional, Tuple

from .lex_rust2024_via import lex_rust2024_via_audit, symbol_index_via_audit
from .rust_symbol_types import (
    RustEnumSymbol,
    RustFnSymbol,
    RustImplSymbol,
    RustStructSymbol,
    RustSymbolIndex,
)

__all__ = (
    "extract_rust_type_decl_names",
    "find_ast_enums",
    "find_ast_fns",
    "find_ast_impls",
    "find_ast_structs",
    "has_ast_enum",
    "has_ast_fn",
    "has_ast_fn_main",
    "has_ast_impl",
    "has_ast_item_decl",
    "has_ast_struct",
    "has_rust_item_keyword_token",
    "is_forgeable_pub_struct",
    "normalize_rust_type",
)

_IDENT_OR_MACRO_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*!?")
_RUST_TOP_LEVEL_ITEM_KEYWORDS = frozenset(
    {"fn", "struct", "enum", "trait", "impl", "const", "static", "type", "mod", "macro_rules!"}
)
_RUST_TYPE_DECL_KEYWORDS = frozenset({"struct", "enum", "trait"})


def normalize_rust_type(ty: Optional[str]) -> str:
    """Normalize whitespace in a `syn`-rendered Rust type string for exact comparisons."""
    if not ty:
        return ""
    return "".join(ty.split())


def find_ast_fns(
    code: str,
    *,
    idx: Optional[RustSymbolIndex] = None,
    name: Optional[str] = None,
    names: Optional[Iterable[str]] = None,
    owner: Optional[str] = None,
    public_only: bool = False,
    unsafe_only: bool = False,
    skip_cfg_test: bool = False,
) -> Tuple[RustFnSymbol, ...]:
    """Return matching `RustFnSymbol` entries from cached `symbol_index_via_audit`."""
    sym = idx if idx is not None else symbol_index_via_audit(code)
    name_set = frozenset(names) if names is not None else None
    out = []
    for fn in sym.functions:
        if skip_cfg_test and fn.in_cfg_test:
            continue
        if name is not None and fn.name != name:
            continue
        if name_set is not None and fn.name not in name_set:
            continue
        if owner is not None and fn.owner != owner:
            continue
        if public_only and not fn.visibility.startswith("pub"):
            continue
        if unsafe_only and not fn.is_unsafe:
            continue
        out.append(fn)
    return tuple(out)


def has_ast_fn(
    code: str,
    *,
    idx: Optional[RustSymbolIndex] = None,
    name: Optional[str] = None,
    names: Optional[Iterable[str]] = None,
    owner: Optional[str] = None,
    public_only: bool = False,
    unsafe_only: bool = False,
    skip_cfg_test: bool = False,
) -> bool:
    """Return True iff `code` declares at least one matching Rust function/method."""
    return bool(
        find_ast_fns(
            code,
            idx=idx,
            name=name,
            names=names,
            owner=owner,
            public_only=public_only,
            unsafe_only=unsafe_only,
            skip_cfg_test=skip_cfg_test,
        )
    )


def has_ast_fn_main(code: str, *, idx: Optional[RustSymbolIndex] = None) -> bool:
    """Return True iff `code` declares a top-level `fn main(...)` via AST."""
    sym = idx if idx is not None else symbol_index_via_audit(code)
    return any(fn.name == "main" and fn.owner is None and not fn.in_fn_body for fn in sym.functions)


def find_ast_structs(
    code: str,
    *,
    idx: Optional[RustSymbolIndex] = None,
    name: Optional[str] = None,
    names: Optional[Iterable[str]] = None,
    public_only: bool = False,
    skip_cfg_test: bool = False,
) -> Tuple[RustStructSymbol, ...]:
    """Return matching `RustStructSymbol` entries from cached `symbol_index_via_audit`."""
    sym = idx if idx is not None else symbol_index_via_audit(code)
    name_set = frozenset(names) if names is not None else None
    out = []
    for st in sym.structs:
        if skip_cfg_test and st.in_cfg_test:
            continue
        if name is not None and st.name != name:
            continue
        if name_set is not None and st.name not in name_set:
            continue
        if public_only and not st.visibility.startswith("pub"):
            continue
        out.append(st)
    return tuple(out)


def has_ast_struct(
    code: str,
    *,
    idx: Optional[RustSymbolIndex] = None,
    name: Optional[str] = None,
    names: Optional[Iterable[str]] = None,
    public_only: bool = False,
    skip_cfg_test: bool = False,
) -> bool:
    """Return True iff `code` declares at least one matching Rust struct."""
    return bool(
        find_ast_structs(
            code,
            idx=idx,
            name=name,
            names=names,
            public_only=public_only,
            skip_cfg_test=skip_cfg_test,
        )
    )


def find_ast_enums(
    code: str,
    *,
    idx: Optional[RustSymbolIndex] = None,
    name: Optional[str] = None,
    names: Optional[Iterable[str]] = None,
    public_only: bool = False,
    skip_cfg_test: bool = False,
) -> Tuple[RustEnumSymbol, ...]:
    """Return matching `RustEnumSymbol` entries from cached `symbol_index_via_audit`."""
    sym = idx if idx is not None else symbol_index_via_audit(code)
    name_set = frozenset(names) if names is not None else None
    out = []
    for en in sym.enums:
        if skip_cfg_test and en.in_cfg_test:
            continue
        if name is not None and en.name != name:
            continue
        if name_set is not None and en.name not in name_set:
            continue
        if public_only and not en.visibility.startswith("pub"):
            continue
        out.append(en)
    return tuple(out)


def has_ast_enum(
    code: str,
    *,
    idx: Optional[RustSymbolIndex] = None,
    name: Optional[str] = None,
    names: Optional[Iterable[str]] = None,
    public_only: bool = False,
    skip_cfg_test: bool = False,
) -> bool:
    """Return True iff `code` declares at least one matching Rust enum."""
    return bool(
        find_ast_enums(
            code,
            idx=idx,
            name=name,
            names=names,
            public_only=public_only,
            skip_cfg_test=skip_cfg_test,
        )
    )


def find_ast_impls(
    code: str,
    *,
    idx: Optional[RustSymbolIndex] = None,
    trait_name: Optional[str] = None,
    self_ty: Optional[str] = None,
    trait_contains: Optional[str] = None,
    self_ty_contains: Optional[str] = None,
    skip_cfg_test: bool = False,
) -> Tuple[RustImplSymbol, ...]:
    """Return matching `RustImplSymbol` entries from cached `symbol_index_via_audit`."""
    sym = idx if idx is not None else symbol_index_via_audit(code)
    out = []
    for imp in sym.impls:
        if skip_cfg_test and imp.in_cfg_test:
            continue
        tn = imp.trait_name or ""
        if trait_name is not None and tn != trait_name:
            continue
        if trait_contains is not None and trait_contains not in tn:
            continue
        if self_ty is not None and normalize_rust_type(imp.self_ty) != normalize_rust_type(self_ty):
            continue
        if self_ty_contains is not None and self_ty_contains not in imp.self_ty:
            continue
        out.append(imp)
    return tuple(out)


def has_ast_impl(
    code: str,
    *,
    idx: Optional[RustSymbolIndex] = None,
    trait_name: Optional[str] = None,
    self_ty: Optional[str] = None,
    trait_contains: Optional[str] = None,
    self_ty_contains: Optional[str] = None,
    skip_cfg_test: bool = False,
) -> bool:
    """Return True iff `code` declares at least one matching Rust `impl` block."""
    return bool(
        find_ast_impls(
            code,
            idx=idx,
            trait_name=trait_name,
            self_ty=self_ty,
            trait_contains=trait_contains,
            self_ty_contains=self_ty_contains,
            skip_cfg_test=skip_cfg_test,
        )
    )


def has_ast_item_decl(code: str, *, idx: Optional[RustSymbolIndex] = None) -> bool:
    """Return True iff `code` contains any Rust item declaration (`fn`, `struct`, `enum`, `impl`, `trait`, `type`, `const`, `mod`, `macro_rules!`)."""
    sym = idx if idx is not None else symbol_index_via_audit(code)
    return bool(
        sym.functions
        or sym.structs
        or sym.enums
        or sym.traits
        or sym.impls
        or sym.type_aliases
        or sym.consts
        or sym.mods
        or sym.macros
    )


def is_forgeable_pub_struct(st: RustStructSymbol) -> bool:
    """Return True iff a `pub struct` is a unit struct, has no fields, or exposes any `pub` field."""
    if st.visibility != "pub":
        return False
    if st.kind == "unit" or not st.fields:
        return True
    return any(f.visibility.startswith("pub") for f in st.fields)


def has_rust_item_keyword_token(masked_code: str) -> bool:
    """Lexer-token check for top-level Rust item keywords in unparseable code fragments."""
    return any(tok in _RUST_TOP_LEVEL_ITEM_KEYWORDS for tok in _IDENT_OR_MACRO_RE.findall(masked_code))


def extract_rust_type_decl_names(
    code: str,
    *,
    idx: Optional[RustSymbolIndex] = None,
    uppercase_only: bool = True,
) -> Tuple[Tuple[int, str], ...]:
    """Return `(1_based_line, name)` pairs for `struct`/`enum`/`trait` declarations via AST (with lexer-token fallback)."""
    sym = idx if idx is not None else symbol_index_via_audit(code)
    if sym.parse_ok:
        items = sorted(
            (
                (item.start_line, item.name)
                for item in (*sym.structs, *sym.enums, *sym.traits)
                if item.name and (not uppercase_only or item.name[0].isupper())
            ),
            key=lambda pair: pair[0],
        )
        return tuple(items)
    masked = lex_rust2024_via_audit(code).masked_code
    matches = list(_IDENT_OR_MACRO_RE.finditer(masked))
    out: List[Tuple[int, str]] = []
    for i in range(len(matches) - 1):
        if matches[i].group(0) in _RUST_TYPE_DECL_KEYWORDS:
            name = matches[i + 1].group(0)
            if not uppercase_only or (name and name[0].isupper()):
                line_no = code.count("\n", 0, matches[i + 1].start()) + 1
                out.append((line_no, name))
    return tuple(out)
