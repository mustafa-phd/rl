"""Public API query helpers over `RustSymbolIndex` AST facts."""

from __future__ import annotations

from typing import Optional, TYPE_CHECKING, Tuple

if TYPE_CHECKING:
    from .rust_comment_span import RustConstSymbol, RustFnSymbol, RustSymbolIndex


def param_is_self_receiver(param: str) -> bool:
    first = param.strip()
    return (
        first in ("self", "mut self", "&self", "&mut self")
        or first.startswith("self:")
        or (first.startswith("&'") and (first.endswith(" self") or first.endswith("mut self")))
    )


def return_type_is_fallible_self(ret: str, owner: Optional[str]) -> bool:
    trimmed = ret.strip()
    inner: Optional[str] = None
    for prefix in (
        "Result<", "core::result::Result<", "std::result::Result<",
        "Option<", "core::option::Option<", "std::option::Option<",
    ):
        if trimmed.startswith(prefix) and trimmed.endswith(">"):
            inner = trimmed[len(prefix) : -1]
            break
    if inner is None:
        return False
    depth = 0
    ok_ty = inner
    for idx, ch in enumerate(inner):
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            ok_ty = inner[:idx]
            break
    ok_ty = ok_ty.strip()
    if ok_ty == "Self" or ok_ty.startswith("Self<"):
        return True
    if owner:
        base = ok_ty.split("<", 1)[0].strip()
        if base.rsplit("::", 1)[-1] == owner:
            return True
    return False


def is_camel_case_type_name(name: str) -> bool:
    return bool(name) and name[0].isupper() and any(ch.islower() for ch in name)


def index_public_types(idx: RustSymbolIndex) -> Tuple[str, ...]:
    names = [
        it.name
        for it in (*idx.structs, *idx.enums, *idx.traits)
        if it.visibility == "pub"
        and not it.in_cfg_test
        and not it.in_fn_body
        and not it.is_deprecated
        and is_camel_case_type_name(it.name)
    ]
    names.extend(
        ta.name
        for ta in idx.type_aliases
        if ta.visibility == "pub"
        and not ta.in_cfg_test
        and not ta.in_fn_body
        and not ta.is_deprecated
        and not ta.in_trait_or_trait_impl
        and is_camel_case_type_name(ta.name)
    )
    return tuple(names)


def index_public_free_functions(idx: RustSymbolIndex) -> Tuple[RustFnSymbol, ...]:
    return tuple(
        fn
        for fn in idx.functions
        if fn.kind == "free"
        and fn.visibility == "pub"
        and not fn.in_cfg_test
        and not fn.in_fn_body
        and not fn.is_deprecated
        and not fn.is_test
    )


def index_public_inherent_methods(idx: RustSymbolIndex) -> Tuple[RustFnSymbol, ...]:
    return tuple(fn for fn in idx.functions if fn.is_public_inherent)


def index_public_fallible_constructors(idx: RustSymbolIndex) -> Tuple[RustFnSymbol, ...]:
    return tuple(fn for fn in idx.functions if fn.is_fallible_constructor)


def index_public_consts(idx: RustSymbolIndex) -> Tuple[RustConstSymbol, ...]:
    return tuple(c for c in idx.consts if c.is_public_const)
