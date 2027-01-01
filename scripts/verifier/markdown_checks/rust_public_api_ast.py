"""Shared AST-backed public API discovery pipeline over `ex-guard-audit`.

Used by both `public_api_export_parity.py` and `lesson_code_invariants.py` so
companion crates and shared primitives crates reuse the exact same cached
`get_rust_symbol_index` snapshot without spawning extra parser processes or
duplicating symbol extraction logic.
"""

from __future__ import annotations

import dataclasses
import pathlib
from typing import FrozenSet, List, Set, Tuple

from verifier.rust_audit import get_rust_symbol_index
from verifier.snapshot import snapshot_is_file


@dataclasses.dataclass(frozen=True, slots=True)
class PublicApiSurface:
    """AST-extracted public API surface of a Rust file or crate."""

    types: FrozenSet[str] = frozenset()
    inherent_methods: FrozenSet[str] = frozenset()
    qualified_inherent_methods: FrozenSet[str] = frozenset()
    fallible_constructors: FrozenSet[str] = frozenset()
    qualified_fallible_constructors: FrozenSet[str] = frozenset()
    consts: FrozenSet[str] = frozenset()
    free_functions: FrozenSet[str] = frozenset()
    pub_mods: Tuple[str, ...] = ()

    @property
    def all_symbols(self) -> FrozenSet[str]:
        return (
            self.types
            | self.inherent_methods
            | self.fallible_constructors
            | self.consts
            | self.free_functions
        )


def is_camel_case_type_name(name: str) -> bool:
    """Return True for CamelCase Rust type identifiers (excludes snake_case and SCREAMING_SNAKE)."""
    return bool(name) and name[0].isupper() and any(ch.islower() for ch in name)


def is_screaming_const_name(name: str) -> bool:
    """Return True for SCREAMING_SNAKE_CASE Rust constant identifiers."""
    return bool(name) and name[0].isupper() and not any(ch.islower() for ch in name)


def is_local_use_tree(tree: str) -> bool:
    """Return True when a `pub use` tree re-exports from the current crate rather than an external dep."""
    return tree.lstrip().startswith(("self::", "crate::", "super::"))


def extract_file_public_api(rs_path: pathlib.Path) -> PublicApiSurface:
    """Extract public types, inherent methods, fallible constructors, consts, and free fns via AST."""
    idx = get_rust_symbol_index(rs_path)
    if not idx.parse_ok:
        return PublicApiSurface()

    types: Set[str] = set(idx.public_types())
    consts: Set[str] = {c.name for c in idx.public_consts()}

    for use_item in idx.uses:
        if (
            use_item.visibility == "pub"
            and not use_item.in_cfg_test
            and not use_item.in_fn_body
            and is_local_use_tree(use_item.tree)
        ):
            for name in use_item.imported_names:
                if is_camel_case_type_name(name):
                    types.add(name)
                elif is_screaming_const_name(name):
                    consts.add(name)

    inherent = idx.public_inherent_methods()
    inherent_methods: Set[str] = {fn.name for fn in inherent}
    qualified_inherent: Set[str] = {fn.qualified_name for fn in inherent}

    ctors = idx.public_fallible_constructors()
    fallible_constructors: Set[str] = {fn.name for fn in ctors}
    qualified_ctors: Set[str] = {fn.qualified_name for fn in ctors}

    free_functions: Set[str] = {fn.name for fn in idx.public_free_functions()}

    pub_mods = tuple(
        mod.name
        for mod in idx.mods
        if (
            mod.visibility == "pub"
            and not mod.is_inline
            and not mod.in_cfg_test
            and not mod.in_fn_body
            and not mod.is_deprecated
        )
    )
    return PublicApiSurface(
        types=frozenset(types),
        inherent_methods=frozenset(inherent_methods),
        qualified_inherent_methods=frozenset(qualified_inherent),
        fallible_constructors=frozenset(fallible_constructors),
        qualified_fallible_constructors=frozenset(qualified_ctors),
        consts=frozenset(consts),
        free_functions=frozenset(free_functions),
        pub_mods=pub_mods,
    )


def _merge_surfaces(surfaces: List[PublicApiSurface]) -> PublicApiSurface:
    types: Set[str] = set()
    inherent: Set[str] = set()
    q_inherent: Set[str] = set()
    ctors: Set[str] = set()
    q_ctors: Set[str] = set()
    consts: Set[str] = set()
    free_fns: Set[str] = set()
    mods: List[str] = []
    for surf in surfaces:
        types.update(surf.types)
        inherent.update(surf.inherent_methods)
        q_inherent.update(surf.qualified_inherent_methods)
        ctors.update(surf.fallible_constructors)
        q_ctors.update(surf.qualified_fallible_constructors)
        consts.update(surf.consts)
        free_fns.update(surf.free_functions)
        mods.extend(surf.pub_mods)
    return PublicApiSurface(
        types=frozenset(types),
        inherent_methods=frozenset(inherent),
        qualified_inherent_methods=frozenset(q_inherent),
        fallible_constructors=frozenset(ctors),
        qualified_fallible_constructors=frozenset(q_ctors),
        consts=frozenset(consts),
        free_functions=frozenset(free_fns),
        pub_mods=tuple(mods),
    )


def collect_crate_public_api(crate_dir: pathlib.Path) -> PublicApiSurface:
    """Return the combined AST-discovered public API surface of `crate_dir/src/lib.rs`
    and its non-test `pub mod` submodules."""
    src_dir = crate_dir / "src"
    root_rs = src_dir / "lib.rs"
    if not snapshot_is_file(root_rs):
        root_rs = src_dir / "main.rs"
        if not snapshot_is_file(root_rs):
            return PublicApiSurface()

    surfaces: List[PublicApiSurface] = []
    visited: Set[pathlib.Path] = set()
    queue: List[Tuple[pathlib.Path, pathlib.Path]] = [(root_rs, src_dir)]
    while queue:
        rs_path, mod_dir = queue.pop(0)
        if rs_path in visited:
            continue
        visited.add(rs_path)
        surf = extract_file_public_api(rs_path)
        surfaces.append(surf)
        for mod_name in surf.pub_mods:
            direct = mod_dir / f"{mod_name}.rs"
            nested = mod_dir / mod_name / "mod.rs"
            if snapshot_is_file(direct):
                queue.append((direct, mod_dir / mod_name))
            elif snapshot_is_file(nested):
                queue.append((nested, mod_dir / mod_name))
    return _merge_surfaces(surfaces)
