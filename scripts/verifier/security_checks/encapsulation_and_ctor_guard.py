"""Repo-wide AST guard against unsealed invariant structs and panicking/unbounded library constructors."""

from __future__ import annotations

import pathlib
from typing import FrozenSet, List, Set, Tuple

from verifier.core.path_helpers import is_test_file_name
from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    get_rust_symbol_index,
)
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS,
    snapshot_is_dir,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

__all__ = ("verify_encapsulation_and_ctor_guard",)

_SCAN_TREES: Tuple[str, ...] = RUST_WORKSPACE_ROOTS

_SEALED_LIBRARY_STRUCTS: FrozenSet[str] = frozenset(
    {
        "GrpcEnvelope",
        "SpanEntry",
        "JwtHeaderRef",
    }
)

_VALIDATING_CTOR_NAMES: FrozenSet[str] = frozenset(
    {
        "try_new",
        "try_with_capacity",
        "try_from_ref",
    }
)

_CONSTRUCTOR_EXACT_NAMES: FrozenSet[str] = frozenset(
    {
        "new",
        "with_capacity",
        "from_ref",
        "with_tag",
        "try_new",
        "try_with_capacity",
        "try_from_ref",
        "try_with_tag",
    }
)

_CONSTRUCTOR_PREFIXES = ("new_", "with_capacity_", "try_new_")


def _is_public_constructor(fn_name: str) -> bool:
    """Return True if an inherent method name represents a library constructor."""
    return fn_name in _CONSTRUCTOR_EXACT_NAMES or fn_name.startswith(_CONSTRUCTOR_PREFIXES)


def _allows_starter_todo_stubs(rel_posix: str) -> bool:
    """Allow intentional `todo!()` learner stubs in starter crates under `exercises/` and `capstones/`."""
    if rel_posix.startswith("capstones/mini-cms-reference/"):
        return False
    return rel_posix.startswith(("exercises/", "capstones/"))


def _check_struct_encapsulation(
    rel_posix: str,
    sym_idx: object,
    errors: List[str],
) -> None:
    """Flag structs that expose `pub` fields alongside getters, `try_new` ctors, or sealed names."""
    pub_methods_by_owner: Dict[str, Set[str]] = {}
    pub_getters_by_owner: Dict[str, Set[str]] = {}
    for fn in getattr(sym_idx, "functions", ()):
        if fn.in_cfg_test or not fn.owner or fn.visibility != "pub":
            continue
        pub_methods_by_owner.setdefault(fn.owner, set()).add(fn.name)
        if tuple(getattr(fn, "param_types", ())) == ("&self",):
            pub_getters_by_owner.setdefault(fn.owner, set()).add(fn.name)

    for st in getattr(sym_idx, "structs", ()):
        if st.in_cfg_test or st.in_fn_body or st.kind == "unit":
            continue
        if st.visibility != "pub":
            continue
        pub_fields = [f.name for f in st.fields if f.visibility == "pub"]
        if not pub_fields:
            continue

        methods = pub_methods_by_owner.get(st.name, set())
        getters = pub_getters_by_owner.get(st.name, set())
        if st.name in _SEALED_LIBRARY_STRUCTS:
            errors.append(
                f"{rel_posix}:{st.start_line}: encapsulation-ctor lint: `{st.name}` must keep all "
                f"fields private (found `pub` field(s): {', '.join(pub_fields)})"
            )
            continue

        redundant_getters = sorted(f for f in pub_fields if f in getters)
        if redundant_getters:
            errors.append(
                f"{rel_posix}:{st.start_line}: encapsulation-ctor lint: `{st.name}` exposes `pub` "
                f"field(s) ({', '.join(redundant_getters)}) alongside read-only getter(s) of the "
                "same name; make fields private to enforce invariants"
            )
            continue

        validating_ctors = sorted(methods & _VALIDATING_CTOR_NAMES)
        if validating_ctors:
            errors.append(
                f"{rel_posix}:{st.start_line}: encapsulation-ctor lint: `{st.name}` defines "
                f"validating constructor(s) ({', '.join(validating_ctors)}) but still exposes "
                f"`pub` field(s) ({', '.join(pub_fields)}); seal all fields to prevent bypass"
            )


def _has_public_inherent_constructor(sym_idx: object) -> bool:
    """Return True if the file defines at least one non-test public inherent constructor."""
    for fn in getattr(sym_idx, "functions", ()):
        if (
            not fn.in_cfg_test
            and fn.owner
            and fn.visibility == "pub"
            and _is_public_constructor(fn.name)
        ):
            return True
    return False


def _check_ctor_safety(
    rel_posix: str,
    raw_text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Run Rust AST `ctor_safety` audit via the shared cache and append policy-filtered errors."""
    allow_todo = _allows_starter_todo_stubs(rel_posix)
    findings = audit_ast_checks_via_audit(
        raw_text,
        ["ctor_safety"],
        skip_cfg_test=True,
        repo_root=repo_root,
    )
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        if finding.get("audit") != "ctor_safety":
            continue
        kind = str(finding.get("kind", ""))
        if kind == "ctor_todo_macro" and allow_todo:
            continue
        line = int(finding.get("line", 1))
        detail = str(finding.get("detail", "constructor safety violation"))
        errors.append(f"{rel_posix}:{line}: encapsulation-ctor lint: {detail}")


def verify_encapsulation_and_ctor_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce sealed fields on invariant structs and fail-closed constructors across all crate trees."""
    for tree_name in _SCAN_TREES:
        tree_dir = repo_root / tree_name
        if not snapshot_is_dir(tree_dir):
            continue
        for rs_path in snapshot_iter_rs_files(tree_dir):
            if is_test_file_name(rs_path.name):
                continue
            rel_posix = snapshot_rel_posix(rs_path, repo_root)
            if (
                "/src/" not in f"/{rel_posix}"
                or "/tests/" in f"/{rel_posix}"
                or "/benches/" in f"/{rel_posix}"
            ):
                continue
            raw_text = snapshot_read_text(rs_path)
            sym_idx = get_rust_symbol_index(rs_path)
            if not getattr(sym_idx, "parse_ok", False):
                continue
            _check_struct_encapsulation(rel_posix, sym_idx, errors)
            if _has_public_inherent_constructor(sym_idx):
                _check_ctor_safety(rel_posix, raw_text, repo_root, errors)
