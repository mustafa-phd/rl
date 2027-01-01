"""Repo-wide AST guard against unsealed invariant structs and panicking library constructors."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, FrozenSet, List, Set

from verifier.core.path_helpers import is_test_file_name
from verifier.rust_audit import (
    extract_brace_body,
    get_rust_symbol_index,
    lex_rust2024_via_audit,
)
from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

__all__ = ("verify_encapsulation_and_ctor_guard",)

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
_PANIC_MACRO_RE = re.compile(r"\bpanic!\s*\(")


def _is_public_constructor(fn_name: str) -> bool:
    """Return True if an inherent method name represents a library constructor."""
    return fn_name in _CONSTRUCTOR_EXACT_NAMES or fn_name.startswith(_CONSTRUCTOR_PREFIXES)


def _find_body_open_brace(fn_slice: str) -> int | None:
    """Return the index of the `{` opening a function body in masked Rust source."""
    paren_depth = 0
    angle_depth = 0
    seen_params = False
    for idx, ch in enumerate(fn_slice):
        if ch == "(":
            paren_depth += 1
            seen_params = True
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
        elif paren_depth == 0:
            if ch == "<":
                angle_depth += 1
            elif ch == ">" and angle_depth > 0:
                angle_depth -= 1
            elif angle_depth == 0 and seen_params:
                if ch == "{":
                    return idx
                if ch == ";":
                    return None
    return None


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


def _check_panicking_constructors(
    rel_posix: str,
    raw_text: str,
    sym_idx: object,
    errors: List[str],
) -> None:
    """Flag explicit `panic!(` calls inside public inherent constructors in `examples/`."""
    if "panic!" not in raw_text:
        return
    ctor_fns = [
        fn
        for fn in getattr(sym_idx, "functions", ())
        if not fn.in_cfg_test
        and fn.owner
        and str(fn.visibility).startswith("pub")
        and _is_public_constructor(fn.name)
    ]
    if not ctor_fns:
        return

    lex = lex_rust2024_via_audit(raw_text)
    masked = lex.masked_code
    line_ranges = lex.line_ranges
    for fn in ctor_fns:
        if not (1 <= fn.start_line <= fn.end_line <= len(line_ranges)):
            continue
        start_off = line_ranges[fn.start_line - 1][0]
        end_off = line_ranges[fn.end_line - 1][1]
        fn_slice = masked[start_off:end_off]
        open_brace = _find_body_open_brace(fn_slice)
        if open_brace is None:
            continue
        body = extract_brace_body(fn_slice, open_brace, already_masked=True) or ""
        if _PANIC_MACRO_RE.search(body):
            errors.append(
                f"{rel_posix}:{fn.start_line}: encapsulation-ctor lint: public constructor "
                f"`{fn.owner}::{fn.name}` must not call `panic!`; return a typed `Result` instead"
            )


def verify_encapsulation_and_ctor_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce sealed fields on invariant structs and zero `panic!` in public `examples/` constructors."""
    examples_dir = repo_root / "examples"
    if not snapshot_is_dir(examples_dir):
        return

    for rs_path in snapshot_iter_rs_files(examples_dir):
        if is_test_file_name(rs_path.name):
            continue
        rel_posix = snapshot_rel_posix(rs_path, repo_root)
        if "/src/" not in f"/{rel_posix}" or "/tests/" in f"/{rel_posix}" or "/benches/" in f"/{rel_posix}":
            continue
        raw_text = snapshot_read_text(rs_path)
        if "pub struct " not in raw_text and "panic!" not in raw_text:
            continue
        sym_idx = get_rust_symbol_index(rs_path)
        if not getattr(sym_idx, "parse_ok", False):
            continue
        _check_struct_encapsulation(rel_posix, sym_idx, errors)
        _check_panicking_constructors(rel_posix, raw_text, sym_idx, errors)
