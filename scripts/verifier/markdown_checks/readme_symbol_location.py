"""AST-backed README file-to-symbol location audit for `level-*/README.md`.

Parses backticked file-to-symbol attributions (e.g. `[src/lib.rs](...) (`rotl32`, `CgroupV2::try_admit`)`)
in each level `README.md` and verifies against `ex-guard-audit`'s `symbol_index` that each
attributed symbol is actually defined in that exact `.rs` file (not merely re-exported via
`pub use` after being moved to a submodule).
"""

from __future__ import annotations

import os
import pathlib
import re
from typing import Dict, List, Optional, Set, Tuple

from verifier.cargo_checks.collect_exercise_crate import extract_candidate_rust_symbols
from verifier.core import strip_fenced_blocks_for_links
from verifier.rust_audit import get_rust_symbol_index
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS, is_course_track_dir, snapshot_read_text, snapshot_rel_posix,
    snapshot_resolved_root,
)


_FILE_SYMBOL_ATTR_PREFIX_RE = re.compile(
    r"(?:\[[^\]]*\]\(([^)#]+\.rs(?:#[^)]*)?)\)|`([^`\s#]+\.rs(?:#[^`\s]*)?)`)\s*\("
)


def _iter_file_symbol_attributions(line: str) -> List[Tuple[str, str]]:
    """Return `(raw_path, paren_text)` pairs for `.rs` file attributions with balanced `(...)`."""
    results: List[Tuple[str, str]] = []
    pos = 0
    n = len(line)
    while pos < n:
        m = _FILE_SYMBOL_ATTR_PREFIX_RE.search(line, pos)
        if m is None:
            break
        raw_path = m.group(1) or m.group(2)
        open_idx = m.end() - 1
        depth = 0
        in_code = False
        close_idx = -1
        for idx in range(open_idx, n):
            ch = line[idx]
            if ch == "`":
                in_code = not in_code
            elif not in_code and ch == "(":
                depth += 1
            elif not in_code and ch == ")":
                depth -= 1
                if depth == 0:
                    close_idx = idx
                    break
        if close_idx == -1:
            pos = open_idx + 1
            continue
        results.append((raw_path, line[open_idx + 1 : close_idx]))
        pos = close_idx + 1
    return results

_LEVEL_NUM_RE = re.compile(r"^level-(\d+)-")

_SymbolSets = Tuple[Set[str], Set[str]]

_NON_LOCAL_README_TERMS: frozenset[str] = frozenset(
    {
        "NonZeroU64",
        "NonZeroU32",
        "NonZeroUsize",
        "JWKS",
        "jti",
        "ETag",
        "PAE",
        "seccomp",
    }
)


def _get_file_defined_symbols(
    rs_path: pathlib.Path,
    cache: Dict[pathlib.Path, _SymbolSets],
) -> _SymbolSets:
    """Return `(defined_names, defined_qualified)` for items defined directly in `rs_path`.

    Intentionally excludes `pub use` re-exports so moved symbols attributed to `lib.rs` fail.
    """
    cached = cache.get(rs_path)
    if cached is not None:
        return cached

    idx = get_rust_symbol_index(rs_path)
    names: Set[str] = set()
    qualified: Set[str] = set()

    for fn in idx.functions:
        if fn.in_cfg_test or fn.in_fn_body:
            continue
        names.add(fn.name)
        if fn.owner:
            owner_base = fn.owner.split("<", 1)[0].strip()
            qualified.add(f"{owner_base}::{fn.name}")
    for st in idx.structs:
        if not st.in_cfg_test and not st.in_fn_body:
            names.add(st.name)
    for en in idx.enums:
        if not en.in_cfg_test and not en.in_fn_body:
            names.add(en.name)
            for variant in en.variants:
                qualified.add(f"{en.name}::{variant}")
    active_traits = [tr for tr in idx.traits if not tr.in_cfg_test and not tr.in_fn_body]
    for tr in active_traits:
        names.add(tr.name)
    active_impls = [
        imp
        for imp in idx.impls
        if not imp.in_cfg_test and not imp.in_fn_body and imp.self_ty
    ]
    for ta in idx.type_aliases:
        if not ta.in_cfg_test and not ta.in_fn_body:
            names.add(ta.name)
            for imp in active_impls:
                if imp.start_line <= ta.start_line and ta.end_line <= imp.end_line:
                    owner_base = imp.self_ty.split("<", 1)[0].strip()
                    if owner_base:
                        qualified.add(f"{owner_base}::{ta.name}")
            for tr in active_traits:
                if tr.start_line <= ta.start_line and ta.end_line <= tr.end_line:
                    qualified.add(f"{tr.name}::{ta.name}")
    for co in idx.consts:
        if not co.in_cfg_test and not co.in_fn_body:
            names.add(co.name)
            if co.kind == "const":
                for imp in active_impls:
                    if imp.start_line <= co.start_line and co.end_line <= imp.end_line:
                        owner_base = imp.self_ty.split("<", 1)[0].strip()
                        if owner_base:
                            qualified.add(f"{owner_base}::{co.name}")
                for tr in active_traits:
                    if tr.start_line <= co.start_line and co.end_line <= tr.end_line:
                        qualified.add(f"{tr.name}::{co.name}")
    for ma in idx.macros:
        if not ma.in_cfg_test and not ma.in_fn_body:
            names.add(f"{ma.name}!")
    for mo in idx.mods:
        if mo.is_inline:
            names.add(mo.name)

    result = (names, qualified)
    cache[rs_path] = result
    return result


def _symbol_defined_in_file(sym: str, defined: _SymbolSets) -> bool:
    names, qualified = defined
    if "::" in sym:
        return sym in qualified
    return sym in names


def _find_owning_exercise_dir(repo_root: pathlib.Path, level_dir_name: str) -> Optional[pathlib.Path]:
    m = _LEVEL_NUM_RE.match(level_dir_name)
    if not m:
        return None
    ex_root = repo_root / "exercises"
    if not ex_root.is_dir():
        return None
    matches = sorted(p for p in ex_root.glob(f"ex-{m.group(1)}-*") if p.is_dir())
    return matches[0] if len(matches) == 1 else None


def _resolve_attributed_rs_path(
    raw_path: str,
    readme_dir: pathlib.Path,
    repo_root: pathlib.Path,
    resolved_root: pathlib.Path,
    owning_ex_dir: Optional[pathlib.Path],
) -> Optional[pathlib.Path]:
    """Resolve a `.rs` file path from a level `README.md` to an on-disk `src/` file."""
    cleaned = raw_path.strip().split("#", 1)[0]
    if cleaned.startswith(("../", "./")):
        candidate = (readme_dir / cleaned).resolve()
    elif cleaned.startswith(tuple(f"{r}/" for r in RUST_WORKSPACE_ROOTS)):
        candidate = (repo_root / cleaned).resolve()
    elif cleaned.startswith("src/") and owning_ex_dir is not None:
        candidate = (owning_ex_dir / cleaned).resolve()
    else:
        return None

    try:
        rel_parts = pathlib.PurePosixPath(snapshot_rel_posix(candidate, resolved_root)).parts
    except ValueError:
        return None
    if not candidate.is_file() or "src" not in rel_parts or "tests" in rel_parts:
        return None
    return candidate


def _find_actual_defining_sibling(
    sym: str,
    rs_path: pathlib.Path,
    resolved_root: pathlib.Path,
    cache: Dict[pathlib.Path, _SymbolSets],
) -> Optional[str]:
    """Search sibling `.rs` files under the same crate's `src/` dir for `sym`."""
    try:
        rel_parts = pathlib.PurePosixPath(snapshot_rel_posix(rs_path, resolved_root)).parts
    except ValueError:
        return None
    if len(rel_parts) < 3 or rel_parts[0] not in RUST_WORKSPACE_ROOTS:
        return None
    src_dir = resolved_root / rel_parts[0] / rel_parts[1] / "src"
    if not src_dir.is_dir():
        return None

    for dirpath, dirnames, filenames in os.walk(src_dir):
        dirnames[:] = sorted(d for d in dirnames if d != "tests")
        for fname in sorted(filenames):
            if not fname.endswith(".rs"):
                continue
            cand = (pathlib.Path(dirpath) / fname).resolve()
            if cand == rs_path:
                continue
            if _symbol_defined_in_file(sym, _get_file_defined_symbols(cand, cache)):
                return snapshot_rel_posix(cand, resolved_root)
    return None


def verify_level_readme_symbol_locations(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify backticked file-to-symbol attributions in `level-*/README.md` match the exact
    Rust file defining each symbol via `ex-guard-audit`'s `symbol_index`."""
    resolved_root = snapshot_resolved_root(repo_root)
    file_cache: Dict[pathlib.Path, _SymbolSets] = {}

    readme_targets: List[Tuple[pathlib.Path, Optional[pathlib.Path]]] = []
    for entry in sorted(repo_root.iterdir()):
        if entry.is_dir() and is_course_track_dir(entry.name):
            readme = entry / "README.md"
            if readme.is_file():
                readme_targets.append((readme, _find_owning_exercise_dir(repo_root, entry.name)))
    capstones_dir = repo_root / "capstones"
    if capstones_dir.is_dir():
        for cap_dir in sorted(capstones_dir.iterdir()):
            if cap_dir.is_dir():
                cap_readme = cap_dir / "README.md"
                if cap_readme.is_file():
                    readme_targets.append((cap_readme, cap_dir))

    for readme, owning_ex_dir in readme_targets:
        rel_readme = snapshot_rel_posix(readme, repo_root)
        text = snapshot_read_text(readme)

        for line_no, raw_line in strip_fenced_blocks_for_links(text):
            if ".rs" not in raw_line or "(" not in raw_line:
                continue
            for raw_path, paren_text in _iter_file_symbol_attributions(raw_line):
                rs_path = _resolve_attributed_rs_path(
                    raw_path, readme.parent, repo_root, resolved_root, owning_ex_dir
                )
                if rs_path is None:
                    continue
                crate_part = ""
                if rs_path.name == "milestone.rs" and "+" in paren_text:
                    paren_text, crate_part = paren_text.split("+", 1)
                candidates = extract_candidate_rust_symbols(paren_text)
                crate_candidates = extract_candidate_rust_symbols(crate_part) if crate_part else []
                if not candidates and not crate_candidates:
                    continue
                defined = _get_file_defined_symbols(rs_path, file_cache)
                rel_rs = snapshot_rel_posix(rs_path, resolved_root)
                for sym in candidates:
                    if sym in _NON_LOCAL_README_TERMS:
                        continue
                    if not _symbol_defined_in_file(sym, defined):
                        actual = _find_actual_defining_sibling(
                            sym, rs_path, resolved_root, file_cache
                        )
                        hint = f" (actual definition is in `{actual}`)" if actual else ""
                        errors.append(
                            f"{rel_readme}:{line_no}: readme-symbol-location lint: "
                            f"`{sym}` attributed to `{rel_rs}` is not defined in that file{hint}"
                        )
                for sym in crate_candidates:
                    if sym in _NON_LOCAL_README_TERMS:
                        continue
                    if not _symbol_defined_in_file(sym, defined) and (
                        _find_actual_defining_sibling(sym, rs_path, resolved_root, file_cache) is None
                    ):
                        errors.append(
                            f"{rel_readme}:{line_no}: readme-symbol-location lint: "
                            f"`{sym}` referenced alongside `{rel_rs}` is not defined in that crate"
                        )
