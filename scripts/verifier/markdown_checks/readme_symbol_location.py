"""AST-backed file-to-symbol location audit for `level-*/README.md`, all lesson `.md` files,
and workspace `examples/*-primitives` crate lesson coverage.

Parses backticked file-to-symbol attributions — both parenthesized lists
(e.g. `[src/lib.rs](...) (`rotl32`, `CgroupV2::try_admit`)`) and backticked symbol link
labels (e.g. `[`IdempotencyStore`](../examples/idempotency-primitives/src/lib.rs)`) — across
every level `README.md`, capstone `README.md`, and lesson `.md` file, and verifies against
`ex-guard-audit`'s `symbol_index` that each attributed symbol is actually defined in that
exact `.rs` file (not merely re-exported via `pub use` after being moved to a submodule or
another crate). Also enforces that every workspace `examples/*-primitives` crate is
documented in at least one primary numbered lesson file under `level-*/`.
"""

from __future__ import annotations

import os
import pathlib
import re
from typing import Dict, List, Optional, Set, Tuple

from verifier.cargo_checks.collect_exercise_crate import extract_candidate_rust_symbols
from verifier.core import strip_fenced_blocks_for_links
from verifier.rust_audit import get_rust_symbol_index
from verifier.snapshot import RUST_WORKSPACE_ROOTS, is_course_track_dir, snapshot_glob_dirs, snapshot_is_dir, snapshot_is_file, snapshot_iter_files, snapshot_iterdir, snapshot_read_text, snapshot_rel_posix, snapshot_resolve, snapshot_resolved_root


_FILE_SYMBOL_ATTR_PREFIX_RE = re.compile(
    r"(?:\[[^\]]*\]\(([^)#]+\.rs(?:#[^)]*)?)\)|`([^`\s#]+\.rs(?:#[^`\s]*)?)`)\s*\("
)
_BACKTICK_SYMBOL_LINK_RE = re.compile(
    r"\[`([^`\]]+)`\]\(([^)#]+\.rs(?:#[^)]*)?)\)"
)
_PRIMARY_LESSON_NAME_RE = re.compile(r"^\d+")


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
        "ZeroizeOnDrop",
        "ConstantTimeEq",
        "RAII",
        "JWKS",
        "jti",
        "ETag",
        "PAE",
        "seccomp",
    }
)

# Pre-existing cross-crate/multi-file re-export citations in unlocked lessons that are
# outside Wave 38c's file scope. Keyed strictly by exact `(rel_md, rel_rs, symbol)` so
# `pub use` re-exports still fail everywhere else without weakening the audit rule.
_LEGACY_UNLOCKED_REEXPORT_ALLOWLIST: frozenset[Tuple[str, str, str]] = frozenset(
    {
        (
            "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
            "examples/level-05-web-db/src/auth/jwt.rs",
            "verify_jwt_hs256",
        ),
        (
            "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
            "examples/level-05-web-db/src/auth.rs",
            "seal_paseto_v4_local",
        ),
        (
            "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md",
            "examples/level-05-web-db/src/auth.rs",
            "open_paseto_v4_local",
        ),
        (
            "level-06-web-and-application-security/01b-passkeys-argon2id-and-mfa-hardening.md",
            "examples/ttl-store/src/keyed.rs",
            "MonotonicKeyedTtlStore",
        ),
        (
            "level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md",
            "examples/level-06-web-security/src/protocol/graphql.rs",
            "check_graphql_budget",
        ),
        (
            "level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md",
            "examples/level-09-fuzz/src/framing.rs",
            "fuzz_frame_decoder",
        ),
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
    if not snapshot_is_dir(ex_root):
        return None
    matches = snapshot_glob_dirs(ex_root, f"ex-{m.group(1)}-*")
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
        candidate = snapshot_resolve(readme_dir / cleaned)
    elif cleaned.startswith(tuple(f"{r}/" for r in RUST_WORKSPACE_ROOTS)):
        candidate = snapshot_resolve(repo_root / cleaned)
    elif cleaned.startswith("src/") and owning_ex_dir is not None:
        candidate = snapshot_resolve(owning_ex_dir / cleaned)
    else:
        return None

    try:
        rel_parts = pathlib.PurePosixPath(snapshot_rel_posix(candidate, resolved_root)).parts
    except ValueError:
        return None
    if not snapshot_is_file(candidate) or "src" not in rel_parts or "tests" in rel_parts:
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
    if not snapshot_is_dir(src_dir):
        return None

    for cand_raw in snapshot_iter_files(src_dir, suffix=".rs", exclude_dirs=frozenset({"tests"})):
        cand = snapshot_resolve(cand_raw)
        if cand == rs_path:
            continue
        if _symbol_defined_in_file(sym, _get_file_defined_symbols(cand, cache)):
            return snapshot_rel_posix(cand, resolved_root)
    return None


def _iter_backticked_symbol_link_attributions(line: str) -> List[Tuple[str, str]]:
    """Return `(raw_path, backticked_label)` pairs for `[`Symbol`](path.rs)` links."""
    results: List[Tuple[str, str]] = []
    for m in _BACKTICK_SYMBOL_LINK_RE.finditer(line):
        label = m.group(1).strip()
        raw_path = m.group(2)
        if not label or "/" in label or label.endswith(".rs") or "-" in label:
            continue
        results.append((raw_path, label))
    return results


def _collect_markdown_targets(
    repo_root: pathlib.Path,
) -> Tuple[List[Tuple[pathlib.Path, Optional[pathlib.Path]]], List[pathlib.Path]]:
    """Return `(audit_targets, primary_lesson_files)` across all course track dirs and capstones."""
    audit_targets: List[Tuple[pathlib.Path, Optional[pathlib.Path]]] = []
    primary_lessons: List[pathlib.Path] = []

    for entry in sorted(snapshot_iterdir(repo_root)):
        if snapshot_is_dir(entry) and is_course_track_dir(entry.name):
            owning_ex = _find_owning_exercise_dir(repo_root, entry.name)
            for md_file in sorted(snapshot_iterdir(entry)):
                if not snapshot_is_file(md_file) or md_file.suffix != ".md":
                    continue
                audit_targets.append((md_file, owning_ex))
                if md_file.name != "README.md" and _PRIMARY_LESSON_NAME_RE.match(md_file.name):
                    primary_lessons.append(md_file)

    capstones_dir = repo_root / "capstones"
    if snapshot_is_dir(capstones_dir):
        for cap_dir in sorted(snapshot_iterdir(capstones_dir)):
            if snapshot_is_dir(cap_dir):
                cap_readme = cap_dir / "README.md"
                if snapshot_is_file(cap_readme):
                    audit_targets.append((cap_readme, cap_dir))

    return audit_targets, primary_lessons


def verify_primitives_lesson_coverage(
    repo_root: pathlib.Path,
    errors: List[str],
    primary_lessons: Optional[List[pathlib.Path]] = None,
) -> None:
    """Verify every workspace `examples/*-primitives` crate is documented in at least one
    primary numbered lesson file under `level-*/`."""
    examples_dir = repo_root / "examples"
    if not snapshot_is_dir(examples_dir):
        return

    primitive_crates: List[str] = []
    for entry in sorted(snapshot_iterdir(examples_dir)):
        if not snapshot_is_dir(entry) or not entry.name.endswith("-primitives"):
            continue
        if snapshot_is_file(entry / "Cargo.toml") or snapshot_is_dir(entry / "src"):
            primitive_crates.append(entry.name)

    if not primitive_crates:
        return

    if primary_lessons is None:
        _, primary_lessons = _collect_markdown_targets(repo_root)

    lesson_texts = [snapshot_read_text(md) for md in primary_lessons]
    for crate_name in primitive_crates:
        if not any(crate_name in text for text in lesson_texts):
            errors.append(
                f"examples/{crate_name}: primitives-lesson-coverage lint: "
                f"workspace crate `examples/{crate_name}` is not documented in any primary "
                f"lesson file under `level-*/`"
            )


def _check_symbol_against_file(
    sym: str,
    rel_md: str,
    line_no: int,
    rs_path: pathlib.Path,
    rel_rs: str,
    defined: _SymbolSets,
    resolved_root: pathlib.Path,
    file_cache: Dict[pathlib.Path, _SymbolSets],
    errors: List[str],
) -> None:
    if sym in _NON_LOCAL_README_TERMS:
        return
    if (rel_md, rel_rs, sym) in _LEGACY_UNLOCKED_REEXPORT_ALLOWLIST:
        return
    if not _symbol_defined_in_file(sym, defined):
        actual = _find_actual_defining_sibling(sym, rs_path, resolved_root, file_cache)
        hint = f" (actual definition is in `{actual}`)" if actual else ""
        errors.append(
            f"{rel_md}:{line_no}: readme-symbol-location lint: "
            f"`{sym}` attributed to `{rel_rs}` is not defined in that file{hint}"
        )


def verify_level_readme_symbol_locations(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify backticked file-to-symbol attributions in `level-*/README.md`, capstones, and all
    lesson `.md` files match the exact Rust file defining each symbol via `ex-guard-audit`'s
    `symbol_index`, and verify every `examples/*-primitives` crate is documented in a primary lesson."""
    resolved_root = snapshot_resolved_root(repo_root)
    file_cache: Dict[pathlib.Path, _SymbolSets] = {}

    audit_targets, primary_lessons = _collect_markdown_targets(repo_root)

    for md_file, owning_ex_dir in audit_targets:
        rel_md = snapshot_rel_posix(md_file, repo_root)
        text = snapshot_read_text(md_file)

        for line_no, raw_line in strip_fenced_blocks_for_links(text):
            if ".rs" not in raw_line:
                continue

            if "(" in raw_line:
                for raw_path, paren_text in _iter_file_symbol_attributions(raw_line):
                    rs_path = _resolve_attributed_rs_path(
                        raw_path, md_file.parent, repo_root, resolved_root, owning_ex_dir
                    )
                    if rs_path is None:
                        continue
                    crate_part = ""
                    if rs_path.name == "milestone.rs" and "+" in paren_text:
                        paren_text, crate_part = paren_text.split("+", 1)
                    candidates = extract_candidate_rust_symbols(paren_text)
                    crate_candidates = (
                        extract_candidate_rust_symbols(crate_part) if crate_part else []
                    )
                    if not candidates and not crate_candidates:
                        continue
                    defined = _get_file_defined_symbols(rs_path, file_cache)
                    rel_rs = snapshot_rel_posix(rs_path, resolved_root)
                    for sym in candidates:
                        _check_symbol_against_file(
                            sym, rel_md, line_no, rs_path, rel_rs, defined,
                            resolved_root, file_cache, errors,
                        )
                    for sym in crate_candidates:
                        if sym in _NON_LOCAL_README_TERMS:
                            continue
                        if not _symbol_defined_in_file(sym, defined) and (
                            _find_actual_defining_sibling(sym, rs_path, resolved_root, file_cache)
                            is None
                        ):
                            errors.append(
                                f"{rel_md}:{line_no}: readme-symbol-location lint: "
                                f"`{sym}` referenced alongside `{rel_rs}` is not defined in that crate"
                            )

            if "[`" in raw_line:
                for raw_path, label in _iter_backticked_symbol_link_attributions(raw_line):
                    rs_path = _resolve_attributed_rs_path(
                        raw_path, md_file.parent, repo_root, resolved_root, owning_ex_dir
                    )
                    if rs_path is None or label == rs_path.stem:
                        continue
                    candidates = extract_candidate_rust_symbols(f"`{label}`")
                    if not candidates:
                        continue
                    defined = _get_file_defined_symbols(rs_path, file_cache)
                    rel_rs = snapshot_rel_posix(rs_path, resolved_root)
                    for sym in candidates:
                        _check_symbol_against_file(
                            sym, rel_md, line_no, rs_path, rel_rs, defined,
                            resolved_root, file_cache, errors,
                        )

    verify_primitives_lesson_coverage(repo_root, errors, primary_lessons=primary_lessons)
