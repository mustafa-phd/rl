"""Submodule `collect_exercise_crate` for `verifier.cargo_checks`."""

from __future__ import annotations

import hashlib
import pathlib
import urllib.parse
import weakref
from typing import Dict, List, Optional, Sequence, Set, Tuple
from verifier.core import INLINE_CODE_RE, LINK_RE
from verifier.snapshot import RepoSnapshot, get_active_snapshot, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_files, snapshot_read_text, snapshot_rel_posix, snapshot_resolve, snapshot_resolved_root

from .miri_block import (
    CrateSymbolIndex, _CANDIDATE_IDENT_RE, _CANDIDATE_MACRO_RE, _CANDIDATE_PATH_RE,
    _FALLBACK_RUST_FILE_SYMBOL_CACHE, _FALLBACK_RUST_FILE_SYMBOL_CACHE_MAX_SIZE,
    _GENERIC_ARGS_RE, _MARKDOWN_LINK_SPAN_RE, _NON_CRATE_PATH_ROOTS, NON_CRATE_RUST_SYMBOLS,
    _RUST_FILE_SYMBOL_CACHE_LOCK, _SNAPSHOT_RUST_FILE_SYMBOL_CACHE,
    _build_rust_file_symbol_index, _iter_local_workspace_path_deps,
)


def _index_rust_file_symbols(
    rs_file: pathlib.Path,
    *,
    track_visibility: bool,
) -> CrateSymbolIndex:
    """Mask and index a single `.rs` file once per `(file, track_visibility)` using memoization.

    When an active `RepoSnapshot` covers `rs_file`, cache entries live in a
    `WeakKeyDictionary` keyed by the snapshot and `(rel_posix, track_visibility)`.
    Otherwise, fall back to a bounded LRU cache keyed by
    `(resolved_path, content_hash, track_visibility)`. Callers must treat the
    returned `CrateSymbolIndex` as read-only and merge it into a fresh index.
    """
    snap = get_active_snapshot()
    if snap is not None:
        rel_posix = snap.rel_posix(rs_file)
        if rel_posix is not None:
            cached_text = snap.text_by_rel.get(rel_posix)
            if cached_text is not None:
                snap_key = (rel_posix, track_visibility)
                with _RUST_FILE_SYMBOL_CACHE_LOCK:
                    snap_cache = _SNAPSHOT_RUST_FILE_SYMBOL_CACHE.get(snap)
                    if snap_cache is not None:
                        hit = snap_cache.get(snap_key)
                        if hit is not None:
                            return hit
                file_index = _build_rust_file_symbol_index(
                    rs_file, cached_text, track_visibility=track_visibility
                )
                with _RUST_FILE_SYMBOL_CACHE_LOCK:
                    snap_cache = _SNAPSHOT_RUST_FILE_SYMBOL_CACHE.get(snap)
                    if snap_cache is None:
                        snap_cache = {}
                        _SNAPSHOT_RUST_FILE_SYMBOL_CACHE[snap] = snap_cache
                    snap_cache[snap_key] = file_index
                return file_index

    source = snapshot_read_text(rs_file)
    content_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
    fallback_key = (str(snapshot_resolve(rs_file)), content_hash, track_visibility)
    with _RUST_FILE_SYMBOL_CACHE_LOCK:
        hit = _FALLBACK_RUST_FILE_SYMBOL_CACHE.get(fallback_key)
        if hit is not None:
            _FALLBACK_RUST_FILE_SYMBOL_CACHE.move_to_end(fallback_key)
            return hit

    file_index = _build_rust_file_symbol_index(
        rs_file, source, track_visibility=track_visibility
    )
    with _RUST_FILE_SYMBOL_CACHE_LOCK:
        _FALLBACK_RUST_FILE_SYMBOL_CACHE[fallback_key] = file_index
        _FALLBACK_RUST_FILE_SYMBOL_CACHE.move_to_end(fallback_key)
        while len(_FALLBACK_RUST_FILE_SYMBOL_CACHE) > _FALLBACK_RUST_FILE_SYMBOL_CACHE_MAX_SIZE:
            _FALLBACK_RUST_FILE_SYMBOL_CACHE.popitem(last=False)
    return file_index


def _collect_rust_dir_symbols(
    crate_dir: pathlib.Path,
    subdirs: Sequence[str],
) -> CrateSymbolIndex:
    index = CrateSymbolIndex()
    for subdir_name in subdirs:
        subdir = crate_dir / subdir_name
        if not snapshot_is_dir(subdir):
            continue
        track_vis = subdir_name == "src"
        for rs_file in snapshot_iter_rs_files(subdir):
            if not snapshot_is_file(rs_file):
                continue
            index.merge(_index_rust_file_symbols(rs_file, track_visibility=track_vis))
    return index


def collect_exercise_crate_symbols(crate_dir: pathlib.Path) -> CrateSymbolIndex:
    """Index Rust symbols from `src/**/*.rs` and `tests/**/*.rs` into a structured `CrateSymbolIndex`."""
    return _collect_rust_dir_symbols(crate_dir, ("src", "tests"))


def collect_example_crate_symbols(
    crate_dir: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
    _visited: Optional[Set[pathlib.Path]] = None,
) -> CrateSymbolIndex:
    """Index Rust symbols across `src/`, `tests/`, `examples/`, `benches/`, and `formal/`
    plus transitively linked sibling `examples/*` workspace path dependencies."""
    resolved = snapshot_resolve(crate_dir)
    visited = _visited if _visited is not None else set()
    if resolved in visited:
        return CrateSymbolIndex()
    visited.add(resolved)

    index = _collect_rust_dir_symbols(
        crate_dir, ("src", "tests", "examples", "benches", "formal")
    )
    crate_ident = crate_dir.name.replace("-", "_")
    if _CANDIDATE_IDENT_RE.fullmatch(crate_ident):
        index.all_tokens.add(crate_ident)
        index.public_items.add(crate_ident)
    if repo_root is not None:
        for dep_dir in _iter_local_workspace_path_deps(crate_dir, repo_root):
            index.merge(collect_example_crate_symbols(dep_dir, repo_root, visited))
    return index


def get_exercise_crate_symbols(
    repo_root: pathlib.Path,
    crate_name: str,
    cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> CrateSymbolIndex:
    if cache is not None and crate_name in cache:
        return cache[crate_name]
    crate_dir = repo_root / "exercises" / crate_name
    syms = collect_exercise_crate_symbols(crate_dir) if snapshot_is_dir(crate_dir) else CrateSymbolIndex()
    if isinstance(cache, dict):
        cache[crate_name] = syms
    return syms


_get_exercise_crate_symbols = get_exercise_crate_symbols


def get_example_crate_symbols(
    repo_root: pathlib.Path,
    crate_name: str,
    cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> CrateSymbolIndex:
    if cache is not None and crate_name in cache:
        return cache[crate_name]
    crate_dir = repo_root / "examples" / crate_name
    syms = (
        collect_example_crate_symbols(crate_dir, repo_root=repo_root)
        if snapshot_is_dir(crate_dir)
        else CrateSymbolIndex()
    )
    if isinstance(cache, dict):
        cache[crate_name] = syms
    return syms


def extract_candidate_rust_symbols(
    text: str,
    extra_non_crate: frozenset[str] = frozenset(),
) -> List[str]:
    """Extract crate-local candidate Rust symbols (`ident`, `macro!`, `Type::method`, `Type<T>`)
    from backticked spans outside Markdown links, filtering out CLI/stdlib/path/flag tokens."""
    non_crate = NON_CRATE_RUST_SYMBOLS | extra_non_crate if extra_non_crate else NON_CRATE_RUST_SYMBOLS
    non_crate_roots = _NON_CRATE_PATH_ROOTS | extra_non_crate if extra_non_crate else _NON_CRATE_PATH_ROOTS
    cleaned = _MARKDOWN_LINK_SPAN_RE.sub("", text)
    candidates: List[str] = []
    seen: Set[str] = set()

    for m in INLINE_CODE_RE.finditer(cleaned):
        raw = m.group(0)[1:-1].strip()
        if not raw or any(ch.isspace() for ch in raw):
            continue
        if not (raw[0].isalpha() or raw[0] == "_"):
            continue
        if any(ch in raw for ch in ("/", ".", "-", "*", "=", ",", ";")):
            continue

        token = raw
        if token.endswith("()"):
            token = token[:-2]

        # Strip generic parameter lists like `Connection<State>` or `BoundedFrame<'a>`
        while "<" in token and ">" in token:
            stripped = _GENERIC_ARGS_RE.sub("", token)
            if stripped == token:
                break
            token = stripped

        if not token or any(ch in token for ch in ("<", ">", "(", ")", "[", "]", "{", "}", "'", '"')):
            continue

        macro_m = _CANDIDATE_MACRO_RE.fullmatch(token)
        if macro_m is not None:
            macro_name = macro_m.group(1)
            if macro_name in non_crate:
                continue
            cand = f"{macro_name}!"
        elif _CANDIDATE_PATH_RE.fullmatch(token):
            parts = token.split("::")
            if parts[0] in non_crate_roots:
                continue
            cand = token
        elif _CANDIDATE_IDENT_RE.fullmatch(token):
            if token in non_crate:
                continue
            if len(token) == 1 and token.isupper():
                continue
            cand = token
        else:
            continue

        if cand not in seen:
            seen.add(cand)
            candidates.append(cand)

    return candidates


def symbol_exists_in_crate(
    symbol: str,
    crate_symbols: CrateSymbolIndex,
    *,
    strict_visibility: bool = True,
) -> bool:
    def _is_rejected_visibility(name: str) -> bool:
        if not strict_visibility:
            return False
        if name in crate_symbols.deprecated_items:
            return True
        if name in crate_symbols.private_items and name not in crate_symbols.public_items:
            return True
        return False

    if symbol.endswith("!"):
        if symbol not in crate_symbols.all_tokens:
            return False
        return not _is_rejected_visibility(symbol)

    if "::" in symbol:
        parts = symbol.split("::")
        if not all(part in crate_symbols.all_tokens for part in parts):
            return False
        for lhs, rhs in zip(parts, parts[1:]):
            if lhs in crate_symbols.enum_variants:
                # Enforce strict variant ownership for UpperCamelCase variant names.
                if rhs and rhs[0].isupper() and not rhs.isupper():
                    if rhs not in crate_symbols.enum_variants[lhs]:
                        return False
        if strict_visibility:
            for idx, part in enumerate(parts):
                # Allow variant names on a known enum without requiring them in public_items
                if idx > 0 and parts[idx - 1] in crate_symbols.enum_variants:
                    if part in crate_symbols.enum_variants[parts[idx - 1]]:
                        continue
                if _is_rejected_visibility(part):
                    return False
        return True

    if symbol not in crate_symbols.all_tokens:
        return False
    return not _is_rejected_visibility(symbol)


_SNAPSHOT_LINK_TARGET_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[Tuple[pathlib.Path, str], Optional[Tuple[pathlib.Path, Tuple[str, ...]]]]]" = (
    weakref.WeakKeyDictionary()
)


_SNAPSHOT_CRATE_DIR_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[Tuple[str, str], bool]]" = (
    weakref.WeakKeyDictionary()
)


def _resolve_markdown_link_target(
    parent_dir: pathlib.Path,
    target_path: str,
    resolved_root: pathlib.Path,
    snap: Optional[RepoSnapshot],
) -> Optional[Tuple[pathlib.Path, Tuple[str, ...]]]:
    """Resolve `(parent_dir, target_path)` to `(resolved_path, rel_parts)`, memoized per snapshot."""
    if snap is not None:
        cache = _SNAPSHOT_LINK_TARGET_CACHE.setdefault(snap, {})
        key = (parent_dir, target_path)
        if key in cache:
            return cache[key]
        resolved = snapshot_resolve(parent_dir / target_path)
        rel_posix = snap.rel_posix(resolved)
        entry: Optional[Tuple[pathlib.Path, Tuple[str, ...]]] = (
            (resolved, tuple(rel_posix.split("/")))
            if rel_posix and rel_posix != "."
            else None
        )
        cache[key] = entry
        return entry
    resolved = snapshot_resolve(parent_dir / target_path)
    try:
        rel_parts = pathlib.PurePosixPath(snapshot_rel_posix(resolved, resolved_root)).parts
    except ValueError:
        return None
    return (resolved, rel_parts) if rel_parts else None


def _crate_dir_exists(
    repo_root: pathlib.Path,
    workspace_dir: str,
    crate_name: str,
    snap: Optional[RepoSnapshot],
) -> bool:
    if snap is not None:
        cache = _SNAPSHOT_CRATE_DIR_CACHE.setdefault(snap, {})
        key = (workspace_dir, crate_name)
        cached = cache.get(key)
        if cached is not None:
            return cached
        exists = snapshot_is_dir(snap.resolved_root / workspace_dir / crate_name)
        cache[key] = exists
        return exists
    return snapshot_is_dir(repo_root / workspace_dir / crate_name)


def _extract_line_linked_targets(
    line: str,
    file_path: pathlib.Path,
    repo_root: pathlib.Path,
    *,
    resolved_root: Optional[pathlib.Path] = None,
    snap: Optional[RepoSnapshot] = None,
) -> Tuple[List[pathlib.Path], List[str], List[str], bool]:
    """Single-pass Markdown link target extractor for a line.

    Returns `(formal_files, example_crates, exercise_crates, has_examples_link)`.
    """
    if "](" not in line:
        return [], [], [], False
    if snap is None:
        snap = get_active_snapshot(repo_root)
    if resolved_root is None:
        resolved_root = snap.resolved_root if snap is not None else snapshot_resolved_root(repo_root)

    parent_dir = file_path.parent
    formal_files: List[pathlib.Path] = []
    example_crates: List[str] = []
    exercise_crates: List[str] = []
    has_examples = False

    for m in LINK_RE.finditer(line):
        raw_target = m.group(1).strip()
        if not raw_target:
            continue
        target = raw_target.split()[0].strip("<>")
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        raw_path = target.split("#", 1)[0]
        target_path = urllib.parse.unquote(raw_path)
        if not target_path:
            continue
        resolved_entry = _resolve_markdown_link_target(
            parent_dir, target_path, resolved_root, snap
        )
        if resolved_entry is None:
            continue
        resolved, rel_parts = resolved_entry
        top = rel_parts[0]
        if top == "examples":
            has_examples = True
            if len(rel_parts) >= 2:
                crate_name = rel_parts[1]
                if (
                    crate_name not in example_crates
                    and _crate_dir_exists(repo_root, "examples", crate_name, snap)
                ):
                    example_crates.append(crate_name)
                if (
                    len(rel_parts) >= 4
                    and rel_parts[2] == "formal"
                    and resolved.suffix == ".rs"
                    and (snap.has_file(resolved) if snap is not None else snapshot_is_file(resolved))
                    and resolved not in formal_files
                ):
                    formal_files.append(resolved)
        elif (
            top == "exercises"
            and len(rel_parts) >= 2
            and _crate_dir_exists(repo_root, "exercises", rel_parts[1], snap)
        ):
            crate_name = rel_parts[1]
            if crate_name not in exercise_crates:
                exercise_crates.append(crate_name)

    return formal_files, example_crates, exercise_crates, has_examples


def extract_linked_exercise_crates(
    line: str,
    file_path: pathlib.Path,
    repo_root: pathlib.Path,
    *,
    resolved_root: Optional[pathlib.Path] = None,
) -> Tuple[List[str], bool]:
    """Return `(exercise_crate_names, has_examples_link)` for relative links on `line`."""
    _, _, exercise_crates, has_examples = _extract_line_linked_targets(
        line, file_path, repo_root, resolved_root=resolved_root
    )
    return exercise_crates, has_examples
