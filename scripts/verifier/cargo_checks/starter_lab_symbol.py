"""Submodule `starter_lab_symbol` for `verifier.cargo_checks`."""

from __future__ import annotations

import pathlib
import re
import tomllib
from typing import Dict, List, Optional, Sequence, Set
from verifier.core import (
    BLOCKQUOTE_PREFIX_RE, HTML_DETAILS_SUMMARY_RE, INLINE_CODE_RE, MARKDOWN_HEADING_RE,
    MARKDOWN_HR_RE, MARKDOWN_LIST_ITEM_RE, MARKDOWN_TABLE_SEP_RE, _is_fence_close,
    _parse_fence_open, extract_fenced_blocks,
    strip_fenced_blocks_for_links,
)
from verifier.rust_audit import (
    get_rust_symbol_index, lex_rust2024_via_audit, symbol_index_via_audit,
)
from verifier.snapshot import (
    get_active_snapshot, is_course_lesson_path, snapshot_iter_rs_files,
    snapshot_read_text, snapshot_resolved_root,
)

from .miri_block import (
    CrateSymbolIndex, _EXERCISE_README_ROW_CRATE_RE, _MARKDOWN_LINK_SPAN_RE,
    _NON_CRATE_EXAMPLE_PROSE_SYMBOLS, _RUST_IDENT_TOKEN_RE, _RUST_MACRO_DEF_RE,
    _STARTER_LAB_MARKER_RE,
)
from .collect_exercise_crate import (
    _extract_candidate_rust_symbols, _extract_line_linked_targets,
    _extract_linked_exercise_crates, _get_example_crate_symbols, _get_exercise_crate_symbols,
    _index_rust_file_symbols, _symbol_exists_in_crate,
)


def verify_starter_lab_symbol_parity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    crate_symbols_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> None:
    """Verify backticked crate-local Rust symbols in `Starter Lab` callouts exist in the
    linked `exercises/<crate>/` crate, and block `<details>` starter-function leaks."""
    rel = file_path.relative_to(repo_root)
    if not is_course_lesson_path(rel):
        return

    verify_challenge_details_starter_fn_leaks(file_path, text, repo_root, errors)

    lines = strip_fenced_blocks_for_links(text)
    n = len(lines)
    resolved_root = snapshot_resolved_root(repo_root)

    def _check_line_symbols(line_no: int, line_text: str, target_crates: Sequence[str]) -> None:
        if not target_crates:
            return
        union_syms = CrateSymbolIndex()
        for crate_name in target_crates:
            union_syms.merge(_get_exercise_crate_symbols(repo_root, crate_name, crate_symbols_cache))
        crate_label = ", ".join(target_crates)
        for sym in _extract_candidate_rust_symbols(line_text):
            if not _symbol_exists_in_crate(sym, union_syms, strict_visibility=False):
                errors.append(
                    f"{rel}:{line_no}: exercise-symbol-drift lint: Starter Lab references "
                    f"`{sym}` which was not found in linked exercise crate `{crate_label}`"
                )

    for idx, (line_no, line) in enumerate(lines):
        if not _STARTER_LAB_MARKER_RE.search(line):
            continue

        header_crates, _ = _extract_linked_exercise_crates(
            line, file_path, repo_root, resolved_root=resolved_root
        )
        if header_crates:
            _check_line_symbols(line_no, line, header_crates)

        stripped_end = line.rstrip()
        is_multiline_header = (
            not header_crates
            or stripped_end.endswith(":")
            or stripped_end.endswith(":**")
        )
        if not is_multiline_header:
            continue

        saw_continuation = False
        j = idx + 1
        while j < n:
            sub_line_no, sub_line = lines[j]
            sub_stripped = sub_line.strip()
            if not sub_stripped:
                if saw_continuation:
                    break
                j += 1
                continue
            if (
                MARKDOWN_HEADING_RE.match(sub_stripped)
                or MARKDOWN_HR_RE.match(sub_stripped)
                or HTML_DETAILS_SUMMARY_RE.match(sub_stripped)
            ):
                break
            is_bullet_or_quote = bool(
                MARKDOWN_LIST_ITEM_RE.match(sub_line)
                or BLOCKQUOTE_PREFIX_RE.match(sub_line)
            )
            if not is_bullet_or_quote:
                break
            saw_continuation = True
            sub_crates, sub_has_examples = _extract_linked_exercise_crates(
                sub_line, file_path, repo_root, resolved_root=resolved_root
            )
            if sub_crates:
                _check_line_symbols(sub_line_no, sub_line, sub_crates)
            elif header_crates and not sub_has_examples:
                _check_line_symbols(sub_line_no, sub_line, header_crates)
            j += 1


def verify_exercise_readme_symbol_parity(
    repo_root: pathlib.Path,
    errors: List[str],
    crate_symbols_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> None:
    """Verify backticked crate-local Rust symbols in the fix-list column of
    `exercises/README.md` exist in the corresponding exercise crate."""
    readme_path = repo_root / "exercises" / "README.md"
    if not readme_path.is_file():
        return

    text = snapshot_read_text(readme_path)
    for line_no, line in strip_fenced_blocks_for_links(text):
        stripped = line.strip()
        if not stripped.startswith("|") or MARKDOWN_TABLE_SEP_RE.match(stripped):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) < 4:
            continue
        crate_m = _EXERCISE_README_ROW_CRATE_RE.search(cells[0])
        if crate_m is None:
            continue
        crate_name = crate_m.group(1)
        if not (repo_root / "exercises" / crate_name).is_dir():
            continue
        crate_syms = _get_exercise_crate_symbols(repo_root, crate_name, crate_symbols_cache)
        fix_list_cell = cells[3]
        for sym in _extract_candidate_rust_symbols(fix_list_cell):
            if not _symbol_exists_in_crate(sym, crate_syms, strict_visibility=False):
                errors.append(
                    f"exercises/README.md:{line_no}: exercise-symbol-drift lint: fix-list column "
                    f"references `{sym}` which was not found in exercise crate `{crate_name}`"
                )


def _extract_linked_example_crates(
    line: str,
    file_path: pathlib.Path,
    repo_root: pathlib.Path,
    *,
    resolved_root: Optional[pathlib.Path] = None,
) -> List[str]:
    """Return `examples/<crate>` directory names linked via relative Markdown links on `line`."""
    _, example_crates, _, _ = _extract_line_linked_targets(
        line, file_path, repo_root, resolved_root=resolved_root
    )
    return example_crates


def _collect_lesson_rust_block_symbols(text: str) -> Set[str]:
    """Collect Rust identifiers and macros defined inside a lesson's own fenced `rust` blocks."""
    symbols: Set[str] = set()
    in_rust = False
    fence_char = ""
    fence_len = 0
    buf: List[str] = []
    for raw_line in text.splitlines():
        if not in_rust:
            opened = _parse_fence_open(raw_line)
            if opened is not None:
                fc, fl, info = opened
                tokens = info.strip().split()
                if tokens and tokens[0] == "rust":
                    in_rust = True
                    fence_char, fence_len = fc, fl
                    buf = []
        else:
            if _is_fence_close(raw_line, fence_char, fence_len):
                masked = lex_rust2024_via_audit("\n".join(buf)).masked_code
                symbols.update(_RUST_IDENT_TOKEN_RE.findall(masked))
                for macro_name in _RUST_MACRO_DEF_RE.findall(masked):
                    symbols.add(f"{macro_name}!")
                in_rust = False
                buf = []
            else:
                buf.append(raw_line)
    return symbols


def _extract_linked_example_formal_files(
    line: str,
    file_path: pathlib.Path,
    repo_root: pathlib.Path,
    *,
    resolved_root: Optional[pathlib.Path] = None,
) -> List[pathlib.Path]:
    """Return resolved `examples/<crate>/formal/*.rs` file paths linked via Markdown links on `line`."""
    formal_files, _, _, _ = _extract_line_linked_targets(
        line, file_path, repo_root, resolved_root=resolved_root
    )
    return formal_files


def _collect_formal_file_symbols(
    formal_file: pathlib.Path,
    cache: Optional[Dict[pathlib.Path, CrateSymbolIndex]] = None,
) -> CrateSymbolIndex:
    if cache is not None and formal_file in cache:
        return cache[formal_file]
    index = CrateSymbolIndex()
    if formal_file.is_file():
        index.merge(_index_rust_file_symbols(formal_file, track_visibility=False))
    if cache is not None:
        cache[formal_file] = index
    return index


_FORMAL_DECL_TYPE_RE = re.compile(
    r"\b(?:struct|enum|trait)\s+([A-Z][A-Za-z0-9_]*)\b"
)


_FORMAL_BLOCK_REF_RE = re.compile(
    r"(?:examples/[A-Za-z0-9_-]+/)?formal/([A-Za-z0-9_-]+\.rs)\b"
)


def verify_example_link_symbol_parity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    example_symbols_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
    exercise_symbols_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> None:
    """Verify backticked crate-local Rust symbols on lesson lines linking to `examples/<crate>`
    exist as non-deprecated public items in the linked example crate (including workspace path deps)
    or inline lesson Rust blocks. For lines or fenced blocks referencing `examples/<crate>/formal/*.rs`,
    validate symbols strictly against the linked formal `.rs` file(s) without masking drift via
    inline lesson blocks."""
    rel = file_path.relative_to(repo_root)
    if not is_course_lesson_path(rel):
        return

    lesson_rust_syms = _collect_lesson_rust_block_symbols(text)
    formal_file_cache: Dict[pathlib.Path, CrateSymbolIndex] = {}
    snap = get_active_snapshot(repo_root)
    resolved_root = snap.resolved_root if snap is not None else snapshot_resolved_root(repo_root)

    for line_no, line in strip_fenced_blocks_for_links(text):
        formal_files, example_crates, exercise_crates, _ = _extract_line_linked_targets(
            line, file_path, repo_root, resolved_root=resolved_root, snap=snap
        )
        if formal_files:
            formal_syms = CrateSymbolIndex()
            for fpath in formal_files:
                formal_syms.merge(_collect_formal_file_symbols(fpath, formal_file_cache))
            formal_label = ", ".join(
                (snap._rel_posix(f) if snap is not None else None)
                or f.relative_to(resolved_root).as_posix()
                for f in formal_files
            )
            for sym in _extract_candidate_rust_symbols(
                line, extra_non_crate=_NON_CRATE_EXAMPLE_PROSE_SYMBOLS
            ):
                if not _symbol_exists_in_crate(sym, formal_syms, strict_visibility=False):
                    errors.append(
                        f"{rel}:{line_no}: example-symbol-drift lint: line references `{sym}` "
                        f"which was not found in linked formal verification file `{formal_label}`"
                    )
            cleaned_line = _MARKDOWN_LINK_SPAN_RE.sub("", line)
            for m in INLINE_CODE_RE.finditer(cleaned_line):
                span = m.group(0)[1:-1]
                for decl_type in _FORMAL_DECL_TYPE_RE.findall(span):
                    if decl_type not in formal_syms.all_tokens:
                        errors.append(
                            f"{rel}:{line_no}: example-symbol-drift lint: inline declaration "
                            f"references `{decl_type}` which was not found in linked formal "
                            f"verification file `{formal_label}`"
                        )
            continue

        if not example_crates:
            continue
        allowed_syms = CrateSymbolIndex()
        for crate_name in example_crates:
            allowed_syms.merge(
                _get_example_crate_symbols(repo_root, crate_name, example_symbols_cache)
            )
        for ex_crate in exercise_crates:
            allowed_syms.merge(
                _get_exercise_crate_symbols(repo_root, ex_crate, exercise_symbols_cache)
            )
        # Inline lesson Rust blocks provide local symbols only when not private-only/deprecated in the crate.
        allowed_syms.all_tokens.update(lesson_rust_syms)
        crate_label = ", ".join(example_crates)
        for sym in _extract_candidate_rust_symbols(
            line, extra_non_crate=_NON_CRATE_EXAMPLE_PROSE_SYMBOLS
        ):
            if not _symbol_exists_in_crate(sym, allowed_syms, strict_visibility=True):
                errors.append(
                    f"{rel}:{line_no}: example-symbol-drift lint: line references `{sym}` "
                    f"which is missing, private-only, deprecated, or has an invalid enum variant "
                    f"in linked example crate `{crate_label}`"
                )

    # Also validate fenced Rust blocks whose header comment explicitly references `formal/<file>.rs`.
    examples_dir = repo_root / "examples"
    if examples_dir.is_dir():
        for block in extract_fenced_blocks(file_path, text):
            if not block.info_tokens or block.info_tokens[0] != "rust":
                continue
            if ("// ❌" in block.body) or ("compile_fail" in block.info_tokens):
                continue
            first_nonempty = next(
                (ln.strip() for ln in block.body.splitlines() if ln.strip()), ""
            )
            if not first_nonempty.startswith("//"):
                continue
            fm = _FORMAL_BLOCK_REF_RE.search(first_nonempty)
            if fm is None:
                continue
            formal_filename = fm.group(1)
            matching_files = sorted(examples_dir.glob(f"*/formal/{formal_filename}"))
            if not matching_files:
                continue
            formal_syms = CrateSymbolIndex()
            for fpath in matching_files:
                formal_syms.merge(_collect_formal_file_symbols(fpath.resolve(), formal_file_cache))
            formal_label = ", ".join(
                f.relative_to(repo_root).as_posix() for f in matching_files
            )
            sym_idx = symbol_index_via_audit(block.body)
            seen_types: Set[str] = set()
            if sym_idx.parse_ok:
                declared_items = sorted(
                    (
                        (item.start_line, item.name)
                        for item in (*sym_idx.structs, *sym_idx.enums, *sym_idx.traits)
                        if item.name and item.name[0].isupper()
                    ),
                    key=lambda pair: pair[0],
                )
                for start_line, decl_type in declared_items:
                    if decl_type in seen_types:
                        continue
                    seen_types.add(decl_type)
                    if decl_type not in formal_syms.all_tokens:
                        line_no = block.line_no + start_line
                        errors.append(
                            f"{rel}:{line_no}: example-symbol-drift lint: formal snippet declares "
                            f"`{decl_type}` which was not found in `{formal_label}`"
                        )
            else:
                masked_body = lex_rust2024_via_audit(block.body).masked_code
                for tm in _FORMAL_DECL_TYPE_RE.finditer(masked_body):
                    decl_type = tm.group(1)
                    if decl_type in seen_types:
                        continue
                    seen_types.add(decl_type)
                    if decl_type not in formal_syms.all_tokens:
                        line_no = block.line_no + block.body.count("\n", 0, tm.start(1)) + 1
                        errors.append(
                            f"{rel}:{line_no}: example-symbol-drift lint: formal snippet declares "
                            f"`{decl_type}` which was not found in `{formal_label}`"
                        )


def _crate_optional_non_default_features(crate_dir: pathlib.Path) -> List[str]:
    """Return optional non-default public features declared in `crate_dir/Cargo.toml` `[features]`."""
    manifest = crate_dir / "Cargo.toml"
    if not manifest.is_file():
        return []
    try:
        data = tomllib.loads(snapshot_read_text(manifest))
    except (tomllib.TOMLDecodeError, OSError):
        return []
    raw_features = data.get("features")
    if not isinstance(raw_features, dict):
        return []
    raw_default = raw_features.get("default")
    default_feats = set(raw_default) if isinstance(raw_default, list) else set()
    return [
        feat
        for feat in raw_features
        if feat != "default"
        and feat not in default_feats
        and not feat.startswith("test-")
    ]


_EXAMPLES_README_COUNT_HEADING_RE = re.compile(r"\(\s*(\d+)\s*حزمة\s*\)")


_EXAMPLES_README_COUNT_PROSE_RE = re.compile(r"الحزم\s+الـ\s*(\d+)")

_STARTER_FN_MAP_CACHE: Dict[int, Dict[str, List[str]]] = {}


def _collect_exercise_starter_fn_map(repo_root: pathlib.Path) -> Dict[str, List[str]]:
    """Map free and `impl`-method `todo!()`/`unimplemented!()` starter items in `exercises/*/src/` to paths."""
    snap = get_active_snapshot(repo_root)
    cache_key = id(snap) if snap is not None else None
    if cache_key is not None and cache_key in _STARTER_FN_MAP_CACHE:
        return _STARTER_FN_MAP_CACHE[cache_key]

    exercises_dir = repo_root / "exercises"
    starter_fns: Dict[str, List[str]] = {}
    if exercises_dir.is_dir():
        resolved_root = snap.resolved_root if snap is not None else snapshot_resolved_root(repo_root)
        for rs_file in snapshot_iter_rs_files(exercises_dir):
            try:
                rel_posix = rs_file.relative_to(resolved_root).as_posix()
            except ValueError:
                rel_posix = rs_file.relative_to(repo_root).as_posix()
            if "/src/" not in rel_posix or rel_posix.startswith("exercises/ex-guard-"):
                continue
            sym_idx = get_rust_symbol_index(rs_file)
            for fn in sym_idx.functions:
                if fn.in_cfg_test or not fn.has_todo_or_unimplemented:
                    continue
                if fn.kind == "free":
                    starter_fns.setdefault(fn.name, []).append(rel_posix)
                elif fn.owner:
                    owner_base = fn.owner.split("<", 1)[0].strip()
                    if owner_base:
                        starter_fns.setdefault(f"{owner_base}::{fn.name}", []).append(rel_posix)

    if cache_key is not None:
        _STARTER_FN_MAP_CACHE[cache_key] = starter_fns
    return starter_fns


_DETAILS_OPEN_TAG_RE = re.compile(r"<details\b", re.IGNORECASE)
_DETAILS_CLOSE_TAG_RE = re.compile(r"</details\s*>", re.IGNORECASE)


def _details_disclosure_lines(text: str) -> Set[int]:
    """Return 1-based line numbers inside `<details>...</details>` blocks (fence-aware, nested)."""
    lines_in_details: Set[int] = set()
    depth = 0
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        if in_fence:
            if depth > 0:
                lines_in_details.add(line_no)
            if _is_fence_close(raw_line, fence_char, fence_len):
                in_fence = False
            continue
        opened = _parse_fence_open(raw_line)
        if opened is not None:
            fence_char, fence_len, _ = opened
            in_fence = True
            if depth > 0:
                lines_in_details.add(line_no)
            continue
        opens = len(_DETAILS_OPEN_TAG_RE.findall(raw_line))
        closes = len(_DETAILS_CLOSE_TAG_RE.findall(raw_line))
        if opens > 0:
            depth += opens
        if depth > 0:
            lines_in_details.add(line_no)
        if closes > 0:
            depth = max(0, depth - closes)
    return lines_in_details


def verify_challenge_details_starter_fn_leaks(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Block `<details>` challenge disclosures across all course tracks from defining
    non-stub implementations of starter `todo!()` functions or `impl` methods from `exercises/*/src/`."""
    rel = file_path.relative_to(repo_root)
    if not is_course_lesson_path(rel):
        return
    if "<details" not in text.lower():
        return

    starter_fns = _collect_exercise_starter_fn_map(repo_root)
    if not starter_fns:
        return

    details_lines = _details_disclosure_lines(text)
    rel_posix = rel.as_posix()
    for block in extract_fenced_blocks(file_path, text):
        if block.line_no not in details_lines:
            continue
        if not block.info_tokens or block.info_tokens[0] != "rust":
            continue
        if "// ❌" in block.body or "compile_fail" in block.info_tokens:
            continue
        sym_idx = symbol_index_via_audit(block.body)
        if not sym_idx.parse_ok:
            sym_idx = symbol_index_via_audit(f"fn __stitch_probe__() {{\n{block.body}\n}}\n")
        if not sym_idx.parse_ok:
            continue
        seen_names: Set[str] = set()
        for fn in sym_idx.functions:
            if fn.name in ("__stitch_probe__", "main") or fn.has_todo_or_unimplemented:
                continue
            if fn.kind == "free":
                key = fn.name
            elif fn.owner:
                owner_base = fn.owner.split("<", 1)[0].strip()
                key = f"{owner_base}::{fn.name}" if owner_base else ""
            else:
                continue
            if not key or key in seen_names:
                continue
            targets = starter_fns.get(key)
            if targets:
                seen_names.add(key)
                errors.append(
                    f"{rel_posix}:{block.line_no}: anti-spoiler lint: `<details>` challenge "
                    f"disclosure defines starter exercise function `{key}` "
                    f"(matches `{', '.join(targets)}`); replace with a non-leaking challenge"
                )
