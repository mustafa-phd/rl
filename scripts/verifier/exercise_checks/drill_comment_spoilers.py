"""Submodule `drill_comment_spoilers` for `verifier.exercise_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, FrozenSet, List, Optional, Set, Tuple
from verifier.core import ANTI_SPOILER_EXERCISE_DIR_RE, ANTI_SPOILER_LEVEL_DIR_RE
from verifier.rust_audit import (
    get_rust_symbol_index, inspect_exercise_via_audit, lex_rust2024_via_audit,
)
from verifier.snapshot import snapshot_glob_files, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_iterdir, snapshot_read_text, snapshot_rel_posix

from .starter_tests_fail import (
    _WAVE2_DOC_HEADING_RE, _WAVE2_DRILL_FIX_SYNTAX_PATTERNS, _WAVE2_DRILL_GIVEAWAY_PATTERNS,
    _WAVE2_DRILL_REPR_ATTR_RE, _WAVE2_DRILL_UNSAFE_ATTR_RE, _WAVE2_SAFETY_COMMENT_RE,
    _WAVE2_SAFETY_DOC_HEADING_RE, _normalize_rust_attr,
)


def verify_drill_comment_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Scan authentic comment spans in `exercises/ex-*/drills/*.rs` for solution spoilers.

    Uses `lex_rust2024_via_audit(src).comment_spans` so string literals and code are never
    misclassified. Allows pinned `E####` error-code headers in `//!` comments, neutral
    problem goals/invariants, and `/// # Safety` / `// SAFETY:` comments, while rejecting
    explicit giveaway markers (`خطأ مقصود`, `مقصود:`, `TODO:`/`FIXME:`) and verbatim Rust
    fix syntax (`where Self: Sized`, `PhantomData<fn(...)>`, `for<'...>`, `impl Iterator`,
    `Cow::Borrowed`, unpresent `#[repr(...)]`/`#[unsafe(...)]`, etc.).
    """
    exercises_dir = repo_root / "exercises"
    if not snapshot_is_dir(exercises_dir):
        return

    for drill_path in snapshot_glob_files(exercises_dir, "ex-*/drills/*.rs"):
        if not snapshot_is_file(drill_path):
            continue
        rel = snapshot_rel_posix(drill_path, repo_root)
        src = snapshot_read_text(drill_path)
        lex = lex_rust2024_via_audit(src)

        code_attrs = {
            _normalize_rust_attr(src[s:e])
            for s, e in lex.attr_spans
        }

        in_safety_doc_section = False
        last_doc_line = -1

        for span in lex.comment_spans:
            text = span.text
            stripped = text.strip()
            is_inner_doc = stripped.startswith("//!")
            is_outer_doc = stripped.startswith("///") and not stripped.startswith("////")

            # Track contiguous `/// # Safety` documentation sections.
            if is_outer_doc:
                if span.line_no != last_doc_line + 1:
                    in_safety_doc_section = False
                if _WAVE2_SAFETY_DOC_HEADING_RE.match(stripped):
                    in_safety_doc_section = True
                elif _WAVE2_DOC_HEADING_RE.match(stripped):
                    in_safety_doc_section = False
                last_doc_line = span.line_no
            else:
                in_safety_doc_section = False
                last_doc_line = -1

            # 1. Explicit giveaway markers are forbidden in every comment span.
            giveaway_hit = False
            for pat, desc in _WAVE2_DRILL_GIVEAWAY_PATTERNS:
                if pat.search(text):
                    errors.append(
                        f"{rel}:{span.line_no}: drill-comment anti-spoiler lint: comment "
                        f"contains {desc}; state only the pinned E#### code and neutral "
                        "problem goal without giving away the bug location or fix recipe"
                    )
                    giveaway_hit = True
                    break
            if giveaway_hit:
                continue

            # Allow neutral `/// # Safety` doc sections and `// SAFETY:` justifications.
            if in_safety_doc_section or _WAVE2_SAFETY_COMMENT_RE.match(stripped):
                continue

            # 2. Verbatim Rust fix-syntax spoilers.
            syntax_hit = False
            for pat, desc in _WAVE2_DRILL_FIX_SYNTAX_PATTERNS:
                if pat.search(text):
                    errors.append(
                        f"{rel}:{span.line_no}: drill-comment anti-spoiler lint: comment "
                        f"prescribes {desc}; describe the requirement or invariant without "
                        "printing the verbatim Rust fix syntax"
                    )
                    syntax_hit = True
                    break
            if syntax_hit:
                continue

            # 3. Attribute fix syntax (`#[repr(...)]` / `#[unsafe(...)]`):
            #    allow mentioning an attribute in `//!` ONLY if that exact attribute is
            #    already present in the drill's starter code (describing the problem setup).
            for attr_re, label in (
                (_WAVE2_DRILL_REPR_ATTR_RE, "#[repr(...)]"),
                (_WAVE2_DRILL_UNSAFE_ATTR_RE, "#[unsafe(...)]"),
            ):
                for attr_m in attr_re.finditer(text):
                    norm = _normalize_rust_attr(attr_m.group(0))
                    if is_inner_doc and norm in code_attrs:
                        continue
                    errors.append(
                        f"{rel}:{span.line_no}: drill-comment anti-spoiler lint: comment "
                        f"prescribes verbatim attribute fix syntax `{label}`; describe the "
                        "ABI or Rust 2024 requirement without printing the exact attribute"
                    )
                    break


def verify_ex05_module_readme_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure every `pub mod <name>;` in `exercises/ex-05-web-db/src/lib.rs` is listed in `level-05-web-and-databases/README.md`."""
    ex05_lib = repo_root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
    lvl5_readme = repo_root / "level-05-web-and-databases" / "README.md"
    if not snapshot_is_file(ex05_lib) or not snapshot_is_file(lvl5_readme):
        return
    sym_idx = get_rust_symbol_index(ex05_lib)
    readme_text = snapshot_read_text(lvl5_readme)
    for mod_item in sym_idx.mods:
        if mod_item.visibility != "pub" or mod_item.in_cfg_test or mod_item.in_fn_body:
            continue
        mod_name = mod_item.name
        if not re.search(rf"\b{re.escape(mod_name)}\b", readme_text):
            errors.append(
                "level-05-web-and-databases/README.md: index-parity lint: module "
                f"'{mod_name}' from exercises/ex-05-web-db/src/lib.rs is not listed in "
                "level-05-web-and-databases/README.md"
            )


def collect_exercise_todo_free_fns(
    exercise_src_dir: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
) -> Dict[str, str]:
    """Collect top-level free `pub fn` stubs from `exercise_src_dir/**/*.rs`.

    Matches functions whose body contains `todo!(` or an explicit broken-stub comment marker.
    Ignores methods inside `impl`, `trait`, or nested `mod` blocks as well as helper
    functions that are already implemented.
    Returns a mapping of `{fn_name: source_path_str}`.
    """
    stubs: Dict[str, str] = {}
    if not snapshot_is_dir(exercise_src_dir):
        return stubs

    for _rel_rs_file, rs_file in snapshot_iter_rs_entries(exercise_src_dir, repo_root):
        if not snapshot_is_file(rs_file):
            continue
        rel = (
            _rel_rs_file
            if repo_root is not None
            else rs_file.as_posix()
        )
        raw_text = snapshot_read_text(rs_file)
        insp = inspect_exercise_via_audit(raw_text)
        raw_stubs = insp.get("todo_free_fns", [])
        if isinstance(raw_stubs, list):
            for fn_name in raw_stubs:
                if isinstance(fn_name, str):
                    stubs[fn_name] = rel
    return stubs


def extract_free_fn_definitions(code: str) -> Set[str]:
    """Extract free `fn <name>` definitions from Rust code, ignoring `impl`/`trait` methods."""
    insp = inspect_exercise_via_audit(code)
    raw_fns = insp.get("free_fns", [])
    return {fn for fn in raw_fns if isinstance(fn, str)} if isinstance(raw_fns, list) else set()


def discover_anti_spoiler_level_mappings(
    repo_root: pathlib.Path,
    errors: Optional[List[str]] = None,
) -> List[Tuple[str, str]]:
    """Deterministically pair every `level-NN-*` directory with `exercises/ex-NN-*/src`.

    Reports an error (when `errors` is provided) if duplicate level numbers exist,
    if a `level-NN-*` directory has no matching `exercises/ex-NN-*` crate, if an
    `exercises/ex-NN-*` crate has no matching `level-NN-*` directory, or if a paired
    exercise crate lacks a `src/` directory.
    """
    level_dirs: Dict[str, List[pathlib.Path]] = {}
    for entry in sorted(snapshot_iterdir(repo_root)):
        if not snapshot_is_dir(entry):
            continue
        m = ANTI_SPOILER_LEVEL_DIR_RE.match(entry.name)
        if m is not None:
            level_dirs.setdefault(m.group(1), []).append(entry)

    exercise_dirs: Dict[str, List[pathlib.Path]] = {}
    exercises_root = repo_root / "exercises"
    if snapshot_is_dir(exercises_root):
        for entry in sorted(snapshot_iterdir(exercises_root)):
            if not snapshot_is_dir(entry):
                continue
            m = ANTI_SPOILER_EXERCISE_DIR_RE.match(entry.name)
            if m is not None:
                exercise_dirs.setdefault(m.group(1), []).append(entry)

    all_nums = sorted(set(level_dirs.keys()) | set(exercise_dirs.keys()))
    mappings: List[Tuple[str, str]] = []
    for num in all_nums:
        lvl_list = level_dirs.get(num, [])
        ex_list = exercise_dirs.get(num, [])
        if len(lvl_list) > 1:
            if errors is not None:
                names = ", ".join(p.name for p in lvl_list)
                errors.append(
                    f"anti-spoiler lint: duplicate level-{num}-* directories found: {names}"
                )
            continue
        if len(ex_list) > 1:
            if errors is not None:
                names = ", ".join(f"exercises/{p.name}" for p in ex_list)
                errors.append(
                    f"anti-spoiler lint: duplicate exercises/ex-{num}-* directories found: {names}"
                )
            continue
        if lvl_list and not ex_list:
            if errors is not None:
                errors.append(
                    f"{lvl_list[0].name}: anti-spoiler lint: level directory has no matching "
                    f"exercises/ex-{num}-* crate"
                )
            continue
        if ex_list and not lvl_list:
            if errors is not None:
                errors.append(
                    f"exercises/{ex_list[0].name}: anti-spoiler lint: exercise crate has no matching "
                    f"level-{num}-* directory"
                )
            continue
        lvl_dir = lvl_list[0]
        ex_dir = ex_list[0]
        ex_src = ex_dir / "src"
        if not snapshot_is_dir(ex_src):
            if errors is not None:
                errors.append(
                    f"exercises/{ex_dir.name}: anti-spoiler lint: paired exercise crate is missing "
                    "its src/ directory"
                )
            continue
        mappings.append((lvl_dir.name, f"exercises/{ex_dir.name}/src"))
    return mappings


def collect_exercise_todo_impl_methods(
    exercise_src_dir: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
) -> Dict[Tuple[str, str], str]:
    """Collect top-level `impl` method stubs containing `todo!(` or a broken-stub marker from `exercise_src_dir/**/*.rs`.

    Covers both inherent `impl Type` and trait `impl Trait for Type` blocks at top level.
    Returns a mapping of `{(TypeName, method_name): source_path_str}`.
    """
    stubs: Dict[Tuple[str, str], str] = {}
    if not snapshot_is_dir(exercise_src_dir):
        return stubs

    for _rel_rs_file, rs_file in snapshot_iter_rs_entries(exercise_src_dir, repo_root):
        if not snapshot_is_file(rs_file):
            continue
        rel = (
            _rel_rs_file
            if repo_root is not None
            else rs_file.as_posix()
        )
        raw_text = snapshot_read_text(rs_file)
        insp = inspect_exercise_via_audit(raw_text)
        raw_pairs = insp.get("todo_impl_methods", [])
        if isinstance(raw_pairs, list):
            for pair in raw_pairs:
                if (
                    isinstance(pair, list)
                    and len(pair) == 2
                    and isinstance(pair[0], str)
                    and isinstance(pair[1], str)
                ):
                    stubs[(pair[0], pair[1])] = rel
    return stubs


def extract_impl_method_definitions(code: str) -> Set[Tuple[str, str]]:
    """Extract `(TypeName, method_name)` definitions from `impl` blocks in Rust code."""
    insp = inspect_exercise_via_audit(code)
    raw_pairs = insp.get("impl_methods", [])
    out: Set[Tuple[str, str]] = set()
    if isinstance(raw_pairs, list):
        for pair in raw_pairs:
            if (
                isinstance(pair, list)
                and len(pair) == 2
                and isinstance(pair[0], str)
                and isinstance(pair[1], str)
            ):
                out.add((pair[0], pair[1]))
    return out


def collect_exercise_todo_trait_methods(
    exercise_src_dir: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
) -> Dict[Tuple[str, str], str]:
    """Collect top-level `trait` default method stubs containing `todo!(` or a broken-stub marker."""
    stubs: Dict[Tuple[str, str], str] = {}
    if not snapshot_is_dir(exercise_src_dir):
        return stubs

    for _rel_rs_file, rs_file in snapshot_iter_rs_entries(exercise_src_dir, repo_root):
        if not snapshot_is_file(rs_file):
            continue
        rel = (
            _rel_rs_file
            if repo_root is not None
            else rs_file.as_posix()
        )
        raw_text = snapshot_read_text(rs_file)
        insp = inspect_exercise_via_audit(raw_text)
        raw_pairs = insp.get("todo_trait_methods", [])
        if isinstance(raw_pairs, list):
            for pair in raw_pairs:
                if (
                    isinstance(pair, list)
                    and len(pair) == 2
                    and isinstance(pair[0], str)
                    and isinstance(pair[1], str)
                ):
                    stubs[(pair[0], pair[1])] = rel
    return stubs


def extract_trait_method_definitions(code: str) -> Set[Tuple[str, str]]:
    """Extract `(TraitName, method_name)` definitions from `trait` blocks and `impl Trait for Type` blocks."""
    insp = inspect_exercise_via_audit(code)
    raw_pairs = insp.get("trait_methods", [])
    out: Set[Tuple[str, str]] = set()
    if isinstance(raw_pairs, list):
        for pair in raw_pairs:
            if (
                isinstance(pair, list)
                and len(pair) == 2
                and isinstance(pair[0], str)
                and isinstance(pair[1], str)
            ):
                out.add((pair[0], pair[1]))
    return out


_GENERIC_IMPL_METHOD_NAMES: FrozenSet[str] = frozenset(
    {
        "new",
        "default",
        "len",
        "is_empty",
        "get",
        "set",
        "push",
        "pop",
        "read",
        "write",
        "poll",
        "drop",
        "clone",
        "fmt",
        "from",
        "into",
        "try_from",
        "build",
        "run",
        "start",
        "stop",
        "close",
        "clear",
        "count",
        "current",
        "max",
        "min",
        "next",
        "send",
        "recv",
        "call",
        "parse",
        "verify",
        "encode",
        "decode",
        "hash",
        "sign",
        "open",
        "load",
        "store",
        "update",
        "insert",
        "remove",
        "contains",
        "take",
        "into_inner",
        "as_str",
        "as_bytes",
        "remaining",
        "status",
        "value",
        "inner",
        "acquire",
        "release",
        "try_acquire",
        "available_permits",
        "active",
        "apply",
        "tick",
        "step",
        "reset",
        "flush",
        "commit",
        "rollback",
        "lock",
        "unlock",
        "wait",
        "notify",
        "main",
    }
)


_STRUCT_DEF_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Z][A-Za-z0-9_]*)\b")
