"""Anti-regression hygiene guards for test size caps, snippet roots, and helper deduplication.

Enforces three permanent structural invariants:
1. Every Python (`def test_*`) and Rust (`#[test]`) test function is `<= 150` lines.
2. Every `examples/*/tests/lesson_snippets.rs` root harness is `<= 100` lines.
3. Private AST/path helper names are never duplicated across `scripts/verifier/<subpkg>/`
   subpackages (and consolidated core helpers are never re-introduced as private copies).
"""

from __future__ import annotations

import ast
import pathlib
import re
from typing import Any, Dict, List, Optional, Tuple

from verifier.meta_lint_cache import (
    META_LINT_RULE_VERSION,
    load_meta_lint_cache,
    make_meta_lint_cache_key,
    save_meta_lint_cache,
)
from verifier.rust_audit import get_rust_symbol_index, lex_rust2024_via_audit
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS,
    TOMLDecodeError,
    load_manifest,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_files,
    snapshot_iterdir,
    snapshot_read_text,
    snapshot_rel_posix,
)

MAX_TEST_FUNCTION_LINES = 150
MAX_LESSON_SNIPPETS_ROOT_LINES = 100

# Ratchet caps for legacy unsplit lesson_snippets.rs roots (never allowed to grow;
# refactored crates and all new crates must stay <= MAX_LESSON_SNIPPETS_ROOT_LINES).
_LEGACY_UNSPLIT_SNIPPET_ROOT_CAPS: Dict[str, int] = {
    "examples/level-01-basics/tests/lesson_snippets.rs": 215,
    "examples/level-02-auth-fsm/tests/lesson_snippets.rs": 230,
    "examples/level-03-core-lib/tests/lesson_snippets.rs": 350,
    "examples/level-04-tokio/tests/lesson_snippets.rs": 176,
}

_CONSOLIDATED_PRIVATE_HELPERS: frozenset[str] = frozenset({
    "_has_copy_or_clone",
    "_has_public_fields",
    "_scan_to_top_level_semi",
    "_find_matching_delim",
    "_preceding_attr_block",
    "_is_test_only_rs_path",
    "_is_test_file_name",
})

_TOP_LEVEL_PRIVATE_DEF_RE = re.compile(
    r"^(?:async\s+)?def\s+(_(?!_)[A-Za-z0-9_]+)\s*\(",
    re.MULTILINE,
)
_INNER_CFG_FEATURE_RE = re.compile(r"#!\s*\[\s*cfg\s*\([^]]*\bfeature\s*=")


def check_python_test_function_line_caps(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    ast_cache: Optional[Dict[str, Dict[str, Any]]] = None,
    cache_path: Optional[pathlib.Path] = None,
) -> bool:
    """Fail if any Python `test_*` function or method exceeds `MAX_TEST_FUNCTION_LINES`."""
    owns_cache = ast_cache is None
    cache = load_meta_lint_cache(cache_path) if owns_cache else ast_cache
    assert cache is not None
    cache_dirty = False
    for test_dir in (repo_root / "scripts" / "tests", repo_root / "scripts" / "verifier" / "tests"):
        if not snapshot_is_dir(test_dir):
            continue
        for py_file in sorted(snapshot_iter_files(test_dir)):
            if py_file.suffix != ".py" or "__pycache__" in py_file.parts:
                continue
            rel = snapshot_rel_posix(py_file, repo_root)
            source = snapshot_read_text(py_file)
            cache_key = make_meta_lint_cache_key(rel, source, META_LINT_RULE_VERSION)
            entry = cache.get(cache_key)
            if entry is not None and isinstance(entry.get("test_line_cap_errors"), list):
                errors.extend(entry["test_line_cap_errors"])
                continue
            file_errors: List[str] = []
            try:
                tree = ast.parse(source, filename=rel)
            except SyntaxError as exc:
                file_errors.append(f"{rel}:1: verifier-meta-lint: failed to parse test module ({exc})")
            else:
                for node in ast.walk(tree):
                    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    if not node.name.startswith("test_"):
                        continue
                    end_line = node.end_lineno or node.lineno
                    span = end_line - node.lineno + 1
                    if span > MAX_TEST_FUNCTION_LINES:
                        file_errors.append(
                            f"{rel}:{node.lineno}: verifier-meta-lint: Python test `{node.name}` "
                            f"has {span} lines (exceeds max {MAX_TEST_FUNCTION_LINES}); "
                            "split into focused single-scenario tests"
                        )
            cache[cache_key] = {"test_line_cap_errors": file_errors}
            cache_dirty = True
            errors.extend(file_errors)
    if owns_cache and cache_dirty:
        save_meta_lint_cache(cache, cache_path)
    return cache_dirty


def check_rust_test_function_line_caps(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Fail if any Rust `#[test]` function in Rust workspace roots exceeds 150 lines."""
    for root_name in RUST_WORKSPACE_ROOTS:
        root_dir = repo_root / root_name
        if not snapshot_is_dir(root_dir):
            continue
        for rs_file in sorted(snapshot_iter_files(root_dir)):
            if rs_file.suffix != ".rs" or "target" in rs_file.parts:
                continue
            rel = snapshot_rel_posix(rs_file, repo_root)
            try:
                idx = get_rust_symbol_index(rs_file)
            except (OSError, RuntimeError, ValueError):
                continue
            for fn in idx.functions:
                if not fn.is_test:
                    continue
                span = fn.end_line - fn.start_line + 1
                if span > MAX_TEST_FUNCTION_LINES:
                    errors.append(
                        f"{rel}:{fn.start_line}: verifier-meta-lint: Rust test `{fn.name}` "
                        f"has {span} lines (exceeds max {MAX_TEST_FUNCTION_LINES}); "
                        "split into focused single-scenario tests"
                    )


def check_lesson_snippets_root_caps(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Fail if any `examples/*/tests/lesson_snippets.rs` root exceeds 100 lines,
    or if any `_LEGACY_UNSPLIT_SNIPPET_ROOT_CAPS` entry is stale (already `<= 100` lines)."""
    examples_dir = repo_root / "examples"
    if not snapshot_is_dir(examples_dir):
        return
    for rs_file in sorted(snapshot_iter_files(examples_dir)):
        if rs_file.name != "lesson_snippets.rs" or "target" in rs_file.parts or rs_file.parent.name != "tests":
            continue
        rel = snapshot_rel_posix(rs_file, repo_root)
        line_count = len(snapshot_read_text(rs_file).splitlines())
        if rel in _LEGACY_UNSPLIT_SNIPPET_ROOT_CAPS and line_count <= MAX_LESSON_SNIPPETS_ROOT_LINES:
            errors.append(
                f"{rel}:1: verifier-meta-lint: stale `_LEGACY_UNSPLIT_SNIPPET_ROOT_CAPS` entry "
                f"(file now has {line_count} lines <= {MAX_LESSON_SNIPPETS_ROOT_LINES}); "
                "remove it from `_LEGACY_UNSPLIT_SNIPPET_ROOT_CAPS`"
            )
            continue
        cap = _LEGACY_UNSPLIT_SNIPPET_ROOT_CAPS.get(rel, MAX_LESSON_SNIPPETS_ROOT_LINES)
        if line_count > cap:
            errors.append(
                f"{rel}:1: verifier-meta-lint: `lesson_snippets.rs` root has {line_count} lines "
                f"(exceeds max {cap}); delegate test cases to topic "
                "submodules under `tests/lesson_snippets/`"
            )


def check_cross_subpackage_private_helpers(
    verifier_dir: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Fail if private helper names are duplicated across `scripts/verifier/<subpkg>/` packages."""
    if not snapshot_is_dir(verifier_dir):
        return
    by_name: Dict[str, List[Tuple[str, str, int]]] = {}
    for py_file in sorted(snapshot_iter_files(verifier_dir)):
        if py_file.suffix != ".py" or "__pycache__" in py_file.parts:
            continue
        rel_parts = pathlib.PurePosixPath(snapshot_rel_posix(py_file, verifier_dir)).parts
        if rel_parts[0] == "tests":
            continue
        rel_posix = snapshot_rel_posix(py_file, repo_root)
        text = snapshot_read_text(py_file)
        subpkg = rel_parts[0] if len(rel_parts) >= 2 else ""
        for match in _TOP_LEVEL_PRIVATE_DEF_RE.finditer(text):
            name = match.group(1)
            lineno = text.count("\n", 0, match.start()) + 1
            if name in _CONSOLIDATED_PRIVATE_HELPERS:
                errors.append(
                    f"{rel_posix}:{lineno}: verifier-meta-lint: private helper `{name}` "
                    "was consolidated into `verifier.core`; import the canonical helper instead"
                )
            elif subpkg:
                by_name.setdefault(name, []).append((subpkg, rel_posix, lineno))

    for name, defs in sorted(by_name.items()):
        subpkgs = sorted({pkg for pkg, _rel, _line in defs})
        if len(subpkgs) > 1:
            locs = ", ".join(f"{rel}:{line}" for _pkg, rel, line in defs)
            errors.append(
                f"{defs[0][1]}:{defs[0][2]}: verifier-meta-lint: private helper `{name}` is "
                f"duplicated across verifier subpackages ({', '.join(subpkgs)}) at {locs}; "
                "promote it to `verifier.core`"
            )


def check_ex_guard_audit_test_feature_gates(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Fail if any top-level `exercises/ex-guard-audit/tests/*.rs` lacks a `cli` feature gate."""
    crate_dir = repo_root / "exercises" / "ex-guard-audit"
    manifest_path = crate_dir / "Cargo.toml"
    tests_dir = crate_dir / "tests"
    if not snapshot_is_file(manifest_path) or not snapshot_is_dir(tests_dir):
        return
    try:
        manifest = load_manifest(manifest_path)
    except (OSError, TOMLDecodeError) as exc:
        rel_manifest = snapshot_rel_posix(manifest_path, repo_root)
        errors.append(
            f"{rel_manifest}:1: verifier-meta-lint: failed to parse `ex-guard-audit/Cargo.toml` ({exc})"
        )
        return

    manifest_gated: set[str] = set()
    test_entries = manifest.get("test", [])
    if isinstance(test_entries, list):
        for entry in test_entries:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            req_feats = entry.get("required-features")
            if (
                isinstance(name, str)
                and isinstance(req_feats, list)
                and any(isinstance(feat, str) and feat.strip() for feat in req_feats)
            ):
                manifest_gated.add(name)

    for rs_file in sorted(snapshot_iterdir(tests_dir)):
        if not snapshot_is_file(rs_file) or rs_file.suffix != ".rs":
            continue
        stem = rs_file.stem
        if stem in manifest_gated:
            continue
        masked = lex_rust2024_via_audit(snapshot_read_text(rs_file)).masked_code
        if _INNER_CFG_FEATURE_RE.search(masked):
            continue
        rel = snapshot_rel_posix(rs_file, repo_root)
        errors.append(
            f"{rel}:1: verifier-meta-lint: integration test `{stem}` in `exercises/ex-guard-audit/tests/` "
            "must declare `[[test]]` with `required-features = [\"cli\"]` in "
            "`exercises/ex-guard-audit/Cargo.toml` (or gate itself with `#![cfg(feature = ...)]`) "
            "so `cargo clippy -p ex-guard-audit --no-default-features --all-targets` cannot regress"
        )


_RUST_SYNTAX_KW_IN_REGEX_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])|\\b)(fn|struct|impl|enum|match)(?:(?![A-Za-z0-9_])|\\b|\\s)"
)
_RUST_SYNTAX_REGEX_CHECKED_PREFIXES = (
    "scripts/verifier/security_checks/",
    "scripts/verifier/cargo_checks/",
    "scripts/verifier/markdown_checks/",
    "scripts/verifier/exercise_checks/",
    "scripts/verifier/cli/",
)
# Tight per-file ratchet for approved Markdown prose / legacy snippet parsers.
# `security_checks/`, `cargo_checks/`, and `cli/` have a strict 0-regex ceiling.
_RUST_SYNTAX_REGEX_BASELINE_CAPS: Dict[str, int] = {
    "scripts/verifier/markdown_checks/bincode_ban_markdown.py": 7,
    "scripts/verifier/markdown_checks/concept_ordering_and_structural_guards.py": 1,
    "scripts/verifier/markdown_checks/lesson_code_block.py": 2,
    "scripts/verifier/markdown_checks/lesson_readme_backlink.py": 5,
    "scripts/verifier/markdown_checks/level01_02_pedagogy_tables.py": 4,
    "scripts/verifier/markdown_checks/level03_04_pedagogy_tables.py": 1,
    "scripts/verifier/markdown_checks/level06_appendix_guards.py": 7,
    "scripts/verifier/markdown_checks/level07_regression_guards.py": 3,
    "scripts/verifier/markdown_checks/level08_level12_regression_guards.py": 6,
    "scripts/verifier/markdown_checks/level09_and_toolchain_guards.py": 5,
    "scripts/verifier/markdown_checks/level10_extra_guardrails.py": 9,
    "scripts/verifier/markdown_checks/level10_parity_guardrails.py": 6,
    "scripts/verifier/markdown_checks/level10_xdp_mmio_guardrails.py": 7,
    "scripts/verifier/markdown_checks/level11_regression_guards.py": 1,
    "scripts/verifier/markdown_checks/parity_rules.py": 1,
    "scripts/verifier/markdown_checks/pedagogical_ordering.py": 1,
    "scripts/verifier/markdown_checks/predict_spoiler_guard.py": 1,
    "scripts/verifier/markdown_checks/rust_block_length.py": 7,
    "scripts/verifier/markdown_checks/security_markdown_rules.py": 8,
    "scripts/verifier/markdown_checks/short_fn_main.py": 1,
    "scripts/verifier/markdown_checks/snippet_assertion_gate.py": 1,
    "scripts/verifier/markdown_checks/snippet_replacement_gate.py": 4,
    "scripts/verifier/exercise_checks/drill_comment_spoilers.py": 1,
    "scripts/verifier/exercise_checks/embedded_drill_solutions.py": 6,
    "scripts/verifier/exercise_checks/exercise_guard_anti.py": 4,
    "scripts/verifier/exercise_checks/exercise_structural_and.py": 2,
    "scripts/verifier/exercise_checks/lesson_exercise_anti.py": 4,
    "scripts/verifier/exercise_checks/lesson_prose_symbol.py": 14,
    "scripts/verifier/exercise_checks/level09_structural_anti.py": 7,
    "scripts/verifier/exercise_checks/starter_tests_fail.py": 4,
}


def check_no_new_rust_syntax_regexes(
    verifier_re_literals: List[Tuple[str, List[List[Any]]]],
    errors: List[str],
) -> None:
    """Reject new `re.compile` patterns matching Rust syntax keywords (`fn`, `struct`, `impl`, `enum`, `match`)."""
    for rel_posix, items in verifier_re_literals:
        if not rel_posix.startswith(_RUST_SYNTAX_REGEX_CHECKED_PREFIXES):
            continue
        hits: List[Tuple[int, str, str]] = []
        for pat, lineno in items:
            if not isinstance(pat, str):
                continue
            m = _RUST_SYNTAX_KW_IN_REGEX_RE.search(pat)
            if m is not None:
                hits.append((int(lineno), m.group(1), pat))
        cap = _RUST_SYNTAX_REGEX_BASELINE_CAPS.get(rel_posix, 0)
        if len(hits) > cap:
            first_ln, kw, pat = hits[cap]
            errors.append(
                f"{rel_posix}:{first_ln}: verifier-meta-lint: new `re.compile` pattern matching "
                f"Rust syntax keyword `{kw}` (`{pat[:60]}`): found {len(hits)} pattern(s) > "
                f"ceiling {cap}; query `verifier.rust_audit` (`symbol_index_via_audit` / `ast_queries`) instead"
            )


def run_meta_lint_hygiene_checks(
    verifier_dir: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    ast_cache: Optional[Dict[str, Dict[str, Any]]] = None,
    cache_path: Optional[pathlib.Path] = None,
    verifier_re_literals: Optional[List[Tuple[str, List[List[Any]]]]] = None,
) -> bool:
    """Run all anti-regression hygiene guards (test caps, snippet roots, helper dedup, feature gates, AST regex ratchet)."""
    cache_dirty = check_python_test_function_line_caps(
        repo_root, errors, ast_cache=ast_cache, cache_path=cache_path
    )
    check_rust_test_function_line_caps(repo_root, errors)
    check_lesson_snippets_root_caps(repo_root, errors)
    check_cross_subpackage_private_helpers(verifier_dir, repo_root, errors)
    check_ex_guard_audit_test_feature_gates(repo_root, errors)
    if verifier_re_literals is not None:
        check_no_new_rust_syntax_regexes(verifier_re_literals, errors)
    return cache_dirty
