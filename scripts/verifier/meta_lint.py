"""Permanent AST-based meta-lint for `scripts/verifier/*.py`.

Enforces three anti-regression invariants across the verifier package:
1. Zero unused module-level `re.compile(...)` bindings (excluding a narrow,
   explicitly frozen allowlist of pre-existing bindings in untouched modules).
2. Zero Python `#[cfg(test)]` regex/brace scanners — all `#[cfg(test)]` span
   and line-count queries must delegate to `ex-guard-audit` via
   `verifier.rust_audit`.
3. Zero new `_mask_rust_strings_and_comments`-based hand-rolled Rust syntax
   parsers — new Rust item/struct/fn/attribute queries must use cached
   `symbol_index_via_audit` / `get_rust_symbol_index` / `audit_ast_checks_via_audit`
   from `verifier.rust_audit` (excluding a frozen, documented allowlist of
   strictly justified text/line-level callers).
"""

from __future__ import annotations

import ast
import os
import pathlib
import re
from typing import Dict, List, Optional, Set, Tuple

from verifier.snapshot import snapshot_read_text

# Narrow allowlist of pre-existing unused module-level regexes in locked
# modules that are outside the current refactor scope. Do NOT add new entries.
_FROZEN_LEGACY_UNUSED_REGEXES: Dict[str, frozenset[str]] = {}

_CFG_TEST_PROBE_STRINGS: Tuple[str, ...] = (
    "#[cfg(test)]",
    "#[cfg(test)] mod tests {",
    "#[cfg(test)] fn helper() {",
    "#[cfg(all(unix, test))] mod tests {",
)

_MAX_VERIFIER_MODULE_LINES = 600
_MAX_VERIFIER_FUNCTION_LINES = 150

# Frozen, documented allowlist of strictly justified text/line-level callers of
# `_mask_rust_strings_and_comments` across `scripts/verifier/**/*.py`.
# Do NOT add new entries — use `symbol_index_via_audit`, `get_rust_symbol_index`,
# or `audit_ast_checks_via_audit` from `verifier.rust_audit` for Rust AST queries.
_FROZEN_MASK_RUST_CALLERS: Dict[str, frozenset[str]] = {
    "scripts/verifier/cargo_checks/classify_external_rust.py": frozenset(
        {
            # Fallback when `syn` parse fails on partial/broken snippets & identifier collection for `--extern`
            "_compile_one_external_block",
            "classify_external_rust_block",
        }
    ),
    "scripts/verifier/cargo_checks/external_rust_blocks.py": frozenset(
        {
            "verify_external_rust_blocks",
        }
    ),
    "scripts/verifier/cargo_checks/starter_lab_symbol.py": frozenset(
        {
            # Identifier/token collection for prose symbol parity across Markdown snippets
            "_collect_lesson_rust_block_symbols",
            "verify_example_link_symbol_parity",
        }
    ),
    "scripts/verifier/exercise_checks/cross_level_drill.py": frozenset(
        {
            "verify_drill_harness_guard_coverage",
            "verify_no_exercise_test_fallback_engines",
        }
    ),
    "scripts/verifier/exercise_checks/exercise_guard_anti.py": frozenset(
        {
            "verify_exercise_guard_anti_regression",
        }
    ),
    "scripts/verifier/exercise_checks/exercise_structural_and.py": frozenset(
        {
            "verify_exercise_structural_and_level3_parity",
        }
    ),
    "scripts/verifier/exercise_checks/level09_structural_anti.py": frozenset(
        {
            "verify_level09_structural_anti_spoilers",
        }
    ),
    "scripts/verifier/exercise_checks/part_12.py": frozenset(
        {
            "_check_guarded_crate_harness_isolation",
            "_check_repeated_uncached_include_str_parses",
        }
    ),
    "scripts/verifier/markdown_checks/concept_first_opening.py": frozenset(
        {
            "verify_level10_prose_function_parity",
        }
    ),
    "scripts/verifier/markdown_checks/lesson_code_block.py": frozenset(
        {
            "verify_external_snippet_hygiene",
            "verify_lesson_code_block_governance",
        }
    ),
    "scripts/verifier/markdown_checks/lesson_readme_backlink.py": frozenset(
        {
            "normalize_rust_block_lines",
            "verify_no_near_duplicate_positive_blocks",
        }
    ),
    "scripts/verifier/markdown_checks/pedagogical_ordering.py": frozenset(
        {
            "_check_pedagogical_rust_blocks",
            "verify_pedagogical_ordering",
        }
    ),
    "scripts/verifier/markdown_checks/rust_block_length.py": frozenset(
        {
            "verify_rust_block_line_length",
        }
    ),
    "scripts/verifier/markdown_checks/short_fn_main.py": frozenset(
        {
            "_has_println_output_comment",
            "verify_level_quality_guardrails",
        }
    ),
}


def _iter_python_files(root_dir: pathlib.Path) -> List[pathlib.Path]:
    py_files: List[pathlib.Path] = []
    if not root_dir.is_dir():
        return py_files
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = sorted(
            d for d in dirnames if d not in ("__pycache__", ".pytest_cache", ".mypy_cache")
        )
        for fname in sorted(filenames):
            if fname.endswith(".py"):
                py_files.append(pathlib.Path(dirpath) / fname)
    return sorted(py_files)


def _is_re_compile_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    return (
        isinstance(func, ast.Attribute)
        and func.attr == "compile"
        and isinstance(func.value, ast.Name)
        and func.value.id == "re"
    )


def _is_re_pattern_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    return (
        isinstance(func, ast.Attribute)
        and func.attr in ("compile", "search", "match", "finditer", "findall", "sub")
        and isinstance(func.value, ast.Name)
        and func.value.id == "re"
    )


def _extract_constant_str(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _extract_constant_str(node.left)
        right = _extract_constant_str(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _pattern_matches_cfg_test_attr(pattern: str) -> bool:
    if "cfg" not in pattern or "test" not in pattern:
        return False
    try:
        compiled = re.compile(pattern)
    except re.error:
        return False
    return any(compiled.search(probe) is not None for probe in _CFG_TEST_PROBE_STRINGS)


def _function_has_brace_scanner(fn_node: ast.FunctionDef) -> bool:
    has_open_brace = False
    has_close_brace = False
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            if sub.value == "{":
                has_open_brace = True
            elif sub.value == "}":
                has_close_brace = True
        elif isinstance(sub, ast.Name) and sub.id in (
            "_extract_brace_span",
            "_skip_balanced",
            "_skip_balanced_delims",
        ):
            return True
    return has_open_brace and has_close_brace


def _collect_global_refs(
    parsed_trees: Dict[pathlib.Path, ast.Module],
) -> Set[str]:
    global_refs: Set[str] = set()
    for tree in parsed_trees.values():
        load_refs: Set[str] = set()
        imported_aliases: List[Tuple[str, str]] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                load_refs.add(node.id)
                global_refs.add(node.id)
            elif isinstance(node, ast.Attribute):
                global_refs.add(node.attr)
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name != "*":
                        local_name = alias.asname or alias.name
                        imported_aliases.append((alias.name, local_name))
        for orig_name, local_name in imported_aliases:
            if local_name in load_refs:
                global_refs.add(orig_name)
    return global_refs


def _check_unused_regexes(
    tree: ast.Module,
    rel_posix: str,
    global_refs: Set[str],
    errors: List[str],
) -> None:
    allowlisted = _FROZEN_LEGACY_UNUSED_REGEXES.get(rel_posix, frozenset())
    module_compiled: List[Tuple[int, str]] = []
    seen_names: Dict[str, int] = {}
    for stmt in tree.body:
        target_names: List[str] = []
        value_node: Optional[ast.AST] = None
        if isinstance(stmt, ast.Assign):
            value_node = stmt.value
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    target_names.append(target.id)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            value_node = stmt.value
            target_names.append(stmt.target.id)

        if value_node is not None and _is_re_compile_call(value_node):
            for name in target_names:
                if name in seen_names:
                    errors.append(
                        f"{rel_posix}:{stmt.lineno}: verifier-meta-lint: duplicate "
                        f"module-level `re.compile` binding `{name}` "
                        f"(first defined at line {seen_names[name]})"
                    )
                else:
                    seen_names[name] = stmt.lineno
                module_compiled.append((stmt.lineno, name))

    for lineno, name in module_compiled:
        if name in allowlisted:
            continue
        if name not in global_refs:
            errors.append(
                f"{rel_posix}:{lineno}: verifier-meta-lint: unused module-level "
                f"`re.compile` binding `{name}`; remove dead regexes instead of leaving "
                "unreferenced patterns behind"
            )


def _check_cfg_test_scanners(
    tree: ast.Module,
    rel_posix: str,
    errors: List[str],
) -> None:
    for node in ast.walk(tree):
        if _is_re_pattern_call(node) and node.args:
            pat = _extract_constant_str(node.args[0])
            if pat is not None and _pattern_matches_cfg_test_attr(pat):
                errors.append(
                    f"{rel_posix}:{node.lineno}: verifier-meta-lint: forbidden Python "
                    "`#[cfg(test)]` regex scanner; delegate `#[cfg(test)]` spans and line "
                    "counts to `ex-guard-audit` via `verifier.rust_audit`"
                )
        elif isinstance(node, ast.FunctionDef):
            if (
                node.name.startswith(
                    (
                        "_strip_cfg_test",
                        "_collect_cfg_test",
                        "_count_inline_cfg_test",
                    )
                )
                and _function_has_brace_scanner(node)
            ):
                errors.append(
                    f"{rel_posix}:{node.lineno}: verifier-meta-lint: forbidden Python "
                    f"`#[cfg(test)]` brace-scanning helper `{node.name}`; delegate to "
                    "`ex-guard-audit` via `verifier.rust_audit`"
                )


def _check_mask_rust_callers(
    tree: ast.Module,
    rel_posix: str,
    errors: List[str],
) -> None:
    allowed_mask_callers = _FROZEN_MASK_RUST_CALLERS.get(rel_posix, frozenset())
    active_allowed_mask_callers: Set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if stmt.name == "_mask_rust_strings_and_comments":
                continue
            for sub in ast.walk(stmt):
                if (
                    isinstance(sub, ast.Name)
                    and isinstance(sub.ctx, ast.Load)
                    and sub.id == "_mask_rust_strings_and_comments"
                ):
                    if stmt.name in allowed_mask_callers:
                        active_allowed_mask_callers.add(stmt.name)
                    else:
                        errors.append(
                            f"{rel_posix}:{sub.lineno}: verifier-meta-lint: forbidden new "
                            f"`_mask_rust_strings_and_comments` caller in `{stmt.name}`; "
                            "use cached `symbol_index_via_audit` / `get_rust_symbol_index` / "
                            "`audit_ast_checks_via_audit` via `verifier.rust_audit` instead "
                            "of hand-rolled regex Rust syntax parsing"
                        )
                    break
        elif isinstance(stmt, ast.ClassDef):
            for item in stmt.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    qual = f"{stmt.name}.{item.name}"
                    for sub in ast.walk(item):
                        if (
                            isinstance(sub, ast.Name)
                            and isinstance(sub.ctx, ast.Load)
                            and sub.id == "_mask_rust_strings_and_comments"
                        ):
                            if qual in allowed_mask_callers:
                                active_allowed_mask_callers.add(qual)
                            elif item.name in allowed_mask_callers:
                                active_allowed_mask_callers.add(item.name)
                            else:
                                errors.append(
                                    f"{rel_posix}:{sub.lineno}: verifier-meta-lint: forbidden new "
                                    f"`_mask_rust_strings_and_comments` caller in `{qual}`; "
                                    "use cached `symbol_index_via_audit` / `get_rust_symbol_index` / "
                                    "`audit_ast_checks_via_audit` via `verifier.rust_audit` instead "
                                    "of hand-rolled regex Rust syntax parsing"
                                )
                            break
        elif not isinstance(stmt, (ast.Import, ast.ImportFrom)):
            for sub in ast.walk(stmt):
                if (
                    isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Name)
                    and sub.func.id == "_mask_rust_strings_and_comments"
                ):
                    errors.append(
                        f"{rel_posix}:{sub.lineno}: verifier-meta-lint: forbidden top-level "
                        "`_mask_rust_strings_and_comments` call; delegate Rust syntax queries "
                        "to `ex-guard-audit` via `verifier.rust_audit`"
                    )
                    break

    for stale_caller in sorted(allowed_mask_callers - active_allowed_mask_callers):
        errors.append(
            f"{rel_posix}:1: verifier-meta-lint: stale `_FROZEN_MASK_RUST_CALLERS` entry "
            f"`{stale_caller}` no longer references `_mask_rust_strings_and_comments`; "
            "remove it from `_FROZEN_MASK_RUST_CALLERS` to ratchet the ceiling downward"
        )


def _check_python_ast_size_limits(
    tree: ast.Module,
    source: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Enforce `<= 600` lines per Python module and `<= 150` lines per function in `scripts/verifier/`."""
    module_lines = len(source.splitlines())
    if module_lines > _MAX_VERIFIER_MODULE_LINES:
        errors.append(
            f"{rel_posix}:1: verifier-meta-lint: module has {module_lines} lines "
            f"(exceeds max {_MAX_VERIFIER_MODULE_LINES}); decompose into cohesive submodules"
        )
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end_ln = node.end_lineno or node.lineno
            fn_lines = end_ln - node.lineno + 1
            if fn_lines > _MAX_VERIFIER_FUNCTION_LINES:
                errors.append(
                    f"{rel_posix}:{node.lineno}: verifier-meta-lint: function `{node.name}` "
                    f"spans {fn_lines} lines (exceeds max {_MAX_VERIFIER_FUNCTION_LINES}); "
                    "extract focused helper functions"
                )


_EX_GUARD_STRUCTURAL_CHECKS: frozenset[str] = frozenset(
    {"lex", "exercise_inspect", "symbol_index"}
)


def _extract_str_sequence_constants(node: ast.AST) -> List[str]:
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        out: List[str] = []
        for elt in node.elts:
            val = _extract_constant_str(elt)
            if val is not None:
                out.append(val)
        return out
    return []


def _check_ex_guard_consumer_parity(
    parsed_trees: Dict[pathlib.Path, ast.Module],
    verifier_py_files: List[pathlib.Path],
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify every AST audit check computed by `ex-guard-audit` in `crate_id_for.py`
    has at least one active consumer in `scripts/verifier/**`."""
    crate_id_rel = "scripts/verifier/rust_audit/crate_id_for.py"
    declared_checks: Set[str] = set()
    for py_file in verifier_py_files:
        if py_file.relative_to(repo_root).as_posix() != crate_id_rel:
            continue
        tree = parsed_trees.get(py_file)
        if tree is None:
            continue
        for stmt in tree.body:
            target_name: Optional[str] = None
            value_node: Optional[ast.AST] = None
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                target_name = stmt.targets[0].id
                value_node = stmt.value
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                target_name = stmt.target.id
                value_node = stmt.value
            if target_name in ("_RS_BATCH_CHECKS", "_SNIPPET_SECURITY_CHECKS") and value_node is not None:
                for chk in _extract_str_sequence_constants(value_node):
                    if chk not in _EX_GUARD_STRUCTURAL_CHECKS:
                        declared_checks.add(chk)
    if not declared_checks:
        return

    consumed_checks: Set[str] = set()
    for py_file in verifier_py_files:
        rel_posix = py_file.relative_to(repo_root).as_posix()
        if rel_posix.startswith("scripts/verifier/rust_audit/") or py_file.name == "meta_lint.py":
            continue
        tree = parsed_trees.get(py_file)
        if tree is None:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn_name = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            )
            if fn_name == "audit_ast_checks_via_audit":
                if len(node.args) >= 2:
                    consumed_checks.update(_extract_str_sequence_constants(node.args[1]))
                for kw in node.keywords:
                    if kw.arg == "checks":
                        consumed_checks.update(_extract_str_sequence_constants(kw.value))
            elif fn_name == "run_ex_guard_audit_files":
                mode_val = "all"
                for kw in node.keywords:
                    if kw.arg == "mode":
                        extracted = _extract_constant_str(kw.value)
                        if extracted is not None:
                            mode_val = extracted
                if mode_val == "all":
                    consumed_checks.update({"safety", "verifier"})
                elif mode_val in ("safety", "verifier"):
                    consumed_checks.add(mode_val)

    for unconsumed in sorted(declared_checks - consumed_checks):
        errors.append(
            f"{crate_id_rel}:1: verifier-meta-lint: computed `ex-guard-audit` check "
            f"`{unconsumed}` has no consumer calling `audit_ast_checks_via_audit` in `scripts/verifier/**`"
        )


def verify_verifier_meta_lint(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce zero unused `re.compile` bindings, zero Python `#[cfg(test)]` brace scanners,
    zero new `_mask_rust_strings_and_comments` callers, strict Python AST module/function
    size caps, and `ex-guard-audit` consumer parity across `scripts/verifier/`."""
    scripts_dir = repo_root / "scripts"
    verifier_dir = scripts_dir / "verifier"
    if not verifier_dir.is_dir():
        return

    verifier_py_files = _iter_python_files(verifier_dir)
    all_script_py_files = _iter_python_files(scripts_dir)

    parsed_trees: Dict[pathlib.Path, ast.Module] = {}
    sources: Dict[pathlib.Path, str] = {}
    for py_file in all_script_py_files:
        rel_posix = py_file.relative_to(repo_root).as_posix()
        try:
            source = snapshot_read_text(py_file)
            sources[py_file] = source
            parsed_trees[py_file] = ast.parse(source, filename=rel_posix)
        except (OSError, SyntaxError) as exc:
            if py_file in verifier_py_files:
                errors.append(
                    f"{rel_posix}: verifier-meta-lint: failed to parse Python module ({exc})"
                )

    global_refs = _collect_global_refs(parsed_trees)
    _check_ex_guard_consumer_parity(parsed_trees, verifier_py_files, repo_root, errors)

    for py_file in verifier_py_files:
        tree = parsed_trees.get(py_file)
        if tree is None:
            continue
        rel_posix = py_file.relative_to(repo_root).as_posix()
        _check_python_ast_size_limits(tree, sources[py_file], rel_posix, errors)
        _check_unused_regexes(tree, rel_posix, global_refs, errors)
        if py_file.name == "meta_lint.py":
            continue
        _check_cfg_test_scanners(tree, rel_posix, errors)
        _check_mask_rust_callers(tree, rel_posix, errors)
