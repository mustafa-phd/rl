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

# Frozen, documented allowlist of strictly justified text/line-level callers of
# `_mask_rust_strings_and_comments` across `scripts/verifier/*.py`.
# Do NOT add new entries — use `symbol_index_via_audit`, `get_rust_symbol_index`,
# or `audit_ast_checks_via_audit` from `verifier.rust_audit` for Rust AST queries.
_FROZEN_MASK_RUST_CALLERS: Dict[str, frozenset[str]] = {
    "scripts/verifier/cargo_checks.py": frozenset(
        {
            # Fallback when `syn` parse fails on partial/broken snippets & identifier collection for `--extern`
            "classify_external_rust_block",
            "verify_external_rust_blocks",
            # Identifier/token collection for prose symbol parity across Markdown snippets
            "_collect_lesson_rust_block_symbols",
            "verify_example_link_symbol_parity",
        }
    ),
    "scripts/verifier/exercise_checks.py": frozenset(
        {
            # Expression/token-level anti-spoiler & harness-guard checks (not item/symbol indexing)
            "_check_guarded_crate_harness_isolation",
            "_check_repeated_uncached_include_str_parses",
            "verify_drill_harness_guard_coverage",
            "verify_embedded_drill_solutions_and_l05_anti_spoilers",
            "verify_exercise_guard_anti_regression",
            "verify_exercise_structural_and_level3_parity",
            "verify_level09_structural_anti_spoilers",
            "verify_no_exercise_test_fallback_engines",
        }
    ),
    "scripts/verifier/markdown_checks.py": frozenset(
        {
            # Pure comment/string stripping for duplicate shingling, line formatting, and token scans
            "_has_println_output_comment",
            "normalize_rust_block_lines",
            "verify_external_snippet_hygiene",
            "verify_lesson_code_block_governance",
            "verify_level10_prose_function_parity",
            "verify_level_quality_guardrails",
            "verify_no_near_duplicate_positive_blocks",
            "verify_pedagogical_ordering",
            "verify_rust_block_line_length",
        }
    ),
    "scripts/verifier/security_checks.py": frozenset(
        {
            # Expression/call-site token checks not represented in item-level `symbol_index`
            "verify_exercise_security_parity",
            "verify_level09_security_parity",
            "verify_rust_file_security_drift_guardrails",
            "verify_security_drift_guardrails",
            "verify_stack_buf_and_zeroization_guardrails",
            "verify_ttl_store_consumer_hygiene",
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


def verify_verifier_meta_lint(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce zero unused `re.compile` bindings and zero Python `#[cfg(test)]`
    brace scanners across `scripts/verifier/*.py`."""
    scripts_dir = repo_root / "scripts"
    verifier_dir = scripts_dir / "verifier"
    if not verifier_dir.is_dir():
        return

    verifier_py_files = _iter_python_files(verifier_dir)
    all_script_py_files = _iter_python_files(scripts_dir)

    parsed_trees: Dict[pathlib.Path, ast.Module] = {}
    for py_file in all_script_py_files:
        rel_posix = py_file.relative_to(repo_root).as_posix()
        try:
            source = snapshot_read_text(py_file)
            parsed_trees[py_file] = ast.parse(source, filename=rel_posix)
        except (OSError, SyntaxError) as exc:
            if py_file in verifier_py_files:
                errors.append(
                    f"{rel_posix}: verifier-meta-lint: failed to parse Python module ({exc})"
                )

    # Collect all actually referenced names across scripts/ (Load names, attributes,
    # and ImportFrom aliases whose local bound name is actually loaded in that file).
    global_refs: Set[str] = set()
    for py_file, tree in parsed_trees.items():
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

    for py_file in verifier_py_files:
        tree = parsed_trees.get(py_file)
        if tree is None:
            continue
        rel_posix = py_file.relative_to(repo_root).as_posix()
        allowlisted = _FROZEN_LEGACY_UNUSED_REGEXES.get(rel_posix, frozenset())

        # 1) Check module-level `re.compile(...)` bindings for dead definitions.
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

        # 2) Forbid Python `#[cfg(test)]` regex/brace scanners (skip meta_lint.py itself).
        if py_file.name == "meta_lint.py":
            continue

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

        # 3) Forbid new `_mask_rust_strings_and_comments`-based Rust syntax parsers
        #    and ratchet `_FROZEN_MASK_RUST_CALLERS` downward when callers migrate off it.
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
