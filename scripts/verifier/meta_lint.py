"""Permanent AST-based meta-lint for `scripts/verifier/*.py`.

Enforces two anti-regression invariants across the verifier package:
1. Zero unused module-level `re.compile(...)` bindings (excluding a narrow,
   explicitly frozen allowlist of pre-existing bindings in untouched modules).
2. Zero Python `#[cfg(test)]` regex/brace scanners — all `#[cfg(test)]` span
   and line-count queries must delegate to `ex-guard-audit` via
   `verifier.rust_audit`.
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
_FROZEN_LEGACY_UNUSED_REGEXES: Dict[str, frozenset[str]] = {
    "scripts/verifier/core.py": frozenset(
        {
            "GENERIC_STRUCT_DECL_RE",
            "UNSAFE_BLOCK_RE",
            "SAFETY_COMMENT_RE",
        }
    ),
    "scripts/verifier/markdown_checks.py": frozenset(
        {
            "MARKDOWN_HTTP_LINK_URL_RE",
        }
    ),
}

_CFG_TEST_PROBE_STRINGS: Tuple[str, ...] = (
    "#[cfg(test)]",
    "#[cfg(test)] mod tests {",
    "#[cfg(test)] fn helper() {",
    "#[cfg(all(unix, test))] mod tests {",
)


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

    # Collect all referenced names across scripts/ (Load names, attributes, imports).
    global_refs: Set[str] = set()
    per_file_load_refs: Dict[pathlib.Path, Set[str]] = {}
    for py_file, tree in parsed_trees.items():
        load_refs: Set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                load_refs.add(node.id)
                global_refs.add(node.id)
            elif isinstance(node, ast.Attribute):
                global_refs.add(node.attr)
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name != "*":
                        global_refs.add(alias.name)
        per_file_load_refs[py_file] = load_refs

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
