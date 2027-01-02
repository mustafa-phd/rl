"""Permanent AST-based meta-lint for `scripts/verifier/**/*.py`.

Enforces anti-regression invariants across the verifier package in a single AST pass:
1. Production-only reference graph (`scripts/**` excluding `scripts/tests/` and
   `scripts/verifier/tests/`): zero unused module-level `re.compile(...)` bindings,
   zero unused private module-level constants, and zero unreferenced module-level
   functions (both private and public, exempting dunders).
2. Zero Python `#[cfg(test)]` regex/brace scanners — delegate to `ex-guard-audit`.
3. Zero new `_mask_rust_strings_and_comments` callers — delegate to `verifier.rust_audit`.
4. Strict Python AST size caps (`<= 600` lines/module, `<= 150` lines/function).
5. `ex-guard-audit` consumer parity.
6. Layered package DAG & import-boundary rules:
   - Acyclic layered DAG (`snapshot -> parsers -> core -> rust_audit -> check packages -> cli`).
   - Zero cross-package `_`-prefixed imports in `scripts/verifier/`.
   - Zero direct `tomllib` imports outside `scripts/verifier/snapshot.py`.
"""

from __future__ import annotations

import ast
import pathlib
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from verifier.meta_lint_cache import (
    META_LINT_RULE_VERSION, check_cached_bindings_against_prod_refs,
    check_cross_module_duplicate_regexes, check_direct_filesystem_walk_call,
    check_markdown_rule_registry_completeness,
    check_no_wave_filenames_under_verifier, check_package_dag_cycles,
    check_repo_markdown_dispatcher_wired, check_security_guards_wired_in_cli,
    check_verifier_self_hygiene_ast, extract_module_bindings,
    extract_re_compile_literals, extract_wiring_facts, is_re_compile_call,
    load_meta_lint_cache, make_meta_lint_cache_key, save_meta_lint_cache,
)
from verifier.meta_lint_hygiene import run_meta_lint_hygiene_checks
from verifier.snapshot import snapshot_is_dir, snapshot_is_file, snapshot_iter_files, snapshot_read_text, get_active_snapshot, snapshot_rel_posix

_CFG_TEST_PROBE_STRINGS: Tuple[str, ...] = (
    "#[cfg(test)]",
    "#[cfg(test)] mod tests {",
    "#[cfg(test)] fn helper() {",
    "#[cfg(all(unix, test))] mod tests {",
)

_MAX_VERIFIER_MODULE_LINES = 600
_MAX_VERIFIER_FUNCTION_LINES = 150

# Strict topological layer ranks for `scripts/verifier/` packages.
# Lower-ranked layers must never import higher-ranked layers.
_PACKAGE_LAYER_RANK: Dict[str, int] = {
    "snapshot": 0, "snapshot_helpers": 0, "concept_manifest": 0, "lazy_facade": 0,
    "parsers": 1, "core": 2, "rust_audit": 3, "facade_map": 4, "cargo_checks": 4, "security_checks": 4,
    "exercise_checks": 5, "markdown_checks": 5, "meta_lint": 5, "meta_lint_cache": 5, "meta_lint_hygiene": 5, "cli": 6,
}
_PARSE_FENCE_OPEN_ALLOWED_FILES: frozenset[str] = frozenset({
    "scripts/verifier/core/code_block.py",
    "scripts/verifier/core/strip_fenced_blocks.py",
    "scripts/verifier/cargo_checks/extract_compile_fail.py",
    "scripts/verifier/rust_audit/rust_exemption_index.py",
})
_EX_GUARD_STRUCTURAL_CHECKS: frozenset[str] = frozenset(
    {"lex", "exercise_inspect", "symbol_index", "typestate_context", "safety", "verifier", "api_guard_calls"}
)
_RUST_AST_CHECKS_RE = re.compile(r"const\s+AST_CHECKS\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];", re.S)
_CFG_TEST_HELPER_PREFIXES: Tuple[str, ...] = ("_strip_cfg_test", "_collect_cfg_test", "_count_inline_cfg_test")
_BRACE_SCANNER_NAMES: frozenset[str] = frozenset({"_extract_brace_span", "_skip_balanced", "skip_balanced_delims"})
_CANONICAL_CORE_REGEXES: Dict[str, str] = {
    r"\bfn\s+main\s*\(": "FN_MAIN_RE",
    r"<details\b": "DETAILS_OPEN_TAG_RE",
    r"<details\b([^>]*)>": "DETAILS_OPEN_TAG_RE",
    r"^##\s+(?:\d+\.\s+)?مثال عملي": "REQUIRED_LEN_PATTERNS",
    r"^##\s+لماذا يعمل هكذا ومتى يتوقف؟": "REQUIRED_LEN_PATTERNS",
    r"^##\s+خطأ شائع": "REQUIRED_LEN_PATTERNS",
    r"^##\s+توقّع النتيجة": "REQUIRED_LEN_PATTERNS",
}


def _check_lazy_verify_course_facade(tree: ast.Module, rel_posix: str, errors: List[str]) -> None:
    """Enforce PEP 562 lazy loading in `scripts/verify_course.py`."""
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.name == "verifier" or alias.name.startswith("verifier."):
                    errors.append(f"{rel_posix}:{stmt.lineno}: verifier-meta-lint: eager `{alias.name}` import in `scripts/verify_course.py`; keep PEP 562 lazy `__getattr__`")
        elif isinstance(stmt, ast.ImportFrom):
            mod = stmt.module or ""
            if mod == "verifier" or mod.startswith("verifier."):
                errors.append(f"{rel_posix}:{stmt.lineno}: verifier-meta-lint: eager `from {mod}` import in `scripts/verify_course.py`; keep PEP 562 lazy `__getattr__`")
        elif isinstance(stmt, ast.For):
            if any(
                isinstance(sub, ast.Subscript) and isinstance(sub.value, ast.Call)
                and isinstance(sub.value.func, ast.Name) and sub.value.func.id == "globals"
                for sub in ast.walk(stmt)
            ):
                errors.append(f"{rel_posix}:{stmt.lineno}: verifier-meta-lint: eager `globals()` re-export loop in `scripts/verify_course.py`; use PEP 562 `__getattr__`")


_PROD_PY_EXCLUDE_DIRS = frozenset({"__pycache__", ".pytest_cache", ".mypy_cache", "tests"})


def _iter_production_python_files(root_dir: pathlib.Path) -> List[pathlib.Path]:
    """Yield production `.py` files under `root_dir`, excluding `tests/` and cache dirs."""
    return snapshot_iter_files(root_dir, suffix=".py", exclude_dirs=_PROD_PY_EXCLUDE_DIRS)


def _is_re_pattern_call(node: ast.Call) -> bool:
    return (
        isinstance(node.func, ast.Attribute)
        and node.func.attr in ("compile", "search", "match", "finditer", "findall", "sub")
        and isinstance(node.func.value, ast.Name) and node.func.value.id == "re"
    )


def _extract_constant_str(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _extract_constant_str(node.left), _extract_constant_str(node.right)
        return (left + right) if (left is not None and right is not None) else None
    return None


def _extract_str_sequence_constants(node: ast.AST) -> List[str]:
    if not isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return []
    return [v for elt in node.elts if (v := _extract_constant_str(elt)) is not None]


def _pattern_matches_cfg_test_attr(pattern: str) -> bool:
    if "cfg" not in pattern or "test" not in pattern:
        return False
    try:
        compiled = re.compile(pattern)
    except re.error:
        return False
    return any(compiled.search(probe) is not None for probe in _CFG_TEST_PROBE_STRINGS)


def _is_init_reexport_stmt(stmt: ast.stmt) -> bool:
    if isinstance(stmt, (ast.Import, ast.ImportFrom)):
        return True
    return isinstance(stmt, ast.Assign) and any(
        isinstance(t, ast.Name) and t.id == "__all__" for t in stmt.targets
    )


def _verifier_package_name(rel_posix: str) -> str:
    prefix = "scripts/verifier/"
    if not rel_posix.startswith(prefix):
        return ""
    rest = rel_posix[len(prefix) :]
    parts = rest.split("/")
    return parts[0] if len(parts) > 1 else parts[0].removesuffix(".py")


class _SinglePassMetaVisitor(ast.NodeVisitor):
    """Single-pass AST visitor collecting production refs and checking per-file lint rules."""

    def __init__(
        self,
        rel_posix: str,
        *,
        is_verifier: bool,
        is_meta_lint: bool,
        collect_consumers: bool,
        errors: List[str],
        consumed_checks: Set[str],
        package_edges: Dict[str, Set[str]],
    ) -> None:
        self.rel_posix = rel_posix
        self.is_verifier = is_verifier
        self.is_meta_lint = is_meta_lint
        self.collect_consumers = collect_consumers
        self.src_pkg = _verifier_package_name(rel_posix) if is_verifier else ""
        self.errors = errors
        self.consumed_checks = consumed_checks
        self.package_edges = package_edges
        self.load_refs: Set[str] = set()
        self.attr_refs: Set[str] = set()
        self.imported_aliases: List[Tuple[str, str]] = []
        self._collect_refs = True
        self._class_stack: List[str] = []
        self._fn_stack: List[Tuple[str, Optional[str]]] = []
        self._mask_reported_scopes: Set[str] = set()
        self._brace_scan_stack: List[List[bool]] = []

    def _record_cross_pkg_import(self, lineno: int, dst_pkg: str, mod_label: str, names: List[ast.alias]) -> None:
        if dst_pkg == self.src_pkg or not self.src_pkg or not dst_pkg:
            return
        self.package_edges.setdefault(self.src_pkg, set()).add(dst_pkg)
        src_rank = _PACKAGE_LAYER_RANK.get(self.src_pkg)
        dst_rank = _PACKAGE_LAYER_RANK.get(dst_pkg)
        if src_rank is not None and dst_rank is not None and src_rank < dst_rank:
            self.errors.append(
                f"{self.rel_posix}:{lineno}: verifier-meta-lint: layering inversion "
                f"`verifier.{self.src_pkg}` (layer {src_rank}) must not import "
                f"`verifier.{dst_pkg}` (layer {dst_rank})"
            )
        for alias in names:
            if alias.name.startswith("_") and not alias.name.startswith("__"):
                self.errors.append(
                    f"{self.rel_posix}:{lineno}: verifier-meta-lint: cross-package "
                    f"private import `{alias.name}` from `{mod_label}`; promote shared symbols to "
                    "public API names in `__all__`"
                )

    def _check_import_boundaries(self, node: ast.Import | ast.ImportFrom) -> None:
        if not self.is_verifier:
            return
        if isinstance(node, ast.Import):
            for alias in node.names:
                if (alias.name == "tomllib" or alias.name.startswith("tomllib.")) and self.rel_posix != "scripts/verifier/snapshot.py":
                    self.errors.append(
                        f"{self.rel_posix}:{node.lineno}: verifier-meta-lint: direct `tomllib` import outside `scripts/verifier/snapshot.py`; use `load_manifest` or `load_toml_text` from `verifier.snapshot`"
                    )
                elif alias.name.startswith("verifier."):
                    self._record_cross_pkg_import(node.lineno, alias.name.split(".")[1], alias.name, [])
            return
        mod = node.module or ""
        if (mod == "tomllib" or mod.startswith("tomllib.")) and self.rel_posix != "scripts/verifier/snapshot.py":
            self.errors.append(
                f"{self.rel_posix}:{node.lineno}: verifier-meta-lint: direct `tomllib` import outside `scripts/verifier/snapshot.py`; use `load_manifest` or `load_toml_text`"
            )
            return
        if node.level == 0:
            resolved = mod.split(".") if mod else []
        else:
            pkg_parts = self.rel_posix.removeprefix("scripts/").removesuffix(".py").split("/")[:-1]
            if node.level - 1 > len(pkg_parts):
                return
            resolved = pkg_parts[: len(pkg_parts) - (node.level - 1)] + (mod.split(".") if mod else [])
        if len(resolved) >= 2 and resolved[0] == "verifier":
            if node.level == 1 and len(pkg_parts) == 1 and resolved[1] not in _PACKAGE_LAYER_RANK:
                return
            self._record_cross_pkg_import(node.lineno, resolved[1], ".".join(resolved), node.names)
        elif resolved == ["verifier"]:
            for alias in node.names:
                if alias.name != "*":
                    self._record_cross_pkg_import(node.lineno, alias.name, f"verifier.{alias.name}", [])

    def visit_Import(self, node: ast.Import) -> None:
        self._check_import_boundaries(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if self.is_verifier and any(alias.name == "*" for alias in node.names):
            mod_pfx = "." * node.level + (node.module or "")
            self.errors.append(f"{self.rel_posix}:{node.lineno}: wildcard-import lint: forbidden wildcard import `from {mod_pfx} import *` in `scripts/verifier/`; use explicit named imports instead")
        self._check_import_boundaries(node)
        if self._collect_refs:
            for alias in node.names:
                if alias.name != "*":
                    self.imported_aliases.append((alias.name, alias.asname or alias.name))

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._class_stack.append(node.name)
        self.generic_visit(node)
        self._class_stack.pop()

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        if self.is_verifier:
            end_ln = node.end_lineno or node.lineno
            fn_lines = end_ln - node.lineno + 1
            if fn_lines > _MAX_VERIFIER_FUNCTION_LINES:
                self.errors.append(
                    f"{self.rel_posix}:{node.lineno}: verifier-meta-lint: function `{node.name}` "
                    f"spans {fn_lines} lines (exceeds max {_MAX_VERIFIER_FUNCTION_LINES}); "
                    "extract focused helper functions"
                )
            if not self.is_meta_lint and self.src_pkg != "core" and node.name == "_flush_block":
                self.errors.append(
                    f"{self.rel_posix}:{node.lineno}: verifier-meta-lint: duplicate `_flush_block` "
                    "helper; reuse `flush_block_buffer` from `verifier.core`"
                )
        cls_name = self._class_stack[-1] if self._class_stack else None
        self._fn_stack.append((node.name, cls_name))
        track_brace = (
            self.is_verifier
            and not self.is_meta_lint
            and isinstance(node, ast.FunctionDef)
            and node.name.startswith(_CFG_TEST_HELPER_PREFIXES)
        )
        if track_brace:
            self._brace_scan_stack.append([False, False, False])
        self.generic_visit(node)
        if track_brace:
            has_open, has_close, has_helper = self._brace_scan_stack.pop()
            if has_helper or (has_open and has_close):
                self.errors.append(
                    f"{self.rel_posix}:{node.lineno}: verifier-meta-lint: forbidden Python "
                    f"`#[cfg(test)]` brace-scanning helper `{node.name}`; delegate to "
                    "`ex-guard-audit` via `verifier.rust_audit`"
                )
        self._fn_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if self._brace_scan_stack and isinstance(node.value, str):
            if node.value == "{":
                for frame in self._brace_scan_stack:
                    frame[0] = True
            elif node.value == "}":
                for frame in self._brace_scan_stack:
                    frame[1] = True

    def visit_Name(self, node: ast.Name) -> None:
        if self._collect_refs and isinstance(node.ctx, ast.Load):
            self.load_refs.add(node.id)
        if self._brace_scan_stack and node.id in _BRACE_SCANNER_NAMES:
            for frame in self._brace_scan_stack:
                frame[2] = True
        if (
            self.is_verifier
            and not self.is_meta_lint
            and isinstance(node.ctx, ast.Load)
            and node.id == "_mask_rust_strings_and_comments"
            and self._fn_stack
        ):
            fn_name, cls_name = self._fn_stack[0]
            if fn_name != "_mask_rust_strings_and_comments":
                qual = f"{cls_name}.{fn_name}" if cls_name else fn_name
                if qual not in self._mask_reported_scopes:
                    self._mask_reported_scopes.add(qual)
                    self.errors.append(
                        f"{self.rel_posix}:{node.lineno}: verifier-meta-lint: forbidden new "
                        f"`_mask_rust_strings_and_comments` caller in `{qual}`; "
                        "use cached `symbol_index_via_audit` / `get_rust_symbol_index` / "
                        "`audit_ast_checks_via_audit` via `verifier.rust_audit` instead "
                        "of hand-rolled regex Rust syntax parsing"
                    )

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if self._collect_refs:
            self.attr_refs.add(node.attr)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if self.is_verifier:
            check_direct_filesystem_walk_call(node, self.rel_posix, self.errors)
        if self.is_verifier and not self.is_meta_lint:
            call_name = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            )
            if (
                call_name == "parse_fence_open"
                and self.rel_posix not in _PARSE_FENCE_OPEN_ALLOWED_FILES
            ):
                self.errors.append(
                    f"{self.rel_posix}:{node.lineno}: verifier-meta-lint: direct `parse_fence_open` "
                    "call outside core/doc-comment parsers; use `get_parsed_markdown_view` or "
                    "`get_parsed_markdown_view_for_text` from `verifier.snapshot`"
                )
            if self.rel_posix not in ("scripts/verifier/snapshot.py", "scripts/verifier/snapshot_helpers.py") and isinstance(node.func, ast.Attribute) and node.func.attr == "relative_to":
                self.errors.append(f"{self.rel_posix}:{node.lineno}: verifier-meta-lint: direct `.relative_to(...)` call outside `scripts/verifier/snapshot.py`; use `snapshot_rel_posix` or `RepoSnapshot.rel_posix`")
            if _is_re_pattern_call(node) and node.args:
                pat = _extract_constant_str(node.args[0])
                if pat is not None and _pattern_matches_cfg_test_attr(pat):
                    self.errors.append(
                        f"{self.rel_posix}:{node.lineno}: verifier-meta-lint: forbidden Python "
                        "`#[cfg(test)]` regex scanner; delegate `#[cfg(test)]` spans and line "
                        "counts to `ex-guard-audit` via `verifier.rust_audit`"
                    )
                if (
                    pat is not None
                    and self.src_pkg != "core"
                    and is_re_compile_call(node)
                    and pat in _CANONICAL_CORE_REGEXES
                ):
                    sym = _CANONICAL_CORE_REGEXES[pat]
                    self.errors.append(
                        f"{self.rel_posix}:{node.lineno}: verifier-meta-lint: duplicate canonical "
                        f"regex `{pat}`; import `{sym}` from `verifier.core`"
                    )
            if (
                not self._fn_stack
                and isinstance(node.func, ast.Name)
                and node.func.id == "_mask_rust_strings_and_comments"
                and "<module>" not in self._mask_reported_scopes
            ):
                self._mask_reported_scopes.add("<module>")
                self.errors.append(
                    f"{self.rel_posix}:{node.lineno}: verifier-meta-lint: forbidden top-level "
                    "`_mask_rust_strings_and_comments` call; delegate Rust syntax queries "
                    "to `ex-guard-audit` via `verifier.rust_audit`"
                )
        if self.collect_consumers:
            fn_name = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            )
            if fn_name in ("audit_ast_checks_via_audit", "run_rust_policy_checks", "run_batch_rust_policies"):
                if len(node.args) >= 2:
                    self.consumed_checks.update(_extract_str_sequence_constants(node.args[1]))
                for kw in node.keywords:
                    if kw.arg == "checks":
                        self.consumed_checks.update(_extract_str_sequence_constants(kw.value))
            elif fn_name == "run_registry_audit_guard" and node.args and (c := _extract_constant_str(node.args[0])) is not None:
                self.consumed_checks.add(c)
            elif fn_name == "run_ex_guard_audit_files":
                mode_val = next((v for kw in node.keywords if kw.arg == "mode" and (v := _extract_constant_str(kw.value)) is not None), "all")
                self.consumed_checks.update({"safety", "verifier"} if mode_val == "all" else ({mode_val} if mode_val in ("safety", "verifier") else ()))
        self.generic_visit(node)

    def visit_module_tree(self, tree: ast.Module, *, is_init: bool) -> Set[str]:
        """Visit `tree` in a single pass and return all production symbol references."""
        exported_all: Set[str] = set()
        for stmt in tree.body:
            if is_init and _is_init_reexport_stmt(stmt):
                self._collect_refs = False
                self.visit(stmt)
                self._collect_refs = True
            else:
                if (
                    not is_init
                    and isinstance(stmt, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == "__all__" for t in stmt.targets)
                ):
                    exported_all.update(_extract_str_sequence_constants(stmt.value))
                self.visit(stmt)
        refs = set(self.load_refs) | self.attr_refs | exported_all
        for orig_name, local_name in self.imported_aliases:
            if local_name in self.load_refs or orig_name in exported_all:
                refs.add(orig_name)
        return refs


def _extract_declared_ex_guard_checks(tree: ast.Module) -> Set[str]:
    declared: Set[str] = set()
    for stmt in tree.body:
        target_name: Optional[str] = None
        value_node: Optional[ast.AST] = None
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
        ):
            target_name = stmt.targets[0].id
            value_node = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            target_name = stmt.target.id
            value_node = stmt.value
        if target_name in ("_RS_BATCH_CHECKS", "_SNIPPET_SECURITY_CHECKS") and value_node is not None:
            for chk in _extract_str_sequence_constants(value_node):
                if chk not in _EX_GUARD_STRUCTURAL_CHECKS:
                    declared.add(chk)
    return declared


def _extract_rust_ast_checks(repo_root: pathlib.Path) -> Set[str]:
    if not snapshot_is_dir(repo_root / "exercises" / "ex-guard-audit"):
        return set()
    from verifier.rust_audit import dump_audit_registry

    registry = dump_audit_registry(repo_root)
    if registry:
        return set(registry.keys()) - _EX_GUARD_STRUCTURAL_CHECKS
    rs_path = repo_root / "exercises" / "ex-guard-audit" / "src" / "bin" / "ex_guard_audit.rs"
    m = _RUST_AST_CHECKS_RE.search(snapshot_read_text(rs_path)) if snapshot_is_file(rs_path) else None
    return (set(re.findall(r'"([a-z0-9_]+)"', m.group(1))) - _EX_GUARD_STRUCTURAL_CHECKS) if m else set()


def verify_verifier_meta_lint(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    cache_path: Optional[pathlib.Path] = None,
) -> None:
    """Enforce production-only dead-code detection, AST size caps, `#[cfg(test)]`/mask guards,
    `ex-guard-audit` consumer parity, and layered DAG/import-boundary rules in a single AST pass."""
    scripts_dir = repo_root / "scripts"
    verifier_dir = scripts_dir / "verifier"
    if not snapshot_is_dir(verifier_dir):
        return

    verifier_py_files = _iter_production_python_files(verifier_dir)
    verifier_file_set = set(verifier_py_files)
    prod_script_files = _iter_production_python_files(scripts_dir)
    ast_cache = load_meta_lint_cache(cache_path)
    cache_dirty = False

    prod_refs: Set[str] = set()
    consumed_checks: Set[str] = set()
    declared_checks: Set[str] = set()
    package_edges: Dict[str, Set[str]] = {}
    verifier_bindings: List[Tuple[str, Dict[str, Any]]] = []
    verifier_re_literals: List[Tuple[str, List[List[Any]]]] = []
    sec_exported: Set[str] = set()
    sec_fn_refs: Dict[str, Set[str]] = {}
    sec_cli_roots: Set[str] = set()
    md_registry_facts: Optional[Dict[str, List[str]]] = None
    repo_md_wired = False
    crate_id_rel = "scripts/verifier/rust_audit/crate_id_for.py"

    for py_file in prod_script_files:
        rel_posix = (_s.rel_posix(py_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(py_file, repo_root))
        is_verifier = py_file in verifier_file_set
        try:
            source = snapshot_read_text(py_file)
        except OSError as exc:
            if is_verifier:
                errors.append(f"{rel_posix}: verifier-meta-lint: failed to parse Python module ({exc})")
            continue

        cache_key = make_meta_lint_cache_key(rel_posix, source, META_LINT_RULE_VERSION)
        entry = ast_cache.get(cache_key)
        if entry is None:
            try:
                tree = ast.parse(source, filename=rel_posix)
            except SyntaxError as exc:
                if is_verifier:
                    errors.append(f"{rel_posix}: verifier-meta-lint: failed to parse Python module ({exc})")
                continue

            file_errors: List[str] = []
            file_consumed: Set[str] = set()
            file_declared: Set[str] = set()
            file_edges: Dict[str, Set[str]] = {}
            bindings: Optional[Dict[str, Any]] = None
            re_literals: List[List[Any]] = []
            wiring: Dict[str, Any] = {}
            if is_verifier:
                module_lines = len(source.splitlines())
                if module_lines > _MAX_VERIFIER_MODULE_LINES:
                    file_errors.append(f"{rel_posix}:1: verifier-meta-lint: module has {module_lines} lines (exceeds max {_MAX_VERIFIER_MODULE_LINES}); decompose into cohesive submodules")
                bindings = extract_module_bindings(tree, rel_posix)
                re_literals = extract_re_compile_literals(tree)
                wiring = extract_wiring_facts(tree, rel_posix)
                check_verifier_self_hygiene_ast(tree, rel_posix, file_errors)
                if rel_posix == crate_id_rel:
                    file_declared.update(_extract_declared_ex_guard_checks(tree))
            if rel_posix == "scripts/verify_course.py":
                _check_lazy_verify_course_facade(tree, rel_posix, file_errors)
            is_meta_lint = py_file.name == "meta_lint.py"
            collect_consumers = is_verifier and not rel_posix.startswith("scripts/verifier/rust_audit/") and not is_meta_lint
            visitor = _SinglePassMetaVisitor(
                rel_posix, is_verifier=is_verifier, is_meta_lint=is_meta_lint,
                collect_consumers=collect_consumers, errors=file_errors,
                consumed_checks=file_consumed, package_edges=file_edges,
            )
            file_refs = visitor.visit_module_tree(tree, is_init=(py_file.name == "__init__.py"))
            entry = {
                "errors": file_errors, "prod_refs": sorted(file_refs),
                "consumed_checks": sorted(file_consumed), "declared_checks": sorted(file_declared),
                "package_edges": {k: sorted(v) for k, v in file_edges.items()},
                "bindings": bindings, "re_literals": re_literals, "wiring": wiring,
            }
            ast_cache[cache_key] = entry
            cache_dirty = True

        errors.extend(entry.get("errors", ()))
        prod_refs.update(entry.get("prod_refs", ()))
        consumed_checks.update(entry.get("consumed_checks", ()))
        declared_checks.update(entry.get("declared_checks", ()))
        for src_pkg, dst_pkgs in entry.get("package_edges", {}).items():
            package_edges.setdefault(src_pkg, set()).update(dst_pkgs)
        if is_verifier:
            if isinstance(entry.get("bindings"), dict):
                verifier_bindings.append((rel_posix, entry["bindings"]))
            if isinstance(entry.get("re_literals"), list):
                verifier_re_literals.append((rel_posix, entry["re_literals"]))
            wf = entry.get("wiring")
            if isinstance(wf, dict):
                sec_exported.update(wf.get("sec_exports", ()))
                for k, v in wf.get("fn_refs", {}).items():
                    sec_fn_refs.setdefault(k, set()).update(v)
                sec_cli_roots.update(wf.get("cli_roots", ()))
                if isinstance(wf.get("md_registry"), dict):
                    md_registry_facts = wf["md_registry"]
                if wf.get("calls_repo_md_dispatcher"):
                    repo_md_wired = True

    declared_checks.update(_extract_rust_ast_checks(repo_root))
    from verifier.rust_audit import dump_audit_registry as _dump_reg
    prod_refs.update(
        str(e["repo_guard_name"]) for e in _dump_reg(repo_root).values() if isinstance(e.get("repo_guard_name"), str) and e["repo_guard_name"]
    )
    for unconsumed in sorted(declared_checks - consumed_checks):
        errors.append(f"{crate_id_rel}:1: verifier-meta-lint: computed `ex-guard-audit` check `{unconsumed}` has no consumer calling `audit_ast_checks_via_audit` in `scripts/verifier/**`")
    check_package_dag_cycles(package_edges, errors)
    check_cross_module_duplicate_regexes(verifier_re_literals, errors)
    check_no_wave_filenames_under_verifier(verifier_dir, repo_root, errors)
    check_markdown_rule_registry_completeness(verifier_dir, repo_root, errors, cached_registry=md_registry_facts)
    check_repo_markdown_dispatcher_wired(verifier_dir, repo_root, errors, cached_wired=repo_md_wired)
    check_security_guards_wired_in_cli(verifier_dir, repo_root, errors, cached_wiring=(sec_exported, sec_fn_refs, sec_cli_roots))
    if run_meta_lint_hygiene_checks(verifier_dir, repo_root, errors, ast_cache=ast_cache, verifier_re_literals=verifier_re_literals):
        cache_dirty = True
    if cache_dirty:
        save_meta_lint_cache(ast_cache, cache_path)
    for rel_posix, bindings in verifier_bindings:
        check_cached_bindings_against_prod_refs(rel_posix, bindings, prod_refs, frozenset(), errors)
