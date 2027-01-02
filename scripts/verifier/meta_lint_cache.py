"""Content-hash AST fact cache for `verifier.meta_lint`."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import pathlib
import tempfile
from typing import Any, Dict, List, Optional, Set, Tuple

from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

META_LINT_RULE_VERSION = "meta-lint-v8"
_DEFAULT_CACHE_PATH = pathlib.Path(tempfile.gettempdir()) / "rust_course_meta_lint_cache.json"
_IN_MEMORY_CACHE: Dict[str, Dict[str, Any]] = {}
_DISK_LOADED_PATHS: Set[str] = set()

_AST_PARSE_ALLOWLIST = frozenset({
    "scripts/verifier/meta_lint.py", "scripts/verifier/meta_lint_cache.py", "scripts/verifier/meta_lint_hygiene.py",
})
_SECURITY_WIRING_SKIP_NAMES = frozenset({"__init__.py", "facade_map.py", "meta_lint.py", "meta_lint_cache.py"})

_SNAPSHOT_BOUNDARY_FILES = frozenset({
    "scripts/verifier/snapshot.py",
    "scripts/verifier/snapshot_helpers.py",
})
_DIRECT_PATH_FS_ALLOWLIST = _SNAPSHOT_BOUNDARY_FILES | frozenset({
    "scripts/verifier/meta_lint_cache.py",
    "scripts/verifier/rust_audit/close_snapshot_audit.py",
    "scripts/verifier/rust_audit/rust_comment_span.py",
})
_DIRECT_PATH_FS_ATTRS = frozenset({"is_file", "is_dir", "exists", "resolve", "iterdir", "read_text"})
_SNAPSHOT_RECEIVER_NAMES = frozenset({"snap", "snapshot", "active_snap", "self", "cls"})


def is_re_compile_call(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "compile"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "re"
    )


def _is_tracked_const_rhs(node: ast.AST) -> bool:
    if isinstance(node, (ast.Name, ast.Tuple, ast.List, ast.Set, ast.Dict)):
        return True
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in ("frozenset", "set", "tuple", "dict")
    )


def make_meta_lint_cache_key(rel_posix: str, source: str, rule_version: str = META_LINT_RULE_VERSION) -> str:
    """Build a deterministic cache key from `(rel_posix, sha256(source), rule_version)`."""
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    return f"{rule_version}:{rel_posix}:{digest}"


def load_meta_lint_cache(cache_path: Optional[pathlib.Path] = None) -> Dict[str, Dict[str, Any]]:
    """Load persisted per-file AST facts from disk into memory (best-effort)."""
    path = cache_path or _DEFAULT_CACHE_PATH
    path_key = str(path)
    if cache_path is None and path_key in _DISK_LOADED_PATHS:
        return _IN_MEMORY_CACHE
    loaded: Dict[str, Dict[str, Any]] = {}
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                loaded = {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, dict)}
        except (OSError, ValueError):
            loaded = {}
    if cache_path is None:
        _IN_MEMORY_CACHE.update(loaded)
        _DISK_LOADED_PATHS.add(path_key)
        return _IN_MEMORY_CACHE
    return loaded


def save_meta_lint_cache(
    cache: Dict[str, Dict[str, Any]],
    cache_path: Optional[pathlib.Path] = None,
) -> None:
    """Persist per-file AST facts atomically to disk (best-effort)."""
    path = cache_path or _DEFAULT_CACHE_PATH
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(f".tmp.{os.getpid()}")
        tmp.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def extract_module_bindings(tree: ast.Module, rel_posix: str) -> Dict[str, Any]:
    """Extract serializable module-level binding facts for production dead-code checks."""
    seen_re: Dict[str, int] = {}
    re_bindings: List[List[Any]] = []
    private_consts: List[List[Any]] = []
    functions: List[List[Any]] = []
    dup_re_errors: List[str] = []
    is_init = rel_posix.endswith("/__init__.py")
    for stmt in tree.body:
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
            targets = (
                [t.id for t in stmt.targets if isinstance(t, ast.Name)]
                if isinstance(stmt, ast.Assign)
                else ([stmt.target.id] if isinstance(stmt.target, ast.Name) else [])
            )
            if is_re_compile_call(stmt.value):
                for name in targets:
                    if name in seen_re:
                        dup_re_errors.append(
                            f"{rel_posix}:{stmt.lineno}: verifier-meta-lint: duplicate module-level "
                            f"`re.compile` binding `{name}` (first defined at line {seen_re[name]})"
                        )
                    else:
                        seen_re[name] = stmt.lineno
                    re_bindings.append([name, stmt.lineno])
            elif not is_init and _is_tracked_const_rhs(stmt.value):
                for name in targets:
                    if name.startswith("_") and not name.startswith("__"):
                        private_consts.append([name, stmt.lineno])
        elif not is_init and isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not stmt.name.startswith("__"):
                functions.append([stmt.name, stmt.lineno])
    return {
        "re_bindings": re_bindings,
        "private_consts": private_consts,
        "functions": functions,
        "dup_re_errors": dup_re_errors,
    }


def check_cached_bindings_against_prod_refs(
    rel_posix: str,
    bindings: Dict[str, Any],
    prod_refs: Set[str],
    allowlisted_re: frozenset[str],
    errors: List[str],
) -> None:
    """Validate cached module-level bindings against the global production reference set."""
    errors.extend(bindings.get("dup_re_errors", ()))
    for name, lineno in bindings.get("re_bindings", ()):
        if name not in allowlisted_re and name not in prod_refs:
            errors.append(
                f"{rel_posix}:{lineno}: verifier-meta-lint: unused module-level `re.compile` "
                f"binding `{name}`; remove dead regexes instead of leaving unreferenced patterns behind"
            )
    for name, lineno in bindings.get("private_consts", ()):
        if name not in prod_refs:
            errors.append(
                f"{rel_posix}:{lineno}: verifier-meta-lint: unused private module-level constant "
                f"`{name}`; remove dead aliases/collections instead of leaving unreferenced bindings behind"
            )
    for name, lineno in bindings.get("functions", ()):
        if name not in prod_refs:
            errors.append(
                f"{rel_posix}:{lineno}: verifier-meta-lint: unused module-level function "
                f"`{name}`; remove dead helpers and any stale `__init__.py` re-exports"
            )


def check_package_dag_cycles(
    package_edges: Dict[str, Set[str]],
    errors: List[str],
) -> None:
    """Verify the `scripts/verifier/` package dependency graph is strictly acyclic."""
    state: Dict[str, int] = {}
    reported_cycles: Set[Tuple[str, ...]] = set()

    def _dfs(node: str, path: List[str]) -> None:
        state[node] = 1
        for nxt in sorted(package_edges.get(node, ())):
            nxt_state = state.get(nxt, 0)
            if nxt_state == 1:
                idx = path.index(nxt)
                cycle = tuple(path[idx:] + [nxt])
                if cycle not in reported_cycles:
                    reported_cycles.add(cycle)
                    errors.append(
                        f"scripts/verifier: verifier-meta-lint: circular package dependency "
                        f"detected: {' -> '.join(cycle)}"
                    )
            elif nxt_state == 0:
                _dfs(nxt, path + [nxt])
        state[node] = 2

    for pkg in sorted(package_edges):
        if state.get(pkg, 0) == 0:
            _dfs(pkg, [pkg])


def _extract_const_str(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _extract_const_str(node.left), _extract_const_str(node.right)
        return (left + right) if (left is not None and right is not None) else None
    return None


def check_direct_filesystem_walk_call(node: ast.Call, rel_posix: str, errors: List[str]) -> None:
    """Reject direct `.glob()`, `.rglob()`, `os.walk()`, and `Path.{is_file,is_dir,exists,resolve,iterdir,read_text}` calls outside `snapshot.py` and allowlisted temp/build helpers."""
    if not isinstance(node.func, ast.Attribute):
        return
    attr = node.func.attr
    if rel_posix not in _SNAPSHOT_BOUNDARY_FILES:
        if attr in ("glob", "rglob"):
            errors.append(
                f"{rel_posix}:{node.lineno}: verifier-meta-lint: direct `.{attr}(...)` call outside "
                "`scripts/verifier/snapshot.py`; use `snapshot_glob_files`, `snapshot_glob_dirs`, or `snapshot_iter_files`"
            )
            return
        if attr == "walk" and isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
            errors.append(
                f"{rel_posix}:{node.lineno}: verifier-meta-lint: direct `os.walk(...)` call outside "
                "`scripts/verifier/snapshot.py`; use `snapshot_iter_files` or `snapshot_iter_rs_files`"
            )
            return
    if rel_posix not in _DIRECT_PATH_FS_ALLOWLIST and attr in _DIRECT_PATH_FS_ATTRS:
        if isinstance(node.func.value, ast.Name) and node.func.value.id in _SNAPSHOT_RECEIVER_NAMES:
            return
        errors.append(
            f"{rel_posix}:{node.lineno}: verifier-meta-lint: direct `.{attr}(...)` filesystem call outside "
            "`scripts/verifier/snapshot.py`; use `snapshot_{attr}` from `verifier.snapshot`"
        )


def extract_re_compile_literals(tree: ast.Module) -> List[List[Any]]:
    """Extract `[pattern, lineno]` pairs for all constant-string `re.compile(...)` calls in `tree`."""
    found: List[List[Any]] = []
    for node in ast.walk(tree):
        if is_re_compile_call(node) and node.args:
            pat = _extract_const_str(node.args[0])
            if pat is not None:
                found.append([pat, node.lineno])
    return found


def check_cross_module_duplicate_regexes(
    verifier_re_literals: List[Tuple[str, List[List[Any]]]],
    errors: List[str],
) -> None:
    """Reject identical `re.compile` pattern literals repeated across 2+ production verifier modules."""
    by_pattern: Dict[str, Dict[str, int]] = {}
    for rel_posix, items in verifier_re_literals:
        for pat, lineno in items:
            locs = by_pattern.setdefault(pat, {})
            if rel_posix not in locs:
                locs[rel_posix] = lineno
    for pat, locs in sorted(by_pattern.items()):
        if len(locs) < 2:
            continue
        ordered = sorted(locs.items())
        first_rel, first_ln = ordered[0]
        for dup_rel, dup_ln in ordered[1:]:
            errors.append(
                f"{dup_rel}:{dup_ln}: verifier-meta-lint: cross-module duplicate `re.compile` "
                f"pattern `{pat}` (also compiled in `{first_rel}:{first_ln}`); consolidate into "
                "Layer-0 or `verifier.core.shared_patterns`"
            )


def check_verifier_self_hygiene_ast(tree: ast.Module, rel_posix: str, errors: List[str]) -> None:
    """Enforce permanent verifier self-hygiene invariants on a single module AST."""
    is_md = rel_posix.startswith("scripts/verifier/markdown_checks/")
    is_sec = rel_posix.startswith("scripts/verifier/security_checks/") and rel_posix != "scripts/verifier/security_checks/rust_scan_utils.py"
    is_ex = rel_posix.startswith("scripts/verifier/exercise_checks/")
    forbid_ast_parse = rel_posix not in _AST_PARSE_ALLOWLIST
    reported_in_fence: Set[int] = set()
    for node in ast.walk(tree):
        if is_md and isinstance(node, ast.Name) and node.id == "in_fence":
            if node.lineno not in reported_in_fence:
                reported_in_fence.add(node.lineno)
                errors.append(f"{rel_posix}:{node.lineno}: verifier-meta-lint: hand-rolled `in_fence` state variable is forbidden in `scripts/verifier/markdown_checks/`; consume `ParsedMarkdownDoc` (`get_parsed_markdown_doc`) instead")
        elif is_sec and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in ("_line_number_at", "line_number_at"):
            errors.append(f"{rel_posix}:{node.lineno}: verifier-meta-lint: duplicate `{node.name}` helper is forbidden in `scripts/verifier/security_checks/`; import `line_number_at` from `verifier.security_checks.rust_scan_utils`")
        elif forbid_ast_parse and isinstance(node, ast.ImportFrom) and node.module == "ast" and any(a.name == "parse" for a in node.names):
            errors.append(f"{rel_posix}:{node.lineno}: verifier-meta-lint: direct uncached `ast.parse` import outside approved cache boundaries; route Python AST fact extraction through `verifier.meta_lint` / `verifier.meta_lint_cache`")
        elif isinstance(node, ast.Call):
            func = node.func
            if is_md and ((isinstance(func, ast.Name) and func.id == "extract_fenced_blocks") or (isinstance(func, ast.Attribute) and func.attr == "extract_fenced_blocks")):
                errors.append(f"{rel_posix}:{node.lineno}: verifier-meta-lint: direct `extract_fenced_blocks(...)` call is forbidden in `scripts/verifier/markdown_checks/`; consume `ParsedMarkdownDoc` (`get_parsed_markdown_doc`) instead")
            if forbid_ast_parse and isinstance(func, ast.Attribute) and func.attr == "parse" and isinstance(func.value, ast.Name) and func.value.id == "ast":
                errors.append(f"{rel_posix}:{node.lineno}: verifier-meta-lint: direct uncached `ast.parse(...)` call outside approved cache boundaries; route Python AST fact extraction through `verifier.meta_lint` / `verifier.meta_lint_cache`")
            if is_ex and ((isinstance(func, ast.Name) and func.id == "mask_rust_literals") or (isinstance(func, ast.Attribute) and func.attr == "mask_rust_literals")):
                errors.append(f"{rel_posix}:{node.lineno}: verifier-meta-lint: direct `mask_rust_literals(...)` call is forbidden in `scripts/verifier/exercise_checks/`; reuse prewarmed `lex_rust2024_via_audit(...).masked_code` from `verifier.rust_audit`")


def check_no_wave_filenames_under_verifier(
    verifier_dir: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject any chronological `*wave*.py` filename anywhere under `scripts/verifier/`."""
    for py_file in snapshot_iter_files(verifier_dir, suffix=".py"):
        if "wave" in py_file.name.lower():
            rel = snapshot_rel_posix(py_file, repo_root)
            errors.append(
                f"{rel}:1: verifier-meta-lint: chronological `*wave*.py` filename "
                f"`{py_file.name}` is forbidden under `scripts/verifier/`; consolidate "
                "rules into cohesive domain-oriented modules"
            )


def _extract_registry_helper_modules(tree: ast.Module) -> Set[str]:
    """Extract module names declared in `MARKDOWN_HELPER_MODULES` in `rule_registry.py`."""
    helpers: Set[str] = set()
    for stmt in tree.body:
        target_name: Optional[str] = None
        value_node: Optional[ast.AST] = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            target_name, value_node = stmt.targets[0].id, stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            target_name, value_node = stmt.target.id, stmt.value
        if target_name != "MARKDOWN_HELPER_MODULES" or value_node is None:
            continue
        if isinstance(value_node, ast.Dict):
            for key in value_node.keys:
                if key is not None and (name := _extract_const_str(key)) is not None:
                    helpers.add(name)
        elif isinstance(value_node, (ast.Set, ast.Tuple, ast.List)):
            for elt in value_node.elts:
                if (name := _extract_const_str(elt)) is not None:
                    helpers.add(name)
    return helpers


def _extract_markdown_registry_facts(tree: ast.Module) -> Dict[str, List[str]]:
    imported_mods: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module:
            imported_mods.add(node.module.split(".")[0])
    return {
        "imported_mods": sorted(imported_mods),
        "helper_mods": sorted(_extract_registry_helper_modules(tree)),
    }


def _tree_calls_repo_md_dispatcher(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if (isinstance(func, ast.Name) and func.id == "dispatch_repo_markdown_rules") or (
                isinstance(func, ast.Attribute) and func.attr == "dispatch_repo_markdown_rules"
            ):
                return True
    return False


def extract_wiring_facts(tree: ast.Module, rel_posix: str) -> Dict[str, Any]:
    """Extract serializable security-guard and markdown-registry wiring facts in one AST pass."""
    facts: Dict[str, Any] = {}
    if rel_posix == "scripts/verifier/security_checks/__init__.py":
        facts["sec_exports"] = sorted(_extract_security_check_verify_exports(tree))
    elif rel_posix.startswith("scripts/verifier/") and pathlib.PurePosixPath(rel_posix).name not in _SECURITY_WIRING_SKIP_NAMES:
        is_cli = rel_posix.startswith("scripts/verifier/cli/")
        fn_refs: Dict[str, Set[str]] = {}
        cli_roots: Set[str] = set()
        for stmt in tree.body:
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                continue
            refs = _collect_node_symbol_refs(stmt)
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn_refs.setdefault(stmt.name, set()).update(refs)
                if is_cli:
                    cli_roots.add(stmt.name)
                    cli_roots.update(refs)
            else:
                if isinstance(stmt, ast.Assign):
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name) and tgt.id != "__all__":
                            fn_refs.setdefault(tgt.id, set()).update(refs)
                elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.target.id != "__all__":
                    fn_refs.setdefault(stmt.target.id, set()).update(refs)
                if is_cli:
                    cli_roots.update(refs)
        if fn_refs:
            facts["fn_refs"] = {k: sorted(v) for k, v in fn_refs.items()}
        if cli_roots:
            facts["cli_roots"] = sorted(cli_roots)
    if rel_posix == "scripts/verifier/markdown_checks/rule_registry.py":
        facts["md_registry"] = _extract_markdown_registry_facts(tree)
    if rel_posix.startswith("scripts/verifier/cli/") and not rel_posix.endswith("/__init__.py"):
        if _tree_calls_repo_md_dispatcher(tree):
            facts["calls_repo_md_dispatcher"] = True
    return facts


def check_markdown_rule_registry_completeness(
    verifier_dir: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    cached_registry: Optional[Dict[str, List[str]]] = None,
) -> None:
    """Reject any unregistered `.py` module under `scripts/verifier/markdown_checks/`."""
    md_dir = verifier_dir / "markdown_checks"
    reg_path = md_dir / "rule_registry.py"
    if not snapshot_is_dir(md_dir) or not snapshot_is_file(reg_path):
        return
    reg_rel = snapshot_rel_posix(reg_path, repo_root)
    if cached_registry is not None:
        imported_mods = set(cached_registry.get("imported_mods", ()))
        helper_mods = set(cached_registry.get("helper_mods", ()))
    else:
        try:
            reg_tree = ast.parse(snapshot_read_text(reg_path), filename=reg_rel)
        except (OSError, SyntaxError):
            return
        extracted = _extract_markdown_registry_facts(reg_tree)
        imported_mods = set(extracted["imported_mods"])
        helper_mods = set(extracted["helper_mods"])
    disk_mods: Dict[str, pathlib.Path] = {}
    for py_file in snapshot_iter_files(md_dir, suffix=".py"):
        if py_file.parent != md_dir or py_file.stem in ("__init__", "rule_registry"):
            continue
        disk_mods[py_file.stem] = py_file
    for mod_name in sorted(disk_mods):
        if mod_name not in imported_mods and mod_name not in helper_mods:
            rel = snapshot_rel_posix(disk_mods[mod_name], repo_root)
            errors.append(
                f"{rel}:1: verifier-meta-lint: unregistered Markdown check module `{mod_name}` "
                "under `scripts/verifier/markdown_checks/`; register its rules in "
                "`scripts/verifier/markdown_checks/rule_registry.py`"
            )
    for stale_helper in sorted(helper_mods - set(disk_mods)):
        errors.append(
            f"{reg_rel}:1: verifier-meta-lint: stale `MARKDOWN_HELPER_MODULES` entry "
            f"`{stale_helper}` has no matching `.py` module under `scripts/verifier/markdown_checks/`"
        )


def check_repo_markdown_dispatcher_wired(
    verifier_dir: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    cached_wired: Optional[bool] = None,
) -> None:
    """Fail if `dispatch_repo_markdown_rules` has zero callers in `scripts/verifier/cli/`."""
    cli_dir = verifier_dir / "cli"
    reg_path = verifier_dir / "markdown_checks" / "rule_registry.py"
    if not snapshot_is_dir(cli_dir) or not snapshot_is_file(reg_path):
        return
    if cached_wired is not None:
        if cached_wired:
            return
    else:
        for py_file in snapshot_iter_files(cli_dir, suffix=".py"):
            if py_file.name == "__init__.py":
                continue
            rel = snapshot_rel_posix(py_file, repo_root)
            try:
                tree = ast.parse(snapshot_read_text(py_file), filename=rel)
            except (OSError, SyntaxError):
                continue
            if _tree_calls_repo_md_dispatcher(tree):
                return
    reg_rel = snapshot_rel_posix(reg_path, repo_root)
    errors.append(
        f"{reg_rel}:1: verifier-meta-lint: `dispatch_repo_markdown_rules` has zero callers "
        "in `scripts/verifier/cli/`; wire repository Markdown rules through the dispatcher"
    )


def _extract_security_check_verify_exports(tree: ast.Module) -> Set[str]:
    """Extract all `verify_*` symbol names exported from relative submodules in `security_checks/__init__.py`."""
    exported: Set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.ImportFrom) and stmt.level >= 1:
            for alias in stmt.names:
                name = alias.asname or alias.name
                if name.startswith("verify_"):
                    exported.add(name)
            continue
        target_name: Optional[str] = None
        value_node: Optional[ast.AST] = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            target_name, value_node = stmt.targets[0].id, stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            target_name, value_node = stmt.target.id, stmt.value
        if target_name != "_EXPORTS" or not isinstance(value_node, ast.Dict):
            continue
        for key, val in zip(value_node.keys, value_node.values):
            if key is None:
                continue
            mod_name = _extract_const_str(key)
            if not mod_name or not mod_name.startswith("."):
                continue
            if isinstance(val, (ast.Tuple, ast.List, ast.Set)):
                for elt in val.elts:
                    sym = _extract_const_str(elt)
                    if sym and sym.startswith("verify_"):
                        exported.add(sym)
    return exported


def _collect_node_symbol_refs(node: ast.AST) -> Set[str]:
    refs: Set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
            refs.add(sub.id)
        elif isinstance(sub, ast.Attribute):
            refs.add(sub.attr)
    return refs


def check_security_guards_wired_in_cli(
    verifier_dir: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    cached_wiring: Optional[Tuple[Set[str], Dict[str, Set[str]], Set[str]]] = None,
) -> None:
    """Fail if any `verify_*` guard exported in `security_checks/__init__.py` has zero production callers reachable from `scripts/verifier/cli/`."""
    cli_dir = verifier_dir / "cli"
    sec_init = verifier_dir / "security_checks" / "__init__.py"
    if not snapshot_is_dir(cli_dir) or not snapshot_is_file(sec_init):
        return
    init_rel = snapshot_rel_posix(sec_init, repo_root)
    if cached_wiring is not None:
        exported, fn_refs, cli_roots = cached_wiring
        if not exported:
            return
    else:
        try:
            init_tree = ast.parse(snapshot_read_text(sec_init), filename=init_rel)
        except (OSError, SyntaxError):
            return
        exported = _extract_security_check_verify_exports(init_tree)
        if not exported:
            return
        exclude_dirs = frozenset({"__pycache__", ".pytest_cache", ".mypy_cache", "tests"})
        fn_refs = {}
        cli_roots = set()
        for py_file in snapshot_iter_files(verifier_dir, suffix=".py", exclude_dirs=exclude_dirs):
            if py_file.name in _SECURITY_WIRING_SKIP_NAMES:
                continue
            rel = snapshot_rel_posix(py_file, repo_root)
            try:
                tree = ast.parse(snapshot_read_text(py_file), filename=rel)
            except (OSError, SyntaxError):
                continue
            wf = extract_wiring_facts(tree, rel)
            for k, v in wf.get("fn_refs", {}).items():
                fn_refs.setdefault(k, set()).update(v)
            cli_roots.update(wf.get("cli_roots", ()))
    reachable: Set[str] = set(cli_roots)
    if "get_registry_repo_guard_specs" in reachable:
        from verifier.rust_audit import dump_audit_registry

        for entry in dump_audit_registry(repo_root).values():
            rg = entry.get("repo_guard_name")
            if isinstance(rg, str) and rg:
                reachable.add(rg)
    queue: List[str] = list(reachable)
    while queue:
        cur = queue.pop()
        for nxt in fn_refs.get(cur, ()):
            if nxt not in reachable:
                reachable.add(nxt)
                queue.append(nxt)
    for fn_name in sorted(exported - reachable):
        errors.append(
            f"{init_rel}:1: verifier-meta-lint: exported security guard `{fn_name}` in "
            "`scripts/verifier/security_checks/__init__.py` has zero production call sites "
            "reachable from `scripts/verifier/cli/`; wire it into `repo_phase.py` / `scoped_level_phase.py`"
        )