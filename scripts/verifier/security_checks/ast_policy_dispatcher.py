"""Generic Rust `AUDIT_REGISTRY`-driven AST-policy dispatcher (zero regex).

Reads declarative scoping, level tags, and finding message templates from cached
`dump_audit_registry()` and executes all matching AST security checks in one
shared repository walk over cached `ex-guard-audit` findings.
"""

from __future__ import annotations

import pathlib
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from verifier.core.path_helpers import is_test_file_name
from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    crate_id_for_rs_path,
    dump_audit_registry,
    registry_str_tuple,
)
from verifier.snapshot import (
    RUST_POLICY_WORKSPACE_ROOTS,
    snapshot_is_dir,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .constant_time_helper import _strip_rust_file_exemptions

__all__ = (
    "format_audit_finding",
    "get_registry_guard_fn",
    "get_registry_repo_guard_specs",
    "matches_audit_policy",
    "run_registry_audit_guard",
    "run_shared_ast_policy_pass",
    "run_shared_ast_policy_pass_by_guard",
)


def matches_audit_policy(
    entry: Mapping[str, object],
    rel_posix: str,
    filename: str,
    text: str,
) -> bool:
    """Return True iff `(rel_posix, filename, text)` matches `entry`'s declarative Rust policy."""
    exact_paths = registry_str_tuple(entry.get("exact_paths"))
    path_prefixes = registry_str_tuple(entry.get("path_prefixes"))
    if exact_paths:
        if rel_posix not in exact_paths:
            return False
    elif path_prefixes:
        if not rel_posix.startswith(path_prefixes):
            return False

    exclude_prefixes = registry_str_tuple(entry.get("exclude_path_prefixes"))
    if exclude_prefixes and rel_posix.startswith(exclude_prefixes):
        return False

    parts = rel_posix.split("/")
    exclude_parts = registry_str_tuple(entry.get("exclude_path_parts"))
    if exclude_parts and any(p in parts for p in exclude_parts):
        return False

    if bool(entry.get("exclude_test_filenames", False)) and is_test_file_name(filename):
        return False

    if bool(entry.get("require_src_segment", False)) and "src" not in parts[2:]:
        return False

    filename_prefixes = registry_str_tuple(entry.get("filename_prefixes"))
    if filename_prefixes and not filename.startswith(filename_prefixes):
        return False

    ci = bool(entry.get("case_insensitive_substrings", False))
    haystack = text.lower() if ci else text

    any_substrings = registry_str_tuple(entry.get("source_any_substrings"))
    if any_substrings and not any(tok in haystack for tok in any_substrings):
        return False

    all_substrings = registry_str_tuple(entry.get("source_all_substrings"))
    if all_substrings and not all(tok in haystack for tok in all_substrings):
        return False

    return True


def format_audit_finding(
    entry: Mapping[str, object],
    rel_posix: str,
    finding: Mapping[str, object],
) -> Optional[str]:
    """Format a single `ex-guard-audit` finding using `entry`'s declarative message template."""
    kind = str(finding.get("kind", ""))
    include_line = bool(entry.get("include_line_in_loc", True))
    if kind == "parse_error" and not include_line:
        return None
    allowed_kinds = registry_str_tuple(entry.get("allowed_kinds"))
    if allowed_kinds and kind not in allowed_kinds:
        return None

    detail = str(finding.get("detail", "")).strip()
    if not detail:
        fallback = str(entry.get("fallback_detail", "")).strip()
        if not fallback and "{detail}" in str(entry.get("message_template", "{rel}:{line}: {detail}")):
            return None
        detail = fallback

    line_no = int(finding.get("line", 1) or 1)
    template = str(entry.get("message_template", "{rel}:{line}: {detail}"))
    return template.format(rel=rel_posix, line=line_no, detail=detail, kind=kind)


def _roots_for_entries(entries: Sequence[Mapping[str, object]]) -> Tuple[str, ...]:
    roots: List[str] = []
    for entry in entries:
        prefixes = registry_str_tuple(entry.get("path_prefixes"))
        if not prefixes:
            return RUST_POLICY_WORKSPACE_ROOTS
        for pfx in prefixes:
            root = pfx.split("/", 1)[0]
            if root and root not in roots:
                roots.append(root)
    return tuple(roots) if roots else RUST_POLICY_WORKSPACE_ROOTS


def _eval_entry_on_file(
    audit_name: str,
    entry: Mapping[str, object],
    rs_path: pathlib.Path,
    rel_posix: str,
    raw_text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    audit_fn: Callable[..., object] = audit_ast_checks_via_audit,
) -> None:
    if not matches_audit_policy(entry, rel_posix, rs_path.name, raw_text):
        return
    source = (
        _strip_rust_file_exemptions(raw_text, rule=audit_name)
        if bool(entry.get("strip_file_exemptions", False))
        else raw_text
    )
    skip_cfg_test = bool(entry.get("default_skip_cfg_test", True))
    cid = (
        crate_id_for_rs_path(rs_path, repo_root)
        if entry.get("crate_context") not in (None, "none")
        else None
    )
    findings = audit_fn(
        source,
        (audit_name,),
        require_inline_mod=False,
        skip_cfg_test=skip_cfg_test,
        repo_root=repo_root,
        crate_id=cid,
    )
    if not isinstance(findings, (list, tuple)):
        return
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        msg = format_audit_finding(entry, rel_posix, finding)
        if msg:
            errors.append(msg)


def run_registry_audit_guard(
    audit_name: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    entry: Optional[Mapping[str, object]] = None,
    audit_fn: Callable[..., object] = audit_ast_checks_via_audit,
) -> None:
    """Run a single declarative Rust `AUDIT_REGISTRY` guard over `repo_root`."""
    resolved = entry if entry is not None else dump_audit_registry(repo_root).get(audit_name)
    if not isinstance(resolved, Mapping):
        return
    for root_name in _roots_for_entries((resolved,)):
        root_dir = repo_root / root_name
        if not snapshot_is_dir(root_dir):
            continue
        for rs_path in snapshot_iter_rs_files(root_dir):
            rel_posix = snapshot_rel_posix(rs_path, repo_root)
            raw_text = snapshot_read_text(rs_path)
            _eval_entry_on_file(
                audit_name,
                resolved,
                rs_path,
                rel_posix,
                raw_text,
                repo_root,
                errors,
                audit_fn=audit_fn,
            )


def run_shared_ast_policy_pass_by_guard(
    repo_root: pathlib.Path,
    *,
    guard_names: Optional[Iterable[str]] = None,
) -> Dict[str, List[str]]:
    """Run one shared repository pass over cached `ex-guard-audit` findings, bucketed by guard name."""
    registry = dump_audit_registry(repo_root)
    wanted = frozenset(guard_names) if guard_names is not None else None
    active: List[Tuple[str, str, Mapping[str, object]]] = []
    buckets: Dict[str, List[str]] = {}
    for audit_name, entry in sorted(registry.items()):
        repo_guard = entry.get("repo_guard_name")
        if not isinstance(repo_guard, str) or not repo_guard:
            continue
        if wanted is not None and repo_guard not in wanted:
            continue
        req_dir = entry.get("requires_dir")
        if isinstance(req_dir, str) and req_dir and not snapshot_is_dir(repo_root / req_dir):
            continue
        active.append((repo_guard, audit_name, entry))
        buckets.setdefault(repo_guard, [])
    if not active:
        return buckets
    roots = _roots_for_entries([e for _, _, e in active])
    for root_name in roots:
        root_dir = repo_root / root_name
        if not snapshot_is_dir(root_dir):
            continue
        for rs_path in snapshot_iter_rs_files(root_dir):
            rel_posix = snapshot_rel_posix(rs_path, repo_root)
            raw_text = snapshot_read_text(rs_path)
            for repo_guard, audit_name, entry in active:
                _eval_entry_on_file(
                    audit_name, entry, rs_path, rel_posix, raw_text, repo_root, buckets[repo_guard]
                )
    return buckets


def run_shared_ast_policy_pass(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    guard_names: Optional[Iterable[str]] = None,
) -> None:
    """Run one shared repository pass over cached `ex-guard-audit` findings for active registry guards."""
    buckets = run_shared_ast_policy_pass_by_guard(repo_root, guard_names=guard_names)
    for repo_guard in sorted(buckets):
        errors.extend(buckets[repo_guard])


def _make_guard_callable(
    audit_name: str,
    entry: Mapping[str, object],
) -> Callable[[pathlib.Path, List[str]], None]:
    guard_name = str(entry.get("repo_guard_name") or f"verify_{audit_name}")

    def _guard(repo_root: pathlib.Path, errors: List[str]) -> None:
        run_registry_audit_guard(audit_name, repo_root, errors, entry=entry)

    _guard.__name__ = guard_name
    _guard.__qualname__ = guard_name
    _guard.__doc__ = f"Declarative Rust AUDIT_REGISTRY guard for `{audit_name}`."
    return _guard


_REGISTRY_GUARD_CACHE: Optional[
    Dict[str, Tuple[Callable[[pathlib.Path, List[str]], None], Dict[str, object]]]
] = None


def get_registry_repo_guard_specs() -> (
    Dict[str, Tuple[Callable[[pathlib.Path, List[str]], None], Dict[str, object]]]
):
    """Return `{repo_guard_name: (callable, registry_entry)}` derived from Rust `AUDIT_REGISTRY`."""
    global _REGISTRY_GUARD_CACHE
    if _REGISTRY_GUARD_CACHE is not None:
        return _REGISTRY_GUARD_CACHE
    specs: Dict[str, Tuple[Callable[[pathlib.Path, List[str]], None], Dict[str, object]]] = {}
    for audit_name, entry in sorted(dump_audit_registry().items()):
        repo_guard = entry.get("repo_guard_name")
        if isinstance(repo_guard, str) and repo_guard:
            specs[repo_guard] = (_make_guard_callable(audit_name, entry), entry)
    _REGISTRY_GUARD_CACHE = specs
    return specs


def get_registry_guard_fn(
    guard_name: str,
) -> Optional[Callable[[pathlib.Path, List[str]], None]]:
    """Return the auto-generated guard callable for `guard_name`, if declared in Rust `AUDIT_REGISTRY`."""
    item = get_registry_repo_guard_specs().get(guard_name)
    return item[0] if item is not None else None
