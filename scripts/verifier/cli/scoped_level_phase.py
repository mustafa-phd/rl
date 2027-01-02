"""Scoped `--only-level` verification phase extracted from `repo_phase.py`."""

from __future__ import annotations

import concurrent.futures
import pathlib
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

from verifier.cargo_checks import (
    CrateSymbolIndex,
    verify_offline_lockfile_drift,
)
from verifier.core import (
    EX_CRATE_LEVEL_RE,
    EX_CRATE_NAME_RE,
    LEVEL06_SHARED_CRATE_HINTS,
    LEVEL_DIR_NUM_RE,
    Stats,
    normalize_level_prefixes,
    parse_workspace_members,
    rustc_worker_count,
)
from verifier.exercise_checks import (
    verify_drill_file,
    verify_drill_stub_rejection_for_crates,
    verify_embedded_drill_solutions_and_l05_anti_spoilers,
    verify_exercise_structural_and_level3_parity,
)
from verifier.markdown_checks import (
    MARKDOWN_REPO_RULE_REGISTRY,
    dispatch_repo_markdown_rules,
    verify_arabic_terminology_hygiene,
    verify_bincode_ban_markdown,
    verify_course_exclusions,
    verify_excluded_platform_domains,
    verify_let_underscore_drop_myth,
)
from verifier.markdown_checks.parity_rules import verify_rust_file_binding_clarity
from verifier.rust_audit import (
    crate_id_for_rs_path,
    is_internal_tooling_crate,
    is_structural_only_rs_file,
    lex_rust2024_via_audit,
)
from verifier.security_checks import (
    verify_json_redaction_validity,
    verify_no_option_unwrap_or_default_in_typestate_builders,
    verify_policy_struct_encapsulation_guardrails,
    verify_rust_file_concurrency_limit_per_route,
    verify_rust_file_security_drift_guardrails,
    verify_rust_file_typestate_compliance,
    verify_rust_fn_length_budget,
)
from verifier.snapshot import (
    RUST_POLICY_WORKSPACE_ROOTS,
    TOMLDecodeError,
    get_active_snapshot,
    load_manifest,
    snapshot_glob_files,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_entries,
    snapshot_iterdir,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .guard_registry import (
    REPO_GUARD_BY_NAME,
    RepoGuardSpec,
    _invoke_guard,
    iter_guards_for_levels,
    run_scoped_registered_guards,
)

_FORK_SCOPED_GUARD_SPECS: Optional[Tuple[RepoGuardSpec, ...]] = None
_FORK_SCOPED_GUARD_CTX: Optional[
    Tuple[pathlib.Path, Optional[Dict[str, CrateSymbolIndex]], Optional[Dict[str, CrateSymbolIndex]]]
] = None


def prepare_fork_scoped_guards_context(
    repo_root: pathlib.Path,
    only_levels: Set[str],
    exercise_symbol_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
    example_symbol_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> Tuple[RepoGuardSpec, ...]:
    """Install scoped registered-guard specs before forking the shared worker pool."""
    global _FORK_SCOPED_GUARD_SPECS, _FORK_SCOPED_GUARD_CTX
    norm_levels = normalize_level_prefixes(only_levels)
    matching_examples = _matching_example_crate_dirs(repo_root, only_levels)
    matching_crates = _matching_exercise_crate_dirs(repo_root, only_levels)
    scoped_crates = {p.name for p in (*matching_examples, *matching_crates)}
    specs = tuple(
        spec
        for spec in iter_guards_for_levels(norm_levels, scoped_crates)
        if (spec.requires_dir is None or snapshot_is_dir(repo_root / spec.requires_dir))
        and (spec.requires_file is None or snapshot_is_file(repo_root / spec.requires_file))
    )
    _FORK_SCOPED_GUARD_SPECS = specs
    _FORK_SCOPED_GUARD_CTX = (repo_root, exercise_symbol_cache, example_symbol_cache)
    return specs


def clear_fork_scoped_guards_context() -> None:
    """Clear module-global scoped guard fork worker context."""
    global _FORK_SCOPED_GUARD_SPECS, _FORK_SCOPED_GUARD_CTX
    _FORK_SCOPED_GUARD_SPECS = None
    _FORK_SCOPED_GUARD_CTX = None


def _fork_run_scoped_guard(idx: int) -> Tuple[int, List[str]]:
    assert _FORK_SCOPED_GUARD_SPECS is not None and _FORK_SCOPED_GUARD_CTX is not None
    repo_root, exercise_symbol_cache, example_symbol_cache = _FORK_SCOPED_GUARD_CTX
    local_errors: List[str] = []
    _invoke_guard(
        _FORK_SCOPED_GUARD_SPECS[idx],
        repo_root,
        local_errors,
        exercise_symbol_cache=exercise_symbol_cache,
        example_symbol_cache=example_symbol_cache,
        override_ns=globals(),
    )
    return idx, local_errors


def __getattr__(name: str) -> object:
    spec = REPO_GUARD_BY_NAME.get(name)
    if spec is not None:
        return spec.fn
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _matching_exercise_crate_dirs(
    repo_root: pathlib.Path,
    only_levels: Optional[Set[str]],
) -> List[pathlib.Path]:
    """Return `exercises/` workspace member directories (including nested crates) matching `only_levels`."""
    exercises_dir = repo_root / "exercises"
    if not only_levels or not snapshot_is_dir(exercises_dir):
        return []
    norm_levels = normalize_level_prefixes(only_levels)
    ws_manifest = exercises_dir / "Cargo.toml"
    members = parse_workspace_members(ws_manifest) if snapshot_is_file(ws_manifest) else []
    candidate_dirs = (
        [exercises_dir / member for member in members]
        if members
        else list(snapshot_iterdir(exercises_dir))
    )
    matched: List[pathlib.Path] = []
    seen: Set[pathlib.Path] = set()
    for crate_dir in sorted(candidate_dirs):
        if crate_dir in seen or not snapshot_is_dir(crate_dir):
            continue
        rel_posix = snapshot_rel_posix(crate_dir, exercises_dir)
        rel_parts = pathlib.PurePosixPath(rel_posix).parts if rel_posix else (crate_dir.name,)
        for part in rel_parts:
            m = EX_CRATE_LEVEL_RE.match(part)
            if m and f"level-{int(m.group(1)):02d}" in norm_levels:
                matched.append(crate_dir)
                seen.add(crate_dir)
                break
    return matched


def _discover_companion_crates(
    examples_dir: pathlib.Path,
    crate_dir: pathlib.Path,
) -> List[str]:
    """Discover non-level companion crates referenced by `crate_dir/Cargo.toml`."""
    manifest_path = crate_dir / "Cargo.toml"
    if not snapshot_is_file(manifest_path):
        return []
    try:
        data = load_manifest(manifest_path)
    except (TOMLDecodeError, OSError):
        return []
    found: List[str] = []
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for dep_name, spec in deps.items():
            if not isinstance(dep_name, str) or LEVEL_DIR_NUM_RE.match(dep_name):
                continue
            is_local = (
                isinstance(spec, dict)
                and (spec.get("workspace") is True or isinstance(spec.get("path"), str))
            )
            if is_local and snapshot_is_dir(examples_dir / dep_name):
                found.append(dep_name)
    return found


def _matching_example_crate_dirs(
    repo_root: pathlib.Path,
    only_levels: Optional[Set[str]],
) -> List[pathlib.Path]:
    """Return `examples/level-XX-*` directories matching `only_levels` and their companion crates."""
    examples_dir = repo_root / "examples"
    if not only_levels or not snapshot_is_dir(examples_dir):
        return []
    norm_levels = normalize_level_prefixes(only_levels)
    matched: List[pathlib.Path] = []
    seen: Set[str] = set()
    for crate_dir in sorted(snapshot_iterdir(examples_dir)):
        if not snapshot_is_dir(crate_dir):
            continue
        m = LEVEL_DIR_NUM_RE.match(crate_dir.name)
        if m and f"level-{int(m.group(1)):02d}" in norm_levels:
            matched.append(crate_dir)
            seen.add(crate_dir.name)
    queue = list(matched)
    while queue:
        cur = queue.pop(0)
        for comp_name in _discover_companion_crates(examples_dir, cur):
            if comp_name not in seen:
                comp_dir = examples_dir / comp_name
                matched.append(comp_dir)
                seen.add(comp_name)
                queue.append(comp_dir)
    if "level-06" in norm_levels:
        for hint in LEVEL06_SHARED_CRATE_HINTS:
            companion_dir = examples_dir / hint
            if hint not in seen and snapshot_is_dir(companion_dir):
                matched.append(companion_dir)
                seen.add(hint)
    return matched


def _run_scoped_lockfile_freshness(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify offline Cargo.lock freshness during `--only-level` runs."""
    verify_offline_lockfile_drift(repo_root, errors)


def run_rust_file_static_guards(
    rs_file: pathlib.Path,
    rs_text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: str,
    include_common_policy: bool = True,
) -> None:
    """Run all per-Rust-file static security, encapsulation, binding, and hygiene guards."""
    if include_common_policy:
        verify_course_exclusions(rs_file, rs_text, repo_root, errors, rel_posix=rel_posix)
        verify_excluded_platform_domains(rs_file, rs_text, repo_root, errors, rel_posix=rel_posix)
        verify_bincode_ban_markdown(rs_file, rs_text, repo_root, errors, rel_posix=rel_posix)
    verify_let_underscore_drop_myth(rs_file, rs_text, repo_root, errors, rel_posix=rel_posix)
    verify_arabic_terminology_hygiene(rs_file, rs_text, repo_root, errors, rel_posix=rel_posix)
    crate_id = crate_id_for_rs_path(rs_file, repo_root)
    if not is_structural_only_rs_file(rel_posix, crate_id):
        verify_rust_file_typestate_compliance(rs_file, rs_text, repo_root, errors, rel_posix=rel_posix)
        verify_rust_file_security_drift_guardrails(rs_file, rs_text, repo_root, errors, rel_posix=rel_posix)
        rel_extra = pathlib.PurePosixPath(rel_posix)
        if rel_extra.parts and rel_extra.parts[0] in RUST_POLICY_WORKSPACE_ROOTS:
            verify_policy_struct_encapsulation_guardrails(rs_text, rel_posix, errors)
    elif is_internal_tooling_crate(crate_id):
        verify_rust_fn_length_budget(
            rs_text,
            rel_posix,
            errors,
            masked_code=lex_rust2024_via_audit(rs_text).masked_code,
        )
    verify_rust_file_binding_clarity(rs_file, rs_text, repo_root, errors, rel_posix=rel_posix)
    verify_rust_file_concurrency_limit_per_route(rs_file, rs_text, repo_root, errors, rel_posix=rel_posix)
    verify_json_redaction_validity(rs_file, rs_text, repo_root, errors, rel_posix=rel_posix)


def _run_scoped_exercise_static_guards(
    repo_root: pathlib.Path,
    matching_crates: List[pathlib.Path],
    errors: List[str],
) -> None:
    """Run static security, encapsulation, and hygiene guards on `.rs` files in matching crates."""
    for crate_dir in matching_crates:
        for rel_posix, rs_file in snapshot_iter_rs_entries(crate_dir, repo_root):
            rs_text = snapshot_read_text(rs_file)
            run_rust_file_static_guards(rs_file, rs_text, repo_root, errors, rel_posix=rel_posix)


_MENTIONED_LEVEL_RE = re.compile(r"\blevel-(\d{1,2})\b")


def _error_matches_scope(
    err: str,
    norm_levels: Set[str],
    scoped_crates: Set[str],
) -> bool:
    """Return True if a repo-wide diagnostic belongs to `norm_levels` or `scoped_crates`."""
    prefix = err.split(":", 1)[0].strip()
    if prefix in ("examples/Cargo.toml", "exercises/Cargo.toml", "Cargo.toml"):
        return True
    if prefix in ("scripts/glossary.json", "glossary.json"):
        return True
    if prefix in ("README.md", "مصادر.txt"):
        mentioned_levels = {f"level-{int(m):02d}" for m in _MENTIONED_LEVEL_RE.findall(err)}
        mentioned_crates = set(EX_CRATE_NAME_RE.findall(err))
        if mentioned_levels or mentioned_crates:
            return bool((mentioned_levels & norm_levels) or (mentioned_crates & scoped_crates))
        return True
    if prefix.startswith(
        (
            "scripts/verifier/",
            "exercises/ex-guard-audit/",
            "exercises/ex-guard-kit/",
            "exercises/ex-ast-core/",
            ".github/workflows/",
        )
    ):
        return True
    if "level-06" in norm_levels and prefix.startswith("capstones/"):
        return True
    if any(crate in prefix for crate in scoped_crates):
        return True
    if any(prefix.startswith(f"{lvl}-") or f"/{lvl}-" in prefix for lvl in norm_levels):
        return True
    if "level-06" in norm_levels and any(hint in prefix for hint in LEVEL06_SHARED_CRATE_HINTS):
        return True
    if prefix in ("exercises/README.md", "examples/README.md"):
        if any(f"`{crate}`" in err or f"'{crate}'" in err for crate in scoped_crates):
            return True
        if "level-06" in norm_levels and any(
            f"`{hint}`" in err or f"'{hint}'" in err for hint in LEVEL06_SHARED_CRATE_HINTS
        ):
            return True
        return False
    if LEVEL_DIR_NUM_RE.match(prefix):
        return False
    return "/" not in prefix and not prefix.endswith((".rs", ".md", ".toml"))


def _collect_scoped_doc_files(
    repo_root: pathlib.Path,
    lesson_files: List[pathlib.Path],
    norm_levels: Set[str],
) -> List[pathlib.Path]:
    """Return scoped documentation Markdown files (such as `<level-dir>/README.md`) for `--only-level`."""
    docs: List[pathlib.Path] = []
    seen: Set[pathlib.Path] = set()

    def _add(path: pathlib.Path) -> None:
        if path not in seen and snapshot_is_file(path):
            seen.add(path)
            docs.append(path)

    active_snap = get_active_snapshot(repo_root)
    if active_snap is not None:
        for doc_path in active_snap.doc_files:
            rel_posix = snapshot_rel_posix(doc_path, repo_root)
            if any(rel_posix.startswith(f"{lvl}-") for lvl in norm_levels):
                _add(doc_path)

    for lesson_path in lesson_files:
        _add(lesson_path.parent / "README.md")

    if norm_levels and snapshot_is_dir(repo_root):
        for entry in sorted(snapshot_iterdir(repo_root)):
            if snapshot_is_dir(entry) and any(entry.name.startswith(f"{lvl}-") for lvl in norm_levels):
                _add(entry / "README.md")

    return docs


def _run_scoped_markdown_repo_rules(
    repo_root: pathlib.Path,
    lesson_files: List[pathlib.Path],
    norm_levels: Set[str],
    scoped_crates: Set[str],
    errors: List[str],
    *,
    doc_files: Optional[List[pathlib.Path]] = None,
) -> None:
    """Dispatch all registered repo-level Markdown rules during `--only-level` with scoped filtering."""
    scoped_docs = (
        list(doc_files)
        if doc_files is not None
        else _collect_scoped_doc_files(repo_root, lesson_files, norm_levels)
    )
    all_files: List[pathlib.Path] = []
    seen_all: Set[pathlib.Path] = set()
    for path in (*scoped_docs, *lesson_files):
        if path not in seen_all:
            seen_all.add(path)
            all_files.append(path)
    raw_errors: List[str] = []
    for rule in MARKDOWN_REPO_RULE_REGISTRY:
        dispatch_repo_markdown_rules(
            repo_root,
            raw_errors,
            all_files=all_files,
            lesson_files=lesson_files,
            rule_id=rule.rule_id,
        )
    for err in raw_errors:
        if _error_matches_scope(err, norm_levels, scoped_crates):
            errors.append(err)


def _run_scoped_exercise_parity_checks(
    repo_root: pathlib.Path,
    norm_levels: Set[str],
    scoped_crates: Set[str],
    errors: List[str],
) -> None:
    """Run structural/Level-3 and embedded drill-solution/L05 anti-spoiler checks with scope filtering."""
    raw_errors: List[str] = []
    verify_exercise_structural_and_level3_parity(repo_root, raw_errors)
    verify_embedded_drill_solutions_and_l05_anti_spoilers(repo_root, raw_errors)
    for err in raw_errors:
        if _error_matches_scope(err, norm_levels, scoped_crates):
            errors.append(err)


def _run_scoped_level06_parity_guards(
    repo_root: pathlib.Path,
    lesson_files: List[pathlib.Path],
    norm_levels: Set[str],
    scoped_crates: Set[str],
    errors: List[str],
    *,
    exercise_symbol_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
    example_symbol_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
    pool: Optional[object] = None,
) -> None:
    """Run registered repo-wide guards scoped to `norm_levels`/`scoped_crates`."""
    raw_errors: List[str] = []
    verify_no_option_unwrap_or_default_in_typestate_builders(
        repo_root, raw_errors, lesson_files=lesson_files, scoped_crates=scoped_crates
    )
    # Registered scoped guards (including verify_fail_closed_clock_and_instant_guard(repo_root, raw_errors))
    # are dispatched via `guard_registry.py`.
    if pool is not None and _FORK_SCOPED_GUARD_SPECS is not None:
        guard_count = len(_FORK_SCOPED_GUARD_SPECS)
        ordered_results: List[List[str]] = [[] for _ in range(guard_count)]
        for idx, local_errors in pool.imap_unordered(  # type: ignore[attr-defined]
            _fork_run_scoped_guard, range(guard_count), chunksize=1
        ):
            ordered_results[idx] = local_errors
        for local_errors in ordered_results:
            raw_errors.extend(local_errors)
    else:
        run_scoped_registered_guards(
            repo_root,
            norm_levels,
            scoped_crates,
            raw_errors,
            exercise_symbol_cache=exercise_symbol_cache,
            example_symbol_cache=example_symbol_cache,
            override_ns=globals(),
        )
    for err in raw_errors:
        if _error_matches_scope(err, norm_levels, scoped_crates):
            errors.append(err)


def _run_scoped_exercise_drills(
    repo_root: pathlib.Path,
    matching_crates: List[pathlib.Path],
    tmp_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool = False,
) -> None:
    """Compile drills inside matching `ex-XX-*` crates and verify claimed error codes."""
    drill_files = sorted(
        p
        for crate_dir in matching_crates
        if snapshot_is_dir(crate_dir / "drills")
        for p in snapshot_glob_files(crate_dir / "drills", "*.rs")
    )
    if not drill_files:
        return

    def _run_drill(task: Tuple[int, pathlib.Path]) -> Tuple[Stats, List[str]]:
        idx, drill_path = task
        drill_tmp = tmp_dir / f"scoped_drill_{idx}"
        drill_tmp.mkdir(parents=True, exist_ok=True)
        local_stats = Stats()
        local_errors: List[str] = []
        verify_drill_file(
            drill_path, repo_root, drill_tmp, local_stats, local_errors, verbose=verbose
        )
        return local_stats, local_errors

    workers = min(rustc_worker_count(), len(drill_files))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        for local_stats, local_errors in executor.map(_run_drill, enumerate(drill_files)):
            stats.merge(local_stats)
            errors.extend(local_errors)


def _run_scoped_drill_stub_rejection(
    repo_root: pathlib.Path,
    matching_crates: List[pathlib.Path],
    errors: List[str],
    verbose: bool = False,
) -> None:
    """Verify drill stub rejection strictly for matching `ex-XX-*` crates."""
    verify_drill_stub_rejection_for_crates(
        repo_root,
        errors,
        selected_crate_names={c.name for c in matching_crates},
        verbose=verbose,
    )
