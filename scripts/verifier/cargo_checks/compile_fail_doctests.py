"""Submodule `compile_fail_doctests` for `verifier.cargo_checks`."""

from __future__ import annotations

import concurrent.futures
import pathlib
import re
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple
from verifier.core import (
    CompileFailDoctest, EX_CRATE_LEVEL_RE, LEVEL06_SHARED_CRATE_HINTS, LEVEL_DIR_NUM_RE,
    REQUIRED_WORKSPACE_EDITION, Stats, miri_manifest_text, normalize_level_prefixes,
    rustc_worker_count,
)
from verifier.snapshot import RUST_POLICY_WORKSPACE_ROOTS, RUST_WORKSPACE_ROOTS, TOMLDecodeError, load_toml_text, snapshot_is_dir, snapshot_iter_manifests, snapshot_iter_rs_entries, snapshot_read_text, snapshot_rel_posix

from .extract_compile_fail import (
    POST_MONOMORPHIZATION_DOCTEST_ERROR_CODES, _build_crate_metadata_for_doctests,
    _execute_compile_fail_doctest_task, _find_owning_crate_and_workspace,
    extract_compile_fail_doctests,
)


def _run_doctest_batch_for_workspace(
    ws_idx: int,
    manifest_path: Optional[pathlib.Path],
    tasks: Sequence[Tuple[int, Tuple[CompileFailDoctest, Optional[Tuple[str, str]]]]],
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    *,
    emit_mir: bool,
    verbose: bool,
) -> List[Tuple[int, Tuple[CompileFailDoctest, Optional[Tuple[str, str]]]]]:
    """Build workspace metadata/rlib artifacts if needed and execute a batch of doctests."""
    artifacts: Dict[str, pathlib.Path] = {}
    direct_dep_externs: Dict[str, Dict[str, pathlib.Path]] = {}
    dep_dirs: List[pathlib.Path] = []
    if manifest_path is not None:
        mode = "mir" if emit_mir else "meta"
        target_dir = manifest_path.parent / "target" / f"doctest-cache-{mode}"
        target_dir.mkdir(parents=True, exist_ok=True)
        pkg_names = [owner[0] for _, (_, owner) in tasks if owner is not None]
        artifacts, direct_dep_externs, dep_dirs, build_err = _build_crate_metadata_for_doctests(
            manifest_path, pkg_names, target_dir, require_mir=emit_mir
        )
        if build_err is not None:
            rel_manifest = snapshot_rel_posix(manifest_path, repo_root)
            kind = "library rlib artifacts for MIR" if emit_mir else "library metadata for"
            errors.append(
                f"{rel_manifest}: failed to build {kind} compile_fail doctests ({build_err})"
            )
            return []

    escalated: List[Tuple[int, Tuple[CompileFailDoctest, Optional[Tuple[str, str]]]]] = []
    workers = min(rustc_worker_count(), len(tasks))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        results = list(
            executor.map(
                lambda task: (
                    task,
                    _execute_compile_fail_doctest_task(
                        ws_idx, task, repo_root, tmp_dir,
                        emit_mir=emit_mir, artifacts=artifacts,
                        direct_dep_externs=direct_dep_externs, dep_dirs=dep_dirs,
                        verbose=verbose,
                    ),
                ),
                tasks,
            )
        )
    for task, (ok_inc, local_errors, verbose_msg, needs_escalation) in results:
        if needs_escalation:
            escalated.append(task)
            continue
        stats.compile_fail_doctests_ok += ok_inc
        errors.extend(local_errors)
        if verbose_msg is not None:
            print(verbose_msg)
    return escalated


def _collect_and_verify_compile_fail_doctest_pins(
    repo_root: pathlib.Path,
    errors: List[str],
    only_levels: Optional[Set[str]] = None,
) -> List[CompileFailDoctest]:
    """Collect `compile_fail` doctests and reject bare ones without pinned `E####` error codes."""
    norm_levels = normalize_level_prefixes(only_levels) if only_levels is not None else None
    doctests: List[CompileFailDoctest] = []
    for root_name in RUST_WORKSPACE_ROOTS:
        code_root = repo_root / root_name
        if not snapshot_is_dir(code_root):
            continue
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(code_root, repo_root):
            rel = pathlib.PurePosixPath(_rel_rs_file)
            if any(part in ("target", ".git", "drills") for part in rel.parts):
                continue
            if norm_levels is not None:
                if len(rel.parts) < 2:
                    continue
                crate_dir_name = rel.parts[1]
                is_l06_companion = (
                    root_name == "examples"
                    and "level-06" in norm_levels
                    and crate_dir_name in LEVEL06_SHARED_CRATE_HINTS
                )
                if not is_l06_companion:
                    lvl_re = LEVEL_DIR_NUM_RE if root_name == "examples" else EX_CRATE_LEVEL_RE
                    m_lvl = lvl_re.match(crate_dir_name)
                    if not m_lvl or f"level-{int(m_lvl.group(1)):02d}" not in norm_levels:
                        continue
            doctests.extend(extract_compile_fail_doctests(rs_file, snapshot_read_text(rs_file)))

    runnable_doctests: List[CompileFailDoctest] = []
    for dt in doctests:
        rel = snapshot_rel_posix(dt.file_path, repo_root)
        if not dt.expected_codes and not dt.allow_uncoded:
            errors.append(
                f"{rel}:{dt.line_no}: bare `compile_fail` doctest without pinned E#### error code; "
                "pin the expected error code (e.g. ```compile_fail,E0277) or annotate an intentionally "
                "uncoded diagnostic with `/// verify: uncoded-compile-fail` (or `//! verify: uncoded-compile-fail`) "
                "immediately above the fence"
            )
            continue
        runnable_doctests.append(dt)
    return runnable_doctests


def verify_compile_fail_doctest_pins(
    repo_root: pathlib.Path,
    errors: List[str],
    only_levels: Optional[Set[str]] = None,
) -> None:
    """Static check (also run under `--skip-compile`) rejecting bare `compile_fail` doctests."""
    _collect_and_verify_compile_fail_doctest_pins(repo_root, errors, only_levels=only_levels)


def verify_compile_fail_doctests(
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool = False,
    only_levels: Optional[Set[str]] = None,
) -> None:
    """Verify `compile_fail,E....` doctests in `examples/` and `exercises/` with `rustc --edition 2024`."""
    runnable_doctests = _collect_and_verify_compile_fail_doctest_pins(
        repo_root, errors, only_levels=only_levels
    )
    if not runnable_doctests:
        return

    grouped: Dict[Optional[pathlib.Path], List[Tuple[CompileFailDoctest, Optional[Tuple[str, str]]]]] = {}
    for dt in runnable_doctests:
        owner = _find_owning_crate_and_workspace(dt.file_path, repo_root)
        if owner is None:
            grouped.setdefault(None, []).append((dt, None))
        else:
            manifest_path, pkg_name, lib_name = owner
            grouped.setdefault(manifest_path, []).append((dt, (pkg_name, lib_name)))

    def _needs_mir(dt: CompileFailDoctest) -> bool:
        return any(code in POST_MONOMORPHIZATION_DOCTEST_ERROR_CODES for code in dt.expected_codes)

    for ws_idx, (manifest_path, items) in enumerate(
        sorted(grouped.items(), key=lambda kv: "" if kv[0] is None else str(kv[0]))
    ):
        indexed_items = list(enumerate(items))
        meta_tasks = [(idx, item) for idx, item in indexed_items if not _needs_mir(item[0])]
        mir_tasks = [(idx, item) for idx, item in indexed_items if _needs_mir(item[0])]

        escalated_tasks: List[Tuple[int, Tuple[CompileFailDoctest, Optional[Tuple[str, str]]]]] = []
        if meta_tasks:
            escalated_tasks = _run_doctest_batch_for_workspace(
                ws_idx, manifest_path, meta_tasks, repo_root, tmp_dir,
                stats, errors, emit_mir=False, verbose=verbose,
            )
        all_mir_tasks = mir_tasks + escalated_tasks
        if all_mir_tasks:
            _run_doctest_batch_for_workspace(
                ws_idx, manifest_path, all_mir_tasks, repo_root, tmp_dir,
                stats, errors, emit_mir=True, verbose=verbose,
            )


def setup_miri_crate(tmp_dir: pathlib.Path) -> pathlib.Path:
    crate_dir = tmp_dir / "miri_check"
    (crate_dir / "src").mkdir(parents=True, exist_ok=True)
    (crate_dir / "Cargo.toml").write_text(
        miri_manifest_text(REQUIRED_WORKSPACE_EDITION),
        encoding="utf-8",
    )
    return crate_dir


def _iter_dep_tables(data: Dict[str, object]) -> Iterable[Tuple[str, Dict[str, object]]]:
    """Yield `(section_name, dep_table)` pairs from a parsed `Cargo.toml` dict."""
    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
        tbl = data.get(key)
        if isinstance(tbl, dict):
            yield key, tbl
    ws = data.get("workspace")
    if isinstance(ws, dict):
        ws_deps = ws.get("dependencies")
        if isinstance(ws_deps, dict):
            yield "workspace.dependencies", ws_deps
    targets = data.get("target")
    if isinstance(targets, dict):
        for target_cfg, target_tbl in targets.items():
            if not isinstance(target_tbl, dict):
                continue
            for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                tbl = target_tbl.get(key)
                if isinstance(tbl, dict):
                    yield f"target.{target_cfg}.{key}", tbl


def verify_bincode_ban_manifests(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject any `bincode` dependency across workspace, capstone, and tool manifests."""
    for ws_name in RUST_POLICY_WORKSPACE_ROOTS:
        ws_dir = repo_root / ws_name
        if not snapshot_is_dir(ws_dir):
            continue
        for manifest in snapshot_iter_manifests(ws_dir):
            rel = snapshot_rel_posix(manifest, repo_root)
            text = snapshot_read_text(manifest)
            if "bincode" not in text.lower():
                continue
            try:
                data = load_toml_text(text)
            except TOMLDecodeError:
                continue
            for section, dep_tbl in _iter_dep_tables(data):
                for dep_name, dep_spec in dep_tbl.items():
                    pkg_name = (
                        dep_spec.get("package")
                        if isinstance(dep_spec, dict)
                        else None
                    )
                    if dep_name.lower() == "bincode" or (
                        isinstance(pkg_name, str) and pkg_name.lower() == "bincode"
                    ):
                        errors.append(
                            f"{rel}: sunset-crate lint: forbidden dependency `bincode` in "
                            f"[{section}] (RUSTSEC-2025-0141); use `postcard`, `rkyv`, or `borsh`"
                        )


_SPLIT_DEBUGINFO_ACTIVE_VALUES = frozenset({"packed", "unpacked"})


_TOML_SECTION_HEADER_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")


_TOML_SPLIT_DEBUGINFO_RE = re.compile(
    r'^\s*split-debuginfo\s*=\s*"(packed|unpacked)"'
)


_TOML_DEBUG_KEY_RE = re.compile(r"^\s*debug\s*=\s*(.+)$")


def _is_debug_enabled_value(val: object) -> bool:
    if val is None or val is False or val == 0:
        return False
    if isinstance(val, str):
        return val.strip().strip('"').strip("'").lower() not in ("", "none", "false", "0")
    return True


def _check_profile_release_split_debuginfo(
    toml_text: str,
    loc: str,
    errors: List[str],
) -> None:
    """Verify `[profile.release]` setting `split-debuginfo = "packed"|"unpacked"` also sets `debug`."""
    if "split-debuginfo" not in toml_text:
        return

    try:
        data = load_toml_text(toml_text)
    except TOMLDecodeError:
        # Fallback section-aware line parser for partial Markdown TOML snippets (e.g. with `...`).
        in_profile_release = False
        split_val: Optional[str] = None
        debug_val: Optional[str] = None
        for raw_line in toml_text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            sec_m = _TOML_SECTION_HEADER_RE.match(line)
            if sec_m:
                in_profile_release = sec_m.group(1).strip() == "profile.release"
                continue
            if not in_profile_release:
                continue
            sd_m = _TOML_SPLIT_DEBUGINFO_RE.match(line)
            if sd_m:
                split_val = sd_m.group(1)
            dbg_m = _TOML_DEBUG_KEY_RE.match(line)
            if dbg_m:
                debug_val = dbg_m.group(1).strip()
        if split_val in _SPLIT_DEBUGINFO_ACTIVE_VALUES and not _is_debug_enabled_value(debug_val):
            errors.append(
                f"{loc}: profile-release lint: `[profile.release]` sets "
                f'`split-debuginfo = "{split_val}"` without enabling `debug = ...` '
                '(e.g. `debug = true` or `debug = "line-tables-only"`); Cargo release profile '
                "defaults to `debug = false` and emits no split debuginfo file"
            )
        return

    profile = data.get("profile")
    if not isinstance(profile, dict):
        return
    release = profile.get("release")
    if not isinstance(release, dict):
        return
    split_val_parsed = release.get("split-debuginfo")
    if (
        isinstance(split_val_parsed, str)
        and split_val_parsed in _SPLIT_DEBUGINFO_ACTIVE_VALUES
        and not _is_debug_enabled_value(release.get("debug"))
    ):
        errors.append(
            f"{loc}: profile-release lint: `[profile.release]` sets "
            f'`split-debuginfo = "{split_val_parsed}"` without enabling `debug = ...` '
            '(e.g. `debug = true` or `debug = "line-tables-only"`); Cargo release profile '
            "defaults to `debug = false` and emits no split debuginfo file"
        )
