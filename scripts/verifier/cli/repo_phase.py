"""Repository-wide compilation, exercise, security, and CI parity phases for the CLI."""

from __future__ import annotations

import argparse
import concurrent.futures
import multiprocessing
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from verifier.cargo_checks import (
    CrateSymbolIndex,
    verify_authority_primitives_boundaries,
    verify_bincode_ban_manifests,
    verify_canonical_auth_ownership,
    verify_canonical_transport_hsm_ownership,
    verify_capstone_manifest_hygiene,
    verify_capstone_readme_security,
    verify_ci_capstone_parity,
    verify_ci_example_parity,
    verify_ci_exercise_loom_parity,
    verify_ci_shared_crate_parity,
    verify_compile_fail_doctest_pins,
    verify_compile_fail_doctests, verify_example_error_enums_non_exhaustive,
    verify_examples_readme_inventory, verify_examples_readme_symbol_parity,
    verify_exercise_readme_symbol_parity,
    verify_exercises_clippy_matrix,
    verify_ffi_c_interop_crates,
    verify_manifest_split_debuginfo,
    verify_mini_cms_starter_parity,
    verify_protocol_struct_encapsulation,
    verify_rust_block,
    verify_workflow_policy,
    verify_workspace_formatting,
    verify_workspace_manifest_hygiene,
    verify_workspace_primitive_coverage,
)
from verifier.cargo_checks.examples_readme_inventory import (
    verify_examples_lesson_range_parity,
    verify_examples_reverse_pub_mod_coverage,
    verify_exercises_catalog_subcrate_parity,
)
from verifier.cargo_checks.lockfile_freshness import verify_offline_lockfile_drift
from verifier.core import (
    ACTIVE_NO_STD_RE,
    CARGO_TOML_PACKAGE_NAME_RE,
    EX_CRATE_LEVEL_RE,
    LEVEL_DIR_NUM_RE,
    CodeBlock,
    Stats,
    normalize_level_prefixes,
    rustc_worker_count,
)
from verifier.exercise_checks import (
    check_sloc_ceilings_zero_slack,
    verify_cross_level_challenge_anti_spoilers,
    verify_cross_level_drill_anti_spoilers,
    verify_drill_comment_spoilers,
    verify_drill_file,
    verify_drill_harness_guard_coverage,
    verify_drill_stub_rejection,
    verify_embedded_drill_solutions_and_l05_anti_spoilers,
    verify_ex04_concurrency_completeness,
    verify_ex10_nostd_mmio_parity,
    verify_exercise_compile_fail_probe_parity,
    verify_exercise_drills,
    verify_exercise_guard_anti_regression,
    verify_exercise_readme_inventory,
    verify_exercise_structural_and_level3_parity,
    verify_exercise_test_counts,
    verify_exercise_typestate_compile_fail_coverage,
    verify_exercise_zero_dependency_claims,
    verify_lesson_challenge_self_spoilers,
    verify_lesson_challenge_solution_parity,
    verify_lesson_exercise_anti_spoilers,
    verify_lesson_exercise_coverage,
    verify_lesson_prose_symbol_drift,
    verify_lesson_walkthrough_consistency,
    verify_level08_abi_and_anti_spoilers,
    verify_level09_structural_anti_spoilers,
    verify_no_exercise_test_fallback_engines,
    verify_starter_tests_fail,
    verify_untested_public_todo_starter_apis,
)
from verifier.exercise_checks.exercise_test_counts import verify_live_cargo_test_inventory
from verifier.markdown_checks import (
    dispatch_repo_markdown_rules,
    verify_arabic_terminology_hygiene,
    verify_bincode_ban_markdown,
    verify_course_exclusions,
    verify_excluded_platform_domains,
    verify_lesson_nav_chain,
    verify_let_underscore_drop_myth,
    verify_level08_level12_repo_regression_guards,
    verify_no_duplicate_compile_fail_blocks,
    verify_no_near_duplicate_positive_blocks,
)
from verifier.meta_lint import verify_verifier_meta_lint
from verifier.rust_audit import crate_id_for_rs_path, is_structural_only_rs_file
from verifier.rust_audit.lex_rust2024_via import detach_inherited_audit_workers
from verifier.security_checks import (
    verify_bft_no_hardcoded_safety_preserved,
    verify_canonical_ed25519_key_guardrails,
    verify_canonical_encoder_no_panics,
    verify_durable_persistent_honesty,
    verify_examples_target_feature_safety,
    verify_exercise_security_parity,
    verify_fail_closed_clock_and_instant_guard,
    verify_invariant_secret_zeroize_guard,
    verify_json_redaction_validity,
    verify_level05_pedagogical_security_parity,
    verify_level06_crate_hygiene,
    verify_level11_vault_guard,
    verify_level12_backpressure_guard,
    verify_level1_redaction_hardening,
    verify_monotonic_replay_watermark_guard,
    verify_no_option_unwrap_or_default_in_typestate_builders,
    verify_policy_struct_encapsulation_guardrails,
    verify_primitive_facade_guard,
    verify_primitives_boilerplate_guard,
    verify_rust_file_concurrency_limit_per_route,
    verify_rust_file_security_drift_guardrails,
    verify_rust_file_typestate_compliance,
    verify_safe_raw_ptr_write_repo_guard,
    verify_single_global_alloc_harness,
    verify_stack_buf_and_zeroization_guardrails,
    verify_token_issuer_secret_string_returns,
    verify_ttl_store_consumer_hygiene,
    verify_unsafe_code_governance,
    verify_verifier_sealing_and_secret_derives,
)
from verifier.security_checks.capstone_duplication_guard import verify_capstone_duplication_guard
from verifier.security_checks.guard_stack_hygiene import verify_guard_stack_hygiene
from verifier.snapshot import RUST_POLICY_WORKSPACE_ROOTS, get_active_snapshot, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_files, snapshot_read_text, snapshot_rel_posix


def run_rust_compile_phase(
    pending_rust_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    args: argparse.Namespace,
    stats: Stats,
    errors: List[str],
    *,
    only_levels: Optional[Set[str]] = None,
) -> None:
    if args.skip_compile or not pending_rust_blocks:
        return

    def _run_rust_block(task: Tuple[int, CodeBlock]) -> Tuple[Stats, List[str]]:
        idx, block = task
        block_tmp = tmp_dir / f"snippet_{idx}"
        block_tmp.mkdir(parents=True, exist_ok=True)
        local_stats = Stats()
        local_errors: List[str] = []
        verify_rust_block(block, repo_root, block_tmp, local_stats, local_errors, args.verbose)
        return local_stats, local_errors

    workers = min(rustc_worker_count(), len(pending_rust_blocks))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        for local_stats, local_errors in executor.map(
            _run_rust_block, enumerate(pending_rust_blocks)
        ):
            stats.merge(local_stats)
            errors.extend(local_errors)

    if not args.skip_external_compile:
        import verifier.cli as _cli_pkg

        try:
            _cli_pkg.verify_external_rust_blocks(
                pending_rust_blocks,
                repo_root,
                tmp_dir,
                stats,
                errors,
                verbose=args.verbose,
                only_levels=only_levels,
            )
        except TypeError:
            _cli_pkg.verify_external_rust_blocks(
                pending_rust_blocks, repo_root, tmp_dir, stats, errors, verbose=args.verbose
            )


def _build_static_exercise_tasks(
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    skip_compile: bool,
) -> List[Callable[[List[str]], None]]:
    if not snapshot_is_dir(repo_root / "exercises"):
        return []
    return [
        lambda errs: verify_exercise_security_parity(repo_root, errs),
        lambda errs: verify_exercise_guard_anti_regression(repo_root, errs),
        lambda errs: errs.extend(check_sloc_ceilings_zero_slack(repo_root)),
        lambda errs: verify_exercise_structural_and_level3_parity(repo_root, errs),
        lambda errs: verify_ex04_concurrency_completeness(repo_root, errs),
        lambda errs: verify_ex10_nostd_mmio_parity(repo_root, errs),
        lambda errs: verify_lesson_exercise_anti_spoilers(repo_root, errs),
        lambda errs: verify_cross_level_challenge_anti_spoilers(repo_root, errs),
        lambda errs: verify_cross_level_drill_anti_spoilers(repo_root, errs),
        lambda errs: verify_drill_harness_guard_coverage(repo_root, errs),
        lambda errs: verify_drill_comment_spoilers(repo_root, errs),
        lambda errs: verify_exercise_typestate_compile_fail_coverage(repo_root, errs),
        lambda errs: verify_exercise_compile_fail_probe_parity(repo_root, errs),
        lambda errs: verify_untested_public_todo_starter_apis(repo_root, errs),
        lambda errs: verify_no_exercise_test_fallback_engines(repo_root, errs),
        lambda errs: verify_embedded_drill_solutions_and_l05_anti_spoilers(
            repo_root, errs, tmp_dir=tmp_dir, skip_compile=skip_compile
        ),
        lambda errs: verify_level08_abi_and_anti_spoilers(repo_root, errs),
        lambda errs: verify_level09_structural_anti_spoilers(repo_root, errs),
        lambda errs: verify_lesson_prose_symbol_drift(repo_root, errs),
    ]


def _run_exercises_compile_phase(
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    args: argparse.Namespace,
    stats: Stats,
    errors: List[str],
) -> None:
    if not snapshot_is_dir(repo_root / "exercises"):
        return
    if not args.skip_compile:
        verify_exercise_drills(repo_root, tmp_dir, stats, errors, verbose=args.verbose)
        if args.check_starter_fail:
            verify_starter_tests_fail(repo_root, stats, errors, verbose=args.verbose)
        if getattr(args, "check_exercises_clippy_matrix", False):
            verify_exercises_clippy_matrix(repo_root, errors, verbose=args.verbose)
    if args.check_drill_stub_rejection:
        verify_drill_stub_rejection(repo_root, errors, verbose=args.verbose)


def _run_exercises_phase(
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    args: argparse.Namespace,
    stats: Stats,
    errors: List[str],
) -> None:
    for task in _build_static_exercise_tasks(repo_root, tmp_dir, args.skip_compile):
        task(errors)
    _run_exercises_compile_phase(repo_root, tmp_dir, args, stats, errors)


from .scoped_level_phase import (
    _matching_example_crate_dirs,
    _matching_exercise_crate_dirs,
    _run_scoped_drill_stub_rejection,
    _run_scoped_exercise_drills,
    _run_scoped_exercise_static_guards,
    _run_scoped_level06_parity_guards,
    _run_scoped_lockfile_freshness,
)


def run_scoped_level_phase(
    lesson_files: List[pathlib.Path],
    repo_root: pathlib.Path,
    args: argparse.Namespace,
    errors: List[str],
    *,
    tmp_dir: Optional[pathlib.Path] = None,
    stats: Optional[Stats] = None,
    only_levels: Optional[Set[str]] = None,
    policy_extra_files: Optional[List[pathlib.Path]] = None,
    exercise_symbol_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
    example_symbol_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> None:
    """Run level-scoped challenge parity, nav chain, walkthrough, duplicate-block, security, and exercise checks."""
    _run_scoped_lockfile_freshness(repo_root, errors)
    if policy_extra_files:
        active_snap = get_active_snapshot(repo_root)
        for extra_file in policy_extra_files:
            if extra_file.suffix != ".rs":
                errors.extend(_check_single_policy_extra_file(extra_file, repo_root, active_snap))
    verify_lesson_challenge_self_spoilers(repo_root, errors, lesson_files=lesson_files)
    verify_lesson_challenge_solution_parity(repo_root, errors, lesson_files=lesson_files)
    verify_lesson_walkthrough_consistency(repo_root, errors, lesson_files=lesson_files)
    verify_no_duplicate_compile_fail_blocks(repo_root, errors, lesson_files=lesson_files)
    verify_no_near_duplicate_positive_blocks(repo_root, errors, lesson_files=lesson_files)
    verify_lesson_nav_chain(repo_root, errors, lesson_files=lesson_files)

    norm_levels = normalize_level_prefixes(only_levels) if only_levels else set()
    matching_examples = _matching_example_crate_dirs(repo_root, only_levels)
    matching_crates = _matching_exercise_crate_dirs(repo_root, only_levels)
    scoped_crates = {p.name for p in (*matching_examples, *matching_crates)}
    if matching_examples or matching_crates:
        _run_scoped_exercise_static_guards(repo_root, [*matching_examples, *matching_crates], errors)
    if matching_crates:
        verify_exercise_security_parity(repo_root, errors, scoped_crates=scoped_crates | {"ex-ast-core", "ex-guard-kit", "ex-guard-audit"})
        verify_exercise_guard_anti_regression(repo_root, errors, scoped_crates=scoped_crates)
        verify_drill_harness_guard_coverage(repo_root, errors, scoped_crates=scoped_crates)
        verify_exercise_typestate_compile_fail_coverage(repo_root, errors, scoped_crates=scoped_crates)
        verify_exercise_compile_fail_probe_parity(repo_root, errors, scoped_crates=scoped_crates)
        verify_untested_public_todo_starter_apis(repo_root, errors, scoped_crates=scoped_crates)
        verify_no_exercise_test_fallback_engines(repo_root, errors, scoped_crates=scoped_crates)
    try:
        _run_scoped_level06_parity_guards(
            repo_root, lesson_files, norm_levels, scoped_crates, errors,
            exercise_symbol_cache=exercise_symbol_cache, example_symbol_cache=example_symbol_cache,
        )
    except TypeError:
        _run_scoped_level06_parity_guards(repo_root, lesson_files, norm_levels, scoped_crates, errors)
    if "level-09" in norm_levels and snapshot_is_dir(repo_root / "exercises"):
        verify_level09_structural_anti_spoilers(repo_root, errors)
    if "level-10" in norm_levels and snapshot_is_dir(repo_root / "exercises"):
        verify_ex10_nostd_mmio_parity(repo_root, errors)
    if "level-11" in norm_levels:
        verify_level11_vault_guard(repo_root, errors)

    if not args.skip_compile:
        if matching_crates and tmp_dir is not None and stats is not None:
            _run_scoped_exercise_drills(repo_root, matching_crates, tmp_dir, stats, errors, verbose=args.verbose)
        if tmp_dir is not None and stats is not None:
            verify_compile_fail_doctests(repo_root, tmp_dir, stats, errors, verbose=args.verbose, only_levels=norm_levels or only_levels)
        if args.check_starter_fail and only_levels and stats is not None:
            verify_starter_tests_fail(repo_root, stats, errors, verbose=args.verbose, only_levels=norm_levels or only_levels)
        if getattr(args, "check_exercises_clippy_matrix", False) and matching_crates:
            verify_exercises_clippy_matrix(repo_root, errors, verbose=args.verbose, scoped_crates=scoped_crates)
        verify_workspace_formatting(repo_root, errors, scoped_crates=scoped_crates, only_levels=norm_levels or only_levels)
    else:
        verify_compile_fail_doctest_pins(repo_root, errors, only_levels=norm_levels or only_levels)

    if args.check_drill_stub_rejection and matching_crates:
        _run_scoped_drill_stub_rejection(repo_root, matching_crates, errors, verbose=args.verbose)


def _check_single_policy_extra_file(
    extra_file: pathlib.Path,
    repo_root: pathlib.Path,
    active_snap: object,
) -> List[str]:
    local_errors: List[str] = []
    extra_text = snapshot_read_text(extra_file)
    rel_extra_posix = (
        active_snap.rel_posix(extra_file)  # type: ignore[attr-defined]
        if active_snap is not None
        else snapshot_rel_posix(extra_file, repo_root)
    )
    verify_course_exclusions(extra_file, extra_text, repo_root, local_errors, rel_posix=rel_extra_posix)
    verify_excluded_platform_domains(extra_file, extra_text, repo_root, local_errors, rel_posix=rel_extra_posix)
    verify_bincode_ban_markdown(extra_file, extra_text, repo_root, local_errors, rel_posix=rel_extra_posix)
    if extra_file.suffix == ".rs":
        verify_let_underscore_drop_myth(extra_file, extra_text, repo_root, local_errors, rel_posix=rel_extra_posix)
        verify_arabic_terminology_hygiene(extra_file, extra_text, repo_root, local_errors, rel_posix=rel_extra_posix)
        rel_extra = pathlib.PurePosixPath(rel_extra_posix)
        if not is_structural_only_rs_file(rel_extra_posix, crate_id_for_rs_path(extra_file, repo_root)):
            verify_rust_file_typestate_compliance(extra_file, extra_text, repo_root, local_errors, rel_posix=rel_extra_posix)
            verify_rust_file_security_drift_guardrails(extra_file, extra_text, repo_root, local_errors, rel_posix=rel_extra_posix)
            if rel_extra.parts and rel_extra.parts[0] in RUST_POLICY_WORKSPACE_ROOTS:
                verify_policy_struct_encapsulation_guardrails(extra_text, rel_extra_posix, local_errors)
        verify_rust_file_concurrency_limit_per_route(extra_file, extra_text, repo_root, local_errors, rel_posix=rel_extra_posix)
        verify_json_redaction_validity(extra_file, extra_text, repo_root, local_errors, rel_posix=rel_extra_posix)
    return local_errors


_FORK_POLICY_CTX: Optional[Tuple[pathlib.Path, object]] = None
_FORK_REPO_TASKS: Optional[Sequence[Callable[[List[str]], None]]] = None


def _fork_check_policy_extra_file(extra_file: pathlib.Path) -> List[str]:
    assert _FORK_POLICY_CTX is not None
    repo_root, active_snap = _FORK_POLICY_CTX
    return _check_single_policy_extra_file(extra_file, repo_root, active_snap)


def _fork_run_repo_task(task_idx: int) -> List[str]:
    assert _FORK_REPO_TASKS is not None
    local_errors: List[str] = []
    _FORK_REPO_TASKS[task_idx](local_errors)
    return local_errors


def _run_cached_offline_lockfile_drift(
    repo_root: pathlib.Path,
    errors: List[str],
    active_snap: object,
) -> None:
    if active_snap is not None:
        cache = active_snap.get_cache("_offline_lockfile_drift")  # type: ignore[attr-defined]
        cached = cache.get("errors")
        if cached is not None:
            errors.extend(cached)
            return
    local_errors: List[str] = []
    verify_offline_lockfile_drift(repo_root, local_errors)
    if active_snap is not None:
        active_snap.get_cache("_offline_lockfile_drift")["errors"] = list(local_errors)  # type: ignore[attr-defined]
    errors.extend(local_errors)


def _build_repo_readonly_tasks(
    lesson_files: List[pathlib.Path],
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    args: argparse.Namespace,
    exercise_symbol_cache: Dict[str, CrateSymbolIndex],
    example_symbol_cache: Dict[str, CrateSymbolIndex],
    active_snap: object,
    *,
    all_files: Optional[List[pathlib.Path]] = None,
    include_static_exercises: bool = True,
) -> Tuple[List[Callable[[List[str]], None]], int]:
    effective_all_files = (
        all_files if all_files is not None
        else ([*active_snap.doc_files, *active_snap.lesson_files] if active_snap is not None else lesson_files)  # type: ignore[attr-defined]
    )
    tasks: List[Callable[[List[str]], None]] = [
        lambda errs: verify_level1_redaction_hardening(repo_root, errs),
        lambda errs: verify_level05_pedagogical_security_parity(repo_root, errs),
        lambda errs: verify_lesson_challenge_self_spoilers(repo_root, errs),
        lambda errs: verify_lesson_challenge_solution_parity(repo_root, errs),
        lambda errs: verify_lesson_walkthrough_consistency(repo_root, errs),
    ]
    if include_static_exercises:
        tasks.extend(_build_static_exercise_tasks(repo_root, tmp_dir, args.skip_compile))
    if args.skip_compile:
        tasks.append(lambda errs: verify_compile_fail_doctest_pins(repo_root, errs))
    tasks.extend([
        lambda errs: dispatch_repo_markdown_rules(
            repo_root, errs, all_files=effective_all_files, lesson_files=lesson_files
        ),
        lambda errs: verify_exercise_test_counts(repo_root, errs),
        lambda errors: verify_lesson_exercise_coverage(repo_root, errors),
        lambda errs: verify_exercise_readme_inventory(repo_root, errs),
        lambda errs: verify_exercises_catalog_subcrate_parity(repo_root, errs),
        lambda errs: verify_exercise_readme_symbol_parity(repo_root, errs, crate_symbols_cache=exercise_symbol_cache),
        lambda errs: verify_examples_readme_inventory(repo_root, errs),
        lambda errs: verify_examples_reverse_pub_mod_coverage(repo_root, errs),
        lambda errs: verify_examples_lesson_range_parity(repo_root, errs),
        lambda errs: verify_examples_readme_symbol_parity(repo_root, errs, example_symbols_cache=example_symbol_cache),
        lambda errs: verify_workspace_primitive_coverage(repo_root, errs),
        lambda errs: verify_authority_primitives_boundaries(repo_root, errs),
        lambda errs: verify_example_error_enums_non_exhaustive(repo_root, errs),
        lambda errs: verify_canonical_auth_ownership(repo_root, errs),
        lambda errs: verify_canonical_transport_hsm_ownership(repo_root, errs),
        lambda errs: verify_exercise_zero_dependency_claims(repo_root, errs),
        lambda errs: verify_workspace_manifest_hygiene(repo_root, errs),
    ])
    lockfile_task_idx = len(tasks)
    tasks.append(lambda errs: _run_cached_offline_lockfile_drift(repo_root, errs, active_snap))
    tasks.extend([
        lambda errs: verify_capstone_manifest_hygiene(repo_root, errs),
        lambda errs: verify_capstone_readme_security(repo_root, errs),
        lambda errs: verify_bincode_ban_manifests(repo_root, errs),
        lambda errs: verify_manifest_split_debuginfo(repo_root, errs),
        lambda errs: verify_unsafe_code_governance(repo_root, errs),
        lambda errs: verify_verifier_sealing_and_secret_derives(repo_root, errs),
        lambda errs: verify_no_duplicate_compile_fail_blocks(repo_root, errs, lesson_files=lesson_files),
        lambda errs: verify_no_near_duplicate_positive_blocks(repo_root, errs, lesson_files=lesson_files),
        lambda errs: verify_no_option_unwrap_or_default_in_typestate_builders(repo_root, errs),
        lambda errs: verify_examples_target_feature_safety(repo_root, errs),
        lambda errs: verify_single_global_alloc_harness(repo_root, errs),
        lambda errs: verify_token_issuer_secret_string_returns(repo_root, errs),
        lambda errs: verify_canonical_ed25519_key_guardrails(repo_root, errs),
        lambda errs: verify_ttl_store_consumer_hygiene(repo_root, errs),
        lambda errs: verify_monotonic_replay_watermark_guard(repo_root, errs),
        lambda errs: verify_fail_closed_clock_and_instant_guard(repo_root, errs),
        lambda errs: verify_invariant_secret_zeroize_guard(repo_root, errs),
        lambda errs: verify_verifier_meta_lint(repo_root, errs),
        lambda errs: verify_stack_buf_and_zeroization_guardrails(repo_root, errs),
        lambda errs: verify_protocol_struct_encapsulation(repo_root, errs),
        lambda errs: verify_canonical_encoder_no_panics(repo_root, errs),
        lambda errs: verify_durable_persistent_honesty(repo_root, errs),
        lambda errs: verify_bft_no_hardcoded_safety_preserved(repo_root, errs),
        lambda errs: verify_safe_raw_ptr_write_repo_guard(repo_root, errs),
        lambda errs: verify_guard_stack_hygiene(repo_root, errs),
        lambda errs: verify_capstone_duplication_guard(repo_root, errs),
        lambda errs: verify_primitive_facade_guard(repo_root, errs),
        lambda errs: verify_primitives_boilerplate_guard(repo_root, errs),
        lambda errs: verify_level06_crate_hygiene(repo_root, errs),
        lambda errs: verify_level11_vault_guard(repo_root, errs),
        lambda errs: verify_level12_backpressure_guard(repo_root, errs),
        lambda errs: verify_level08_level12_repo_regression_guards(repo_root, errs),
        lambda errs: verify_ci_example_parity(repo_root, errs),
        lambda errs: verify_ci_capstone_parity(repo_root, errs),
        lambda errs: verify_mini_cms_starter_parity(repo_root, errs),
        lambda errs: verify_ffi_c_interop_crates(repo_root, errs),
        lambda errs: verify_ci_exercise_loom_parity(repo_root, errs),
        lambda errs: verify_ci_shared_crate_parity(repo_root, errs),
        lambda errs: verify_workflow_policy(repo_root, errs),
    ])
    return tasks, lockfile_task_idx


def run_repo_wide_phase(
    policy_extra_files: List[pathlib.Path],
    lesson_files: List[pathlib.Path],
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    args: argparse.Namespace,
    stats: Stats,
    errors: List[str],
    exercise_symbol_cache: Dict[str, CrateSymbolIndex],
    example_symbol_cache: Dict[str, CrateSymbolIndex],
    *,
    all_files: Optional[List[pathlib.Path]] = None,
) -> None:
    global _FORK_POLICY_CTX, _FORK_REPO_TASKS
    active_snap = get_active_snapshot(repo_root)
    cpu_workers = max(1, os.cpu_count() or 1)
    can_fork = os.name == "posix" and cpu_workers > 1 and active_snap is not None
    tasks, lockfile_task_idx = _build_repo_readonly_tasks(
        lesson_files, repo_root, tmp_dir, args, exercise_symbol_cache,
        example_symbol_cache, active_snap, all_files=all_files, include_static_exercises=can_fork,
    )
    if can_fork:
        pool_workers = min(cpu_workers, max(len(policy_extra_files), len(tasks)))
        _FORK_POLICY_CTX = (repo_root, active_snap)
        _FORK_REPO_TASKS = tasks
        try:
            ctx = multiprocessing.get_context("fork")
            with ctx.Pool(processes=pool_workers, initializer=detach_inherited_audit_workers) as pool:
                if len(policy_extra_files) >= 16:
                    for local_errors in pool.map(_fork_check_policy_extra_file, policy_extra_files):
                        errors.extend(local_errors)
                else:
                    for extra_file in policy_extra_files:
                        errors.extend(_check_single_policy_extra_file(extra_file, repo_root, active_snap))
                task_results = pool.map(_fork_run_repo_task, range(len(tasks)), chunksize=1)
        finally:
            _FORK_POLICY_CTX = None
            _FORK_REPO_TASKS = None
        if active_snap is not None:
            active_snap.get_cache("_offline_lockfile_drift")["errors"] = list(task_results[lockfile_task_idx])  # type: ignore[attr-defined]
        for local_errors in task_results:
            errors.extend(local_errors)
        _run_exercises_compile_phase(repo_root, tmp_dir, args, stats, errors)
    else:
        for extra_file in policy_extra_files:
            errors.extend(_check_single_policy_extra_file(extra_file, repo_root, active_snap))
        for task in tasks:
            task(errors)
        _run_exercises_phase(repo_root, tmp_dir, args, stats, errors)
    if not args.skip_compile:
        verify_compile_fail_doctests(repo_root, tmp_dir, stats, errors, verbose=args.verbose)
        verify_live_cargo_test_inventory(repo_root, errors, verbose=args.verbose)
        verify_workspace_formatting(repo_root, errors)


def print_summary_and_exit(
    stats: Stats,
    lesson_count: int,
    repo_root: pathlib.Path,
    args: argparse.Namespace,
    run_standard: bool,
    run_miri: bool,
    errors: List[str],
) -> int:
    print("=== Course Verification Summary ===")
    print(f"Files scanned     : {stats.files_checked} ({lesson_count} lessons)")
    if run_standard:
        print(
            f"Policy scanned    : {stats.policy_files_checked} files "
            "(Markdown + مصادر.txt + Cargo.toml + .rs + .sh + workflows)"
        )
        print(f"Positive blocks   : {stats.positive_ok} passed")
        print(f"External blocks   : {stats.external_ok} passed")
        print(f"Test blocks       : {stats.test_ok} passed")
        print(f"no_std lib blocks : {stats.nostd_lib_ok} passed")
        print(f"Near-miss blocks  : {stats.nearmiss_ok} failed as expected")
        print(f"Skipped blocks    : {stats.skipped} (external/tool/nightly/bare-metal)")
        print(f"Relative links    : {stats.links_checked} verified")
        print(f"Exercise drills   : {stats.drills_ok} verified")
        print(f"Doctest codes     : {stats.compile_fail_doctests_ok} verified")
        if (
            args.check_starter_fail
            and not args.skip_compile
            and snapshot_is_file(repo_root / "exercises" / "Cargo.toml")
        ):
            print(
                f"Starter tests     : 0 passed, {stats.starter_tests_failed} failed as expected"
            )
            if stats.starter_loom_tests_failed > 0:
                print(
                    f"Loom starter tests: 0 passed, {stats.starter_loom_tests_failed} "
                    "failed as expected"
                )
    if run_miri:
        print(f"Miri unsafe blocks: {stats.miri_ok} passed ({stats.miri_skipped} skipped)")
    if errors:
        print(f"\nFAILED with {len(errors)} error(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print("PASSED: all course checks succeeded.")
    return 0
