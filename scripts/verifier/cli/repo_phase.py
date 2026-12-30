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
from typing import Dict, List, Optional, Set, Tuple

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
    verify_compile_fail_doctests,
    verify_examples_readme_inventory,
    verify_examples_readme_symbol_parity,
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
from verifier.markdown_checks import (
    verify_arabic_terminology_hygiene,
    verify_bibliography_parity,
    verify_bincode_ban_markdown,
    verify_course_exclusions,
    verify_curriculum_snippet_harness_coverage,
    verify_excluded_platform_domains,
    verify_index_and_manifest_parity,
    verify_lesson_nav_chain,
    verify_let_underscore_drop_myth,
    verify_level08_level12_repo_regression_guards,
    verify_level_readme_symbol_locations,
    verify_no_duplicate_compile_fail_blocks,
    verify_no_near_duplicate_positive_blocks,
    verify_shared_primitive_crates_parity,
)
from verifier.meta_lint import verify_verifier_meta_lint
from verifier.rust_audit import close_snapshot_audit_worker, crate_id_for_rs_path, is_structural_only_rs_file
from verifier.security_checks import (
    verify_bft_no_hardcoded_safety_preserved,
    verify_canonical_ed25519_key_guardrails,
    verify_canonical_encoder_no_panics,
    verify_durable_persistent_honesty,
    verify_examples_target_feature_safety,
    verify_exercise_security_parity,
    verify_invariant_secret_zeroize_guard,
    verify_json_redaction_validity,
    verify_level05_pedagogical_security_parity,
    verify_level06_crate_hygiene,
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


def _run_exercises_phase(
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    args: argparse.Namespace,
    stats: Stats,
    errors: List[str],
) -> None:
    if not snapshot_is_dir(repo_root / "exercises"):
        return
    verify_exercise_security_parity(repo_root, errors)
    verify_exercise_guard_anti_regression(repo_root, errors)
    errors.extend(check_sloc_ceilings_zero_slack(repo_root))
    verify_exercise_structural_and_level3_parity(repo_root, errors)
    verify_ex04_concurrency_completeness(repo_root, errors)
    verify_ex10_nostd_mmio_parity(repo_root, errors)
    verify_lesson_exercise_anti_spoilers(repo_root, errors)
    verify_cross_level_challenge_anti_spoilers(repo_root, errors)
    verify_cross_level_drill_anti_spoilers(repo_root, errors)
    verify_drill_harness_guard_coverage(repo_root, errors)
    verify_drill_comment_spoilers(repo_root, errors)
    verify_exercise_typestate_compile_fail_coverage(repo_root, errors)
    verify_exercise_compile_fail_probe_parity(repo_root, errors)
    verify_untested_public_todo_starter_apis(repo_root, errors)
    verify_no_exercise_test_fallback_engines(repo_root, errors)
    verify_embedded_drill_solutions_and_l05_anti_spoilers(
        repo_root, errors, tmp_dir=tmp_dir, skip_compile=args.skip_compile
    )
    verify_level08_abi_and_anti_spoilers(repo_root, errors)
    verify_level09_structural_anti_spoilers(repo_root, errors)
    verify_lesson_prose_symbol_drift(repo_root, errors)
    if not args.skip_compile:
        verify_exercise_drills(repo_root, tmp_dir, stats, errors, verbose=args.verbose)
        if args.check_starter_fail:
            verify_starter_tests_fail(repo_root, stats, errors, verbose=args.verbose)
        if getattr(args, "check_exercises_clippy_matrix", False):
            verify_exercises_clippy_matrix(repo_root, errors, verbose=args.verbose)
    if args.check_drill_stub_rejection:
        verify_drill_stub_rejection(repo_root, errors, verbose=args.verbose)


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
) -> None:
    """Run level-scoped challenge parity, nav chain, walkthrough, duplicate-block, security, and exercise checks."""
    _run_scoped_lockfile_freshness(repo_root, errors)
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
        verify_exercise_security_parity(repo_root, errors, scoped_crates=scoped_crates)
        verify_exercise_guard_anti_regression(repo_root, errors, scoped_crates=scoped_crates)
        verify_drill_harness_guard_coverage(repo_root, errors, scoped_crates=scoped_crates)
        verify_exercise_typestate_compile_fail_coverage(repo_root, errors, scoped_crates=scoped_crates)
        verify_exercise_compile_fail_probe_parity(repo_root, errors, scoped_crates=scoped_crates)
        verify_untested_public_todo_starter_apis(repo_root, errors, scoped_crates=scoped_crates)
        verify_no_exercise_test_fallback_engines(repo_root, errors, scoped_crates=scoped_crates)
    _run_scoped_level06_parity_guards(repo_root, lesson_files, norm_levels, scoped_crates, errors)
    if "level-09" in norm_levels and snapshot_is_dir(repo_root / "exercises"):
        verify_level09_structural_anti_spoilers(repo_root, errors)
    if "level-10" in norm_levels and snapshot_is_dir(repo_root / "exercises"):
        verify_ex10_nostd_mmio_parity(repo_root, errors)

    if not args.skip_compile:
        if matching_crates and tmp_dir is not None and stats is not None:
            _run_scoped_exercise_drills(
                repo_root, matching_crates, tmp_dir, stats, errors, verbose=args.verbose
            )
        if tmp_dir is not None and stats is not None:
            verify_compile_fail_doctests(
                repo_root, tmp_dir, stats, errors, verbose=args.verbose, only_levels=norm_levels or only_levels
            )
        if args.check_starter_fail and only_levels and stats is not None:
            verify_starter_tests_fail(
                repo_root, stats, errors, verbose=args.verbose, only_levels=norm_levels or only_levels
            )
        if getattr(args, "check_exercises_clippy_matrix", False) and matching_crates:
            verify_exercises_clippy_matrix(
                repo_root, errors, verbose=args.verbose, scoped_crates=scoped_crates
            )
        verify_workspace_formatting(
            repo_root,
            errors,
            scoped_crates=scoped_crates,
            only_levels=norm_levels or only_levels,
        )
    else:
        verify_compile_fail_doctest_pins(
            repo_root, errors, only_levels=norm_levels or only_levels
        )

    if args.check_drill_stub_rejection and matching_crates:
        _run_scoped_drill_stub_rejection(
            repo_root, matching_crates, errors, verbose=args.verbose
        )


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


def _fork_check_policy_extra_file(extra_file: pathlib.Path) -> List[str]:
    assert _FORK_POLICY_CTX is not None
    repo_root, active_snap = _FORK_POLICY_CTX
    return _check_single_policy_extra_file(extra_file, repo_root, active_snap)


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
) -> None:
    global _FORK_POLICY_CTX
    active_snap = get_active_snapshot(repo_root)
    workers = min(max(1, os.cpu_count() or 1), len(policy_extra_files))
    if (
        os.name == "posix"
        and workers > 1
        and len(policy_extra_files) >= 16
        and active_snap is not None
    ):
        close_snapshot_audit_worker(active_snap)
        _FORK_POLICY_CTX = (repo_root, active_snap)
        try:
            ctx = multiprocessing.get_context("fork")
            with ctx.Pool(processes=workers) as pool:
                for local_errors in pool.map(_fork_check_policy_extra_file, policy_extra_files):
                    errors.extend(local_errors)
        finally:
            _FORK_POLICY_CTX = None
    else:
        for extra_file in policy_extra_files:
            errors.extend(_check_single_policy_extra_file(extra_file, repo_root, active_snap))
    verify_level1_redaction_hardening(repo_root, errors)
    verify_level05_pedagogical_security_parity(repo_root, errors)
    verify_lesson_challenge_self_spoilers(repo_root, errors)
    verify_lesson_challenge_solution_parity(repo_root, errors)
    verify_lesson_walkthrough_consistency(repo_root, errors)
    _run_exercises_phase(repo_root, tmp_dir, args, stats, errors)
    if not args.skip_compile:
        verify_compile_fail_doctests(repo_root, tmp_dir, stats, errors, verbose=args.verbose)
        verify_workspace_formatting(repo_root, errors)
    else:
        verify_compile_fail_doctest_pins(repo_root, errors)
    verify_index_and_manifest_parity(repo_root, errors)
    verify_shared_primitive_crates_parity(repo_root, errors)
    verify_curriculum_snippet_harness_coverage(repo_root, errors)
    verify_level_readme_symbol_locations(repo_root, errors)
    verify_bibliography_parity(repo_root, errors)
    verify_exercise_test_counts(repo_root, errors)
    verify_lesson_exercise_coverage(repo_root, errors)
    verify_exercise_readme_inventory(repo_root, errors)
    verify_exercises_catalog_subcrate_parity(repo_root, errors)
    verify_exercise_readme_symbol_parity(
        repo_root, errors, crate_symbols_cache=exercise_symbol_cache
    )
    verify_examples_readme_inventory(repo_root, errors)
    verify_examples_reverse_pub_mod_coverage(repo_root, errors)
    verify_examples_lesson_range_parity(repo_root, errors)
    verify_examples_readme_symbol_parity(repo_root, errors, example_symbols_cache=example_symbol_cache)
    verify_workspace_primitive_coverage(repo_root, errors)
    verify_authority_primitives_boundaries(repo_root, errors)
    verify_canonical_auth_ownership(repo_root, errors)
    verify_canonical_transport_hsm_ownership(repo_root, errors)
    verify_exercise_zero_dependency_claims(repo_root, errors)
    verify_workspace_manifest_hygiene(repo_root, errors)
    verify_offline_lockfile_drift(repo_root, errors)
    verify_capstone_manifest_hygiene(repo_root, errors)
    verify_capstone_readme_security(repo_root, errors)
    verify_bincode_ban_manifests(repo_root, errors)
    verify_manifest_split_debuginfo(repo_root, errors)
    verify_unsafe_code_governance(repo_root, errors)
    verify_verifier_sealing_and_secret_derives(repo_root, errors)
    verify_no_duplicate_compile_fail_blocks(repo_root, errors, lesson_files=lesson_files)
    verify_no_near_duplicate_positive_blocks(repo_root, errors, lesson_files=lesson_files)
    verify_lesson_nav_chain(repo_root, errors, lesson_files=lesson_files)
    verify_no_option_unwrap_or_default_in_typestate_builders(repo_root, errors)
    verify_examples_target_feature_safety(repo_root, errors)
    verify_single_global_alloc_harness(repo_root, errors)
    verify_token_issuer_secret_string_returns(repo_root, errors)
    verify_canonical_ed25519_key_guardrails(repo_root, errors)
    verify_ttl_store_consumer_hygiene(repo_root, errors)
    verify_monotonic_replay_watermark_guard(repo_root, errors)
    verify_invariant_secret_zeroize_guard(repo_root, errors)
    verify_verifier_meta_lint(repo_root, errors)
    verify_stack_buf_and_zeroization_guardrails(repo_root, errors)
    verify_protocol_struct_encapsulation(repo_root, errors)
    verify_canonical_encoder_no_panics(repo_root, errors)
    verify_durable_persistent_honesty(repo_root, errors)
    verify_bft_no_hardcoded_safety_preserved(repo_root, errors)
    verify_safe_raw_ptr_write_repo_guard(repo_root, errors)
    verify_guard_stack_hygiene(repo_root, errors)
    verify_capstone_duplication_guard(repo_root, errors)
    verify_primitive_facade_guard(repo_root, errors)
    verify_primitives_boilerplate_guard(repo_root, errors)
    verify_level06_crate_hygiene(repo_root, errors)
    verify_level12_backpressure_guard(repo_root, errors)
    verify_level08_level12_repo_regression_guards(repo_root, errors)
    verify_ci_example_parity(repo_root, errors)
    verify_ci_capstone_parity(repo_root, errors)
    verify_mini_cms_starter_parity(repo_root, errors)
    verify_ffi_c_interop_crates(repo_root, errors)
    verify_ci_exercise_loom_parity(repo_root, errors)
    verify_ci_shared_crate_parity(repo_root, errors)
    verify_workflow_policy(repo_root, errors)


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
