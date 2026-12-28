"""Repository-wide compilation, exercise, security, and CI parity phases for the CLI."""

from __future__ import annotations

import argparse
import concurrent.futures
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
    verify_ci_capstone_parity,
    verify_ci_example_parity,
    verify_ci_exercise_loom_parity,
    verify_ci_shared_crate_parity,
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
    BRACKETED_RS_FILE_RE,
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
)
from verifier.markdown_checks import (
    verify_arabic_terminology_hygiene,
    verify_bibliography_parity,
    verify_bincode_ban_markdown,
    verify_course_exclusions,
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
from verifier.rust_audit import crate_id_for_rs_path, is_structural_only_rs_file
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
    verify_level1_redaction_hardening,
    verify_no_option_unwrap_or_default_in_typestate_builders,
    verify_policy_struct_encapsulation_guardrails,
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
from verifier.snapshot import RUST_WORKSPACE_ROOTS, snapshot_iter_rs_files, snapshot_read_text, snapshot_rel_posix


_SCOPED_DRILL_SUITE_FAILED_FILE_RE = BRACKETED_RS_FILE_RE


def run_rust_compile_phase(
    pending_rust_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    args: argparse.Namespace,
    stats: Stats,
    errors: List[str],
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
    if not (repo_root / "exercises").is_dir():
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


def _matching_exercise_crate_dirs(
    repo_root: pathlib.Path,
    only_levels: Optional[Set[str]],
) -> List[pathlib.Path]:
    """Return `exercises/ex-XX-*` directories matching `only_levels`."""
    exercises_dir = repo_root / "exercises"
    if not only_levels or not exercises_dir.is_dir():
        return []
    norm_levels = normalize_level_prefixes(only_levels)
    matched: List[pathlib.Path] = []
    for crate_dir in sorted(exercises_dir.iterdir()):
        if not crate_dir.is_dir():
            continue
        m = EX_CRATE_LEVEL_RE.match(crate_dir.name)
        if m and f"level-{int(m.group(1)):02d}" in norm_levels:
            matched.append(crate_dir)
    return matched


def _matching_example_crate_dirs(
    repo_root: pathlib.Path,
    only_levels: Optional[Set[str]],
) -> List[pathlib.Path]:
    """Return `examples/level-XX-*` directories matching `only_levels`."""
    examples_dir = repo_root / "examples"
    if not only_levels or not examples_dir.is_dir():
        return []
    norm_levels = normalize_level_prefixes(only_levels)
    matched: List[pathlib.Path] = []
    for crate_dir in sorted(examples_dir.iterdir()):
        if not crate_dir.is_dir():
            continue
        m = LEVEL_DIR_NUM_RE.match(crate_dir.name)
        if m and f"level-{int(m.group(1)):02d}" in norm_levels:
            matched.append(crate_dir)
    return matched


def _run_scoped_exercise_static_guards(
    repo_root: pathlib.Path,
    matching_crates: List[pathlib.Path],
    errors: List[str],
) -> None:
    """Run static security, encapsulation, and hygiene guards on `.rs` files in matching crates."""
    for crate_dir in matching_crates:
        for rs_file in snapshot_iter_rs_files(crate_dir):
            rs_text = snapshot_read_text(rs_file)
            rel_posix = snapshot_rel_posix(rs_file, repo_root)
            verify_let_underscore_drop_myth(rs_file, rs_text, repo_root, errors)
            verify_arabic_terminology_hygiene(rs_file, rs_text, repo_root, errors)
            verify_rust_file_typestate_compliance(rs_file, rs_text, repo_root, errors)
            verify_rust_file_security_drift_guardrails(rs_file, rs_text, repo_root, errors)
            verify_rust_file_concurrency_limit_per_route(rs_file, rs_text, repo_root, errors)
            verify_policy_struct_encapsulation_guardrails(rs_text, rel_posix, errors)
            verify_json_redaction_validity(rs_file, rs_text, repo_root, errors)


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
        if (crate_dir / "drills").is_dir()
        for p in (crate_dir / "drills").glob("*.rs")
        if p.is_file()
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
    exercises_dir = repo_root / "exercises"
    if not (exercises_dir / "Cargo.toml").is_file():
        return
    selected_names = {c.name for c in matching_crates}
    with tempfile.TemporaryDirectory(prefix="verify_scoped_drill_stub_") as tmp:
        tmp_root = pathlib.Path(tmp)
        tmp_exercises = tmp_root / "exercises"
        shutil.copytree(exercises_dir, tmp_exercises, ignore=shutil.ignore_patterns("target"))
        shared_target_dir = tmp_root / "target"
        tmp_manifest = tmp_exercises / "Cargo.toml"
        has_lockfile = (tmp_exercises / "Cargo.lock").is_file()

        crates_with_drills: List[Tuple[str, str, List[pathlib.Path]]] = []
        for crate_name in sorted(selected_names):
            crate_dir = tmp_exercises / crate_name
            drills_dir = crate_dir / "drills"
            if not drills_dir.is_dir():
                continue
            drill_files = sorted(p for p in drills_dir.glob("*.rs") if p.is_file())
            if not drill_files:
                continue
            pkg_name = crate_name
            crate_manifest = crate_dir / "Cargo.toml"
            if crate_manifest.is_file():
                m = CARGO_TOML_PACKAGE_NAME_RE.search(snapshot_read_text(crate_manifest))
                if m:
                    pkg_name = m.group(1)
            crates_with_drills.append((crate_name, pkg_name, drill_files))
        if not crates_with_drills:
            return

        prebuild_cmd = ["cargo", "test"]
        if has_lockfile:
            prebuild_cmd.append("--locked")
        prebuild_cmd.extend(
            ["--manifest-path", str(tmp_manifest), "--target-dir", str(shared_target_dir)]
        )
        for _, pkg_name, _ in crates_with_drills:
            prebuild_cmd.extend(["-p", pkg_name])
        prebuild_cmd.append("--no-run")
        try:
            subprocess.run(prebuild_cmd, capture_output=True, text=True, timeout=600)
        except subprocess.TimeoutExpired:
            errors.append(
                "exercises: drill-stub-rejection lint: scoped `cargo test --no-run` timed out after 600s"
            )
            return

        for crate_dir_name, pkg_name, drill_files in crates_with_drills:
            cmd = ["cargo", "test"]
            if has_lockfile:
                cmd.append("--locked")
            cmd.extend([
                "--manifest-path", str(tmp_manifest), "--target-dir", str(shared_target_dir),
                "-p", pkg_name, "drills_compile_and_pass",
            ])
            for df in drill_files:
                original = snapshot_read_text(df)
                stub = "#![no_std]\n" if ACTIVE_NO_STD_RE.search(original) else "fn main() {}\n"
                try:
                    df.write_text(stub, encoding="utf-8")
                    try:
                        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
                    except subprocess.TimeoutExpired:
                        errors.append(
                            f"exercises/{crate_dir_name}/drills/{df.name}: drill-stub-rejection lint: "
                            "`cargo test drills_compile_and_pass` timed out after 300s"
                        )
                        continue
                    if comp.returncode == 0:
                        errors.append(
                            f"exercises/{crate_dir_name}/drills/{df.name}: drill-stub-rejection lint: "
                            f"`drills_compile_and_pass` unexpectedly passed when `{df.name}` was "
                            "replaced with an empty stub"
                        )
                        continue
                    combined_out = (comp.stdout or "") + "\n" + (comp.stderr or "")
                    reported_failed = set(_SCOPED_DRILL_SUITE_FAILED_FILE_RE.findall(combined_out))
                    if reported_failed and df.name not in reported_failed:
                        errors.append(
                            f"exercises/{crate_dir_name}/drills/{df.name}: drill-stub-rejection lint: "
                            f"unguarded sibling drill `{df.name}` was not rejected when replaced "
                            f"with an empty stub (only {sorted(reported_failed)} failed)"
                        )
                    elif verbose:
                        print(
                            f"  [OK drill-stub-rejection] exercises/{crate_dir_name}/drills/{df.name} "
                            "rejected empty stub"
                        )
                finally:
                    df.write_text(original, encoding="utf-8")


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
    """Run level-scoped challenge parity, walkthrough, duplicate-block, exercise, and formatting checks."""
    verify_lesson_challenge_self_spoilers(repo_root, errors, lesson_files=lesson_files)
    verify_lesson_challenge_solution_parity(repo_root, errors, lesson_files=lesson_files)
    verify_lesson_walkthrough_consistency(repo_root, errors, lesson_files=lesson_files)
    verify_no_duplicate_compile_fail_blocks(repo_root, errors, lesson_files=lesson_files)
    verify_no_near_duplicate_positive_blocks(repo_root, errors, lesson_files=lesson_files)

    norm_levels = normalize_level_prefixes(only_levels) if only_levels else set()
    matching_examples = _matching_example_crate_dirs(repo_root, only_levels)
    matching_crates = _matching_exercise_crate_dirs(repo_root, only_levels)
    if matching_examples or matching_crates:
        _run_scoped_exercise_static_guards(repo_root, [*matching_examples, *matching_crates], errors)
    if matching_crates:
        scoped_crates = {p.name for p in (*matching_examples, *matching_crates)}
        verify_exercise_security_parity(repo_root, errors, scoped_crates=scoped_crates)
        verify_exercise_guard_anti_regression(repo_root, errors, scoped_crates=scoped_crates)
        verify_drill_harness_guard_coverage(repo_root, errors, scoped_crates=scoped_crates)
        verify_exercise_typestate_compile_fail_coverage(repo_root, errors, scoped_crates=scoped_crates)
        verify_exercise_compile_fail_probe_parity(repo_root, errors, scoped_crates=scoped_crates)
        verify_no_exercise_test_fallback_engines(repo_root, errors, scoped_crates=scoped_crates)
    if "level-10" in norm_levels and (repo_root / "exercises").is_dir():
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
        verify_workspace_formatting(repo_root, errors)

    if args.check_drill_stub_rejection and matching_crates:
        _run_scoped_drill_stub_rejection(
            repo_root, matching_crates, errors, verbose=args.verbose
        )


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
    for extra_file in policy_extra_files:
        extra_text = snapshot_read_text(extra_file)
        verify_course_exclusions(extra_file, extra_text, repo_root, errors)
        verify_excluded_platform_domains(extra_file, extra_text, repo_root, errors)
        verify_bincode_ban_markdown(extra_file, extra_text, repo_root, errors)
        if extra_file.suffix == ".rs":
            verify_let_underscore_drop_myth(extra_file, extra_text, repo_root, errors)
            verify_arabic_terminology_hygiene(extra_file, extra_text, repo_root, errors)
            rel_extra_posix = snapshot_rel_posix(extra_file, repo_root)
            rel_extra = pathlib.PurePosixPath(rel_extra_posix)
            if not is_structural_only_rs_file(rel_extra_posix, crate_id_for_rs_path(extra_file, repo_root)):
                verify_rust_file_typestate_compliance(extra_file, extra_text, repo_root, errors)
                verify_rust_file_security_drift_guardrails(extra_file, extra_text, repo_root, errors)
                if rel_extra.parts and rel_extra.parts[0] in RUST_WORKSPACE_ROOTS:
                    verify_policy_struct_encapsulation_guardrails(extra_text, rel_extra_posix, errors)
            verify_rust_file_concurrency_limit_per_route(extra_file, extra_text, repo_root, errors)
            verify_json_redaction_validity(extra_file, extra_text, repo_root, errors)
    verify_level1_redaction_hardening(repo_root, errors)
    verify_level05_pedagogical_security_parity(repo_root, errors)
    verify_lesson_challenge_self_spoilers(repo_root, errors)
    verify_lesson_challenge_solution_parity(repo_root, errors)
    verify_lesson_walkthrough_consistency(repo_root, errors)
    _run_exercises_phase(repo_root, tmp_dir, args, stats, errors)
    if not args.skip_compile:
        verify_compile_fail_doctests(repo_root, tmp_dir, stats, errors, verbose=args.verbose)
        verify_workspace_formatting(repo_root, errors)
    verify_index_and_manifest_parity(repo_root, errors)
    verify_shared_primitive_crates_parity(repo_root, errors)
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
    verify_invariant_secret_zeroize_guard(repo_root, errors)
    verify_verifier_meta_lint(repo_root, errors)
    verify_stack_buf_and_zeroization_guardrails(repo_root, errors)
    verify_protocol_struct_encapsulation(repo_root, errors)
    verify_canonical_encoder_no_panics(repo_root, errors)
    verify_durable_persistent_honesty(repo_root, errors)
    verify_bft_no_hardcoded_safety_preserved(repo_root, errors)
    verify_safe_raw_ptr_write_repo_guard(repo_root, errors)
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
            and (repo_root / "exercises" / "Cargo.toml").is_file()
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
