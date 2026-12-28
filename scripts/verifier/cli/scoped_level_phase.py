"""Scoped `--only-level` verification phase extracted from `repo_phase.py`."""

from __future__ import annotations

import argparse
import concurrent.futures
import pathlib
import shutil
import subprocess
import tempfile
from typing import List, Optional, Set, Tuple

from verifier.cargo_checks import (
    verify_authority_primitives_boundaries,
    verify_canonical_auth_ownership,
    verify_compile_fail_doctests,
    verify_protocol_struct_encapsulation,
    verify_workspace_formatting,
)
from verifier.core import (
    ACTIVE_NO_STD_RE,
    BRACKETED_RS_FILE_RE,
    CARGO_TOML_PACKAGE_NAME_RE,
    EX_CRATE_LEVEL_RE,
    LEVEL_DIR_NUM_RE,
    Stats,
    normalize_level_prefixes,
    rustc_worker_count,
)
from verifier.exercise_checks import (
    verify_drill_file,
    verify_drill_harness_guard_coverage,
    verify_ex10_nostd_mmio_parity,
    verify_exercise_compile_fail_probe_parity,
    verify_exercise_guard_anti_regression,
    verify_exercise_typestate_compile_fail_coverage,
    verify_lesson_challenge_self_spoilers,
    verify_lesson_challenge_solution_parity,
    verify_lesson_walkthrough_consistency,
    verify_no_exercise_test_fallback_engines,
    verify_starter_tests_fail,
)
from verifier.markdown_checks import (
    verify_arabic_terminology_hygiene,
    verify_lesson_nav_chain,
    verify_let_underscore_drop_myth,
    verify_no_duplicate_compile_fail_blocks,
    verify_no_near_duplicate_positive_blocks,
)
from verifier.security_checks import (
    verify_canonical_ed25519_key_guardrails,
    verify_exercise_security_parity,
    verify_invariant_secret_zeroize_guard,
    verify_json_redaction_validity,
    verify_no_option_unwrap_or_default_in_typestate_builders,
    verify_policy_struct_encapsulation_guardrails,
    verify_rust_file_concurrency_limit_per_route,
    verify_rust_file_security_drift_guardrails,
    verify_rust_file_typestate_compliance,
    verify_stack_buf_and_zeroization_guardrails,
    verify_token_issuer_secret_string_returns,
    verify_ttl_store_consumer_hygiene,
    verify_unsafe_code_governance,
    verify_verifier_sealing_and_secret_derives,
)
from verifier.snapshot import snapshot_iter_rs_files, snapshot_read_text, snapshot_rel_posix


_SCOPED_DRILL_SUITE_FAILED_FILE_RE = BRACKETED_RS_FILE_RE

_LEVEL06_SHARED_CRATE_HINTS: Tuple[str, ...] = (
    "authority-primitives",
    "stack-buf-primitives",
    "ttl-store-primitives",
    "auth-primitives",
    "jwt-primitives",
    "graphql-guard-primitives",
)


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


def _error_matches_scope(
    err: str,
    norm_levels: Set[str],
    scoped_crates: Set[str],
) -> bool:
    """Return True if a repo-wide diagnostic belongs to `norm_levels` or `scoped_crates`."""
    prefix = err.split(":", 1)[0].strip()
    if any(crate in prefix for crate in scoped_crates):
        return True
    if any(prefix.startswith(f"{lvl}-") or f"/{lvl}-" in prefix for lvl in norm_levels):
        return True
    if "level-06" in norm_levels and any(hint in prefix for hint in _LEVEL06_SHARED_CRATE_HINTS):
        return True
    return "/" not in prefix and not prefix.endswith((".rs", ".md", ".toml"))


def _run_scoped_level06_parity_guards(
    repo_root: pathlib.Path,
    lesson_files: List[pathlib.Path],
    norm_levels: Set[str],
    scoped_crates: Set[str],
    errors: List[str],
) -> None:
    """Run the 11 repo-wide Level 6 `.rs`/lesson guards scoped to `norm_levels`/`scoped_crates`."""
    verify_no_option_unwrap_or_default_in_typestate_builders(
        repo_root, errors, lesson_files=lesson_files
    )
    if not scoped_crates and "level-06" not in norm_levels:
        return
    raw_errors: List[str] = []
    verify_authority_primitives_boundaries(repo_root, raw_errors)
    verify_canonical_auth_ownership(repo_root, raw_errors)
    verify_unsafe_code_governance(repo_root, raw_errors)
    verify_verifier_sealing_and_secret_derives(repo_root, raw_errors)
    verify_token_issuer_secret_string_returns(repo_root, raw_errors)
    verify_canonical_ed25519_key_guardrails(repo_root, raw_errors)
    verify_ttl_store_consumer_hygiene(repo_root, raw_errors)
    verify_invariant_secret_zeroize_guard(repo_root, raw_errors)
    verify_stack_buf_and_zeroization_guardrails(repo_root, raw_errors)
    verify_protocol_struct_encapsulation(repo_root, raw_errors)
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
    """Run level-scoped challenge parity, nav chain, walkthrough, duplicate-block, security, and exercise checks."""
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
        verify_no_exercise_test_fallback_engines(repo_root, errors, scoped_crates=scoped_crates)
    _run_scoped_level06_parity_guards(repo_root, lesson_files, norm_levels, scoped_crates, errors)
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
