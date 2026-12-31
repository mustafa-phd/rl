"""Scoped `--only-level` verification phase extracted from `repo_phase.py`."""

from __future__ import annotations

import concurrent.futures
import pathlib
from typing import Dict, List, Optional, Set, Tuple

from verifier.cargo_checks import (
    CrateSymbolIndex,
    verify_authority_primitives_boundaries,
    verify_bincode_ban_manifests,
    verify_canonical_auth_ownership,
    verify_example_error_enums_non_exhaustive,
    verify_examples_readme_symbol_parity,
    verify_exercise_readme_symbol_parity,
    verify_offline_lockfile_drift,
    verify_protocol_struct_encapsulation,
    verify_workspace_manifest_hygiene,
    verify_workspace_primitive_coverage,
)
from verifier.core import (
    BRACKETED_RS_FILE_RE,
    EX_CRATE_LEVEL_RE,
    LEVEL06_SHARED_CRATE_HINTS,
    LEVEL_DIR_NUM_RE,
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
    verify_drill_stub_rejection_for_crates,
    verify_exercise_test_counts,
    verify_lesson_exercise_anti_spoilers,
    verify_lesson_prose_symbol_drift,
)
from verifier.markdown_checks import (
    verify_arabic_terminology_hygiene,
    verify_bincode_ban_markdown,
    verify_course_exclusions,
    verify_curriculum_snippet_harness_coverage,
    verify_excluded_platform_domains,
    verify_let_underscore_drop_myth,
)
from verifier.meta_lint import verify_verifier_meta_lint
from verifier.security_checks import (
    verify_canonical_ed25519_key_guardrails,
    verify_canonical_encoder_no_panics,
    verify_fail_closed_clock_and_instant_guard,
    verify_invariant_secret_zeroize_guard,
    verify_json_redaction_validity,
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
    verify_single_global_alloc_harness,
    verify_stack_buf_and_zeroization_guardrails,
    verify_token_issuer_secret_string_returns,
    verify_ttl_store_consumer_hygiene,
    verify_unsafe_code_governance,
    verify_verifier_sealing_and_secret_derives,
)
from verifier.security_checks.guard_stack_hygiene import verify_guard_stack_hygiene
from verifier.snapshot import TOMLDecodeError, load_manifest, snapshot_glob_files, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_iterdir, snapshot_read_text


def _matching_exercise_crate_dirs(
    repo_root: pathlib.Path,
    only_levels: Optional[Set[str]],
) -> List[pathlib.Path]:
    """Return `exercises/ex-XX-*` directories matching `only_levels`."""
    exercises_dir = repo_root / "exercises"
    if not only_levels or not snapshot_is_dir(exercises_dir):
        return []
    norm_levels = normalize_level_prefixes(only_levels)
    matched: List[pathlib.Path] = []
    for crate_dir in sorted(snapshot_iterdir(exercises_dir)):
        if not snapshot_is_dir(crate_dir):
            continue
        m = EX_CRATE_LEVEL_RE.match(crate_dir.name)
        if m and f"level-{int(m.group(1)):02d}" in norm_levels:
            matched.append(crate_dir)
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


def _run_scoped_exercise_static_guards(
    repo_root: pathlib.Path,
    matching_crates: List[pathlib.Path],
    errors: List[str],
) -> None:
    """Run static security, encapsulation, and hygiene guards on `.rs` files in matching crates."""
    for crate_dir in matching_crates:
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(crate_dir, repo_root):
            rs_text = snapshot_read_text(rs_file)
            rel_posix = _rel_rs_file
            verify_course_exclusions(rs_file, rs_text, repo_root, errors, rel_posix=rel_posix)
            verify_excluded_platform_domains(rs_file, rs_text, repo_root, errors, rel_posix=rel_posix)
            verify_bincode_ban_markdown(rs_file, rs_text, repo_root, errors, rel_posix=rel_posix)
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
    if prefix in ("examples/Cargo.toml", "exercises/Cargo.toml", "Cargo.toml"):
        return True
    if prefix.startswith(
        (
            "scripts/verifier/",
            "exercises/ex-guard-audit/",
            "exercises/ex-guard-kit/",
            "exercises/ex-ast-core/",
        )
    ):
        return True
    if any(crate in prefix for crate in scoped_crates):
        return True
    if any(prefix.startswith(f"{lvl}-") or f"/{lvl}-" in prefix for lvl in norm_levels):
        return True
    if "level-06" in norm_levels and any(hint in prefix for hint in LEVEL06_SHARED_CRATE_HINTS):
        return True
    if prefix in ("exercises/README.md", "examples/README.md"):
        if any(f"`{crate}`" in err for crate in scoped_crates):
            return True
        if "level-06" in norm_levels and any(f"`{hint}`" in err for hint in LEVEL06_SHARED_CRATE_HINTS):
            return True
        return False
    if LEVEL_DIR_NUM_RE.match(prefix):
        return False
    return "/" not in prefix and not prefix.endswith((".rs", ".md", ".toml"))


def _run_scoped_level06_parity_guards(
    repo_root: pathlib.Path,
    lesson_files: List[pathlib.Path],
    norm_levels: Set[str],
    scoped_crates: Set[str],
    errors: List[str],
    *,
    exercise_symbol_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
    example_symbol_cache: Optional[Dict[str, CrateSymbolIndex]] = None,
) -> None:
    """Run repo-wide Level 6 `.rs`/lesson/manifest/README/anti-spoiler guards scoped to `norm_levels`/`scoped_crates`."""
    verify_no_option_unwrap_or_default_in_typestate_builders(
        repo_root, errors, lesson_files=lesson_files
    )
    raw_errors: List[str] = []
    if norm_levels or scoped_crates:
        verify_bincode_ban_manifests(repo_root, raw_errors)
        verify_workspace_manifest_hygiene(repo_root, raw_errors)
        verify_guard_stack_hygiene(repo_root, raw_errors)
        verify_verifier_meta_lint(repo_root, raw_errors)
        verify_primitives_boilerplate_guard(repo_root, raw_errors)
        if snapshot_is_dir(repo_root / "exercises"):
            verify_lesson_exercise_anti_spoilers(repo_root, raw_errors)
            verify_cross_level_challenge_anti_spoilers(repo_root, raw_errors)
            verify_cross_level_drill_anti_spoilers(repo_root, raw_errors)
            verify_drill_comment_spoilers(repo_root, raw_errors)
            verify_lesson_prose_symbol_drift(repo_root, raw_errors)
            verify_exercise_test_counts(repo_root, raw_errors)
            raw_errors.extend(check_sloc_ceilings_zero_slack(repo_root))
            verify_exercise_readme_symbol_parity(
                repo_root, raw_errors, crate_symbols_cache=exercise_symbol_cache
            )
        if snapshot_is_dir(repo_root / "examples"):
            verify_example_error_enums_non_exhaustive(repo_root, raw_errors)
            verify_examples_readme_symbol_parity(
                repo_root, raw_errors, example_symbols_cache=example_symbol_cache
            )
    if scoped_crates or "level-06" in norm_levels:
        verify_authority_primitives_boundaries(repo_root, raw_errors)
        verify_canonical_auth_ownership(repo_root, raw_errors)
        verify_unsafe_code_governance(repo_root, raw_errors)
        verify_verifier_sealing_and_secret_derives(repo_root, raw_errors)
        verify_token_issuer_secret_string_returns(repo_root, raw_errors)
        verify_canonical_ed25519_key_guardrails(repo_root, raw_errors)
        verify_ttl_store_consumer_hygiene(repo_root, raw_errors)
        verify_monotonic_replay_watermark_guard(repo_root, raw_errors)
        verify_fail_closed_clock_and_instant_guard(repo_root, raw_errors)
        verify_invariant_secret_zeroize_guard(repo_root, raw_errors)
        verify_stack_buf_and_zeroization_guardrails(repo_root, raw_errors)
        verify_protocol_struct_encapsulation(repo_root, raw_errors)
        verify_canonical_encoder_no_panics(repo_root, raw_errors)
        verify_single_global_alloc_harness(repo_root, raw_errors)
        verify_level1_redaction_hardening(repo_root, raw_errors)
        verify_workspace_primitive_coverage(repo_root, raw_errors)
        verify_level06_crate_hygiene(repo_root, raw_errors)
        verify_level12_backpressure_guard(repo_root, raw_errors)
        verify_primitive_facade_guard(repo_root, raw_errors)
        verify_curriculum_snippet_harness_coverage(repo_root, raw_errors)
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
