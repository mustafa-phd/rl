"""Submodule `exercise_test_counts` for `verifier.exercise_checks`."""

from __future__ import annotations

import dataclasses
import os
import pathlib
import re
import subprocess
from typing import Dict, List, Optional, Sequence, Tuple
from verifier.core import (
    EX_CRATE_LEVEL_RE, LEVEL_DIR_NUM_RE, Stats, parse_workspace_members,
    first_diagnostic_line,
)
from verifier.snapshot import snapshot_is_dir, snapshot_is_file, snapshot_iterdir, snapshot_read_text, snapshot_rel_posix

from .test_count_helpers import (
    _check_crate_readme_exercise_counts, _check_exercises_readme_count_row,
    _check_level_readme_compile_fail_counts, _check_level_readme_exercise_counts,
    _count_crate_compile_fail_doctests, _count_crate_test_functions_by_file,
    _resolve_effective_file_test_counts,
)


def verify_exercise_test_counts(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify declared exercise counts in `exercises/README.md` and `level-NN-*/README.md` match disk test counts."""
    exercises_dir = repo_root / "exercises"
    members = parse_workspace_members(exercises_dir / "Cargo.toml")
    if not members:
        return

    exercises_readme = exercises_dir / "README.md"
    exercises_readme_lines = (
        snapshot_read_text(exercises_readme).splitlines()
        if snapshot_is_file(exercises_readme)
        else []
    )

    level_readmes_by_num: Dict[str, pathlib.Path] = {}
    for entry in sorted(snapshot_iterdir(repo_root)):
        if not snapshot_is_dir(entry):
            continue
        m = LEVEL_DIR_NUM_RE.match(entry.name)
        lvl_readme = entry / "README.md"
        if m and snapshot_is_file(lvl_readme):
            level_readmes_by_num[f"{int(m.group(1)):02d}"] = lvl_readme

    for member in members:
        if "/" in member:
            continue
        crate_dir = exercises_dir / member
        if not snapshot_is_file(crate_dir / "Cargo.toml"):
            continue
        per_file_counts = _count_crate_test_functions_by_file(crate_dir)
        effective_file_counts = _resolve_effective_file_test_counts(
            crate_dir, per_file_counts
        )
        actual_count = sum(per_file_counts.values())
        actual_cf_count = _count_crate_compile_fail_doctests(crate_dir)

        if exercises_readme_lines:
            _check_exercises_readme_count_row(
                member, actual_count, exercises_readme_lines, errors
            )

        crate_readme = crate_dir / "README.md"
        if snapshot_is_file(crate_readme):
            crate_readme_rel = snapshot_rel_posix(crate_readme, repo_root)
            crate_readme_text = snapshot_read_text(crate_readme)
            _check_crate_readme_exercise_counts(
                member,
                actual_count,
                effective_file_counts,
                crate_readme_rel,
                crate_readme_text,
                errors,
            )
            _check_level_readme_compile_fail_counts(
                member,
                actual_cf_count,
                crate_readme_rel,
                crate_readme_text,
                errors,
            )

        lvl_m = EX_CRATE_LEVEL_RE.match(member)
        if not lvl_m:
            continue
        lvl_readme = level_readmes_by_num.get(lvl_m.group(1))
        if lvl_readme is None:
            continue
        lvl_rel = snapshot_rel_posix(lvl_readme, repo_root)
        lvl_text = snapshot_read_text(lvl_readme)
        _check_level_readme_exercise_counts(
            member,
            actual_count,
            effective_file_counts,
            lvl_rel,
            lvl_text,
            errors,
        )
        _check_level_readme_compile_fail_counts(
            member,
            actual_cf_count,
            lvl_rel,
            lvl_text,
            errors,
        )


CARGO_TEST_SUMMARY_RE = re.compile(
    r"^test result:\s+(?:ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;",
    re.M,
)


CARGO_TEST_PASSING_LINE_RE = re.compile(
    r"^test\s+(\S+)(?:\s+-\s+should panic)?\s+\.\.\.\s+ok$", re.M
)


CARGO_COMPILE_ERROR_RE = re.compile(r"^error(?:\[E\d{4}\])?:\s+could not compile\b", re.M)


@dataclasses.dataclass(frozen=True)
class CargoTestSummary:
    summaries_found: int
    passed: int
    failed: int
    ignored: int
    passing_tests: Tuple[str, ...]
    compile_error: bool


def parse_cargo_test_output(stdout: str, stderr: str) -> CargoTestSummary:
    """Parse per-binary `test result:` summary lines and passing test names from `cargo test` output."""
    combined = stdout + "\n" + stderr
    summaries_found = 0
    total_passed = 0
    total_failed = 0
    total_ignored = 0
    for m in CARGO_TEST_SUMMARY_RE.finditer(combined):
        summaries_found += 1
        total_passed += int(m.group(1))
        total_failed += int(m.group(2))
        total_ignored += int(m.group(3))

    passing_tests = tuple(CARGO_TEST_PASSING_LINE_RE.findall(stdout))
    compile_error = bool(CARGO_COMPILE_ERROR_RE.search(stderr))
    return CargoTestSummary(
        summaries_found=summaries_found,
        passed=total_passed,
        failed=total_failed,
        ignored=total_ignored,
        passing_tests=passing_tests,
        compile_error=compile_error,
    )


def _verify_loom_per_test_fallback(
    loom_cmd: List[str],
    loom_env: Dict[str, str],
    pkg_name: str,
    errors: List[str],
    verbose: bool,
) -> Optional[int]:
    """Fallback per-test verification when `cargo test --profile loom` aborts without a summary."""
    try:
        list_comp = subprocess.run(
            [*loom_cmd, "--", "--list"],
            capture_output=True,
            text=True,
            timeout=120,
            env=loom_env,
        )
    except subprocess.TimeoutExpired:
        errors.append(
            f"exercises/Cargo.toml: starter-fail cfg(loom) lint ({pkg_name}): "
            "cargo test --profile loom --list timed out after 120s"
        )
        return -1
    listed_all = re.findall(r"^([^\s:][^\n]*?): test$", list_comp.stdout, re.MULTILINE)
    loom_test_names = [t for t in listed_all if "loom" in t.lower()] or listed_all
    if list_comp.returncode != 0 or not loom_test_names:
        return None
    pkg_failed = 0
    pkg_passing: List[str] = []
    for test_name in loom_test_names:
        try:
            t_comp = subprocess.run(
                [*loom_cmd, "--", "--exact", test_name],
                capture_output=True,
                text=True,
                timeout=120,
                env=loom_env,
            )
        except subprocess.TimeoutExpired:
            errors.append(
                f"exercises/Cargo.toml: starter-fail cfg(loom) lint ({pkg_name}): "
                f"test `{test_name}` timed out after 120s"
            )
            continue
        t_summary = parse_cargo_test_output(t_comp.stdout, t_comp.stderr)
        if t_comp.returncode == 0 or t_summary.passed > 0 or t_summary.passing_tests:
            pkg_passing.append(test_name)
        else:
            pkg_failed += 1
    if pkg_passing:
        preview = ", ".join(pkg_passing[:10])
        errors.append(
            f"exercises/Cargo.toml: starter-fail cfg(loom) lint ({pkg_name}): "
            f"expected 0 passing cfg(loom) starter tests, but {len(pkg_passing)} "
            f"passed [{preview}]"
        )
        return -1
    if pkg_failed > 0:
        if verbose:
            print(
                f"  [OK starter-fail cfg(loom)] exercises/Cargo.toml -p {pkg_name}: "
                f"0 passed, {pkg_failed} failed (per-test verification)"
            )
        return pkg_failed
    return None


def _verify_loom_starter_tests_fail(
    exercises_dir: pathlib.Path,
    exercises_manifest: pathlib.Path,
    loom_crates: Sequence[Tuple[str, pathlib.Path]],
    stats: Stats,
    errors: List[str],
    verbose: bool,
) -> None:
    """Verify `cfg(loom)` starter exercise crates compile and produce 0 passing tests."""
    base_rustflags = os.environ.get("RUSTFLAGS", "").strip()
    if re.search(r"(?:^|\s)--cfg(?:=|\s+)loom(?:\s|$)", base_rustflags):
        loom_rustflags = base_rustflags
    else:
        loom_rustflags = f"{base_rustflags} --cfg loom".strip()
    loom_env = dict(os.environ)
    loom_env["RUSTFLAGS"] = loom_rustflags

    total_loom_failed = 0
    for pkg_name, _manifest in loom_crates:
        loom_cmd = ["cargo", "test"]
        if snapshot_is_file(exercises_dir / "Cargo.lock"):
            loom_cmd.append("--locked")
        loom_cmd.extend(
            [
                "--profile",
                "loom",
                "--manifest-path",
                str(exercises_manifest),
                "-p",
                pkg_name,
                "--tests",
                "--no-fail-fast",
            ]
        )
        try:
            loom_comp = subprocess.run(
                loom_cmd,
                capture_output=True,
                text=True,
                timeout=300,
                env=loom_env,
            )
        except subprocess.TimeoutExpired:
            errors.append(
                f"exercises/Cargo.toml: starter-fail cfg(loom) lint ({pkg_name}): "
                "cargo test --profile loom timed out after 300s"
            )
            continue

        loom_summary = parse_cargo_test_output(loom_comp.stdout, loom_comp.stderr)
        if loom_summary.compile_error:
            detail = first_diagnostic_line(loom_comp.stderr or loom_comp.stdout)
            errors.append(
                f"exercises/Cargo.toml: starter-fail cfg(loom) lint ({pkg_name}): "
                f"starter test compilation failed ({detail})"
            )
            continue

        if loom_summary.passed > 0 or loom_summary.passing_tests:
            preview = ", ".join(loom_summary.passing_tests[:10])
            if len(loom_summary.passing_tests) > 10:
                preview += f", ... (+{len(loom_summary.passing_tests) - 10} more)"
            names_note = f" [{preview}]" if preview else ""
            errors.append(
                f"exercises/Cargo.toml: starter-fail cfg(loom) lint ({pkg_name}): "
                f"expected 0 passing cfg(loom) starter tests, but {loom_summary.passed} "
                f"passed{names_note}"
            )
            continue

        if loom_summary.summaries_found == 0 or (loom_summary.passed + loom_summary.failed) == 0:
            if loom_comp.returncode != 0:
                fallback = _verify_loom_per_test_fallback(
                    loom_cmd, loom_env, pkg_name, errors, verbose
                )
                if fallback is not None:
                    if fallback > 0:
                        total_loom_failed += fallback
                    continue
            detail = first_diagnostic_line(loom_comp.stderr or loom_comp.stdout)
            errors.append(
                f"exercises/Cargo.toml: starter-fail cfg(loom) lint ({pkg_name}): "
                f"zero cfg(loom) starter tests discovered ({detail})"
            )
            continue

        if loom_comp.returncode == 0:
            errors.append(
                f"exercises/Cargo.toml: starter-fail cfg(loom) lint ({pkg_name}): "
                "cargo test --profile loom unexpectedly exited with status 0 "
                "(expected all cfg(loom) starter tests to fail)"
            )
            continue

        total_loom_failed += loom_summary.failed
        if verbose:
            print(
                f"  [OK starter-fail cfg(loom)] exercises/Cargo.toml -p {pkg_name}: "
                f"0 passed, {loom_summary.failed} failed across "
                f"{loom_summary.summaries_found} test target(s)"
            )

    stats.starter_loom_tests_failed = total_loom_failed
