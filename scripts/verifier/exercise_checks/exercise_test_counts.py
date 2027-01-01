"""Submodule `exercise_test_counts` for `verifier.exercise_checks`."""

from __future__ import annotations

import dataclasses
import os
import pathlib
import re
import subprocess
from typing import Dict, List, Optional, Sequence, Tuple
from verifier.cargo_checks.examples_readme_inventory import (
    collect_claimed_example_crates, count_crate_doctests, count_example_crate_tests_static,
)
from verifier.core import (
    EX_CRATE_LEVEL_RE, LEVEL_DIR_NUM_RE, Stats, parse_workspace_members,
    first_diagnostic_line, strip_fenced_blocks_for_links,
)
from verifier.snapshot import snapshot_is_dir, snapshot_is_file, snapshot_iterdir, snapshot_read_text, snapshot_rel_posix

from .test_count_helpers import (
    _check_crate_readme_exercise_counts, _check_exercises_readme_count_row,
    _check_level_readme_compile_fail_counts, _check_level_readme_exercise_counts,
    _count_crate_compile_fail_doctests, _count_crate_feature_gated_tests,
    _count_crate_test_functions_by_file, _resolve_effective_file_test_counts,
    _valid_primary_totals,
)

_CRATE_README_BODY_TOTAL_RE = re.compile(
    r"\b(?:يضمّ|تضمّ|يضم|تضم|يحتوي|تحتوي)\s+(?:المختبر|الحزمة|المشروع)(?:\s+على)?"
    r"\s+(?:\*\*|`)?(\d+)(?:\*\*|`)?\s+(?:اختبارًا|اختبارات|اختبار|تمرينًا|تمارين|تمرين)\b"
)


def _check_crate_readme_body_totals(
    member: str,
    actual_count: int,
    readme_rel: str,
    readme_text: str,
    errors: List[str],
    *,
    actual_doctest_count: int = 0,
    default_count: Optional[int] = None,
) -> None:
    """Validate narrative body total declarations (e.g. `يضمّ المختبر **N اختبار...**`) in `exercises/<crate>/README.md`."""
    for line_no, line in strip_fenced_blocks_for_links(readme_text):
        valid_totals = _valid_primary_totals(actual_count, actual_doctest_count, default_count, line)
        for m in _CRATE_README_BODY_TOTAL_RE.finditer(line):
            declared = int(m.group(1))
            if declared not in valid_totals:
                errors.append(
                    f"{readme_rel}:{line_no}: exercise-count lint: declared body total for "
                    f"'{member}' ({declared}) does not match #[test] count on disk ({actual_count})"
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
        actual_doctest_count = count_crate_doctests(crate_dir)
        feature_gated = _count_crate_feature_gated_tests(crate_dir)
        default_count = (actual_count - feature_gated) if feature_gated > 0 else None

        if exercises_readme_lines:
            _check_exercises_readme_count_row(
                member,
                actual_count,
                exercises_readme_lines,
                errors,
                actual_doctest_count=actual_doctest_count,
                default_count=default_count,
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
                actual_doctest_count=actual_doctest_count,
                default_count=default_count,
            )
            _check_crate_readme_body_totals(
                member,
                actual_count,
                crate_readme_rel,
                crate_readme_text,
                errors,
                actual_doctest_count=actual_doctest_count,
                default_count=default_count,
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
            actual_doctest_count=actual_doctest_count,
            default_count=default_count,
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


_CARGO_LIST_TEST_RE = re.compile(r"^([^\s:][^\n]*?): test$", re.M)
_TOML_FEATURES_HEADER_RE = re.compile(r"^\[features\]\s*$", re.M)
_TOML_SECTION_HEADER_RE = re.compile(r"^\[[^\]]+\]\s*$", re.M)


def _has_optional_non_default_features(cargo_toml: pathlib.Path) -> bool:
    if not snapshot_is_file(cargo_toml):
        return False
    text = snapshot_read_text(cargo_toml)
    m = _TOML_FEATURES_HEADER_RE.search(text)
    if m is None:
        return False
    rest = text[m.end() :]
    next_sec = _TOML_SECTION_HEADER_RE.search(rest)
    block = rest[: next_sec.start()] if next_sec else rest
    for raw in block.splitlines():
        line = raw.split("#", 1)[0].strip()
        if "=" in line and line.split("=", 1)[0].strip() != "default":
            return True
    return False


def _run_cargo_test_list(
    manifest: pathlib.Path,
    pkg: str,
    extra_args: Sequence[str],
    env: Optional[Dict[str, str]] = None,
) -> Tuple[int, List[str], str]:
    cmd = ["cargo", "test"]
    if snapshot_is_file(manifest.parent / "Cargo.lock"):
        cmd.append("--locked")
    cmd.extend(["--manifest-path", str(manifest), "-p", pkg, *extra_args, "--", "--list"])
    try:
        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=env)
    except subprocess.TimeoutExpired:
        return -1, [], "cargo test --list timed out after 180s"
    return comp.returncode, _CARGO_LIST_TEST_RE.findall(comp.stdout), comp.stderr or comp.stdout


def verify_live_cargo_test_inventory(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    verbose: bool = False,
    scoped_crates: Optional[Set[str]] = None,
) -> None:
    """Cross-check live `cargo test --locked -- --list` totals against static counts."""
    exercises_manifest = repo_root / "exercises" / "Cargo.toml"
    if snapshot_is_file(exercises_manifest):
        for member in parse_workspace_members(exercises_manifest):
            if "/" in member or not EX_CRATE_LEVEL_RE.match(member):
                continue
            if scoped_crates is not None and member not in scoped_crates:
                continue
            crate_dir = repo_root / "exercises" / member
            cargo_toml = crate_dir / "Cargo.toml"
            if not snapshot_is_file(cargo_toml):
                continue
            static_tests = sum(_count_crate_test_functions_by_file(crate_dir).values())
            static_docs = count_crate_doctests(crate_dir)
            feature_gated = _count_crate_feature_gated_tests(crate_dir)
            has_opt_features = _has_optional_non_default_features(cargo_toml)
            has_loom = "cfg(loom)" in snapshot_read_text(cargo_toml)

            rc_u, cargo_u, err_u = _run_cargo_test_list(exercises_manifest, member, ("--lib", "--tests"))
            rc_d, cargo_d, err_d = _run_cargo_test_list(exercises_manifest, member, ("--doc",))
            if rc_u != 0:
                errors.append(
                    f"exercises/{member}: cargo-test-inventory lint: `cargo test --lib --tests -- --list` "
                    f"failed ({first_diagnostic_line(err_u)})"
                )
                continue
            if rc_d != 0:
                errors.append(
                    f"exercises/{member}: cargo-test-inventory lint: `cargo test --doc -- --list` "
                    f"failed ({first_diagnostic_line(err_d)})"
                )
                continue
            if len(cargo_d) != static_docs:
                errors.append(
                    f"exercises/{member}: cargo-test-inventory lint: live `--doc` count "
                    f"({len(cargo_d)}) does not match static doctest count ({static_docs})"
                )
            loom_count = 0
            if has_loom:
                base_rf = os.environ.get("RUSTFLAGS", "").strip()
                loom_env = dict(os.environ, RUSTFLAGS=f"{base_rf} --cfg loom".strip())
                rc_l, cargo_l, err_l = _run_cargo_test_list(
                    exercises_manifest, member, ("--profile", "loom", "--tests"), env=loom_env
                )
                if rc_l != 0:
                    errors.append(
                        f"exercises/{member}: cargo-test-inventory lint: `cfg(loom)` `--list` "
                        f"failed ({first_diagnostic_line(err_l)})"
                    )
                    continue
                loom_count = len([t for t in cargo_l if "loom" in t.lower()])
            if has_opt_features:
                rc_af, cargo_af, err_af = _run_cargo_test_list(
                    exercises_manifest, member, ("--all-features", "--lib", "--tests")
                )
                if rc_af != 0:
                    errors.append(
                        f"exercises/{member}: cargo-test-inventory lint: `--all-features --list` "
                        f"failed ({first_diagnostic_line(err_af)})"
                    )
                    continue
                expected_default = static_tests - feature_gated - loom_count
                if len(cargo_u) != expected_default:
                    errors.append(
                        f"exercises/{member}: cargo-test-inventory lint: live default test count "
                        f"({len(cargo_u)}) does not match static default count ({expected_default})"
                    )
                if len(cargo_af) + loom_count != static_tests:
                    errors.append(
                        f"exercises/{member}: cargo-test-inventory lint: live `--all-features` count "
                        f"({len(cargo_af) + loom_count}) does not match static #[test] count ({static_tests})"
                    )
            elif len(cargo_u) + loom_count != static_tests:
                errors.append(
                    f"exercises/{member}: cargo-test-inventory lint: live test count "
                    f"({len(cargo_u)} + {loom_count} loom = {len(cargo_u) + loom_count}) "
                    f"does not match static #[test] count ({static_tests})"
                )
            if verbose:
                print(
                    f"  [OK cargo-test-inventory] exercises/{member}: "
                    f"tests={len(cargo_u)}, loom={loom_count}, doc={len(cargo_d)}"
                )

    examples_manifest = repo_root / "examples" / "Cargo.toml"
    if snapshot_is_file(examples_manifest):
        for ex_crate in collect_claimed_example_crates(repo_root):
            if scoped_crates is not None and ex_crate not in scoped_crates:
                continue
            crate_dir = repo_root / "examples" / ex_crate
            static_tests, static_docs = count_example_crate_tests_static(crate_dir)
            rc_u, cargo_u, err_u = _run_cargo_test_list(examples_manifest, ex_crate, ("--lib", "--tests"))
            rc_d, cargo_d, err_d = _run_cargo_test_list(examples_manifest, ex_crate, ("--doc",))
            if rc_u != 0 or rc_d != 0:
                detail = first_diagnostic_line(err_u if rc_u != 0 else err_d)
                errors.append(
                    f"examples/{ex_crate}: cargo-test-inventory lint: `cargo test -- --list` "
                    f"failed ({detail})"
                )
                continue
            if len(cargo_u) != static_tests or len(cargo_d) != static_docs:
                errors.append(
                    f"examples/{ex_crate}: cargo-test-inventory lint: live Cargo inventory "
                    f"({len(cargo_u)} tests + {len(cargo_d)} doctests) does not match static count "
                    f"({static_tests} tests + {static_docs} doctests)"
                )
            if verbose:
                print(
                    f"  [OK cargo-test-inventory] examples/{ex_crate}: "
                    f"tests={len(cargo_u)}, doc={len(cargo_d)}"
                )

