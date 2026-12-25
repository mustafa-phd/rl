"""Exercise drills, starter-fail, anti-spoiler, and guard anti-regression checks."""

from __future__ import annotations

import argparse
import bisect
import concurrent.futures
import dataclasses
import difflib
import functools
import hashlib
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unicodedata
import urllib.parse
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple

_SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from verifier.parsers import (  # noqa: E402
    CargoWorkspaceResolver,
    FeatureActivation,
    YamlParseError,
    collect_all_declared_dep_extra_features,
    expand_feature_activations,
    extract_markdown_http_link_urls,
    is_rust_fence_info,
    parse_fence_info_tokens,
    parse_yaml_workflow,
)
from verifier.rust_audit import (  # noqa: E402
    count_inline_cfg_test_lines_via_audit,
    get_cfg_test_spans_via_audit,
    get_rust_symbol_index,
    inspect_exercise_via_audit,
    lex_rust2024_via_audit,
    symbol_index_via_audit,
)
from verifier.snapshot import (  # noqa: E402
    RepoSnapshot,
    get_active_snapshot,
    snapshot_iter_manifests,
    snapshot_iter_rs_files,
    snapshot_iter_sh_files,
    snapshot_read_text,
    use_snapshot,
)
from verifier.core import (  # noqa: E402
    ACTIVE_NO_STD_RE,
    ADDITIVE_AFTER_COUNT_RE,
    ADDITIVE_CLAUSE_LINE_RE,
    ALL_MILESTONE_COVERAGE_RE,
    ANTI_SPOILER_EXERCISE_DIR_RE,
    ANTI_SPOILER_LEVEL_DIR_RE,
    ARABIC_EXERCISE_COUNT_RE,
    BLOCKQUOTE_PREFIX_RE,
    CARGO_TOML_PACKAGE_NAME_RE,
    CompileFailDoctest,
    EX_CRATE_LEVEL_RE,
    EX_CRATE_NAME_RE,
    HTML_DETAILS_SUMMARY_RE,
    LEVEL_DIR_NUM_RE,
    MARKDOWN_HEADING_RE,
    MARKDOWN_HR_RE,
    MARKDOWN_LIST_ITEM_RE,
    REQUIRED_WORKSPACE_EDITION,
    RUSTC_EMITTED_ERROR_CODE_RE,
    RUSTC_ERROR_CODE_RE,
    Stats,
    TEST_ATTR_LINE_RE,
    ZERO_DEPENDENCY_CLAIM_RE,
    ZERO_DEP_DEFAULT_SCOPE_RE,
    ZERO_DEP_RUNTIME_SCOPE_RE,
    _WAVE2_STATE_BOUND_RE,
    _crate_package_name,
    _extract_fn_body_spans,
    _find_matching_angle,
    _find_matching_paren_end,
    _is_fence_close,
    _is_ident_char,
    _mask_rust_literals,
    _mask_rust_strings_and_comments,
    _parse_fence_open,
    _parse_workspace_members,
    _rustc_worker_count,
    classify_block,
    collect_markdown_files,
    extract_fenced_blocks,
    first_diagnostic_line,
    strip_fenced_blocks_for_links,
    strip_line_comments,
)
from verifier.cargo_checks import (  # noqa: E402
    CrateSymbolIndex,
    _NON_CRATE_RUST_SYMBOLS,
    _STARTER_LAB_MARKER_RE,
    _extract_linked_exercise_crates,
    collect_crate_features_map,
    discover_helper_exercise_crates,
    discover_loom_exercise_crates,
    extract_compile_fail_doctests,
)



CFG_TEST_PATH_MOD_RE = re.compile(
    r"#\[path\s*=\s*\"([^\"]+)\"\s*\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*;"
)



def _count_crate_test_functions_by_file(crate_dir: pathlib.Path) -> Dict[str, int]:
    """Map each `src/**/*.rs` and `tests/**/*.rs` relative POSIX path to its test attribute count."""
    counts: Dict[str, int] = {}
    for subdir_name in ("src", "tests"):
        subdir = crate_dir / subdir_name
        if not subdir.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(subdir):
            if not rs_file.is_file():
                continue
            rs_text = snapshot_read_text(rs_file)
            cleaned = _mask_rust_literals(strip_line_comments(rs_text))
            rel = rs_file.relative_to(crate_dir).as_posix()
            counts[rel] = len(TEST_ATTR_LINE_RE.findall(cleaned))
    return counts



def _resolve_effective_file_test_counts(
    crate_dir: pathlib.Path,
    per_file_counts: Dict[str, int],
) -> Dict[str, Set[int]]:
    """Return acceptable test counts for each file, accounting for `#[path = "..."]` test module delegation."""
    effective: Dict[str, Set[int]] = {
        rel: {count} for rel, count in per_file_counts.items()
    }
    for rel, direct_count in per_file_counts.items():
        rs_file = crate_dir / rel
        if not rs_file.is_file():
            continue
        rs_text = strip_line_comments(snapshot_read_text(rs_file))
        delegated_total = 0
        for m in CFG_TEST_PATH_MOD_RE.finditer(rs_text):
            target_path = (rs_file.parent / m.group(1)).resolve()
            try:
                target_rel = target_path.relative_to(crate_dir.resolve()).as_posix()
            except ValueError:
                continue
            delegated_total += per_file_counts.get(target_rel, 0)
        if delegated_total > 0:
            effective[rel].add(direct_count + delegated_total)
    return effective



def _count_crate_test_functions(crate_dir: pathlib.Path) -> int:
    """Count `#[test]` and path-qualified test attributes across `src/` and `tests/` of an exercise crate."""
    return sum(_count_crate_test_functions_by_file(crate_dir).values())



CHECKLIST_TOTAL_COUNT_RE = re.compile(
    r"^\s*-\s*\[[ xX]\]\s+.*?\bجميع\s+(?:الاختبارات|التمارين)\s+الـ\s*(\d+)\b"
)

INLINE_CONTAINS_TOTAL_RE = re.compile(
    r"\bوتضم\s+(?:\*\*)?(\d+)\s+(?:تمرينًا|تمارين|تمرين|اختبارًا|اختبارات|اختبار)\b"
)

INLINE_SUM_TOTAL_RE = re.compile(r"\bالمجموع\s*:\s*(\d+)\b")

UNIT_INTEGRATION_SUBCOUNT_RE = re.compile(
    r"(?:\(|:\s*)(\d+)\s+وحدة\s+و\s*(\d+)\s+تكامل(?:\s*\)|[،\s]|$)"
)

PAREN_SUBCOUNT_TERM_RE = re.compile(
    r"^\s*(?:\*\*|`)?(\d+)(?:\*\*|`)?\s*(?:"
    r"(?:اختبارًا|اختبارات|اختبار|تمرينًا|تمارين|تمرين|قياسيًا|فحص|وحدة|تكامل)\b"
    r"|(?:`(?:loom|milestone)`|\b(?:loom|milestone)\b)"
    r")"
    r"|^\s*(?:ال)?(?:تمارين|اختبارات)(?:\s+`[^`]+`)?\s+الـ\s*(\d+)\b"
)

PAREN_SUM_PREFIX_RE = re.compile(r"^\s*(?:بمجموع|بإجمالي|مجموع|إجمالي)\s+")

PAREN_DRILLS_TERM_RE = re.compile(r"\bdrills/")

FILE_TEST_SUBCOUNT_CLAIM_RE = re.compile(
    r"(?:"
    r"(?<![\d.])(?:\*\*)?(\d+)(?:\*\*)?\s+(?:اختبارًا|اختبارات|اختبار|تمرينًا|تمارين|تمرين)"
    r"(?:\*\*)?[^،.:\n();+]*?"
    r"|(?:[(،+]\s*|و\s*)(?:\*\*)?(\d+)(?:\*\*)?"
    r")\s+في\s+\[?`(?:(?:\.\./)?exercises/([A-Za-z0-9_-]+)/)?((?:src|tests)/[A-Za-z0-9_/-]+\.rs)`"
)



def _extract_parenthetical_groups(line: str) -> List[str]:
    """Return top-level `(...)` inner substrings on a line."""
    groups: List[str] = []
    depth = 0
    start = -1
    for idx, ch in enumerate(line):
        if ch == "(":
            if depth == 0:
                start = idx + 1
            depth += 1
        elif ch == ")":
            if depth > 0:
                depth -= 1
                if depth == 0 and start != -1:
                    groups.append(line[start:idx])
                    start = -1
    return groups



def _parse_plus_subcount_terms(inner: str) -> Optional[List[int]]:
    """Parse explicit `+`-separated test sub-counts inside a parenthetical breakdown.

    Strips optional colon-delimited labels (without splitting on `::`) and leading Arabic
    sum words (e.g. `بمجموع`). Returns the list of term counts when every `+`-separated
    term resolves to either `drills_compile_and_pass` / a `drills/` breakdown term (1 test)
    or an explicit numeric test count; returns `None` when the parenthetical is not a
    complete numeric breakdown.
    """
    if "+" not in inner:
        return None
    first_plus = inner.find("+")
    colon_matches = list(re.finditer(r"(?<!:):(?!:)", inner[:first_plus]))
    if colon_matches:
        inner = inner[colon_matches[-1].end() :]
    inner = PAREN_SUM_PREFIX_RE.sub("", inner)
    parts = [part.strip() for part in inner.split("+")]
    if len(parts) < 2:
        return None
    counts: List[int] = []
    for part in parts:
        m = PAREN_SUBCOUNT_TERM_RE.match(part)
        if m:
            val_str = m.group(1) or m.group(2)
            if val_str is None:
                return None
            counts.append(int(val_str))
            continue
        if "drills_compile_and_pass" in part or PAREN_DRILLS_TERM_RE.search(part):
            counts.append(1)
            continue
        return None
    return counts



def verify_exercise_test_counts(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify declared exercise counts in `exercises/README.md` and `level-NN-*/README.md` match disk test counts."""
    exercises_dir = repo_root / "exercises"
    members = _parse_workspace_members(exercises_dir / "Cargo.toml")
    if not members:
        return

    exercises_readme = exercises_dir / "README.md"
    exercises_readme_lines = (
        snapshot_read_text(exercises_readme).splitlines()
        if exercises_readme.is_file()
        else []
    )

    level_readmes_by_num: Dict[str, pathlib.Path] = {}
    for lvl_readme in sorted(repo_root.glob("level-*/README.md")):
        if not lvl_readme.is_file():
            continue
        m = LEVEL_DIR_NUM_RE.match(lvl_readme.parent.name)
        if m:
            level_readmes_by_num[f"{int(m.group(1)):02d}"] = lvl_readme

    for member in members:
        if "/" in member:
            continue
        crate_dir = exercises_dir / member
        if not (crate_dir / "Cargo.toml").is_file():
            continue
        per_file_counts = _count_crate_test_functions_by_file(crate_dir)
        effective_file_counts = _resolve_effective_file_test_counts(
            crate_dir, per_file_counts
        )
        actual_count = sum(per_file_counts.values())

        if exercises_readme_lines:
            crate_row = next(
                (
                    line
                    for line in exercises_readme_lines
                    if line.lstrip().startswith("|")
                    and re.search(rf"\b{re.escape(member)}\b", line)
                ),
                None,
            )
            if crate_row is not None:
                count_m = ARABIC_EXERCISE_COUNT_RE.search(crate_row)
                if not count_m:
                    errors.append(
                        f"exercises/README.md: exercise-count lint: missing declared test count "
                        f"for '{member}' (expected {actual_count})"
                    )
                else:
                    declared = int(count_m.group(1))
                    if declared != actual_count:
                        errors.append(
                            f"exercises/README.md: exercise-count lint: declared test count for "
                            f"'{member}' ({declared}) does not match #[test] count on disk ({actual_count})"
                        )
                    if ADDITIVE_AFTER_COUNT_RE.match(
                        crate_row[count_m.end() :]
                    ) or ADDITIVE_CLAUSE_LINE_RE.search(crate_row):
                        errors.append(
                            f"exercises/README.md: exercise-count lint: additive test-count phrasing for "
                            f"'{member}' implies tests beyond total ({declared}); state clearly that the "
                            "total includes drills and milestone tests"
                        )
                for unit_int_m in UNIT_INTEGRATION_SUBCOUNT_RE.finditer(crate_row):
                    sub_total = int(unit_int_m.group(1)) + int(unit_int_m.group(2))
                    if sub_total != actual_count:
                        errors.append(
                            f"exercises/README.md: exercise-count lint: parenthetical sub-count sum "
                            f"for '{member}' ({unit_int_m.group(1)} + {unit_int_m.group(2)} = {sub_total}) "
                            f"does not match #[test] count on disk ({actual_count})"
                        )
                for inner in _extract_parenthetical_groups(crate_row):
                    sub_terms = _parse_plus_subcount_terms(inner)
                    if sub_terms is not None and sum(sub_terms) != actual_count:
                        expr = " + ".join(str(v) for v in sub_terms)
                        errors.append(
                            f"exercises/README.md: exercise-count lint: parenthetical sub-count sum "
                            f"for '{member}' ({expr} = {sum(sub_terms)}) does not match #[test] count "
                            f"on disk ({actual_count})"
                        )

        lvl_m = EX_CRATE_LEVEL_RE.match(member)
        if not lvl_m:
            continue
        lvl_readme = level_readmes_by_num.get(lvl_m.group(1))
        if lvl_readme is None:
            continue
        lvl_rel = lvl_readme.relative_to(repo_root).as_posix()
        lvl_text = snapshot_read_text(lvl_readme)
        heading_m = re.search(r"^###\s+مختبر البداية العملي[^\n]*", lvl_text, re.M)
        if not heading_m:
            errors.append(
                f"{lvl_rel}: exercise-count lint: missing '### مختبر البداية العملي' heading "
                f"for '{member}' (expected {actual_count})"
            )
            continue
        count_m = ARABIC_EXERCISE_COUNT_RE.search(heading_m.group(0))
        if not count_m:
            errors.append(
                f"{lvl_rel}: exercise-count lint: missing declared test count in exercises heading "
                f"for '{member}' (expected {actual_count})"
            )
        else:
            declared = int(count_m.group(1))
            if declared != actual_count:
                errors.append(
                    f"{lvl_rel}: exercise-count lint: declared test count for '{member}' "
                    f"({declared}) does not match #[test] count on disk ({actual_count})"
                )

        for line_no, line in strip_fenced_blocks_for_links(lvl_text):
            checklist_m = CHECKLIST_TOTAL_COUNT_RE.search(line)
            if checklist_m:
                checklist_declared = int(checklist_m.group(1))
                if checklist_declared != actual_count:
                    errors.append(
                        f"{lvl_rel}:{line_no}: exercise-count lint: checklist total for '{member}' "
                        f"({checklist_declared}) does not match #[test] count on disk ({actual_count})"
                    )

            is_lab_heading = bool(re.match(r"^\s*###\s+مختبر البداية العملي", line))
            mentions_member = bool(re.search(rf"\b{re.escape(member)}\b", line))
            if mentions_member:
                sum_m = INLINE_SUM_TOTAL_RE.search(line)
                if sum_m:
                    sum_declared = int(sum_m.group(1))
                    if sum_declared != actual_count:
                        errors.append(
                            f"{lvl_rel}:{line_no}: exercise-count lint: declared total for '{member}' "
                            f"({sum_declared}) does not match #[test] count on disk ({actual_count})"
                        )
                else:
                    contains_m = INLINE_CONTAINS_TOTAL_RE.search(line)
                    if contains_m:
                        inline_declared = int(contains_m.group(1))
                        if inline_declared != actual_count:
                            errors.append(
                                f"{lvl_rel}:{line_no}: exercise-count lint: declared body total for "
                                f"'{member}' ({inline_declared}) does not match #[test] count on disk "
                                f"({actual_count})"
                            )

                for unit_int_m in UNIT_INTEGRATION_SUBCOUNT_RE.finditer(line):
                    sub_total = int(unit_int_m.group(1)) + int(unit_int_m.group(2))
                    if sub_total != actual_count:
                        errors.append(
                            f"{lvl_rel}:{line_no}: exercise-count lint: parenthetical sub-count sum "
                            f"for '{member}' ({unit_int_m.group(1)} + {unit_int_m.group(2)} = {sub_total}) "
                            f"does not match #[test] count on disk ({actual_count})"
                        )

            if mentions_member or checklist_m or is_lab_heading:
                for inner in _extract_parenthetical_groups(line):
                    sub_terms = _parse_plus_subcount_terms(inner)
                    if sub_terms is not None and sum(sub_terms) != actual_count:
                        expr = " + ".join(str(v) for v in sub_terms)
                        errors.append(
                            f"{lvl_rel}:{line_no}: exercise-count lint: parenthetical sub-count sum "
                            f"for '{member}' ({expr} = {sum(sub_terms)}) does not match #[test] count "
                            f"on disk ({actual_count})"
                        )

            for file_claim_m in FILE_TEST_SUBCOUNT_CLAIM_RE.finditer(line):
                claimed_crate = file_claim_m.group(3)
                if claimed_crate is not None and claimed_crate != member:
                    continue
                rel_path = file_claim_m.group(4)
                if rel_path not in effective_file_counts:
                    continue
                claimed_count = int(file_claim_m.group(1) or file_claim_m.group(2))
                allowed_counts = effective_file_counts[rel_path]
                if claimed_count not in allowed_counts:
                    expected_display = max(allowed_counts)
                    errors.append(
                        f"{lvl_rel}:{line_no}: exercise-count lint: declared per-file test count "
                        f"for '{member}/{rel_path}' ({claimed_count}) does not match test count "
                        f"on disk ({expected_display})"
                    )

            if not (
                mentions_member
                or "milestone.rs" in line
                or "drills/" in line
            ):
                continue
            has_additive_clause = bool(ADDITIVE_CLAUSE_LINE_RE.search(line))
            has_additive_after_total = any(
                int(m.group(1)) == actual_count
                and ADDITIVE_AFTER_COUNT_RE.match(line[m.end() :])
                for m in ARABIC_EXERCISE_COUNT_RE.finditer(line)
            )
            if has_additive_clause or has_additive_after_total:
                errors.append(
                    f"{lvl_rel}:{line_no}: exercise-count lint: additive test-count phrasing for "
                    f"'{member}' implies tests beyond total ({actual_count}); state clearly that the "
                    "total includes drills and milestone tests"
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



def verify_starter_tests_fail(
    repo_root: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool = False,
) -> None:
    """Verify every starter crate in `exercises/` compiles its tests and produces 0 passing tests,
    while running helper crates (`[package.metadata.rl] role = "helper"`) directly expecting exit 0."""
    exercises_dir = repo_root / "exercises"
    exercises_manifest = exercises_dir / "Cargo.toml"
    if not exercises_manifest.is_file():
        return

    helper_crates = discover_helper_exercise_crates(repo_root)
    has_lockfile = (exercises_dir / "Cargo.lock").is_file()

    for helper_pkg, _helper_manifest in helper_crates:
        helper_cmd = ["cargo", "test"]
        if has_lockfile:
            helper_cmd.append("--locked")
        helper_cmd.extend(
            [
                "--manifest-path",
                str(exercises_manifest),
                "-p",
                helper_pkg,
            ]
        )
        try:
            helper_comp = subprocess.run(
                helper_cmd, capture_output=True, text=True, timeout=300
            )
        except subprocess.TimeoutExpired:
            errors.append(
                f"exercises/Cargo.toml: helper-crate lint ({helper_pkg}): "
                "cargo test timed out after 300s"
            )
            continue
        if helper_comp.returncode != 0:
            detail = first_diagnostic_line(helper_comp.stderr or helper_comp.stdout)
            errors.append(
                f"exercises/Cargo.toml: helper-crate lint ({helper_pkg}): "
                f"helper crate tests failed (exit {helper_comp.returncode}: {detail})"
            )
        elif verbose:
            print(f"  [OK helper-crate] exercises/Cargo.toml ({helper_pkg}): tests passed")

    cmd = ["cargo", "test"]
    if has_lockfile:
        cmd.append("--locked")
    cmd.extend(
        [
            "--manifest-path",
            str(exercises_manifest),
            "--workspace",
            "--all-features",
            "--tests",
            "--no-fail-fast",
        ]
    )
    for helper_pkg, _helper_manifest in helper_crates:
        cmd.extend(["--exclude", helper_pkg])

    try:
        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        errors.append(
            "exercises/Cargo.toml: starter-fail lint: cargo test timed out after 300s"
        )
        return

    summary = parse_cargo_test_output(comp.stdout, comp.stderr)
    if summary.compile_error:
        detail = first_diagnostic_line(comp.stderr or comp.stdout)
        errors.append(
            f"exercises/Cargo.toml: starter-fail lint: starter test compilation failed ({detail})"
        )
        return

    if summary.summaries_found == 0 or (summary.passed + summary.failed) == 0:
        detail = first_diagnostic_line(comp.stderr or comp.stdout)
        errors.append(
            "exercises/Cargo.toml: starter-fail lint: zero starter tests discovered "
            f"({detail})"
        )
        return

    if summary.passed > 0 or summary.passing_tests:
        preview = ", ".join(summary.passing_tests[:10])
        if len(summary.passing_tests) > 10:
            preview += f", ... (+{len(summary.passing_tests) - 10} more)"
        names_note = f" [{preview}]" if preview else ""
        errors.append(
            f"exercises/Cargo.toml: starter-fail lint: expected 0 passing starter tests, "
            f"but {summary.passed} passed{names_note}"
        )
        return

    if comp.returncode == 0:
        errors.append(
            "exercises/Cargo.toml: starter-fail lint: cargo test unexpectedly exited with "
            "status 0 (expected all starter tests to fail)"
        )
        return

    stats.starter_tests_failed = summary.failed
    if verbose:
        print(
            f"  [OK starter-fail] exercises/Cargo.toml: "
            f"0 passed, {summary.failed} failed across {summary.summaries_found} test target(s)"
        )

    loom_crates = discover_loom_exercise_crates(repo_root)
    if not loom_crates:
        return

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
        if (exercises_dir / "Cargo.lock").is_file():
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
            # Loom panicking inside `todo!()` unwind cleanup can abort the test runner
            # with SIGABRT before libtest prints a summary line. Discover the compiled
            # loom tests via `--list` and verify each fails individually via `--exact`.
            if loom_comp.returncode != 0:
                list_cmd = [*loom_cmd, "--", "--list"]
                try:
                    list_comp = subprocess.run(
                        list_cmd,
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
                    continue
                listed_all = re.findall(r"^([^\s:][^\n]*?): test$", list_comp.stdout, re.MULTILINE)
                loom_test_names = [t for t in listed_all if "loom" in t.lower()] or listed_all
                if list_comp.returncode == 0 and loom_test_names:
                    pkg_failed = 0
                    pkg_passing: List[str] = []
                    for test_name in loom_test_names:
                        exact_cmd = [*loom_cmd, "--", "--exact", test_name]
                        try:
                            t_comp = subprocess.run(
                                exact_cmd,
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
                        continue
                    if pkg_failed > 0:
                        total_loom_failed += pkg_failed
                        if verbose:
                            print(
                                f"  [OK starter-fail cfg(loom)] exercises/Cargo.toml -p {pkg_name}: "
                                f"0 passed, {pkg_failed} failed (per-test verification)"
                            )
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



# ---------------------------------------------------------------------------
# Wave 2 Permanent Anti-Regression Guardrails
# ---------------------------------------------------------------------------

_WAVE2_SEALED_MOD_RE = re.compile(r"\bmod\s+(?:sealed|private)\b")

_WAVE2_SEALED_TRAIT_RE = re.compile(
    r"\bpub\s+trait\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*<[^>{;]*>)?\s*:[^{;]*\bSealed\b"
)

_WAVE2_GENERIC_STRUCT_HEAD_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)\s*<"
)



def _extract_typestate_symbols_in_source(masked_code: str) -> List[str]:
    """Return sorted typestate trait/struct names defined in `masked_code`.

    Detects:
      1. Sealed typestate / capability traits (`mod sealed`/`mod private` +
         `pub trait ...: ...Sealed`).
      2. Generic typestate state-machine structs (`struct Foo<..., S: ...State>`
         or `struct Foo<..., S: sealed::Sealed>` including `where`-clause bounds).
    """
    symbols: Set[str] = set()
    has_sealed_mod = bool(_WAVE2_SEALED_MOD_RE.search(masked_code))
    if has_sealed_mod:
        for m in _WAVE2_SEALED_TRAIT_RE.finditer(masked_code):
            symbols.add(m.group(1))

    for m in _WAVE2_GENERIC_STRUCT_HEAD_RE.finditer(masked_code):
        struct_name = m.group(1)
        lt_idx = m.end() - 1
        gt_idx = _find_matching_angle(masked_code, lt_idx)
        if gt_idx is None:
            continue
        generic_params = masked_code[lt_idx + 1 : gt_idx]
        # Scan up to the struct body delimiter (`{`, `;`, or `(`) to capture optional `where` clauses.
        tail_end = len(masked_code)
        for delim in ("{", ";", "("):
            idx = masked_code.find(delim, gt_idx + 1)
            if idx != -1 and idx < tail_end:
                tail_end = idx
        where_tail = masked_code[gt_idx + 1 : tail_end]
        if _WAVE2_STATE_BOUND_RE.search(generic_params) or _WAVE2_STATE_BOUND_RE.search(
            where_tail
        ):
            symbols.add(struct_name)

    return sorted(symbols)



def verify_exercise_typestate_compile_fail_coverage(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Require pinned `compile_fail,E####` doctests for every exercise typestate source file.

    Automatically discovers every `exercises/ex-*/src/**/*.rs` file defining a sealed
    typestate / capability trait (`mod sealed`/`mod private` + `pub trait ...: ...Sealed`)
    or generic typestate state-machine struct (`struct Foo<S: ...State>`), and verifies
    that the file (or its parent exercise crate's `src/lib.rs` public docs referencing
    the detected symbol) contains at least one pinned `compile_fail,E####` doctest.
    """
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return

    lib_doctest_cache: Dict[pathlib.Path, List[CompileFailDoctest]] = {}

    for rs_file in sorted(exercises_dir.glob("ex-*/src/**/*.rs")):
        if not rs_file.is_file():
            continue
        rel = rs_file.relative_to(repo_root)
        if any(part in ("target", ".git") for part in rel.parts):
            continue

        text = snapshot_read_text(rs_file)
        masked = lex_rust2024_via_audit(text).masked_code
        typestate_symbols = _extract_typestate_symbols_in_source(masked)
        if not typestate_symbols:
            continue

        file_coded = [
            dt for dt in extract_compile_fail_doctests(rs_file, text) if dt.expected_codes
        ]
        if file_coded:
            continue

        # Fallback: check parent exercise crate's `src/lib.rs` public docs for a pinned
        # `compile_fail,E####` doctest that references at least one detected symbol.
        crate_dir = repo_root / rel.parts[0] / rel.parts[1]
        lib_rs = crate_dir / "src" / "lib.rs"
        covered_in_lib = False
        if lib_rs.is_file() and lib_rs.resolve() != rs_file.resolve():
            if lib_rs not in lib_doctest_cache:
                lib_text = snapshot_read_text(lib_rs)
                lib_doctest_cache[lib_rs] = [
                    dt
                    for dt in extract_compile_fail_doctests(lib_rs, lib_text)
                    if dt.expected_codes
                ]
            sym_re = re.compile(
                r"\b(?:" + "|".join(re.escape(sym) for sym in typestate_symbols) + r")\b"
            )
            for dt in lib_doctest_cache[lib_rs]:
                if sym_re.search(dt.body):
                    covered_in_lib = True
                    break

        if not covered_in_lib:
            syms_fmt = ", ".join(f"`{sym}`" for sym in typestate_symbols)
            errors.append(
                f"{rel.as_posix()}:1: exercise-typestate-compile-fail lint: defines sealed "
                f"typestate/capability symbol(s) {syms_fmt} without any pinned "
                "`/// ```compile_fail,E####` doctest in this file (or referencing it in "
                "the crate's `src/lib.rs` docs); add at least one pinned `compile_fail,E####` "
                "doctest proving invalid transitions (`E0599`), encapsulation (`E0451`/`E0423`), "
                "or trait sealing (`E0277`)"
            )



_WAVE2_DRILL_GIVEAWAY_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"خطأ\s+مقصود|مقصود\s*:"),
        "explicit Arabic intentional-error giveaway marker (`خطأ مقصود` / `مقصود:`)",
    ),
    (
        re.compile(r"\b(?:TODO|FIXME)\s*:"),
        "explicit `TODO:` / `FIXME:` fix recipe marker",
    ),
)


_WAVE2_DRILL_FIX_SYNTAX_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\bwhere\s+Self\s*:\s*Sized\b"),
        "verbatim Rust fix syntax `where Self: Sized`",
    ),
    (
        re.compile(r"\bPhantomData\s*<\s*fn\s*\("),
        "verbatim Rust fix syntax `PhantomData<fn(...)>`",
    ),
    (
        re.compile(r"\bfor\s*<\s*'[A-Za-z_][A-Za-z0-9_]*"),
        "verbatim HRTB fix syntax `for<'...>`",
    ),
    (
        re.compile(r"\bimpl\s+Iterator\b"),
        "verbatim Rust fix syntax `impl Iterator`",
    ),
    (
        re.compile(r"\bCow::Borrowed\b"),
        "verbatim Rust fix syntax `Cow::Borrowed`",
    ),
    (
        re.compile(r"\b(?:std::)?thread::scope\b"),
        "verbatim Rust fix syntax `thread::scope`",
    ),
    (
        re.compile(r"\b(?:std::)?pin::pin!\b"),
        "verbatim Rust fix syntax `pin::pin!`",
    ),
    (
        re.compile(r"\bread_unaligned\b|\baddr_of!\b"),
        "verbatim Rust fix syntax `read_unaligned` / `addr_of!`",
    ),
    (
        re.compile(r"\bimpl\s+From\s*<|\bFrom\s*<\s*ParseIntError\s*>"),
        "verbatim Rust fix syntax `impl From<...>`",
    ),
)


_WAVE2_DRILL_REPR_ATTR_RE = re.compile(r"#\[\s*repr\s*\([^)\]]*\)\s*\]|#\[\s*repr\s*\(")

_WAVE2_DRILL_UNSAFE_ATTR_RE = re.compile(r"#\[\s*unsafe\s*\([^)\]]*\)\s*\]|#\[\s*unsafe\s*\(")

_WAVE2_SAFETY_COMMENT_RE = re.compile(r"^//\s*SAFETY\s*:", re.IGNORECASE)

_WAVE2_SAFETY_DOC_HEADING_RE = re.compile(r"^///\s*#\s*Safety\b", re.IGNORECASE)

_WAVE2_DOC_HEADING_RE = re.compile(r"^///\s*#")



def _normalize_rust_attr(raw_attr: str) -> str:
    return re.sub(r"\s+", " ", raw_attr).strip()



def verify_drill_comment_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Scan authentic comment spans in `exercises/ex-*/drills/*.rs` for solution spoilers.

    Uses `lex_rust2024_via_audit(src).comment_spans` so string literals and code are never
    misclassified. Allows pinned `E####` error-code headers in `//!` comments, neutral
    problem goals/invariants, and `/// # Safety` / `// SAFETY:` comments, while rejecting
    explicit giveaway markers (`خطأ مقصود`, `مقصود:`, `TODO:`/`FIXME:`) and verbatim Rust
    fix syntax (`where Self: Sized`, `PhantomData<fn(...)>`, `for<'...>`, `impl Iterator`,
    `Cow::Borrowed`, unpresent `#[repr(...)]`/`#[unsafe(...)]`, etc.).
    """
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return

    for drill_path in sorted(exercises_dir.glob("ex-*/drills/*.rs")):
        if not drill_path.is_file():
            continue
        rel = drill_path.relative_to(repo_root).as_posix()
        src = snapshot_read_text(drill_path)
        lex = lex_rust2024_via_audit(src)

        code_attrs = {
            _normalize_rust_attr(src[s:e])
            for s, e in lex.attr_spans
        }

        in_safety_doc_section = False
        last_doc_line = -1

        for span in lex.comment_spans:
            text = span.text
            stripped = text.strip()
            is_inner_doc = stripped.startswith("//!")
            is_outer_doc = stripped.startswith("///") and not stripped.startswith("////")

            # Track contiguous `/// # Safety` documentation sections.
            if is_outer_doc:
                if span.line_no != last_doc_line + 1:
                    in_safety_doc_section = False
                if _WAVE2_SAFETY_DOC_HEADING_RE.match(stripped):
                    in_safety_doc_section = True
                elif _WAVE2_DOC_HEADING_RE.match(stripped):
                    in_safety_doc_section = False
                last_doc_line = span.line_no
            else:
                in_safety_doc_section = False
                last_doc_line = -1

            # 1. Explicit giveaway markers are forbidden in every comment span.
            giveaway_hit = False
            for pat, desc in _WAVE2_DRILL_GIVEAWAY_PATTERNS:
                if pat.search(text):
                    errors.append(
                        f"{rel}:{span.line_no}: drill-comment anti-spoiler lint: comment "
                        f"contains {desc}; state only the pinned E#### code and neutral "
                        "problem goal without giving away the bug location or fix recipe"
                    )
                    giveaway_hit = True
                    break
            if giveaway_hit:
                continue

            # Allow neutral `/// # Safety` doc sections and `// SAFETY:` justifications.
            if in_safety_doc_section or _WAVE2_SAFETY_COMMENT_RE.match(stripped):
                continue

            # 2. Verbatim Rust fix-syntax spoilers.
            syntax_hit = False
            for pat, desc in _WAVE2_DRILL_FIX_SYNTAX_PATTERNS:
                if pat.search(text):
                    errors.append(
                        f"{rel}:{span.line_no}: drill-comment anti-spoiler lint: comment "
                        f"prescribes {desc}; describe the requirement or invariant without "
                        "printing the verbatim Rust fix syntax"
                    )
                    syntax_hit = True
                    break
            if syntax_hit:
                continue

            # 3. Attribute fix syntax (`#[repr(...)]` / `#[unsafe(...)]`):
            #    allow mentioning an attribute in `//!` ONLY if that exact attribute is
            #    already present in the drill's starter code (describing the problem setup).
            for attr_re, label in (
                (_WAVE2_DRILL_REPR_ATTR_RE, "#[repr(...)]"),
                (_WAVE2_DRILL_UNSAFE_ATTR_RE, "#[unsafe(...)]"),
            ):
                for attr_m in attr_re.finditer(text):
                    norm = _normalize_rust_attr(attr_m.group(0))
                    if is_inner_doc and norm in code_attrs:
                        continue
                    errors.append(
                        f"{rel}:{span.line_no}: drill-comment anti-spoiler lint: comment "
                        f"prescribes verbatim attribute fix syntax `{label}`; describe the "
                        "ABI or Rust 2024 requirement without printing the exact attribute"
                    )
                    break



def verify_ex05_module_readme_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure every `pub mod <name>;` in `exercises/ex-05-web-db/src/lib.rs` is listed in `level-05-web-and-databases/README.md`."""
    ex05_lib = repo_root / "exercises" / "ex-05-web-db" / "src" / "lib.rs"
    lvl5_readme = repo_root / "level-05-web-and-databases" / "README.md"
    if not ex05_lib.is_file() or not lvl5_readme.is_file():
        return
    sym_idx = get_rust_symbol_index(ex05_lib)
    readme_text = snapshot_read_text(lvl5_readme)
    for mod_item in sym_idx.mods:
        if mod_item.visibility != "pub" or mod_item.in_cfg_test or mod_item.in_fn_body:
            continue
        mod_name = mod_item.name
        if not re.search(rf"\b{re.escape(mod_name)}\b", readme_text):
            errors.append(
                "level-05-web-and-databases/README.md: index-parity lint: module "
                f"'{mod_name}' from exercises/ex-05-web-db/src/lib.rs is not listed in "
                "level-05-web-and-databases/README.md"
            )



def collect_exercise_todo_free_fns(
    exercise_src_dir: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
) -> Dict[str, str]:
    """Collect top-level free `pub fn` stubs from `exercise_src_dir/**/*.rs`.

    Matches functions whose body contains `todo!(` or an explicit broken-stub comment marker.
    Ignores methods inside `impl`, `trait`, or nested `mod` blocks as well as helper
    functions that are already implemented.
    Returns a mapping of `{fn_name: source_path_str}`.
    """
    stubs: Dict[str, str] = {}
    if not exercise_src_dir.is_dir():
        return stubs

    for rs_file in snapshot_iter_rs_files(exercise_src_dir):
        if not rs_file.is_file():
            continue
        rel = (
            rs_file.relative_to(repo_root).as_posix()
            if repo_root is not None
            else rs_file.as_posix()
        )
        raw_text = snapshot_read_text(rs_file)
        insp = inspect_exercise_via_audit(raw_text)
        raw_stubs = insp.get("todo_free_fns", [])
        if isinstance(raw_stubs, list):
            for fn_name in raw_stubs:
                if isinstance(fn_name, str):
                    stubs[fn_name] = rel
    return stubs


def extract_free_fn_definitions(code: str) -> Set[str]:
    """Extract free `fn <name>` definitions from Rust code, ignoring `impl`/`trait` methods."""
    insp = inspect_exercise_via_audit(code)
    raw_fns = insp.get("free_fns", [])
    return {fn for fn in raw_fns if isinstance(fn, str)} if isinstance(raw_fns, list) else set()



def discover_anti_spoiler_level_mappings(
    repo_root: pathlib.Path,
    errors: Optional[List[str]] = None,
) -> List[Tuple[str, str]]:
    """Deterministically pair every `level-NN-*` directory with `exercises/ex-NN-*/src`.

    Reports an error (when `errors` is provided) if duplicate level numbers exist,
    if a `level-NN-*` directory has no matching `exercises/ex-NN-*` crate, if an
    `exercises/ex-NN-*` crate has no matching `level-NN-*` directory, or if a paired
    exercise crate lacks a `src/` directory.
    """
    level_dirs: Dict[str, List[pathlib.Path]] = {}
    for entry in sorted(repo_root.iterdir()):
        if not entry.is_dir():
            continue
        m = ANTI_SPOILER_LEVEL_DIR_RE.match(entry.name)
        if m is not None:
            level_dirs.setdefault(m.group(1), []).append(entry)

    exercise_dirs: Dict[str, List[pathlib.Path]] = {}
    exercises_root = repo_root / "exercises"
    if exercises_root.is_dir():
        for entry in sorted(exercises_root.iterdir()):
            if not entry.is_dir():
                continue
            m = ANTI_SPOILER_EXERCISE_DIR_RE.match(entry.name)
            if m is not None:
                exercise_dirs.setdefault(m.group(1), []).append(entry)

    all_nums = sorted(set(level_dirs.keys()) | set(exercise_dirs.keys()))
    mappings: List[Tuple[str, str]] = []
    for num in all_nums:
        lvl_list = level_dirs.get(num, [])
        ex_list = exercise_dirs.get(num, [])
        if len(lvl_list) > 1:
            if errors is not None:
                names = ", ".join(p.name for p in lvl_list)
                errors.append(
                    f"anti-spoiler lint: duplicate level-{num}-* directories found: {names}"
                )
            continue
        if len(ex_list) > 1:
            if errors is not None:
                names = ", ".join(f"exercises/{p.name}" for p in ex_list)
                errors.append(
                    f"anti-spoiler lint: duplicate exercises/ex-{num}-* directories found: {names}"
                )
            continue
        if lvl_list and not ex_list:
            if errors is not None:
                errors.append(
                    f"{lvl_list[0].name}: anti-spoiler lint: level directory has no matching "
                    f"exercises/ex-{num}-* crate"
                )
            continue
        if ex_list and not lvl_list:
            if errors is not None:
                errors.append(
                    f"exercises/{ex_list[0].name}: anti-spoiler lint: exercise crate has no matching "
                    f"level-{num}-* directory"
                )
            continue
        lvl_dir = lvl_list[0]
        ex_dir = ex_list[0]
        ex_src = ex_dir / "src"
        if not ex_src.is_dir():
            if errors is not None:
                errors.append(
                    f"exercises/{ex_dir.name}: anti-spoiler lint: paired exercise crate is missing "
                    "its src/ directory"
                )
            continue
        mappings.append((lvl_dir.name, f"exercises/{ex_dir.name}/src"))
    return mappings



def collect_exercise_todo_impl_methods(
    exercise_src_dir: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
) -> Dict[Tuple[str, str], str]:
    """Collect top-level `impl` method stubs containing `todo!(` or a broken-stub marker from `exercise_src_dir/**/*.rs`.

    Covers both inherent `impl Type` and trait `impl Trait for Type` blocks at top level.
    Returns a mapping of `{(TypeName, method_name): source_path_str}`.
    """
    stubs: Dict[Tuple[str, str], str] = {}
    if not exercise_src_dir.is_dir():
        return stubs

    for rs_file in snapshot_iter_rs_files(exercise_src_dir):
        if not rs_file.is_file():
            continue
        rel = (
            rs_file.relative_to(repo_root).as_posix()
            if repo_root is not None
            else rs_file.as_posix()
        )
        raw_text = snapshot_read_text(rs_file)
        insp = inspect_exercise_via_audit(raw_text)
        raw_pairs = insp.get("todo_impl_methods", [])
        if isinstance(raw_pairs, list):
            for pair in raw_pairs:
                if (
                    isinstance(pair, list)
                    and len(pair) == 2
                    and isinstance(pair[0], str)
                    and isinstance(pair[1], str)
                ):
                    stubs[(pair[0], pair[1])] = rel
    return stubs


def extract_impl_method_definitions(code: str) -> Set[Tuple[str, str]]:
    """Extract `(TypeName, method_name)` definitions from `impl` blocks in Rust code."""
    insp = inspect_exercise_via_audit(code)
    raw_pairs = insp.get("impl_methods", [])
    out: Set[Tuple[str, str]] = set()
    if isinstance(raw_pairs, list):
        for pair in raw_pairs:
            if (
                isinstance(pair, list)
                and len(pair) == 2
                and isinstance(pair[0], str)
                and isinstance(pair[1], str)
            ):
                out.add((pair[0], pair[1]))
    return out


def collect_exercise_todo_trait_methods(
    exercise_src_dir: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
) -> Dict[Tuple[str, str], str]:
    """Collect top-level `trait` default method stubs containing `todo!(` or a broken-stub marker."""
    stubs: Dict[Tuple[str, str], str] = {}
    if not exercise_src_dir.is_dir():
        return stubs

    for rs_file in snapshot_iter_rs_files(exercise_src_dir):
        if not rs_file.is_file():
            continue
        rel = (
            rs_file.relative_to(repo_root).as_posix()
            if repo_root is not None
            else rs_file.as_posix()
        )
        raw_text = snapshot_read_text(rs_file)
        insp = inspect_exercise_via_audit(raw_text)
        raw_pairs = insp.get("todo_trait_methods", [])
        if isinstance(raw_pairs, list):
            for pair in raw_pairs:
                if (
                    isinstance(pair, list)
                    and len(pair) == 2
                    and isinstance(pair[0], str)
                    and isinstance(pair[1], str)
                ):
                    stubs[(pair[0], pair[1])] = rel
    return stubs


def extract_trait_method_definitions(code: str) -> Set[Tuple[str, str]]:
    """Extract `(TraitName, method_name)` definitions from `trait` blocks and `impl Trait for Type` blocks."""
    insp = inspect_exercise_via_audit(code)
    raw_pairs = insp.get("trait_methods", [])
    out: Set[Tuple[str, str]] = set()
    if isinstance(raw_pairs, list):
        for pair in raw_pairs:
            if (
                isinstance(pair, list)
                and len(pair) == 2
                and isinstance(pair[0], str)
                and isinstance(pair[1], str)
            ):
                out.add((pair[0], pair[1]))
    return out



_GENERIC_IMPL_METHOD_NAMES: FrozenSet[str] = frozenset(
    {
        "new",
        "default",
        "len",
        "is_empty",
        "get",
        "set",
        "push",
        "pop",
        "read",
        "write",
        "poll",
        "drop",
        "clone",
        "fmt",
        "from",
        "into",
        "try_from",
        "build",
        "run",
        "start",
        "stop",
        "close",
        "clear",
        "count",
        "current",
        "max",
        "min",
        "next",
        "send",
        "recv",
        "call",
        "parse",
        "verify",
        "encode",
        "decode",
        "hash",
        "sign",
        "open",
        "load",
        "store",
        "update",
        "insert",
        "remove",
        "contains",
        "take",
        "into_inner",
        "as_str",
        "as_bytes",
        "remaining",
        "status",
        "value",
        "inner",
        "acquire",
        "release",
        "try_acquire",
        "available_permits",
        "active",
        "apply",
        "tick",
        "step",
        "reset",
        "flush",
        "commit",
        "rollback",
        "lock",
        "unlock",
        "wait",
        "notify",
        "main",
    }
)

_STRUCT_DEF_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Z][A-Za-z0-9_]*)\b")


def _extract_challenge_line_ranges(text: str) -> List[Tuple[int, int]]:
    """Return 1-based `[start, end)` line ranges for `## تحدي` sections in a lesson."""
    lines = text.splitlines()
    ranges: List[Tuple[int, int]] = []
    start: Optional[int] = None
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line_no, line in enumerate(lines, 1):
        if not in_fence:
            opened = _parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                continue
            if _CHALLENGE_HEADING_RE.match(line):
                if start is not None:
                    ranges.append((start, line_no))
                start = line_no
            elif start is not None and _CHALLENGE_NEXT_SECTION_RE.match(line):
                ranges.append((start, line_no))
                start = None
        else:
            if _is_fence_close(line, fence_char, fence_len):
                in_fence = False
    if start is not None:
        ranges.append((start, len(lines) + 1))
    return ranges


def _collect_drill_target_symbols(
    drills_dir: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Collect top-level `pub fn` and `pub struct` names from `drills/*.rs`."""
    drill_fns: Dict[str, str] = {}
    drill_structs: Dict[str, str] = {}
    if not drills_dir.is_dir():
        return drill_fns, drill_structs
    for rs_file in sorted(drills_dir.glob("*.rs")):
        if not rs_file.is_file():
            continue
        rel = (
            rs_file.relative_to(repo_root).as_posix()
            if repo_root is not None
            else rs_file.as_posix()
        )
        sym_idx = get_rust_symbol_index(rs_file)
        for fn in sym_idx.functions:
            if fn.visibility.startswith("pub") and not fn.in_fn_body:
                if fn.name not in _GENERIC_IMPL_METHOD_NAMES:
                    drill_fns[fn.name] = rel
        for st in sym_idx.structs:
            if st.visibility.startswith("pub") and not st.in_fn_body and st.name and st.name[0].isupper():
                drill_structs[st.name] = rel
    return drill_fns, drill_structs


def verify_lesson_exercise_anti_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
    level_mappings: Optional[Sequence[Tuple[str, str]]] = None,
) -> None:
    """Fail if any positive fenced `rust` block in level lessons defines an unsolved
    exercise stub (a top-level free `pub fn`, a type-qualified `impl` method, or a
    trait-qualified `trait` method containing `todo!(` or an explicit broken-stub marker)
    from that level's exercise crate, or if a lesson challenge block mirrors exercise
    `impl` method names or `drills/*.rs` target symbols.

    Auto-discovers all `level-NN-*` <-> `exercises/ex-NN-*/src` pairs when
    `level_mappings` is None, reporting any unpaired level or exercise crate.
    Exempts near-miss blocks (`compile_fail` / `runtime_fail`) and unrelated types/traits.
    """
    if level_mappings is None:
        resolved_mappings: Sequence[Tuple[str, str]] = discover_anti_spoiler_level_mappings(
            repo_root, errors
        )
    else:
        resolved_mappings = level_mappings

    for level_dir_rel, exercise_src_rel in resolved_mappings:
        level_dir = repo_root / level_dir_rel
        exercise_src_dir = repo_root / exercise_src_rel
        if not level_dir.is_dir() or not exercise_src_dir.is_dir():
            continue
        todo_free_stubs = collect_exercise_todo_free_fns(exercise_src_dir, repo_root=repo_root)
        todo_impl_stubs = collect_exercise_todo_impl_methods(exercise_src_dir, repo_root=repo_root)
        todo_trait_stubs = collect_exercise_todo_trait_methods(exercise_src_dir, repo_root=repo_root)
        distinctive_impl_methods: Dict[str, str] = {
            method_name: f"{type_name}::{method_name} ({src_rel})"
            for (type_name, method_name), src_rel in todo_impl_stubs.items()
            if method_name not in _GENERIC_IMPL_METHOD_NAMES
        }
        drill_fns, drill_structs = _collect_drill_target_symbols(
            exercise_src_dir.parent / "drills", repo_root=repo_root
        )
        has_permit_spawn_drill = any(
            "permit" in name.lower() and "spawn" in name.lower()
            for name in (*drill_fns.keys(), *drill_structs.keys())
        )
        if (
            not todo_free_stubs
            and not todo_impl_stubs
            and not todo_trait_stubs
            and not drill_fns
            and not drill_structs
        ):
            continue
        for md_file in sorted(level_dir.glob("*.md")):
            if not md_file.is_file() or md_file.name == "README.md":
                continue
            text = snapshot_read_text(md_file)
            rel_md = md_file.relative_to(repo_root).as_posix()
            challenge_ranges = _extract_challenge_line_ranges(text)
            for block in extract_fenced_blocks(md_file, text):
                tokens = block.info_tokens
                if not tokens or tokens[0] != "rust":
                    continue
                expectation, _ = classify_block(block)
                if expectation in ("compile_fail", "runtime_fail"):
                    continue
                in_challenge = any(
                    start <= block.line_no < end for start, end in challenge_ranges
                )
                defined_fns: Optional[Set[str]] = None
                if todo_free_stubs:
                    defined_fns = extract_free_fn_definitions(block.body)
                    for fn_name in sorted(defined_fns & todo_free_stubs.keys()):
                        errors.append(
                            f"{rel_md}:{block.line_no}: anti-spoiler lint: positive Rust block "
                            f"defines unsolved exercise stub 'fn {fn_name}' from "
                            f"{todo_free_stubs[fn_name]}"
                        )
                if todo_impl_stubs:
                    defined_impls = extract_impl_method_definitions(block.body)
                    for type_name, method_name in sorted(defined_impls & todo_impl_stubs.keys()):
                        errors.append(
                            f"{rel_md}:{block.line_no}: anti-spoiler lint: positive Rust block "
                            f"defines unsolved exercise impl stub 'impl {type_name}::{method_name}' "
                            f"from {todo_impl_stubs[(type_name, method_name)]}"
                        )
                if todo_trait_stubs:
                    defined_traits = extract_trait_method_definitions(block.body)
                    for trait_name, method_name in sorted(defined_traits & todo_trait_stubs.keys()):
                        errors.append(
                            f"{rel_md}:{block.line_no}: anti-spoiler lint: positive Rust block "
                            f"defines unsolved exercise trait stub 'trait {trait_name}::{method_name}' "
                            f"from {todo_trait_stubs[(trait_name, method_name)]}"
                        )
                if in_challenge:
                    if defined_fns is None:
                        defined_fns = extract_free_fn_definitions(block.body)
                    for fn_name in sorted(defined_fns & distinctive_impl_methods.keys()):
                        if fn_name not in todo_free_stubs:
                            errors.append(
                                f"{rel_md}:{block.line_no}: anti-spoiler lint: lesson challenge "
                                f"free function 'fn {fn_name}' mirrors unsolved exercise impl stub "
                                f"'{distinctive_impl_methods[fn_name]}'"
                            )
                    for fn_name in sorted(defined_fns & drill_fns.keys()):
                        errors.append(
                            f"{rel_md}:{block.line_no}: anti-spoiler lint: lesson challenge "
                            f"defines drill target function 'fn {fn_name}' from {drill_fns[fn_name]}"
                        )
                    block_sym = symbol_index_via_audit(block.body)
                    masked_body = lex_rust2024_via_audit(block.body).masked_code
                    if block_sym.parse_ok:
                        defined_structs = {
                            st.name
                            for st in block_sym.structs
                            if st.name and st.name[0].isupper()
                        }
                        has_drop_impl = any(im.trait_name == "Drop" for im in block_sym.impls)
                    else:
                        defined_structs = set(_STRUCT_DEF_RE.findall(masked_body))
                        has_drop_impl = "impl Drop for" in masked_body
                    for struct_name in sorted(defined_structs & drill_structs.keys()):
                        errors.append(
                            f"{rel_md}:{block.line_no}: anti-spoiler lint: lesson challenge "
                            f"defines drill target struct '{struct_name}' from "
                            f"{drill_structs[struct_name]}"
                        )
                    if (
                        has_permit_spawn_drill
                        and any(s.endswith("Permit") for s in defined_structs)
                        and has_drop_impl
                        and "thread::spawn" in masked_body
                    ):
                        errors.append(
                            f"{rel_md}:{block.line_no}: anti-spoiler lint: lesson challenge "
                            "mirrors owned-permit `Drop` + `thread::spawn` transfer drill"
                        )



_CHALLENGE_HEADING_RE = re.compile(r"^##\s+تحدي\b")

_CHALLENGE_NEXT_SECTION_RE = re.compile(r"^(?:##\s+|---\s*$)")

_CHALLENGE_DETAILS_OPEN_RE = re.compile(r"<details\b", re.I)

_CHALLENGE_BACKTICK_RE = re.compile(r"`([^`\n]+)`")

_CHALLENGE_FN_PREFIX_RE = re.compile(
    r"^(?:#\[[^\]]+\]\s*)*"
    r"(?:pub(?:\([^)]*\))?\s+)?"
    r"(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?"
    r'(?:extern\s+"[^"]*"\s+)?'
    r"fn\s+([a-z_][a-z0-9_]*)\s*(?:<[^>]*>)?\s*\("
)

_CHALLENGE_QUALIFIED_PREFIX_RE = re.compile(
    r"^([A-Z][A-Za-z0-9_]*)(?:<[^>]*>)?::([a-z_][a-z0-9_]*)\s*(?:<[^>]*>)?\s*\("
)

_CHALLENGE_BARE_PREFIX_RE = re.compile(
    r"^([a-z_][a-z0-9_]*)\s*(?:<[^>]*>)?\s*\("
)

_CHALLENGE_SELF_PARAM_RE = re.compile(
    r"^\s*(?:&\s*(?:'[a-z_][a-z0-9_]*\s+)?(?:mut\s+)?|mut\s+)?self\b"
)

_CHALLENGE_TYPED_PARAM_RE = re.compile(r"\b[a-z_][a-z0-9_]*\s*:\s*[^,\s]")

_CHALLENGE_IMPL_HEADER_RE = re.compile(
    r"^impl(?:\s*<[^>]*>)?\s+(?:([A-Z][A-Za-z0-9_]*)(?:<[^>]*>)?\s+for\s+)?([A-Z][A-Za-z0-9_]*)"
)

_CHALLENGE_TRAIT_INLINE_RE = re.compile(
    r"^trait\s+([A-Z][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\{(.*)\}\s*$"
)

_CHALLENGE_TYPE_IDENT_RE = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum)\s+([A-Z][A-Za-z0-9_]*)\b"
    r"|^([A-Z][A-Za-z0-9_]*)(?:<[^>]*>)?(?:\s*[\{\(].*)?$"
)

_CHALLENGE_TRAIT_CTX_BEFORE_RE = re.compile(r"(?:سمة|لسمة|السمة|trait)\s*$", re.I)

_CHALLENGE_TYPE_CTX_BEFORE_RE = re.compile(
    r"(?:هيكلًا|هيكل|تعدادًا|تعداد|نوعًا|نوع|كتلة|إلى|على|فوق|لـ|لنوع|للهيكل|struct|enum|type|for)\s*$",
    re.I,
)

_CHALLENGE_TYPE_CTX_AFTER_RE = re.compile(r"^(?:يملك|تملك|يحوي|تحوي)\b")

_CHALLENGE_CREATE_FN_BEFORE_RE = re.compile(
    r"(?:اكتب|عرّف|أضف|نفّذ|طبّق|write|define|implement|add)\s+"
    r"(?:(?:دالة|function)(?:\s+(?:آمنة|مساعدة|عامة|مستقلة))*\s*)?$",
    re.I,
)

_CHALLENGE_BARE_IDENT_CREATE_RE = re.compile(
    r"(?:اكتب|عرّف|نفّذ|write|define|implement)\s+(?:دالة|function)\s*$",
    re.I,
)

_CHALLENGE_HELPER_BEFORE_RE = re.compile(
    r"(?:باستخدام|عبر|مثل|من|using|via)\s+(?:دالة\s+)?$",
    re.I,
)



def _split_balanced_parens(span: str, open_idx: int) -> Optional[Tuple[str, str]]:
    """Given `span[open_idx] == '('`, return `(inside_parens, after_close_paren)`."""
    depth = 0
    for idx in range(open_idx, len(span)):
        ch = span[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return span[open_idx + 1 : idx], span[idx + 1 :].strip()
    return None



def extract_lesson_challenge_prompt(text: str) -> Tuple[Optional[int], str]:
    """Locate `## تحدي` outside fenced code blocks and return `(line_no, prompt_before_details)`."""
    lines = text.splitlines(keepends=True)
    in_fence = False
    fence_char = ""
    fence_len = 0
    challenge_line: Optional[int] = None
    prompt_lines: List[str] = []

    for idx, line in enumerate(lines, 1):
        if not in_fence:
            opened = _parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                if challenge_line is not None:
                    prompt_lines.append(line)
                continue
        else:
            if _is_fence_close(line, fence_char, fence_len):
                in_fence = False
            if challenge_line is not None:
                prompt_lines.append(line)
            continue

        if challenge_line is None:
            if _CHALLENGE_HEADING_RE.match(line):
                challenge_line = idx
        else:
            if _CHALLENGE_DETAILS_OPEN_RE.search(line) or _CHALLENGE_NEXT_SECTION_RE.match(line):
                break
            prompt_lines.append(line)

    if challenge_line is None:
        return None, ""
    return challenge_line, "".join(prompt_lines)



def extract_challenge_requested_symbols(
    prompt: str,
) -> Tuple[Set[str], Set[Tuple[str, str]], Set[Tuple[str, str]]]:
    """Parse a `## تحدي` prompt (before `<details>`) for requested free functions,
    `(TypeName, method_name)` impl methods, and `(TraitName, method_name)` trait methods."""
    free_fns: Set[str] = set()
    impl_methods: Set[Tuple[str, str]] = set()
    trait_methods: Set[Tuple[str, str]] = set()
    current_ctx: Optional[Tuple[str, ...]] = None

    def _record_signature(name: str, params: str, rest: str) -> None:
        if name == "main":
            return
        has_self = bool(_CHALLENGE_SELF_PARAM_RE.match(params))
        has_self_ret = bool(re.search(r"\bSelf\b", rest))
        if has_self or (has_self_ret and current_ctx is not None):
            if current_ctx is not None:
                if current_ctx[0] == "trait":
                    trait_methods.add((current_ctx[1], name))
                elif current_ctx[0] == "type":
                    impl_methods.add((current_ctx[1], name))
                elif current_ctx[0] == "impl_trait":
                    trait_methods.add((current_ctx[1], name))
                    impl_methods.add((current_ctx[2], name))
        else:
            free_fns.add(name)

    for m in _CHALLENGE_BACKTICK_RE.finditer(prompt):
        span = m.group(1).strip()
        before = prompt[max(0, m.start() - 60) : m.start()].rstrip()
        after = prompt[m.end() : min(len(prompt), m.end() + 30)].lstrip()

        m_trait = _CHALLENGE_TRAIT_INLINE_RE.match(span)
        if m_trait is not None:
            trait_name = m_trait.group(1)
            current_ctx = ("trait", trait_name)
            for m_fn in re.finditer(r"\bfn\s+([a-z_][a-z0-9_]*)\b", m_trait.group(2)):
                if m_fn.group(1) != "main":
                    trait_methods.add((trait_name, m_fn.group(1)))
            continue

        m_impl = _CHALLENGE_IMPL_HEADER_RE.match(span)
        if m_impl is not None:
            if m_impl.group(1):
                current_ctx = ("impl_trait", m_impl.group(1), m_impl.group(2))
            else:
                current_ctx = ("type", m_impl.group(2))
            continue

        m_type = _CHALLENGE_TYPE_IDENT_RE.match(span)
        if m_type is not None and "::" not in span and "(" not in span.split("{", 1)[0]:
            type_name = m_type.group(1) or m_type.group(2)
            if _CHALLENGE_TRAIT_CTX_BEFORE_RE.search(before):
                current_ctx = ("trait", type_name)
                continue
            if _CHALLENGE_TYPE_CTX_BEFORE_RE.search(before) or _CHALLENGE_TYPE_CTX_AFTER_RE.match(after):
                current_ctx = ("type", type_name)
                continue

        m_fn = _CHALLENGE_FN_PREFIX_RE.match(span)
        if m_fn is not None:
            split = _split_balanced_parens(span, m_fn.end() - 1)
            if split is not None:
                _record_signature(m_fn.group(1), split[0], split[1])
            continue

        m_qual = _CHALLENGE_QUALIFIED_PREFIX_RE.match(span)
        if m_qual is not None and not _CHALLENGE_HELPER_BEFORE_RE.search(before):
            split = _split_balanced_parens(span, m_qual.end() - 1)
            if split is not None:
                params, rest = split
                is_sig = (
                    bool(_CHALLENGE_SELF_PARAM_RE.match(params))
                    or bool(_CHALLENGE_TYPED_PARAM_RE.search(params))
                    or ("->" in rest)
                )
                if is_sig and m_qual.group(2) != "main":
                    impl_methods.add((m_qual.group(1), m_qual.group(2)))
            continue

        m_bare = _CHALLENGE_BARE_PREFIX_RE.match(span)
        if m_bare is not None and not _CHALLENGE_HELPER_BEFORE_RE.search(before):
            split = _split_balanced_parens(span, m_bare.end() - 1)
            if split is not None:
                params, rest = split
                has_self = bool(_CHALLENGE_SELF_PARAM_RE.match(params))
                has_typed = bool(_CHALLENGE_TYPED_PARAM_RE.search(params))
                has_arrow = "->" in rest
                is_empty_created = params.strip() == "" and bool(
                    _CHALLENGE_CREATE_FN_BEFORE_RE.search(before)
                )
                if has_self or has_typed or has_arrow or is_empty_created:
                    _record_signature(m_bare.group(1), params, rest)
            continue

        if re.match(r"^[a-z_][a-z0-9_]*$", span) and span != "main":
            if _CHALLENGE_BARE_IDENT_CREATE_RE.search(before):
                free_fns.add(span)

    return free_fns, impl_methods, trait_methods



def verify_lesson_challenge_self_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Fail if any earlier positive fenced `rust` block (before `## تحدي`) in a lesson
    already defines a free function, `impl` method, or `trait` method requested by that
    lesson's own `## تحدي` prompt.

    Scans all lesson files (`level-NN-*/*.md`, excluding `README.md`) across all 12 levels.
    Exempts near-miss blocks (`compile_fail` / `runtime_fail`) and blocks inside or after
    the `## تحدي` section (such as its `<details>` hidden solution).
    """
    for entry in sorted(repo_root.iterdir()):
        if not entry.is_dir() or ANTI_SPOILER_LEVEL_DIR_RE.match(entry.name) is None:
            continue
        for md_file in sorted(entry.glob("*.md")):
            if not md_file.is_file() or md_file.name == "README.md":
                continue
            text = snapshot_read_text(md_file)
            challenge_line_no, prompt = extract_lesson_challenge_prompt(text)
            if challenge_line_no is None or not prompt.strip():
                continue
            req_free_fns, req_impl_methods, req_trait_methods = (
                extract_challenge_requested_symbols(prompt)
            )
            if not req_free_fns and not req_impl_methods and not req_trait_methods:
                continue
            rel_md = md_file.relative_to(repo_root).as_posix()
            for block in extract_fenced_blocks(md_file, text):
                if block.line_no >= challenge_line_no:
                    continue
                tokens = block.info_tokens
                if not tokens or tokens[0] != "rust":
                    continue
                expectation, _ = classify_block(block)
                if expectation in ("compile_fail", "runtime_fail"):
                    continue
                if req_free_fns:
                    defined_fns = extract_free_fn_definitions(block.body)
                    for fn_name in sorted(defined_fns & req_free_fns):
                        errors.append(
                            f"{rel_md}:{block.line_no}: challenge self-spoiler lint: positive Rust "
                            f"block before '## تحدي' defines requested free function 'fn {fn_name}'"
                        )
                if req_impl_methods:
                    defined_impls = extract_impl_method_definitions(block.body)
                    for type_name, method_name in sorted(defined_impls & req_impl_methods):
                        errors.append(
                            f"{rel_md}:{block.line_no}: challenge self-spoiler lint: positive Rust "
                            f"block before '## تحدي' defines requested impl method "
                            f"'impl {type_name}::{method_name}'"
                        )
                if req_trait_methods:
                    defined_traits = extract_trait_method_definitions(block.body)
                    for trait_name, method_name in sorted(defined_traits & req_trait_methods):
                        errors.append(
                            f"{rel_md}:{block.line_no}: challenge self-spoiler lint: positive Rust "
                            f"block before '## تحدي' defines requested trait method "
                            f"'trait {trait_name}::{method_name}'"
                        )


def _extract_lesson_challenge_spans(text: str) -> List[Tuple[int, int]]:
    """Return `(start_line, end_line_exclusive)` spans for every `## تحدي` section.

    Includes `<details>...</details>` solution blocks inside each challenge section up to
    the next `## ` heading, horizontal rule (`---`), or EOF, while ignoring lines inside
    fenced code blocks.
    """
    lines = text.splitlines()
    spans: List[Tuple[int, int]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    current_start: Optional[int] = None

    for idx, line in enumerate(lines, 1):
        if not in_fence:
            opened = _parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                continue
        else:
            if _is_fence_close(line, fence_char, fence_len):
                in_fence = False
            continue

        if current_start is None:
            if _CHALLENGE_HEADING_RE.match(line):
                current_start = idx
        elif _CHALLENGE_NEXT_SECTION_RE.match(line):
            spans.append((current_start, idx))
            current_start = idx if _CHALLENGE_HEADING_RE.match(line) else None

    if current_start is not None:
        spans.append((current_start, len(lines) + 1))
    return spans


def _collect_all_exercise_todo_free_fns(repo_root: pathlib.Path) -> Dict[str, List[str]]:
    """Collect all unsolved `todo!()` free `pub fn` stubs across every `exercises/ex-NN-*/src`."""
    stubs: Dict[str, List[str]] = {}
    exercises_root = repo_root / "exercises"
    if not exercises_root.is_dir():
        return stubs

    for ex_dir in sorted(exercises_root.iterdir()):
        if not ex_dir.is_dir() or ANTI_SPOILER_EXERCISE_DIR_RE.match(ex_dir.name) is None:
            continue
        src_dir = ex_dir / "src"
        if not src_dir.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(src_dir):
            if not rs_file.is_file():
                continue
            rel = rs_file.relative_to(repo_root).as_posix()
            insp = inspect_exercise_via_audit(snapshot_read_text(rs_file))
            raw_stubs = insp.get("todo_free_fns", [])
            if isinstance(raw_stubs, list):
                for fn_name in raw_stubs:
                    if isinstance(fn_name, str):
                        locs = stubs.setdefault(fn_name, [])
                        if rel not in locs:
                            locs.append(rel)
    return stubs


def verify_cross_level_challenge_anti_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Fail if any positive Rust block inside a lesson's `## تحدي` challenge section
    across any of the 12 levels defines an unsolved `todo!()` free function from ANY
    `exercises/ex-NN-*/src` starter crate (e.g., leaking Level 9 `pae_encode` inside a
    Level 5 lesson challenge).

    Exempts `compile_fail` and `runtime_fail` blocks (including `ignore`/`no_run` near-miss
    blocks classified as failing by `classify_block`).
    """
    all_todo_free_fns = _collect_all_exercise_todo_free_fns(repo_root)
    if not all_todo_free_fns:
        return

    for entry in sorted(repo_root.iterdir()):
        if not entry.is_dir() or ANTI_SPOILER_LEVEL_DIR_RE.match(entry.name) is None:
            continue
        for md_file in sorted(entry.glob("*.md")):
            if not md_file.is_file() or md_file.name == "README.md":
                continue
            text = snapshot_read_text(md_file)
            challenge_spans = _extract_lesson_challenge_spans(text)
            if not challenge_spans:
                continue
            rel_md = md_file.relative_to(repo_root).as_posix()
            for block in extract_fenced_blocks(md_file, text):
                if not any(start <= block.line_no < end for start, end in challenge_spans):
                    continue
                tokens = block.info_tokens
                if not tokens or tokens[0] != "rust":
                    continue
                expectation, _ = classify_block(block)
                if (
                    expectation in ("compile_fail", "runtime_fail")
                    or "compile_fail" in tokens
                    or "runtime_fail" in tokens
                ):
                    continue
                defined_fns = extract_free_fn_definitions(block.body)
                for fn_name in sorted(defined_fns & all_todo_free_fns.keys()):
                    locs_str = ", ".join(all_todo_free_fns[fn_name])
                    errors.append(
                        f"{rel_md}:{block.line_no}: cross-level anti-spoiler lint: positive Rust "
                        f"block in challenge section defines unsolved exercise stub 'fn {fn_name}' "
                        f"from {locs_str}; use an abstract trait contract or orthogonal helper instead"
                    )



_CROSS_LEVEL_DRILL_IGNORED_TRAITS: frozenset[str] = frozenset({"Sealed"})

_CROSS_LEVEL_DRILL_IGNORED_FNS: frozenset[str] = frozenset({"main"})

_UNIFIED_DRILL_IGNORED_SYMBOLS: frozenset[str] = frozenset(
    {
        "main",
        "new",
        "get",
        "default",
        "from",
        "into",
        "fmt",
        "drop",
        "clone",
        "len",
        "byte_len",
        "Sealed",
        "Unverified",
        "run",
        "assert_send",
    }
)



def _extract_top_level_rust_symbols(code: str) -> Set[str]:
    """Extract top-level free `fn`, `struct`, `enum`, and `trait` names from Rust code.

    Ignores methods inside `impl`/`trait` blocks and comments/string literals.
    """
    insp = inspect_exercise_via_audit(code)
    raw_syms = insp.get("top_level_symbols", [])
    syms = {s for s in raw_syms if isinstance(s, str)} if isinstance(raw_syms, list) else set()
    return syms - _UNIFIED_DRILL_IGNORED_SYMBOLS



def _collect_unified_drill_symbols(
    crate_dir: pathlib.Path,
    repo_root: pathlib.Path,
) -> Dict[str, str]:
    """Collect `{symbol: rel_drill_path}` for top-level items in `drills/*.rs` and `src/*drill*.rs`."""
    symbols: Dict[str, str] = {}
    drill_files: List[pathlib.Path] = []
    drills_dir = crate_dir / "drills"
    if drills_dir.is_dir():
        drill_files.extend(sorted(p for p in drills_dir.glob("*.rs") if p.is_file()))
    src_dir = crate_dir / "src"
    if src_dir.is_dir():
        drill_files.extend(
            sorted(
                p
                for p in snapshot_iter_rs_files(src_dir)
                if p.is_file() and "drill" in p.stem.lower()
            )
        )
    for drill_file in drill_files:
        rel_drill = drill_file.relative_to(repo_root).as_posix()
        drill_text = snapshot_read_text(drill_file)
        for sym in sorted(_extract_top_level_rust_symbols(drill_text)):
            symbols.setdefault(sym, rel_drill)
    return symbols



def verify_cross_level_drill_anti_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
    level_mappings: Optional[Sequence[Tuple[str, str]]] = None,
) -> None:
    """Unified 12-level drill anti-spoiler gate.

    Dynamically extracts top-level drill symbols (`fn`, `struct`, `enum`, `trait`) from
    every level's `exercises/ex-*/drills/*.rs` (and any `exercises/ex-*/src/*drill*.rs`
    modules) and fails if any compilable (non-`compile_fail`/non-`runtime_fail`) Rust
    block in that level's lessons defines a colliding drill symbol.
    """
    if level_mappings is None:
        resolved_mappings: Sequence[Tuple[str, str]] = discover_anti_spoiler_level_mappings(
            repo_root, []
        )
    else:
        resolved_mappings = level_mappings

    for level_dir_rel, exercise_src_rel in resolved_mappings:
        level_dir = repo_root / level_dir_rel
        crate_dir = (repo_root / exercise_src_rel).parent
        if not level_dir.is_dir() or not crate_dir.is_dir():
            continue

        drill_symbols = _collect_unified_drill_symbols(crate_dir, repo_root)
        if not drill_symbols:
            continue

        for md_file in sorted(level_dir.glob("*.md")):
            if not md_file.is_file() or md_file.name == "README.md":
                continue
            text = snapshot_read_text(md_file)
            rel_md = md_file.relative_to(repo_root).as_posix()
            for block in extract_fenced_blocks(md_file, text):
                tokens = block.info_tokens
                if not tokens or tokens[0] != "rust":
                    continue
                expectation, _ = classify_block(block)
                if expectation in ("compile_fail", "runtime_fail"):
                    continue
                block_symbols = _extract_top_level_rust_symbols(block.body)
                if not block_symbols:
                    continue
                matched = sorted(block_symbols & drill_symbols.keys())
                if not matched:
                    continue
                by_drill: Dict[str, List[str]] = {}
                for sym in matched:
                    by_drill.setdefault(drill_symbols[sym], []).append(sym)
                for rel_drill, syms in sorted(by_drill.items()):
                    syms_str = ", ".join(f"`{s}`" for s in syms)
                    errors.append(
                        f"{rel_md}:{block.line_no}: cross-level drill anti-spoiler lint: "
                        f"compilable Rust block defines drill symbol(s) {syms_str} "
                        f"from {rel_drill}; refactor lesson example to an orthogonal domain"
                    )



_DRILL_HARNESS_DRIVER_RE = re.compile(
    r"\b(?:add_lib_with_driver|add_lib_with_driver_contract|compile_and_run_driver)\s*\("
)

_DRILL_LEGACY_BINARY_RE = re.compile(
    r"\b(?:add_binary_contract|add_binary|binary_drills)\s*\(|\bDrillKind\s*::\s*Binary\b"
)



def verify_drill_harness_guard_coverage(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify every `exercises/ex-*` crate with `drills/*.rs` isolates behavioral assertions
    in an immutable crate-owned driver (`add_lib_with_driver(...)`,
    `add_lib_with_driver_contract(...)`, or `compile_and_run_driver(...)`) and rejects
    legacy self-hosted binary drill APIs (`add_binary_contract`, `add_binary`,
    `binary_drills`, `DrillKind::Binary`) with zero exemptions."""
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return

    for crate_dir in sorted(exercises_dir.iterdir()):
        if not crate_dir.is_dir() or not crate_dir.name.startswith("ex-"):
            continue
        drills_dir = crate_dir / "drills"
        if not drills_dir.is_dir():
            continue
        drill_files = [p for p in drills_dir.glob("*.rs") if p.is_file()]
        if not drill_files:
            continue

        has_driver_guard = False
        legacy_binary_hits: List[str] = []

        for subdir_name in ("src", "tests"):
            subdir = crate_dir / subdir_name
            if not subdir.is_dir():
                continue
            for rs_file in snapshot_iter_rs_files(subdir):
                if not rs_file.is_file():
                    continue
                masked = _mask_rust_strings_and_comments(snapshot_read_text(rs_file))
                if _DRILL_HARNESS_DRIVER_RE.search(masked):
                    has_driver_guard = True
                match = _DRILL_LEGACY_BINARY_RE.search(masked)
                if match:
                    rel_path = rs_file.relative_to(repo_root).as_posix()
                    legacy_binary_hits.append(f"{rel_path} ({match.group(0).strip()})")

        if not has_driver_guard:
            errors.append(
                f"exercises/{crate_dir.name}: drill-stub-guard lint: crate has drills/*.rs "
                "without wiring a driver-isolated harness (`add_lib_with_driver(...)`, "
                "`add_lib_with_driver_contract(...)`, or `compile_and_run_driver(...)`); "
                "`with_source_guard(...)` alone does not prevent behavioral assertion tampering"
            )

        for hit in legacy_binary_hits:
            errors.append(
                f"exercises/{crate_dir.name}: drill-binary-harness lint: legacy binary drill API "
                f"found in {hit}; migrate drills to `add_lib_with_driver_contract(...)` so "
                "behavioral assertions live in an immutable crate-owned driver"
            )



_EXERCISE_TEST_FALLBACK_RE = re.compile(
    r"(?:\bmod\s+standalone_fallback\b|\bstandalone_fallback\s*::|#\s*\[\s*cfg\s*\(\s*not\s*\(\s*test\s*\)\s*\)\s*\])"
)



def verify_no_exercise_test_fallback_engines(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ban `standalone_fallback` modules and `#[cfg(not(test))]` engine branches in `exercises/ex-*/tests/`."""
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return

    for crate_dir in sorted(exercises_dir.iterdir()):
        if not crate_dir.is_dir() or not crate_dir.name.startswith("ex-"):
            continue
        tests_dir = crate_dir / "tests"
        if not tests_dir.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(tests_dir):
            if not rs_file.is_file():
                continue
            masked = _mask_rust_strings_and_comments(snapshot_read_text(rs_file))
            m = _EXERCISE_TEST_FALLBACK_RE.search(masked)
            if m is not None:
                rel = rs_file.relative_to(repo_root).as_posix()
                errors.append(
                    f"{rel}: exercise-test-fallback lint: forbidden `{m.group(0).strip()}` "
                    "dual/fallback test engine branch in `exercises/ex-*/tests/`; use a single "
                    "`ex_guard_kit::ParsedSource` verifier unconditionally"
                )



_DRILL_SUITE_FAILED_FILE_RE = re.compile(r"\[([^\[\]\s]+\.rs)\]")



def verify_drill_stub_rejection(
    repo_root: pathlib.Path,
    errors: List[str],
    verbose: bool = False,
) -> None:
    """Copy `exercises/` to a temp dir, pre-build test binaries once into a shared
    `--target-dir`, then stub ONE `drills/*.rs` file at a time (`fn main() {}` or
    `#![no_std]`), restore it in `try/finally`, and assert `cargo test -p <crate>
    drills_compile_and_pass` rejects that specific stubbed drill."""
    exercises_dir = repo_root / "exercises"
    if not (exercises_dir / "Cargo.toml").is_file():
        return

    with tempfile.TemporaryDirectory(prefix="verify_drill_stub_rejection_") as tmp:
        tmp_root = pathlib.Path(tmp)
        tmp_exercises = tmp_root / "exercises"
        shutil.copytree(
            exercises_dir,
            tmp_exercises,
            ignore=shutil.ignore_patterns("target"),
        )
        shared_target_dir = tmp_root / "target"
        tmp_manifest = tmp_exercises / "Cargo.toml"
        has_lockfile = (tmp_exercises / "Cargo.lock").is_file()

        crates_with_drills: List[Tuple[str, str, List[pathlib.Path]]] = []
        for crate_dir in sorted(tmp_exercises.iterdir()):
            if not crate_dir.is_dir() or not crate_dir.name.startswith("ex-"):
                continue
            drills_dir = crate_dir / "drills"
            if not drills_dir.is_dir():
                continue
            drill_files = sorted(p for p in drills_dir.glob("*.rs") if p.is_file())
            if not drill_files:
                continue

            pkg_name = crate_dir.name
            crate_manifest = crate_dir / "Cargo.toml"
            if crate_manifest.is_file():
                m = CARGO_TOML_PACKAGE_NAME_RE.search(snapshot_read_text(crate_manifest))
                if m:
                    pkg_name = m.group(1)

            crates_with_drills.append((crate_dir.name, pkg_name, drill_files))

        if not crates_with_drills:
            return

        # Pre-build workspace test binaries once into the shared target-dir so the
        # per-drill stub loop only executes already-compiled test binaries.
        prebuild_cmd = ["cargo", "test"]
        if has_lockfile:
            prebuild_cmd.append("--locked")
        prebuild_cmd.extend(
            [
                "--manifest-path",
                str(tmp_manifest),
                "--target-dir",
                str(shared_target_dir),
                "--workspace",
                "--no-run",
            ]
        )
        try:
            subprocess.run(prebuild_cmd, capture_output=True, text=True, timeout=600)
        except subprocess.TimeoutExpired:
            errors.append(
                "exercises: drill-stub-rejection lint: pre-building workspace test binaries "
                "with `cargo test --workspace --no-run` timed out after 600s"
            )
            return

        for crate_dir_name, pkg_name, drill_files in crates_with_drills:
            cmd = ["cargo", "test"]
            if has_lockfile:
                cmd.append("--locked")
            cmd.extend(
                [
                    "--manifest-path",
                    str(tmp_manifest),
                    "--target-dir",
                    str(shared_target_dir),
                    "-p",
                    pkg_name,
                    "drills_compile_and_pass",
                ]
            )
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
                    reported_failed = set(_DRILL_SUITE_FAILED_FILE_RE.findall(combined_out))
                    if reported_failed and df.name not in reported_failed:
                        errors.append(
                            f"exercises/{crate_dir_name}/drills/{df.name}: drill-stub-rejection lint: "
                            f"unguarded sibling drill `{df.name}` was not rejected when replaced "
                            f"with an empty stub (only {sorted(reported_failed)} failed)"
                        )
                    elif verbose:
                        print(
                            f"  [OK drill-stub-rejection] exercises/{crate_dir_name}/drills/{df.name} "
                            f"({pkg_name}): empty stub rejected as expected"
                        )
                finally:
                    df.write_text(original, encoding="utf-8")



_PROSE_DRIFT_PUB_TYPE_RE = re.compile(
    r"^\s*pub\s+(?:struct|enum)\s+([A-Z][A-Za-z0-9_]*)\b",
    re.MULTILINE,
)

_PROSE_DRIFT_BACKTICK_SPAN_RE = re.compile(r"`([^`]+)`")

_PROSE_DRIFT_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")

_PROSE_DRIFT_LAB_MENTION_RE = re.compile(
    r"(?:Starter\s+Lab|المختبر|بالمختبر|مختبره|التمارين|تمرين|exercises/|examples/)",
    re.IGNORECASE,
)

_PROSE_DRIFT_NAV_LINE_RE = re.compile(r"^\*\*المصادر:\*\*")

_PROSE_DRIFT_CHALLENGE_HEADING_RE = re.compile(r"^##\s+تحد[يٍ]")

_PROSE_DRIFT_DETAILS_OPEN_RE = re.compile(r"<details\b", re.IGNORECASE)

_PROSE_DRIFT_DETAILS_CLOSE_RE = re.compile(r"</details>", re.IGNORECASE)


# Generic stdlib, trait, or common English/domain names that should never be
# flagged as crate-specific starter-lab symbols in lesson prose or diagrams.
PROSE_SYMBOL_DRIFT_GENERIC_EXEMPTIONS: frozenset[str] = frozenset(
    {
        "OutputPin",
        "SpiDevice",
        "Write",
        "Error",
        "Pool",
        "Secret",
        "Token",
        "Unauthenticated",
        "Committed",
        "Endianness",
    }
)



def _collect_exercise_public_types(
    exercise_src_dir: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
) -> Dict[str, str]:
    """Return `{TypeName: rel_path}` for `pub struct` / `pub enum` definitions in an
    exercise crate's `src/` tree, excluding generic stdlib/trait names and `*Error` types."""
    if not exercise_src_dir.is_dir():
        return {}
    exempt = _NON_CRATE_RUST_SYMBOLS | PROSE_SYMBOL_DRIFT_GENERIC_EXEMPTIONS
    result: Dict[str, str] = {}
    for rs_file in snapshot_iter_rs_files(exercise_src_dir):
        if not rs_file.is_file():
            continue
        source = snapshot_read_text(rs_file)
        if repo_root is not None:
            try:
                rel_src = rs_file.relative_to(repo_root).as_posix()
            except ValueError:
                rel_src = rs_file.as_posix()
        else:
            rel_src = rs_file.as_posix()
        masked_source = lex_rust2024_via_audit(source).masked_code
        for match in _PROSE_DRIFT_PUB_TYPE_RE.finditer(masked_source):
            type_name = match.group(1)
            if type_name in exempt or type_name.endswith("Error"):
                continue
            result.setdefault(type_name, rel_src)
    return result



def _collect_prose_drift_exempt_lines(
    text: str,
    md_file: pathlib.Path,
    repo_root: pathlib.Path,
) -> Set[int]:
    """Return 1-indexed line numbers that are explicit `exercises/` or `examples/`
    callouts (including multi-line `Starter Lab` callouts and immediately continuing
    callout bullets) or lesson navigation/source footers."""
    raw_lines = text.splitlines()
    n = len(raw_lines)
    exempt_lines: Set[int] = set()
    for idx, line in enumerate(raw_lines):
        ex_crates, has_examples = _extract_linked_exercise_crates(line, md_file, repo_root)
        is_lab_callout = bool(
            ex_crates or has_examples or _STARTER_LAB_MARKER_RE.search(line)
        )
        if (
            is_lab_callout
            or _PROSE_DRIFT_LAB_MENTION_RE.search(line)
            or _PROSE_DRIFT_NAV_LINE_RE.match(line.strip())
        ):
            exempt_lines.add(idx + 1)
            if is_lab_callout:
                saw_continuation = False
                j = idx + 1
                while j < n:
                    sub_line = raw_lines[j]
                    sub_stripped = sub_line.strip()
                    if not sub_stripped:
                        if saw_continuation:
                            break
                        j += 1
                        continue
                    if (
                        MARKDOWN_HEADING_RE.match(sub_stripped)
                        or MARKDOWN_HR_RE.match(sub_stripped)
                        or HTML_DETAILS_SUMMARY_RE.match(sub_stripped)
                    ):
                        break
                    if not (
                        MARKDOWN_LIST_ITEM_RE.match(sub_line)
                        or BLOCKQUOTE_PREFIX_RE.match(sub_line)
                    ):
                        break
                    saw_continuation = True
                    exempt_lines.add(j + 1)
                    j += 1
    return exempt_lines



def verify_lesson_prose_symbol_drift(
    repo_root: pathlib.Path,
    errors: List[str],
    level_mappings: Optional[Sequence[Tuple[str, str]]] = None,
) -> None:
    """Flag exercise-crate type names and unsolved `todo!` function names that appear
    in lesson prose, Markdown tables, or `text` diagram fences when absent from the
    lesson's Rust code blocks and outside explicit `exercises/` or `examples/` callouts."""
    if level_mappings is None:
        resolved_mappings: Sequence[Tuple[str, str]] = discover_anti_spoiler_level_mappings(
            repo_root, errors
        )
    else:
        resolved_mappings = level_mappings

    generic_exempt = _NON_CRATE_RUST_SYMBOLS | PROSE_SYMBOL_DRIFT_GENERIC_EXEMPTIONS

    for level_dir_rel, exercise_src_rel in resolved_mappings:
        level_dir = repo_root / level_dir_rel
        exercise_src_dir = repo_root / exercise_src_rel
        if not level_dir.is_dir() or not exercise_src_dir.is_dir():
            continue

        todo_free_stubs = collect_exercise_todo_free_fns(exercise_src_dir, repo_root=repo_root)
        pub_types = _collect_exercise_public_types(exercise_src_dir, repo_root=repo_root)

        watched: Dict[str, Tuple[str, str]] = {}
        for fn_name, rel_src in todo_free_stubs.items():
            if fn_name not in generic_exempt:
                watched[fn_name] = ("unsolved exercise function", rel_src)
        for type_name, rel_src in pub_types.items():
            if type_name not in generic_exempt:
                watched.setdefault(type_name, ("exercise type", rel_src))
        if not watched:
            continue

        for md_file in sorted(level_dir.glob("*.md")):
            if not md_file.is_file() or md_file.name == "README.md":
                continue
            text = snapshot_read_text(md_file)
            rel_md = md_file.relative_to(repo_root).as_posix()
            blocks = extract_fenced_blocks(md_file, text)

            challenge_start_line: Optional[int] = None
            details_lines: Set[int] = set()
            in_details = False
            for idx_line, raw_line in enumerate(text.splitlines(), start=1):
                if challenge_start_line is None and _PROSE_DRIFT_CHALLENGE_HEADING_RE.match(
                    raw_line.strip()
                ):
                    challenge_start_line = idx_line
                if _PROSE_DRIFT_DETAILS_OPEN_RE.search(raw_line):
                    in_details = True
                if in_details:
                    details_lines.add(idx_line)
                if _PROSE_DRIFT_DETAILS_CLOSE_RE.search(raw_line):
                    in_details = False

            main_rust_idents: Set[str] = set()
            challenge_rust_idents: Set[str] = set()
            for block in blocks:
                if block.info_tokens and block.info_tokens[0] == "rust":
                    idents = _PROSE_DRIFT_IDENT_RE.findall(block.body)
                    if (
                        challenge_start_line is not None
                        and block.line_no >= challenge_start_line
                    ):
                        challenge_rust_idents.update(idents)
                    elif block.line_no not in details_lines:
                        main_rust_idents.update(idents)

            def _active_rust_idents(ln: int) -> Set[str]:
                if challenge_start_line is not None and ln >= challenge_start_line:
                    return challenge_rust_idents | main_rust_idents
                return main_rust_idents

            exempt_lines = _collect_prose_drift_exempt_lines(text, md_file, repo_root)

            # 1. Check backticked symbols in prose and Markdown tables.
            for line_no, line in strip_fenced_blocks_for_links(text):
                if line_no in exempt_lines or line_no in details_lines:
                    continue
                active_idents = _active_rust_idents(line_no)
                seen_on_line: Set[str] = set()
                for span in _PROSE_DRIFT_BACKTICK_SPAN_RE.findall(line):
                    for ident in _PROSE_DRIFT_IDENT_RE.findall(span):
                        if (
                            ident in seen_on_line
                            or ident not in watched
                            or ident in active_idents
                        ):
                            continue
                        seen_on_line.add(ident)
                        kind, rel_src = watched[ident]
                        errors.append(
                            f"{rel_md}:{line_no}: prose-symbol-drift lint: prose/table references "
                            f"{kind} `{ident}` (from {rel_src}) absent from lesson Rust blocks; "
                            f"align with the lesson snippet or move to an explicit exercises/examples callout"
                        )

            # 2. Check identifier tokens in `text` diagram fences.
            for block in blocks:
                if not block.info_tokens or block.info_tokens[0] != "text":
                    continue
                if block.line_no in details_lines:
                    continue
                active_idents = _active_rust_idents(block.line_no)
                for offset, bline in enumerate(block.body.splitlines(), start=1):
                    line_no = block.line_no + offset
                    if _PROSE_DRIFT_LAB_MENTION_RE.search(bline):
                        continue
                    seen_on_line = set()
                    for ident in _PROSE_DRIFT_IDENT_RE.findall(bline):
                        if (
                            ident in seen_on_line
                            or ident not in watched
                            or ident in active_idents
                        ):
                            continue
                        seen_on_line.add(ident)
                        kind, rel_src = watched[ident]
                        errors.append(
                            f"{rel_md}:{line_no}: prose-symbol-drift lint: `text` diagram references "
                            f"{kind} `{ident}` (from {rel_src}) absent from lesson Rust blocks; "
                            f"align with the lesson snippet or annotate as an exercises/examples diagram"
                        )



_L08_ANTI_SPOILER_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"#\[repr\(\s*align\s*\(\s*48\s*\)\s*\)\]"),
        "mirrors drills/01_cache_line_alignment.rs (`#[repr(align(48))]`)",
    ),
    (
        re.compile(r"\bstruct\s+WireHeader\b"),
        "mirrors drills/05_repr_packed_unaligned_read.rs (`WireHeader`)",
    ),
    (
        re.compile(r"\bstruct\s+CachePaddedCounter\b"),
        "mirrors exercises/ex-08-perf-swar/src/layout.rs (`CachePaddedSlot`)",
    ),
    (
        re.compile(r"\bstruct\s+(?:BadC|GoodC)\b"),
        "mirrors exercises/ex-08-perf-swar/src/layout.rs (`CompactRecord` reordering)",
    ),
    (
        re.compile(r"\bfn\s+bench_ns\b"),
        "mirrors exercises/ex-08-perf-swar/src/zero_copy.rs (`measure_ns_per_iter`)",
    ),
    (
        re.compile(r"\bfn\s+sanitize\b[\s\S]{0,200}'\\t'"),
        "mirrors exercises/ex-08-perf-swar/src/zero_copy.rs (`sanitize_tabs`)",
    ),
    (
        re.compile(r"\bfn\s+load_tail\b[\s\S]{0,120}from_le_bytes\s*\(\s*rem\s*\)"),
        "mirrors drills/03_slice_chunks_tail_handling.rs (`u64::from_le_bytes(rem)`)",
    ),
    (
        re.compile(r"\bfn\s+count_active_commas\b"),
        "mirrors exercises/ex-08-perf-swar/src/swar_parsers.rs (`count_structural_commas`)",
    ),
    (
        re.compile(r"\bfn\s+scan_structural\b"),
        "mirrors exercises/ex-08-perf-swar/src/zero_copy.rs (`scan_flat_tape`)",
    ),
)



def verify_level08_abi_and_anti_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Level 8 compile-time `#[repr(C)]` ABI proof (`#[deny(improper_ctypes_definitions)]`
    + `extern \"C\" fn` + `offset_of!`) in `exercises/ex-08-perf-swar/src/layout.rs` and prevent
    Level 8 lessons from leaking `ex-08-perf-swar` exercise or drill solutions."""
    layout_rs = repo_root / "exercises" / "ex-08-perf-swar" / "src" / "layout.rs"
    if layout_rs.is_file():
        src = snapshot_read_text(layout_rs)
        src_lines = src.splitlines()
        masked_src = lex_rust2024_via_audit(src).masked_code
        cfg_spans = get_cfg_test_spans_via_audit(src)
        test_src = masked_src[cfg_spans[0][0] :] if cfg_spans else ""
        rel_layout = layout_rs.relative_to(repo_root).as_posix()
        layout_sym = get_rust_symbol_index(layout_rs)

        repr_c_structs = [
            st.name
            for st in layout_sym.structs
            if st.visibility == "pub"
            and "C" in st.reprs
            and not st.in_cfg_test
            and not st.in_fn_body
        ]
        c_abi_test_fns = [
            fn
            for fn in layout_sym.functions
            if fn.in_cfg_test
            and fn.has_deny_improper_ctypes
            and fn.is_extern
            and fn.abi == "C"
        ]
        for struct_name in repr_c_structs:
            struct_word_re = re.compile(rf"\b{re.escape(struct_name)}\b")
            has_c_abi_guard = any(
                struct_word_re.search(
                    "\n".join(src_lines[max(0, fn.start_line - 1) : fn.end_line])
                )
                for fn in c_abi_test_fns
            )
            if not has_c_abi_guard:
                errors.append(
                    f"{rel_layout}: level-08 ABI guard lint: `#[repr(C)] pub struct {struct_name}` "
                    f"must have a `#[deny(improper_ctypes_definitions)] extern \"C\" fn` proof "
                    f"in `#[cfg(test)]`"
                )
            offset_of_re = re.compile(rf"\boffset_of!\s*\(\s*{re.escape(struct_name)}\s*,")
            if not offset_of_re.search(test_src):
                errors.append(
                    f"{rel_layout}: level-08 ABI guard lint: `#[repr(C)] pub struct {struct_name}` "
                    f"must verify field offsets via `offset_of!({struct_name}, ...)` in `#[cfg(test)]`"
                )

    level08_dir = repo_root / "level-08-performance-profiling-simd"
    if not level08_dir.is_dir():
        return

    for md_file in sorted(level08_dir.glob("*.md")):
        if not md_file.is_file() or md_file.name == "README.md":
            continue
        text = snapshot_read_text(md_file)
        rel_md = md_file.relative_to(repo_root).as_posix()
        for block in extract_fenced_blocks(md_file, text):
            if not block.info_tokens or block.info_tokens[0] != "rust":
                continue
            for pattern, reason in _L08_ANTI_SPOILER_PATTERNS:
                if pattern.search(block.body):
                    errors.append(
                        f"{rel_md}:{block.line_no}: level-08 anti-spoiler lint: Rust block "
                        f"{reason}; keep lesson examples in an orthogonal domain"
                    )



_EMBEDDED_DRILL_SOLUTION_RE = re.compile(
    r"\b(?:let(?:\s+mut)?|const|static|for)\s+"
    r"(valid_(?:0\d+|drill[A-Za-z0-9_]*|solution[A-Za-z0-9_]*)"
    r"|(?:drill_?\d+[A-Za-z0-9_]*|[A-Za-z0-9_]*drill[A-Za-z0-9_]*)_(?:valid[A-Za-z0-9_]*|ok)"
    r"|(?:solution|answer|snippet|sample|fixture|case)_(?:valid|ok))\b"
)

_NEGATIVE_FIXTURE_BINDING_RE = re.compile(
    r"(?:bypass|tamper|invalid|missing|wrong|decoy|spoof|private|forged|broken|bad|unsafe)",
    re.I,
)

_RAW_DRILL_FN_MAIN_RE = re.compile(r"\bfn\s+main\s*\(")

_DRILL_DEFINED_ITEM_RE = re.compile(
    r"\b(?:fn|struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)

_DRILL_SYMBOL_IGNORED_NAMES: frozenset[str] = frozenset(
    {"main", "new", "get", "default", "from", "into", "fmt", "drop", "clone", "len", "byte_len"}
)



def _extract_drill_string_candidates(
    code: str,
) -> List[Tuple[int, str, str, Optional[str]]]:
    """Extract `(line_no, kind, decoded_text, binding_name)` for Rust string literals
    (single-line/multiline normal strings, raw strings, folded `concat!(...)`, and
    `format!(...)` templates) via `ex-guard-audit` AST inspection."""
    insp = inspect_exercise_via_audit(code)
    raw_cands = insp.get("string_candidates", [])
    results: List[Tuple[int, str, str, Optional[str]]] = []
    if isinstance(raw_cands, list):
        for entry in raw_cands:
            if not isinstance(entry, dict):
                continue
            line_no = int(entry.get("line", 1))
            kind = str(entry.get("kind", "str"))
            text = str(entry.get("value", ""))
            binding = entry.get("binding")
            results.append(
                (line_no, kind, text, str(binding) if isinstance(binding, str) else None)
            )
    return results



def _collect_crate_drill_metadata(
    crate_dir: pathlib.Path,
    repo_root: pathlib.Path,
) -> Tuple[Dict[str, str], Set[str], Dict[str, Set[str]]]:
    """Collect `(symbol_to_drill, lib_drill_paths, drill_to_symbols)` for `crate_dir/drills/*.rs`."""
    drills_dir = crate_dir / "drills"
    symbols: Dict[str, str] = {}
    lib_drills: Set[str] = set()
    drill_symbols: Dict[str, Set[str]] = {}
    if not drills_dir.is_dir():
        return symbols, lib_drills, drill_symbols
    for drill_file in sorted(drills_dir.glob("*.rs")):
        if not drill_file.is_file():
            continue
        rel_drill = drill_file.relative_to(repo_root).as_posix()
        sym_idx = get_rust_symbol_index(drill_file)
        if not any(fn.name == "main" and not fn.in_fn_body for fn in sym_idx.functions):
            lib_drills.add(rel_drill)
        file_syms: Set[str] = set()
        for item in (*sym_idx.functions, *sym_idx.structs, *sym_idx.enums, *sym_idx.traits):
            sym = item.name
            if sym not in _DRILL_SYMBOL_IGNORED_NAMES:
                symbols.setdefault(sym, rel_drill)
                file_syms.add(sym)
        drill_symbols[rel_drill] = file_syms
    return symbols, lib_drills, drill_symbols



_DRILL_EXTERNAL_DRIVER_RE = re.compile(r"#\[\s*path\s*=|\bdrill_\d+::")


def _collect_crate_drill_functions(
    crate_dir: pathlib.Path,
    repo_root: pathlib.Path,
) -> Dict[str, str]:
    """Collect `{fn_name: rel_drill_path}` for functions defined in `crate_dir/drills/*.rs`."""
    drills_dir = crate_dir / "drills"
    fns: Dict[str, str] = {}
    if not drills_dir.is_dir():
        return fns
    for drill_file in sorted(drills_dir.glob("*.rs")):
        if not drill_file.is_file():
            continue
        rel_drill = drill_file.relative_to(repo_root).as_posix()
        sym_idx = get_rust_symbol_index(drill_file)
        for fn in sym_idx.functions:
            if fn.has_body and fn.name not in _DRILL_SYMBOL_IGNORED_NAMES:
                fns.setdefault(fn.name, rel_drill)
    return fns



def _collect_crate_src_todo_functions(
    crate_dir: pathlib.Path,
    repo_root: pathlib.Path,
) -> Dict[str, str]:
    """Collect `{fn_name: rel_src_path}` for unsolved `todo!()`/`unimplemented!()` functions in `crate_dir/src/**/*.rs`."""
    src_dir = crate_dir / "src"
    todo_fns: Dict[str, str] = {}
    if not src_dir.is_dir():
        return todo_fns
    for rs_file in snapshot_iter_rs_files(src_dir):
        if not rs_file.is_file():
            continue
        rel_src = rs_file.relative_to(repo_root).as_posix()
        sym_idx = get_rust_symbol_index(rs_file)
        for fn in sym_idx.functions:
            if (
                fn.has_body
                and fn.has_todo_or_unimplemented
                and fn.name not in _DRILL_SYMBOL_IGNORED_NAMES
            ):
                todo_fns.setdefault(fn.name, rel_src)
    return todo_fns



_L05_ANTI_SPOILER_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\bstruct\s+JwksCache\b"),
        "mirrors exercises/ex-05-web-db/src/lib.rs (`JwksCache`)",
    ),
    (
        re.compile(r"\bfn\s+is_safe_kid\b"),
        "mirrors exercises/ex-05-web-db/src/lib.rs (`validate_safe_kid`)",
    ),
    (
        re.compile(r"\bfn\s+resolve_with_refresh\b"),
        "mirrors exercises/ex-05-web-db/src/lib.rs (`JwksCache::resolve_and_pin_alg`)",
    ),
    (
        re.compile(r"\bstruct\s+RevocationStore\b"),
        "mirrors exercises/ex-05-web-db/src/lib.rs (`JtiRevocationStore`)",
    ),
)



def verify_embedded_drill_solutions_and_l05_anti_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
    tmp_dir: Optional[pathlib.Path] = None,
    skip_compile: bool = False,
) -> None:
    """Reject embedded drill solution bindings (`valid_*` / `*_valid` / `*_ok` in drill
    contexts) across `exercises/*/{src,tests}/`, detect working `rustc --edition 2024`
    drill solutions embedded in single-line strings, raw strings, or `concat!(...)` macros
    (including `#![no_std]` library drills probed with `--crate-type lib`), ensure
    `exercises/ex-05-web-db/src/` stays free of the drill harness engine, and prevent
    Level 5 lessons from mirroring `ex-05-web-db` auth stubs or drill solutions."""
    exercises_dir = repo_root / "exercises"
    if exercises_dir.is_dir():
        owned_tmp: Optional[tempfile.TemporaryDirectory[str]] = None
        work_dir = tmp_dir
        if not skip_compile and work_dir is None:
            owned_tmp = tempfile.TemporaryDirectory(prefix="verify_raw_drills_")
            work_dir = pathlib.Path(owned_tmp.name)
        try:
            raw_probe_idx = 0
            pending_probes: List[Tuple[pathlib.Path, str, List[str], str, Optional[str]]] = []
            kind_labels = {
                "concat": "`concat!(...)` string",
                "format": "`format!(...)` template",
                "raw": "raw string",
                "str": "string literal",
            }
            for crate_dir in sorted(exercises_dir.iterdir()):
                if not crate_dir.is_dir() or not crate_dir.name.startswith("ex-"):
                    continue
                crate_drill_symbols, crate_lib_drills, drill_to_syms = _collect_crate_drill_metadata(
                    crate_dir, repo_root
                )
                crate_drill_fns = _collect_crate_drill_functions(crate_dir, repo_root)
                crate_src_todo_fns = _collect_crate_src_todo_functions(crate_dir, repo_root)
                has_drills_dir = (crate_dir / "drills").is_dir()
                for subdir_name in ("src", "tests"):
                    subdir = crate_dir / subdir_name
                    if not subdir.is_dir():
                        continue
                    for rs_file in snapshot_iter_rs_files(subdir):
                        if not rs_file.is_file():
                            continue
                        rel_rs = rs_file.relative_to(repo_root).as_posix()
                        content = snapshot_read_text(rs_file)
                        masked_content = _mask_rust_strings_and_comments(content)
                        if has_drills_dir:
                            for match in _EMBEDDED_DRILL_SOLUTION_RE.finditer(masked_content):
                                line_no = content.count("\n", 0, match.start()) + 1
                                errors.append(
                                    f"{rel_rs}:{line_no}: embedded-drill-solution lint: found "
                                    f"embedded drill solution binding `{match.group(1)}` inside "
                                    f"learner-accessible exercise crate; move reference solutions "
                                    f"to maintainer tests in scripts/test_verify_course.py"
                                )
                        if crate_dir.name == "ex-05-web-db" and subdir_name == "src":
                            rs_sym = get_rust_symbol_index(rs_file)
                            for fn in rs_sym.functions:
                                if fn.name in (
                                    "assert_drill_harness_self_checks",
                                    "verify_drill_source_invariants",
                                ):
                                    errors.append(
                                        f"{rel_rs}:{fn.start_line}: drill-harness-isolation lint: "
                                        f"`fn {fn.name}` must not live in learner-facing "
                                        f"`exercises/ex-05-web-db/src/`; keep drill verification "
                                        f"under `exercises/ex-05-web-db/tests/`"
                                    )
                        candidates = _extract_drill_string_candidates(content)
                        if crate_drill_symbols or (subdir_name == "tests" and crate_drill_fns):
                            for (
                                lit_line_no,
                                lit_kind,
                                lit_body,
                                binding_name,
                            ) in candidates:
                                masked_lit = lex_rust2024_via_audit(lit_body).masked_code
                                lit_sym = symbol_index_via_audit(lit_body)
                                is_negative_binding = bool(
                                    binding_name
                                    and _NEGATIVE_FIXTURE_BINDING_RE.search(binding_name)
                                )
                                is_external_driver = bool(
                                    _DRILL_EXTERNAL_DRIVER_RE.search(masked_lit)
                                )
                                non_stub_err: Optional[str] = None
                                all_drill_fns_are_stubs = False
                                if (
                                    subdir_name == "tests"
                                    and crate_drill_fns
                                    and not is_external_driver
                                ):
                                    matched_drill_fn_defs = [
                                        fn
                                        for fn in lit_sym.functions
                                        if fn.has_body and fn.name in crate_drill_fns
                                    ]
                                    non_stub_drill_fns = sorted(
                                        {
                                            fn.name
                                            for fn in matched_drill_fn_defs
                                            if not fn.is_stub_body
                                        }
                                    )
                                    all_drill_fns_are_stubs = bool(
                                        matched_drill_fn_defs
                                    ) and not non_stub_drill_fns
                                    if non_stub_drill_fns:
                                        fn_preview = ", ".join(non_stub_drill_fns[:5])
                                        fn_drill_refs = ", ".join(
                                            sorted(
                                                {
                                                    crate_drill_fns[fn_name]
                                                    for fn_name in non_stub_drill_fns
                                                }
                                            )
                                        )
                                        non_stub_err = (
                                            f"{rel_rs}:{lit_line_no}: embedded-drill-solution lint: "
                                            f"{kind_labels[lit_kind]} embeds non-stub drill function body "
                                            f"for `{fn_preview}` from {fn_drill_refs}; replace with empty "
                                            f"or `todo!()` synthetic AST stubs in learner-facing "
                                            f"{subdir_name}/"
                                        )
                                        if skip_compile or is_negative_binding or work_dir is None:
                                            errors.append(non_stub_err)
                                            continue
                                if skip_compile or not crate_drill_symbols or work_dir is None:
                                    continue
                                if is_negative_binding:
                                    continue
                                if subdir_name == "tests" and (
                                    is_external_driver or all_drill_fns_are_stubs
                                ):
                                    continue
                                if lit_sym.parse_ok:
                                    defined_syms = {
                                        item.name
                                        for item in (
                                            *lit_sym.functions,
                                            *lit_sym.structs,
                                            *lit_sym.enums,
                                            *lit_sym.traits,
                                        )
                                        if item.name not in _DRILL_SYMBOL_IGNORED_NAMES
                                    }
                                    has_main = any(
                                        fn.name == "main" and not fn.in_fn_body
                                        for fn in lit_sym.functions
                                    )
                                    has_no_std = (
                                        lit_sym.crate_attrs.no_std
                                        or lit_sym.crate_attrs.cfg_attr_no_std
                                    )
                                else:
                                    defined_syms = {
                                        m.group(1)
                                        for m in _DRILL_DEFINED_ITEM_RE.finditer(masked_lit)
                                        if m.group(1) not in _DRILL_SYMBOL_IGNORED_NAMES
                                    }
                                    has_main = bool(_RAW_DRILL_FN_MAIN_RE.search(masked_lit))
                                    has_no_std = bool(ACTIVE_NO_STD_RE.search(lit_body))
                                matched_syms = sorted(defined_syms & crate_drill_symbols.keys())
                                if not matched_syms:
                                    if non_stub_err is not None:
                                        errors.append(non_stub_err)
                                    continue
                                if not has_main and subdir_name != "tests":
                                    matched_drills = {
                                        crate_drill_symbols[s] for s in matched_syms
                                    }
                                    matches_lib_drill = any(
                                        d in crate_lib_drills
                                        and (
                                            len(matched_syms) >= 2
                                            or len(drill_to_syms.get(d, set())) <= 1
                                        )
                                        for d in matched_drills
                                    )
                                    if not has_no_std and not matches_lib_drill:
                                        continue
                                raw_probe_idx += 1
                                probe_rs = work_dir / f"raw_drill_probe_{raw_probe_idx}.rs"
                                probe_out = work_dir / f"raw_drill_probe_{raw_probe_idx}"
                                rustc_cmd = [
                                    "rustc",
                                    "--edition",
                                    REQUIRED_WORKSPACE_EDITION,
                                ]
                                if not has_main:
                                    rustc_cmd.extend(["--crate-type", "lib"])
                                rustc_cmd.extend([str(probe_rs), "-o", str(probe_out)])
                                sym_preview = ", ".join(matched_syms[:5])
                                drill_refs = ", ".join(
                                    sorted({crate_drill_symbols[s] for s in matched_syms})
                                )
                                kind_label = kind_labels[lit_kind]
                                crate_mode = "" if has_main else " (`--crate-type lib`)"
                                err_msg = (
                                    f"{rel_rs}:{lit_line_no}: embedded-drill-solution lint: "
                                    f"{kind_label} compiles cleanly under "
                                    f"`rustc --edition {REQUIRED_WORKSPACE_EDITION}`{crate_mode} "
                                    f"and defines drill symbol(s) `{sym_preview}` from "
                                    f"{drill_refs}; remove embedded working drill solutions "
                                    f"from learner-facing {subdir_name}/"
                                )
                                pending_probes.append(
                                    (probe_rs, lit_body, rustc_cmd, err_msg, non_stub_err)
                                )
                        if (
                            not skip_compile
                            and subdir_name == "tests"
                            and crate_src_todo_fns
                            and work_dir is not None
                        ):
                            for (
                                lit_line_no,
                                lit_kind,
                                lit_body,
                                binding_name,
                            ) in candidates:
                                if binding_name and _NEGATIVE_FIXTURE_BINDING_RE.search(
                                    binding_name
                                ):
                                    continue
                                lit_sym = symbol_index_via_audit(lit_body)
                                matched_todo_fns = sorted(
                                    {
                                        fn.name
                                        for fn in lit_sym.functions
                                        if fn.has_body
                                        and fn.name in crate_src_todo_fns
                                        and fn.name not in _DRILL_SYMBOL_IGNORED_NAMES
                                        and not fn.is_stub_body
                                    }
                                )
                                if not matched_todo_fns:
                                    continue
                                raw_probe_idx += 1
                                probe_rs = work_dir / f"raw_src_probe_{raw_probe_idx}.rs"
                                probe_out = work_dir / f"raw_src_probe_{raw_probe_idx}.rmeta"
                                rustc_cmd = [
                                    "rustc",
                                    "--edition",
                                    REQUIRED_WORKSPACE_EDITION,
                                    "--crate-type",
                                    "lib",
                                    "--emit=metadata",
                                    str(probe_rs),
                                    "-o",
                                    str(probe_out),
                                ]
                                sym_preview = ", ".join(matched_todo_fns[:5])
                                src_refs = ", ".join(
                                    sorted({crate_src_todo_fns[s] for s in matched_todo_fns})
                                )
                                kind_label = kind_labels[lit_kind]
                                err_msg = (
                                    f"{rel_rs}:{lit_line_no}: embedded-src-solution lint: "
                                    f"{kind_label} compiles cleanly under "
                                    f"`rustc --edition {REQUIRED_WORKSPACE_EDITION}` (`--crate-type lib`) "
                                    f"and defines unsolved `todo!()` function(s) `{sym_preview}` from "
                                    f"{src_refs}; replace with minimal non-compiling AST fragments"
                                )
                                pending_probes.append(
                                    (probe_rs, lit_body, rustc_cmd, err_msg, None)
                                )

            if pending_probes:
                def _run_probe(
                    spec: Tuple[pathlib.Path, str, List[str], str, Optional[str]],
                ) -> Optional[str]:
                    probe_rs, lit_body, rustc_cmd, err_msg, fallback_err = spec
                    probe_rs.write_text(lit_body, encoding="utf-8")
                    try:
                        comp = subprocess.run(
                            rustc_cmd,
                            capture_output=True,
                            text=True,
                            timeout=30,
                        )
                    except subprocess.TimeoutExpired:
                        return fallback_err
                    return err_msg if comp.returncode == 0 else fallback_err

                workers = min(_rustc_worker_count(), len(pending_probes))
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
                    for probe_err in executor.map(_run_probe, pending_probes):
                        if probe_err is not None:
                            errors.append(probe_err)
        finally:
            if owned_tmp is not None:
                owned_tmp.cleanup()

    level05_dir = repo_root / "level-05-web-and-databases"
    if not level05_dir.is_dir():
        return
    for md_file in sorted(level05_dir.glob("*.md")):
        if not md_file.is_file() or md_file.name == "README.md":
            continue
        text = snapshot_read_text(md_file)
        rel_md = md_file.relative_to(repo_root).as_posix()
        for block in extract_fenced_blocks(md_file, text):
            if not block.info_tokens or block.info_tokens[0] != "rust":
                continue
            for pattern, reason in _L05_ANTI_SPOILER_PATTERNS:
                if pattern.search(block.body):
                    errors.append(
                        f"{rel_md}:{block.line_no}: level-05 anti-spoiler lint: Rust block "
                        f"{reason}; keep lesson examples in an orthogonal domain"
                    )



_L09_ANTI_SPOILER_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\b(?:MAX_LEEWAY_SECS|DEFAULT_MAX_TOKEN_AGE_SECS)\b"),
        "mirrors exercises/ex-09-constant-time/src/tokens.rs constants",
    ),
    (
        re.compile(r"\b(?:struct|enum)\s+(?:JwtClaimsView|JwtPolicy|JwtAudienceView|AudienceView)\b"),
        "mirrors exercises/ex-09-constant-time/src/tokens.rs types",
    ),
    (
        re.compile(r"\bfn\s+validate_verified_claims\b"),
        "mirrors exercises/ex-09-constant-time/src/tokens.rs (`validate_jwt_claims`)",
    ),
    (
        re.compile(r"\bstruct\s+(?:Elf64Header|Elf64Summary)\b"),
        "mirrors exercises/ex-09-constant-time/src/binary_vm.rs (`Elf64Summary`)",
    ),
    (
        re.compile(r"\bfn\s+parse_elf64_(?:header|magic_and_class)\b"),
        "mirrors exercises/ex-09-constant-time/src/binary_vm.rs (`parse_elf64_magic_and_class`)",
    ),
)

_L09_SECRET_TUPLE_32_RE = re.compile(
    r"\bstruct\s+[A-Z][A-Za-z0-9_]*\s*\(\s*(?:pub(?:\([^)]*\))?\s+)?\[\s*u8\s*;\s*32\s*\]\s*\)"
)

_L09_DEBUG_IMPL_RE = re.compile(r"\bimpl\b[^\{]*\bDebug\s+for\b")



def verify_level09_structural_anti_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Guard `level-09-networking-crypto-and-pqc/` lessons against structural mirrors
    of `exercises/ex-09-constant-time/src/{tokens,binary_vm}.rs` and `drills/*.rs`,
    even when functions or types are renamed."""
    level09_dir = repo_root / "level-09-networking-crypto-and-pqc"
    if not level09_dir.is_dir():
        return

    for md_file in sorted(level09_dir.glob("*.md")):
        if not md_file.is_file() or md_file.name == "README.md":
            continue
        text = snapshot_read_text(md_file)
        rel_md = md_file.relative_to(repo_root).as_posix()
        for block in extract_fenced_blocks(md_file, text):
            if not block.info_tokens or block.info_tokens[0] != "rust":
                continue
            masked_body = _mask_rust_strings_and_comments(block.body)
            expectation, _ = classify_block(block)

            for pattern, reason in _L09_ANTI_SPOILER_PATTERNS:
                if pattern.search(masked_body):
                    errors.append(
                        f"{rel_md}:{block.line_no}: level-09 anti-spoiler lint: Rust block "
                        f"{reason}; keep lesson examples in an orthogonal domain"
                    )

            # Structural fingerprint for renamed tokens.rs claims validation:
            # mirrors (iss, aud, exp, nbf, iat) + (leeway_secs, max_token_age_secs).
            if (
                all(
                    re.search(rf"\b{field}\b", masked_body)
                    for field in ("iss", "aud", "exp", "nbf", "iat")
                )
                and re.search(r"\bleeway_secs\b", masked_body)
                and re.search(r"\bmax_token_age_secs\b", masked_body)
            ):
                errors.append(
                    f"{rel_md}:{block.line_no}: level-09 anti-spoiler lint: Rust block "
                    "structurally mirrors exercises/ex-09-constant-time/src/tokens.rs "
                    "(JWT claims fields `iss`/`aud`/`exp`/`nbf`/`iat` with `leeway_secs` and "
                    "`max_token_age_secs`); keep lesson examples in an orthogonal domain"
                )

            # Structural fingerprint for renamed binary_vm.rs ELF64 parser:
            # mirrors ELF64 header fields (phoff, phentsize, phnum) with e_type or \x7fELF.
            if (
                all(
                    re.search(rf"\b{field}\b", masked_body)
                    for field in ("phoff", "phentsize", "phnum")
                )
                and (
                    re.search(r"\be_type\b", masked_body)
                    or r"\x7fELF" in block.body
                    or re.search(r"\be_ehsize\b", masked_body)
                )
            ):
                errors.append(
                    f"{rel_md}:{block.line_no}: level-09 anti-spoiler lint: Rust block "
                    "structurally mirrors exercises/ex-09-constant-time/src/binary_vm.rs "
                    "(ELF64 header fields/offsets `phoff`/`phentsize`/`phnum`); keep lesson "
                    "examples in an orthogonal domain"
                )

            # Structural mirror of drills/03_zero_copy_tlv_lifetime.rs (compile_fail returning
            # borrowed slice from a local `.to_vec()` buffer).
            if expectation == "compile_fail" and re.search(r"\.to_vec\s*\(\s*\)", masked_body):
                errors.append(
                    f"{rel_md}:{block.line_no}: level-09 anti-spoiler lint: compile_fail Rust block "
                    "mirrors exercises/ex-09-constant-time/drills/03_zero_copy_tlv_lifetime.rs "
                    "(returning a slice from a local `.to_vec()`); use an orthogonal stack-array "
                    "example instead"
                )

            # Structural mirror of drills/04_secret_redaction_no_clone.rs (tuple struct wrapping
            # `[u8; 32]` with manual `fmt::Debug` redacting `[REDACTED]`).
            if (
                _L09_SECRET_TUPLE_32_RE.search(masked_body)
                and _L09_DEBUG_IMPL_RE.search(masked_body)
                and "[REDACTED]" in block.body
            ):
                errors.append(
                    f"{rel_md}:{block.line_no}: level-09 anti-spoiler lint: Rust block "
                    "mirrors exercises/ex-09-constant-time/drills/04_secret_redaction_no_clone.rs "
                    "(tuple struct `[u8; 32]` with manual `Debug` printing `[REDACTED]`); "
                    "use an orthogonal multi-field struct with `finish_non_exhaustive` instead"
                )



def verify_exercise_readme_inventory(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify `exercises/README.md` documents every `exercises/*/tests/*.rs` integration test
    and accurately reflects `src/milestone.rs` coverage across all exercise crates."""
    exercises_dir = repo_root / "exercises"
    members = _parse_workspace_members(exercises_dir / "Cargo.toml")
    readme_path = exercises_dir / "README.md"
    if not members or not readme_path.is_file():
        return

    readme_text = snapshot_read_text(readme_path)

    # 1. Every integration test file under exercises/<member>/tests/*.rs must be documented
    for member in members:
        tests_dir = exercises_dir / member / "tests"
        if not tests_dir.is_dir():
            continue
        for test_file in sorted(tests_dir.glob("*.rs")):
            if not test_file.is_file():
                continue
            expected_rel = f"tests/{test_file.name}"
            expected_qualified = f"{member}/{expected_rel}"
            qualified_re = re.compile(
                rf"(?<![A-Za-z0-9_-]){re.escape(expected_qualified)}(?![A-Za-z0-9_-])"
            )
            if not qualified_re.search(readme_text):
                errors.append(
                    f"exercises/README.md: exercise-inventory lint: integration test "
                    f"'exercises/{member}/{expected_rel}' is not documented in exercises/README.md"
                )

    # 2. Every crate defining src/milestone.rs must be accurately documented
    milestone_members = [
        member
        for member in members
        if (exercises_dir / member / "src" / "milestone.rs").is_file()
    ]
    if not milestone_members:
        return

    milestone_lines = [
        line for line in readme_text.splitlines() if "src/milestone.rs" in line
    ]
    if not milestone_lines:
        errors.append(
            f"exercises/README.md: exercise-inventory lint: missing 'src/milestone.rs' "
            f"inventory documentation ({len(milestone_members)}/{len(members)} crates define src/milestone.rs)"
        )
        return

    if len(milestone_members) == len(members):
        states_all = any(
            ALL_MILESTONE_COVERAGE_RE.search(line) for line in milestone_lines
        )
        lists_every_member = all(
            any(re.search(rf"\b{re.escape(m)}\b", line) for line in milestone_lines)
            for m in milestone_members
        )
        if not (states_all or lists_every_member):
            errors.append(
                f"exercises/README.md: exercise-inventory lint: all {len(members)} exercise crates "
                "define 'src/milestone.rs', but exercises/README.md does not document full coverage "
                "across all crates"
            )
    else:
        for member in milestone_members:
            if not any(
                re.search(rf"\b{re.escape(member)}\b", line)
                for line in milestone_lines
            ):
                errors.append(
                    f"exercises/README.md: exercise-inventory lint: crate '{member}' defines "
                    "'src/milestone.rs' but is omitted from src/milestone.rs inventory in exercises/README.md"
                )



def _crate_external_dependency_names(
    manifest_path: pathlib.Path,
    workspace_pkgs: Set[str],
    repo_root: Optional[pathlib.Path] = None,
    *,
    include_dev: bool = True,
    include_cfg_targets: bool = True,
    walk_workspace_members: bool = True,
    enabled_features: Optional[Set[str]] = None,
    _visited: Optional[Set[pathlib.Path]] = None,
    _workspace_root: Optional[pathlib.Path] = None,
    _workspace_deps: Optional[Dict[str, object]] = None,
    _workspace_member_manifests: Optional[Dict[str, pathlib.Path]] = None,
    _resolver: Optional[CargoWorkspaceResolver] = None,
    _feature_activation: Optional[FeatureActivation] = None,
) -> Set[str]:
    """Return external dependency names declared in a Cargo.toml (including transitive
    local `path` and `.workspace = true` workspace dependencies with cycle detection)."""
    if not manifest_path.is_file():
        return set()
    resolved = manifest_path.resolve()
    visited = set() if _visited is None else _visited
    if resolved in visited:
        return set()
    next_visited = visited | {resolved}

    try:
        data = tomllib.loads(snapshot_read_text(resolved))
    except (tomllib.TOMLDecodeError, OSError):
        return set()

    resolver = _resolver if _resolver is not None else CargoWorkspaceResolver(repo_root)
    # Always re-resolve workspace context for `resolved` so cross-workspace path dependencies
    # (e.g. `exercises/*` -> `examples/*`) inherit from their own enclosing workspace.
    ws_ctx = resolver.get_workspace_context(resolved)

    dep_tables = resolver.iter_dep_tables(
        data,
        include_dev=include_dev,
        include_cfg_targets=include_cfg_targets,
    )

    if _feature_activation is not None:
        dep_extra_features = _feature_activation.dep_extra_features
        enabled_optional_deps = _feature_activation.enabled_optional_deps
    elif enabled_features is not None:
        dep_extra_features = {}
        enabled_optional_deps = set()
        for tok in enabled_features:
            if tok.startswith("dep:"):
                enabled_optional_deps.add(tok[4:].strip())
            elif "/" in tok:
                lhs, rhs = tok.split("/", 1)
                if lhs.endswith("?"):
                    dep_extra_features.setdefault(lhs[:-1].strip(), set()).add(rhs.strip())
                else:
                    enabled_optional_deps.add(lhs.strip())
                    dep_extra_features.setdefault(lhs.strip(), set()).add(rhs.strip())
            else:
                enabled_optional_deps.add(tok)
    else:
        dep_extra_features = collect_all_declared_dep_extra_features(data)
        enabled_optional_deps = set()

    ext: Set[str] = set()
    for table in dep_tables:
        for dep_name, spec in table.items():
            if _feature_activation is not None or enabled_features is not None:
                is_optional = isinstance(spec, dict) and spec.get("optional") is True
                if (
                    is_optional
                    and dep_name not in enabled_optional_deps
                    and (enabled_features is None or dep_name not in enabled_features)
                    and (enabled_features is None or f"dep:{dep_name}" not in enabled_features)
                ):
                    continue

            lookup_name = (
                spec.get("package")
                if isinstance(spec, dict) and isinstance(spec.get("package"), str)
                else dep_name
            )
            dep_manifest, matched_ws_spec = resolver.resolve_local_dep_manifest(
                resolved, dep_name, spec, ws_ctx
            )
            if dep_manifest is None:
                if lookup_name in workspace_pkgs:
                    if not walk_workspace_members:
                        continue
                    if lookup_name in ws_ctx.member_manifests:
                        dep_manifest = ws_ctx.member_manifests[lookup_name].resolve()
                    else:
                        continue
                else:
                    ext.add(dep_name)
                    continue

            if dep_manifest is not None:
                is_ws_member = lookup_name in workspace_pkgs or dep_name in workspace_pkgs
                if is_ws_member and not walk_workspace_members:
                    continue
                if repo_root is not None:
                    try:
                        dep_manifest.relative_to(repo_root.resolve())
                    except ValueError:
                        ext.add(dep_name)
                        continue
                if not dep_manifest.is_file():
                    ext.add(dep_name)
                    continue
                try:
                    dep_data = tomllib.loads(snapshot_read_text(dep_manifest))
                except (tomllib.TOMLDecodeError, OSError):
                    ext.add(dep_name)
                    continue
                forwarded = dep_extra_features.get(dep_name, set())
                child_activation = expand_feature_activations(
                    dep_data, spec, matched_ws_spec, extra_features=forwarded
                )
                ext.update(
                    _crate_external_dependency_names(
                        dep_manifest,
                        workspace_pkgs,
                        repo_root,
                        include_dev=False,
                        include_cfg_targets=include_cfg_targets,
                        walk_workspace_members=walk_workspace_members,
                        enabled_features=child_activation.enabled_features,
                        _visited=next_visited,
                        _resolver=resolver,
                        _feature_activation=child_activation,
                    )
                )
    return ext



def _lockfile_has_external_packages(
    lock_path: pathlib.Path,
    workspace_pkgs: Set[str],
) -> bool:
    """Return True if a Cargo.lock contains any external (non-workspace) package entries."""
    if not lock_path.is_file():
        return False
    try:
        data = tomllib.loads(snapshot_read_text(lock_path))
    except tomllib.TOMLDecodeError:
        return False
    packages = data.get("package")
    if not isinstance(packages, list):
        return False
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        if pkg.get("source") is not None:
            return True
        if isinstance(name, str) and name not in workspace_pkgs:
            return True
    return False



def verify_exercise_zero_dependency_claims(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject blanket zero-dependency claims about `exercises/` (or any exercise crate that
    declares direct or transitive external dependencies).

    Crates with unconditional external dev-dependencies (including transitive workspace
    members such as `ex-guard-kit` -> `proc-macro2`/`quote`/`syn`) require explicit
    runtime scoping (e.g., runtime `[dependencies]` are empty) in READMEs rather than
    blanket zero-dependency or default-offline wording. Crates with only `cfg(...)`-gated
    external dependencies (such as `cfg(loom)`) may scope to default mode vs `cfg(loom)`."""
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return

    members = _parse_workspace_members(exercises_dir / "Cargo.toml")
    helper_crates = discover_helper_exercise_crates(repo_root)
    workspace_pkgs: Set[str] = set()
    crates_with_any_deps: Set[str] = set()
    crates_with_unconditional_deps: Set[str] = set()
    crates_with_runtime_deps: Set[str] = set()
    exercise_crates_with_runtime_deps: Set[str] = set()
    crates_with_direct_deps: Set[str] = set()

    for member in members:
        crate_dir = exercises_dir / member
        pkg_name = _crate_package_name(crate_dir)
        workspace_pkgs.add(pkg_name)
        workspace_pkgs.add(member)

    for member in members:
        crate_dir = exercises_dir / member
        manifest = crate_dir / "Cargo.toml"
        pkg_name = _crate_package_name(crate_dir)
        all_ext = _crate_external_dependency_names(
            manifest,
            workspace_pkgs,
            repo_root,
            include_dev=True,
            include_cfg_targets=True,
            walk_workspace_members=True,
        )
        if all_ext:
            crates_with_any_deps.add(member)
            crates_with_any_deps.add(pkg_name)
        uncond_ext = _crate_external_dependency_names(
            manifest,
            workspace_pkgs,
            repo_root,
            include_dev=True,
            include_cfg_targets=False,
            walk_workspace_members=True,
        )
        if uncond_ext:
            crates_with_unconditional_deps.add(member)
            crates_with_unconditional_deps.add(pkg_name)
        runtime_ext = _crate_external_dependency_names(
            manifest,
            workspace_pkgs,
            repo_root,
            include_dev=False,
            include_cfg_targets=False,
            walk_workspace_members=True,
        )
        if runtime_ext:
            crates_with_runtime_deps.add(member)
            crates_with_runtime_deps.add(pkg_name)
            if (
                EX_CRATE_LEVEL_RE.match(member)
                and member not in helper_crates
                and pkg_name not in helper_crates
            ):
                exercise_crates_with_runtime_deps.add(pkg_name)
        direct_ext = _crate_external_dependency_names(
            manifest,
            workspace_pkgs,
            repo_root,
            include_dev=True,
            include_cfg_targets=True,
            walk_workspace_members=False,
        )
        if direct_ext:
            crates_with_direct_deps.add(member)
            crates_with_direct_deps.add(pkg_name)

    lock_has_ext = _lockfile_has_external_packages(
        exercises_dir / "Cargo.lock", workspace_pkgs
    )
    if not crates_with_any_deps and not lock_has_ext:
        return

    workspace_has_unconditional_ext = bool(crates_with_unconditional_deps)
    doc_files, lesson_files = collect_markdown_files(repo_root)
    doc_file_set = set(doc_files)
    for md_file in [*doc_files, *lesson_files]:
        is_readme = md_file in doc_file_set
        rel = md_file.relative_to(repo_root)
        text = snapshot_read_text(md_file)
        for line_no, line in strip_fenced_blocks_for_links(text):
            if not ZERO_DEPENDENCY_CLAIM_RE.search(line):
                continue
            mentioned_crates = set(EX_CRATE_NAME_RE.findall(line))
            checked_crates = crates_with_any_deps if is_readme else crates_with_direct_deps
            applies_to_dep_crate = bool(mentioned_crates & checked_crates)
            applies_to_workspace = (not mentioned_crates) and (
                rel.as_posix() == "exercises/README.md"
                or bool(
                    re.search(
                        r"exercises/README\.md|exercises/|مختبرات البداية|جميع المختبرات",
                        line,
                    )
                )
            )
            if not (applies_to_dep_crate or applies_to_workspace):
                continue

            if applies_to_dep_crate and (mentioned_crates & crates_with_runtime_deps):
                bad_crates = ", ".join(sorted(mentioned_crates & crates_with_runtime_deps))
                errors.append(
                    f"{rel.as_posix()}:{line_no}: exercise-deps lint: false zero-dependency claim "
                    f"for crate(s) with unconditional runtime `[dependencies]` ({bad_crates})"
                )
                continue

            if applies_to_workspace and exercise_crates_with_runtime_deps:
                bad_crates = ", ".join(sorted(exercise_crates_with_runtime_deps))
                errors.append(
                    f"{rel.as_posix()}:{line_no}: exercise-deps lint: false workspace-wide "
                    "zero-dependency claim for `exercises/` while exercise crate(s) declare "
                    f"unconditional runtime `[dependencies]` ({bad_crates}); describe per-crate "
                    "dependencies accurately instead"
                )
                continue

            requires_runtime_scope = (
                bool(mentioned_crates & crates_with_unconditional_deps)
                if applies_to_dep_crate
                else workspace_has_unconditional_ext
            )
            if is_readme and requires_runtime_scope:
                if not ZERO_DEP_RUNTIME_SCOPE_RE.search(line):
                    errors.append(
                        f"{rel.as_posix()}:{line_no}: exercise-deps lint: blanket or offline "
                        "zero-dependency claim for `exercises/` (or crate with transitive "
                        "external dev-dependencies) must explicitly scope the claim to runtime "
                        "`[dependencies]`"
                    )
            elif not ZERO_DEP_DEFAULT_SCOPE_RE.search(line):
                errors.append(
                    f"{rel.as_posix()}:{line_no}: exercise-deps lint: blanket zero-dependency claim "
                    "for `exercises/` (or crate with external dependencies) must scope the claim to "
                    "runtime `[dependencies]` or default mode vs optional `cfg(loom)`"
                )



def extract_drill_header_error_codes(text: str) -> List[Tuple[int, str]]:
    """Return deduplicated (line_no, E0xxx) pairs cited in leading `//!` drill header comments."""
    claimed: List[Tuple[int, str]] = []
    seen: Set[str] = set()
    in_header = False
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if stripped.startswith("//!"):
            in_header = True
            for code in RUSTC_ERROR_CODE_RE.findall(stripped):
                if code not in seen:
                    seen.add(code)
                    claimed.append((line_no, code))
        elif not stripped:
            if in_header:
                break
        else:
            break
    return claimed



def collect_exercise_drill_files(repo_root: pathlib.Path) -> List[pathlib.Path]:
    """Return sorted `exercises/*/drills/*.rs` paths under `repo_root`."""
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return []
    return sorted(
        path
        for path in exercises_dir.glob("*/drills/*.rs")
        if path.is_file()
    )



_DRILL_HEADER_LITERAL_HINT_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\bwhere\s+Self\s*:\s*Sized\b"),
        "literal solution bound `where Self: Sized`",
    ),
    (
        re.compile(
            r"\bfor\s*<\s*'[A-Za-z_][A-Za-z0-9_]*\s*>\s*[A-Za-z_][A-Za-z0-9_:]*\s*<\s*'[A-Za-z_][A-Za-z0-9_]*\s*>"
        ),
        "literal HRTB solution constraint `for<'a> Trait<'a>`",
    ),
)

_EX02_DRILL_HEADER_BARE_HRTB_RE = re.compile(r"\bfor\s*<\s*'[A-Za-z_][A-Za-z0-9_]*\s*>")



def _verify_drill_header_literal_hints(
    rel: str,
    text: str,
    errors: List[str],
) -> bool:
    """Reject literal solution bounds in leading `//!` drill header comments.

    Returns True if any literal hint violation was found.
    """
    is_ex02 = rel.startswith("exercises/ex-02-typestate/drills/")
    found_violation = False
    in_header = False
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if stripped.startswith("//!"):
            in_header = True
            matched_full = False
            for pattern, desc in _DRILL_HEADER_LITERAL_HINT_PATTERNS:
                if pattern.search(stripped):
                    errors.append(
                        f"{rel}:{line_no}: drill-header anti-spoiler lint: leading `//!` header "
                        f"must not reveal {desc}; describe the compiler error and goal without "
                        "printing the verbatim fix"
                    )
                    found_violation = True
                    matched_full = True
            if is_ex02 and not matched_full and _EX02_DRILL_HEADER_BARE_HRTB_RE.search(stripped):
                errors.append(
                    f"{rel}:{line_no}: drill-header anti-spoiler lint: Level 2 leading `//!` "
                    "header must not reveal literal HRTB syntax `for<'a>`; describe the "
                    "higher-ranked lifetime goal without printing the verbatim fix"
                )
                found_violation = True
        elif not stripped:
            if in_header:
                break
        else:
            break
    return found_violation



def verify_drill_file(
    drill_path: pathlib.Path,
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool = False,
) -> None:
    """Compile a drill with `rustc --edition 2024 -D warnings` and verify claimed header codes."""
    rel = drill_path.relative_to(repo_root).as_posix()
    text = snapshot_read_text(drill_path)
    header_hint_failed = _verify_drill_header_literal_hints(rel, text, errors)
    claimed = extract_drill_header_error_codes(text)

    out_path = tmp_dir / "drill_bin"
    cmd = [
        "rustc",
        "--edition",
        REQUIRED_WORKSPACE_EDITION,
        "-D",
        "warnings",
        str(drill_path),
        "-o",
        str(out_path),
    ]
    try:
        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        errors.append(f"{rel}:1: rustc timed out after 30s while verifying drill")
        return

    if comp.returncode == 0:
        errors.append(
            f"{rel}:1: drill unexpectedly compiled cleanly under "
            f"rustc --edition {REQUIRED_WORKSPACE_EDITION} -D warnings"
        )
        return

    emitted = sorted(set(RUSTC_EMITTED_ERROR_CODE_RE.findall(comp.stderr)))
    emitted_set = set(emitted)
    failed = header_hint_failed
    if not claimed:
        primary_diag = first_diagnostic_line(comp.stderr)
        if RUSTC_EMITTED_ERROR_CODE_RE.search(primary_diag):
            observed = ", ".join(emitted)
            errors.append(
                f"{rel}:1: drill emits coded rustc error(s) {observed} without pinning "
                f"any E#### code in its leading //! header ({primary_diag})"
            )
            failed = True
    for line_no, expected_code in claimed:
        if expected_code not in emitted_set:
            observed = ", ".join(emitted) if emitted else "uncoded diagnostic"
            errors.append(
                f"{rel}:{line_no}: drill header cites {expected_code}, but "
                f"rustc --edition {REQUIRED_WORKSPACE_EDITION} emitted {observed} "
                f"({first_diagnostic_line(comp.stderr)})"
            )
            failed = True

    if not failed:
        stats.drills_ok += 1
        if verbose:
            print(f"  [OK drill] {rel}")



def verify_exercise_drills(
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool = False,
) -> None:
    """Compile every `exercises/*/drills/*.rs` file and verify claimed diagnostic codes."""
    drill_files = collect_exercise_drill_files(repo_root)
    if not drill_files:
        return

    def _run_drill(task: Tuple[int, pathlib.Path]) -> Tuple[Stats, List[str]]:
        idx, drill_path = task
        drill_tmp = tmp_dir / f"drill_{idx}"
        drill_tmp.mkdir(parents=True, exist_ok=True)
        local_stats = Stats()
        local_errors: List[str] = []
        verify_drill_file(drill_path, repo_root, drill_tmp, local_stats, local_errors, verbose=verbose)
        return local_stats, local_errors

    workers = min(_rustc_worker_count(), len(drill_files))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        for local_stats, local_errors in executor.map(_run_drill, enumerate(drill_files)):
            stats.merge(local_stats)
            errors.extend(local_errors)



_FORBIDDEN_BODY_COMPACT_RE = re.compile(r"\bbody_compact\b")

_VERIFIER_AUDIT_CALL_RE = re.compile(r"\baudit_parsed_verifiers\b")

_DRILL_SUITE_GUARD_CALL_RE = re.compile(r"\.\s*(with_source_guard|with_parsed_guard)\s*\(")

_PARSED_SOURCE_PARSE_CALL_RE = re.compile(r"\bParsedSource\s*::\s*parse\w*\s*\(")

_UNCACHED_PARSED_SOURCE_CALL_RE = re.compile(
    r"\bParsedSource\s*::\s*(parse(?:_for_test_harness_drill|_or_panic)?)\s*\("
)

_INCLUDE_STR_CALL_RE = re.compile(r"\b(?:(?:core|std)\s*::\s*)?include_str!\s*\(")

_CONST_INCLUDE_STR_BINDING_RE = re.compile(
    r"\b(?:const|static)\s+([A-Za-z_]\w*)\b[^=;]*=\s*(?:(?:core|std)\s*::\s*)?include_str!\s*\("
)

_LET_INCLUDE_STR_BINDING_RE = re.compile(
    r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\b[^=;]*=\s*(?:(?:core|std)\s*::\s*)?include_str!\s*\("
)

_SIMPLE_IDENT_ARG_RE = re.compile(r"^\s*&?\s*([A-Za-z_]\w*)\s*$")

_FORBIDDEN_LEARNER_LIB_DRILL_SYMBOL_RE = re.compile(
    r"\b("
    r"drill_contract"
    r"|verify_drill_source_invariants"
    r"|drills_compile_and_pass"
    r"|assert_drill_\w*self_(?:check|test)\w*"
    r"|assert_source_guard_self_tests"
    r")\b"
)

_DRILL_SUITE_SELF_CHECK_CALL_RE = re.compile(
    r"(?:\.\s*assert_contract_self_checks|\bDrillSuite\s*::\s*assert_contract_self_checks)\s*\("
)

_FETCH_UPDATE_GUARD_LITERAL_RE = re.compile(r'"fetch_update"')
_TRY_UPDATE_GUARD_LITERAL_RE = re.compile(r'"try_update"')
_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")

_GUARD_CALLBACK_IDENT_RE = re.compile(r"^\s*(?:self::)?([A-Za-z_]\w*)\s*$")


def _extract_rust_string_literal(raw_expr: str) -> Optional[str]:
    """Decode a Rust normal (`"..."`) or raw (`r"..."`, `r#"..."#`) string literal expression."""
    s = raw_expr.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1]
    if s.startswith("r"):
        idx = 1
        while idx < len(s) and s[idx] == "#":
            idx += 1
        hashes = idx - 1
        closing = '"' + ("#" * hashes)
        if idx < len(s) and s[idx] == '"' and s.endswith(closing) and len(s) >= idx + 1 + len(closing):
            return s[idx + 1 : len(s) - len(closing)]
    return None


def _extract_include_str_target_at(
    raw_text: str,
    masked: str,
    open_paren_idx: int,
) -> Optional[str]:
    """Extract normalized target argument of an `include_str!(...)` call at `open_paren_idx`."""
    close_end = _find_matching_paren_end(masked, open_paren_idx)
    if close_end is None:
        return None
    raw_inner = raw_text[open_paren_idx + 1 : close_end - 1].strip()
    if not raw_inner:
        return None
    decoded = _extract_rust_string_literal(raw_inner)
    if decoded is not None:
        return decoded
    return re.sub(r"\s+", " ", raw_inner)


def _check_repeated_uncached_include_str_parses(
    exercises_dir: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject repeated uncached `ParsedSource::parse*` calls on the same `include_str!` target.

    Scans `exercises/ex-*/src/**` and `exercises/ex-*/tests/**` (excluding `ex-guard-kit`),
    allowing `ParsedSource::parse_cached*` and inline synthetic fixture parses.
    """
    for crate_dir in sorted(exercises_dir.iterdir()):
        if (
            not crate_dir.is_dir()
            or not crate_dir.name.startswith("ex-")
            or crate_dir.name == "ex-guard-kit"
        ):
            continue
        for subdir_name in ("src", "tests"):
            subdir = crate_dir / subdir_name
            if not subdir.is_dir():
                continue
            for rs_path in snapshot_iter_rs_files(subdir):
                rel_parts = rs_path.relative_to(exercises_dir).parts
                if "target" in rel_parts or ".git" in rel_parts:
                    continue
                rel = rs_path.relative_to(repo_root).as_posix()
                try:
                    raw_text = snapshot_read_text(rs_path)
                except OSError as exc:
                    errors.append(
                        f"{rel}: unable to read Rust file for AST-cache anti-regression check: {exc}"
                    )
                    continue

                masked = _mask_rust_strings_and_comments(raw_text)
                if "ParsedSource" not in masked:
                    continue

                # Collect module-level `const`/`static` bindings initialized from `include_str!(...)`.
                const_bindings: Dict[str, str] = {}
                for bm in _CONST_INCLUDE_STR_BINDING_RE.finditer(masked):
                    target = _extract_include_str_target_at(raw_text, masked, bm.end() - 1)
                    if target is not None:
                        const_bindings[bm.group(1)] = target

                # Collect function-local `let` bindings initialized from `include_str!(...)`.
                fn_spans = _extract_fn_body_spans(masked)
                local_bindings_by_span: List[Tuple[int, int, Dict[str, Tuple[int, str]]]] = []
                if "include_str!" in masked:
                    for _, body_start, body_end in fn_spans:
                        body_masked = masked[body_start:body_end]
                        if "include_str!" not in body_masked:
                            continue
                        span_bindings: Dict[str, Tuple[int, str]] = {}
                        for lm in _LET_INCLUDE_STR_BINDING_RE.finditer(body_masked):
                            abs_open = body_start + lm.end() - 1
                            target = _extract_include_str_target_at(raw_text, masked, abs_open)
                            if target is not None:
                                span_bindings[lm.group(1)] = (body_start + lm.start(), target)
                        if span_bindings:
                            local_bindings_by_span.append((body_start, body_end, span_bindings))

                target_calls: Dict[str, List[str]] = {}
                for pm in _UNCACHED_PARSED_SOURCE_CALL_RE.finditer(masked):
                    method_name = pm.group(1)
                    open_paren_idx = pm.end() - 1
                    close_end = _find_matching_paren_end(masked, open_paren_idx)
                    if close_end is None:
                        continue
                    arg_masked = masked[open_paren_idx + 1 : close_end - 1]
                    target: Optional[str] = None

                    inc_m = _INCLUDE_STR_CALL_RE.search(arg_masked)
                    if inc_m is not None:
                        abs_inc_open = open_paren_idx + 1 + inc_m.end() - 1
                        target = _extract_include_str_target_at(raw_text, masked, abs_inc_open)
                    else:
                        ident_m = _SIMPLE_IDENT_ARG_RE.match(arg_masked)
                        if ident_m is not None:
                            ident = ident_m.group(1)
                            for body_start, body_end, span_bindings in local_bindings_by_span:
                                if body_start <= pm.start() < body_end and ident in span_bindings:
                                    bind_pos, bind_target = span_bindings[ident]
                                    if bind_pos < pm.start():
                                        target = bind_target
                                        break
                            if target is None and ident in const_bindings:
                                target = const_bindings[ident]

                    if target is not None:
                        target_calls.setdefault(target, []).append(method_name)

                for target, methods in sorted(target_calls.items()):
                    if len(methods) > 1:
                        methods_summary = ", ".join(
                            f"ParsedSource::{m}" for m in sorted(set(methods))
                        )
                        errors.append(
                            f"{rel}: repeated-uncached-parse lint: {len(methods)} uncached "
                            f"`ParsedSource::parse*` calls ({methods_summary}) on "
                            f"`include_str!(\"{target}\")`; consolidate behind a helper using "
                            "`ParsedSource::parse_cached*` (e.g. `ParsedSource::parse_cached_or_panic`)"
                        )


def _check_guarded_crate_harness_isolation(
    exercises_dir: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce drill-guard isolation out of learner `src/lib.rs` and uniform `tests/` harnesses.

    Across all guarded exercise crates (`ex-01`..`ex-12`, with zero exemptions):
    1. Reject `drill_contract`, `verify_drill_source_invariants`, `drills_compile_and_pass`,
       and drill self-test functions inside learner-edited `src/lib.rs`.
    2. Require the drill harness under `tests/` (`tests/drills.rs`, or `tests/drill_engine/mod.rs`
       + `tests/drill_harness.rs` for `ex-05-web-db`) to define `drills_compile_and_pass` and
       invoke `DrillSuite::assert_contract_self_checks`.
    """
    for crate_dir in sorted(exercises_dir.iterdir()):
        if (
            not crate_dir.is_dir()
            or not crate_dir.name.startswith("ex-")
            or crate_dir.name == "ex-guard-kit"
        ):
            continue
        drills_dir = crate_dir / "drills"
        has_drills = drills_dir.is_dir() and any(p.is_file() for p in drills_dir.glob("*.rs"))

        # 1. Learner `src/lib.rs` must stay free of drill contracts and self-test harnesses.
        lib_rs = crate_dir / "src" / "lib.rs"
        if lib_rs.is_file():
            rel_lib = lib_rs.relative_to(repo_root).as_posix()
            try:
                masked_lib = _mask_rust_strings_and_comments(snapshot_read_text(lib_rs))
            except OSError as exc:
                errors.append(
                    f"{rel_lib}: unable to read src/lib.rs for drill-guard isolation check: {exc}"
                )
            else:
                leaked_symbols = sorted(
                    {m.group(1) for m in _FORBIDDEN_LEARNER_LIB_DRILL_SYMBOL_RE.finditer(masked_lib)}
                )
                if leaked_symbols:
                    joined = ", ".join(f"`{sym}`" for sym in leaked_symbols)
                    errors.append(
                        f"{rel_lib}: drill-harness-isolation lint: learner-edited `src/lib.rs` "
                        f"must not contain drill-guard contracts or self-test blocks ({joined}); "
                        "keep drill contracts and self-checks isolated under `tests/`"
                    )

        if not has_drills:
            continue

        # 2. Uniform `tests/` harness with `DrillSuite::assert_contract_self_checks`.
        if crate_dir.name == "ex-05-web-db":
            expected_harness_files = [
                crate_dir / "tests" / "drill_engine" / "mod.rs",
                crate_dir / "tests" / "drill_harness.rs",
            ]
        else:
            expected_harness_files = [crate_dir / "tests" / "drills.rs"]

        missing_harness_files = [p for p in expected_harness_files if not p.is_file()]
        if missing_harness_files:
            missing_rels = ", ".join(
                f"`{p.relative_to(repo_root).as_posix()}`" for p in missing_harness_files
            )
            errors.append(
                f"exercises/{crate_dir.name}: drill-harness-uniformity lint: missing required "
                f"drill test harness file(s) {missing_rels}"
            )
            continue

        combined_masked_parts: List[str] = []
        read_failed = False
        for harness_path in expected_harness_files:
            try:
                combined_masked_parts.append(
                    _mask_rust_strings_and_comments(snapshot_read_text(harness_path))
                )
            except OSError as exc:
                rel_h = harness_path.relative_to(repo_root).as_posix()
                errors.append(
                    f"{rel_h}: unable to read drill harness for self-check coverage lint: {exc}"
                )
                read_failed = True
        if read_failed:
            continue

        combined_masked = "\n".join(combined_masked_parts)
        harness_display = ", ".join(
            p.relative_to(repo_root).as_posix() for p in expected_harness_files
        )
        has_drills_compile_and_pass = any(
            fn.name == "drills_compile_and_pass"
            for harness_path in expected_harness_files
            for fn in get_rust_symbol_index(harness_path).functions
        )
        if not has_drills_compile_and_pass:
            errors.append(
                f"exercises/{crate_dir.name}: drill-harness-uniformity lint: {harness_display} "
                "must define `fn drills_compile_and_pass()` under `tests/`"
            )
        if not _DRILL_SUITE_SELF_CHECK_CALL_RE.search(combined_masked):
            errors.append(
                f"exercises/{crate_dir.name}: drill-self-check-coverage lint: {harness_display} "
                "must invoke `DrillSuite::assert_contract_self_checks` so universal baseline "
                "bypass checks cannot be silently dropped"
            )


def _check_deprecated_fetch_update_guards(
    exercises_dir: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject drill guards under `exercises/ex-*/tests/` that check `fetch_update` without also accepting `try_update`."""
    for crate_dir in sorted(exercises_dir.iterdir()):
        if (
            not crate_dir.is_dir()
            or not crate_dir.name.startswith("ex-")
            or crate_dir.name == "ex-guard-kit"
        ):
            continue
        tests_dir = crate_dir / "tests"
        if not tests_dir.is_dir():
            continue
        for rs_path in snapshot_iter_rs_files(tests_dir):
            rel_parts = rs_path.relative_to(exercises_dir).parts
            if "target" in rel_parts or ".git" in rel_parts:
                continue
            rel = rs_path.relative_to(repo_root).as_posix()
            try:
                raw_text = snapshot_read_text(rs_path)
            except OSError as exc:
                errors.append(
                    f"{rel}: unable to read drill guard for deprecated atomic API check: {exc}"
                )
                continue

            no_comments = _BLOCK_COMMENT_RE.sub(" ", strip_line_comments(raw_text))
            fetch_update_hits = len(_FETCH_UPDATE_GUARD_LITERAL_RE.findall(no_comments))
            if fetch_update_hits == 0:
                continue
            try_update_hits = len(_TRY_UPDATE_GUARD_LITERAL_RE.findall(no_comments))
            if try_update_hits < fetch_update_hits:
                errors.append(
                    f"{rel}: deprecated-atomic-guard lint: drill guard checks deprecated "
                    f"`fetch_update` ({fetch_update_hits} occurrence(s)) without accepting "
                    f"`try_update` ({try_update_hits} occurrence(s)); accept `try_update` "
                    "(Rust 1.99+/1.100+) alongside `fetch_update`"
                )


_API_KEY_ENCAPSULATED_TARGETS: Tuple[Tuple[str, bool], ...] = (
    ("examples/level-05-web-db/src/api_keys.rs", True),
    ("exercises/ex-05-web-db/src/api_keys.rs", False),
)

_API_KEY_ENCAPSULATED_STRUCTS: Tuple[str, ...] = (
    "ParsedApiKey",
    "ApiKeyRecord",
    "VerifiedApiKey",
)


def _check_api_key_struct_encapsulation(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Block public secret/digest/revocation/status fields on Level 5 API key structs and unbounded example stores."""
    for rel_posix, is_example in _API_KEY_ENCAPSULATED_TARGETS:
        target = repo_root / rel_posix
        if not target.is_file():
            continue
        try:
            sym_idx = get_rust_symbol_index(target)
        except OSError as exc:
            errors.append(f"{rel_posix}: unable to read file for API key encapsulation check: {exc}")
            continue

        for struct_name in _API_KEY_ENCAPSULATED_STRUCTS:
            st = next(
                (
                    s
                    for s in sym_idx.structs
                    if s.name == struct_name
                    and s.visibility == "pub"
                    and s.kind == "named"
                    and not s.in_cfg_test
                    and not s.in_fn_body
                ),
                None,
            )
            if st is None:
                continue
            pub_fields = [
                f.name for f in st.fields if f.name and f.visibility.startswith("pub")
            ]
            if pub_fields:
                fields_fmt = ", ".join(f"`{name}`" for name in pub_fields)
                errors.append(
                    f"{rel_posix}:{st.start_line}: api-key-encapsulation lint: `pub struct {struct_name}` "
                    f"exposes public field(s) {fields_fmt}; keep all secret, digest, revocation, "
                    "and metadata fields private with read-only getters and `compile_fail,E0451` doctests"
                )

        store_st = next(
            (
                s
                for s in sym_idx.structs
                if s.name == "ApiKeyStore"
                and s.visibility == "pub"
                and s.kind == "named"
                and not s.in_cfg_test
                and not s.in_fn_body
            ),
            None,
        )
        if store_st is not None:
            store_line = store_st.start_line
            if is_example:
                has_ttl_store = any("KeyedTtlStore" in f.ty for f in store_st.fields)
                has_hashmap = any(re.search(r"\bHashMap\b", f.ty) for f in store_st.fields)
                if not has_ttl_store or has_hashmap:
                    errors.append(
                        f"{rel_posix}:{store_line}: api-key-encapsulation lint: `ApiKeyStore` in "
                        "`examples/level-05-web-db` must use bounded `KeyedTtlStore` instead of an unbounded `HashMap`"
                    )
            else:
                has_max_entries = any(
                    f.name == "max_entries" and f.ty.strip() == "usize"
                    for f in store_st.fields
                )
                if not has_max_entries:
                    errors.append(
                        f"{rel_posix}:{store_line}: api-key-encapsulation lint: `ApiKeyStore` in "
                        "`exercises/ex-05-web-db` must enforce capacity bounds via `max_entries: usize`"
                    )
                has_prune_expired = any(
                    fn.name == "prune_expired"
                    and fn.visibility == "pub"
                    and not fn.in_cfg_test
                    and not fn.in_fn_body
                    for fn in sym_idx.functions
                )
                if not has_prune_expired:
                    errors.append(
                        f"{rel_posix}:{store_line}: api-key-encapsulation lint: `ApiKeyStore` in "
                        "`exercises/ex-05-web-db` must expose `pub fn prune_expired`"
                    )


def verify_exercise_guard_anti_regression(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce semantic AST guardrails across `exercises/`:

    1. Forbid any reference to the removed `body_compact` text-scanning helper.
    2. Forbid raw comment strippers / hand-rolled string AST parsers (e.g. `strip_rust_comments`,
       `enum_decl_has_variants`) in exercise crates.
    3. Forbid direct `ParsedSource::parse*` calls inside `DrillSuite` guard callbacks across
       learner exercise crates (excluding `ex-guard-kit`), enforcing single-pass parsing via
       `with_parsed_guard` or `ex_guard_kit::contract_backed_source_guard`.
    4. Require `ex-guard-kit` to wire `audit_parsed_verifiers` into both `src/drills.rs`
       (DrillSuite runtime execution) and `tests/guard_kit_tests.rs` (workspace audit).
    5. Reject repeated uncached `ParsedSource::parse*` calls on the same `include_str!` target
       across `exercises/ex-*/src/**` and `exercises/ex-*/tests/**` (excluding `ex-guard-kit`).
    6. Reject drill-guard contracts and self-test blocks inside learner `src/lib.rs` and require
       every guarded crate (`ex-01`..`ex-12` except `ex-04`) to maintain its `tests/` harness and
       invoke `DrillSuite::assert_contract_self_checks`.
    7. Block public secret, digest, revocation, or metadata fields on Level 5 API key structs
       and guard against unbounded `ApiKeyStore` regressions.
    """
    _check_api_key_struct_encapsulation(repo_root, errors)
    verify_sloc_and_inline_test_guardrails(repo_root, errors)

    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return

    for rs_path in snapshot_iter_rs_files(exercises_dir):
        rel_parts = rs_path.relative_to(exercises_dir).parts
        if "target" in rel_parts or ".git" in rel_parts:
            continue
        rel = rs_path.relative_to(repo_root).as_posix()
        try:
            raw_text = snapshot_read_text(rs_path)
        except OSError as exc:
            errors.append(f"{rel}: unable to read Rust file for guard anti-regression check: {exc}")
            continue

        masked = _mask_rust_strings_and_comments(raw_text)
        if _FORBIDDEN_BODY_COMPACT_RE.search(masked):
            errors.append(
                f"{rel}: forbidden `body_compact` text-scanning reference detected; "
                "use semantic `syn` AST predicates on `ex_guard_kit::FnBody` instead"
            )
        sym_idx = get_rust_symbol_index(rs_path)
        for fn in sym_idx.functions:
            if fn.name in (
                "strip_rust_comments",
                "strip_comments",
                "strip_line_comments",
                "enum_decl_has_variants",
            ):
                errors.append(
                    f"{rel}: forbidden raw comment stripper or string-based parser `fn {fn.name}` detected; "
                    "use `ex_guard_kit::ParsedSource` semantic AST queries instead"
                )

        if rel_parts and rel_parts[0] != "ex-guard-kit":
            fn_bodies_by_name: Optional[Dict[str, List[str]]] = None
            for gm in _DRILL_SUITE_GUARD_CALL_RE.finditer(masked):
                method_name = gm.group(1)
                open_paren_idx = gm.end() - 1
                close_end = _find_matching_paren_end(masked, open_paren_idx)
                if close_end is None:
                    continue
                arg_text = masked[open_paren_idx + 1 : close_end - 1]
                if _PARSED_SOURCE_PARSE_CALL_RE.search(arg_text):
                    errors.append(
                        f"{rel}: DrillSuite `.{method_name}(...)` callback calls "
                        "`ParsedSource::parse*` directly; use `.with_parsed_guard(|_, _, parsed| ...)` "
                        "or `ex_guard_kit::contract_backed_source_guard` for single-pass AST parsing"
                    )
                    continue
                ident_m = _GUARD_CALLBACK_IDENT_RE.match(arg_text)
                if ident_m:
                    cb_name = ident_m.group(1)
                    if fn_bodies_by_name is None:
                        fn_bodies_by_name = {}
                        for fn_name, body_start, body_end in _extract_fn_body_spans(masked):
                            fn_bodies_by_name.setdefault(fn_name, []).append(
                                masked[body_start:body_end]
                            )
                    if any(
                        _PARSED_SOURCE_PARSE_CALL_RE.search(body)
                        for body in fn_bodies_by_name.get(cb_name, ())
                    ):
                        errors.append(
                            f"{rel}: DrillSuite `.{method_name}({cb_name})` callback helper "
                            f"`fn {cb_name}` calls `ParsedSource::parse*` directly; use "
                            "`.with_parsed_guard(|_, _, parsed| ...)` or "
                            "`ex_guard_kit::contract_backed_source_guard` for single-pass AST parsing"
                        )

    guard_kit_dir = exercises_dir / "ex-guard-kit"
    if guard_kit_dir.is_dir():
        required_wiring_files = [
            (
                guard_kit_dir / "src" / "drills.rs",
                "DrillSuite must wire `audit_parsed_verifiers` from `verifier_audit`",
            ),
            (
                guard_kit_dir / "tests" / "guard_kit_tests.rs",
                "ex-guard-kit test suite must execute `audit_parsed_verifiers` workspace audit",
            ),
        ]
        for target_path, reason in required_wiring_files:
            rel = target_path.relative_to(repo_root).as_posix()
            if not target_path.is_file():
                errors.append(f"{rel}: missing required verifier_audit wiring file ({reason})")
                continue
            masked = _mask_rust_strings_and_comments(snapshot_read_text(target_path))
            if not _VERIFIER_AUDIT_CALL_RE.search(masked):
                errors.append(f"{rel}: missing `verifier_audit` wiring ({reason})")

    _check_repeated_uncached_include_str_parses(exercises_dir, repo_root, errors)
    _check_guarded_crate_harness_isolation(exercises_dir, repo_root, errors)
    _check_deprecated_fetch_update_guards(exercises_dir, repo_root, errors)


_EXERCISE_STRUCTURAL_GUARD_EXPECTATIONS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("ex-02-typestate", ("assert_non_exhaustive", "assert_newtype_private")),
    (
        "ex-03-errors-and-macros",
        ("assert_non_exhaustive", "assert_newtype_private", "StreamingBudgetReader"),
    ),
    ("ex-04-atomics", ("assert_non_exhaustive",)),
    ("ex-05-web-db", ("assert_non_exhaustive", "assert_newtype_private")),
    ("ex-06-web-security", ("assert_non_exhaustive", "assert_newtype_private")),
    ("ex-07-unsafe-ffi", ("assert_non_exhaustive", "assert_newtype_private")),
    ("ex-08-perf-swar", ("assert_non_exhaustive",)),
    ("ex-09-constant-time", ("assert_non_exhaustive",)),
    ("ex-10-nostd-mmio", ("assert_non_exhaustive", "assert_newtype_private")),
    ("ex-11-hardening", ("assert_non_exhaustive",)),
    ("ex-12-invariants", ("assert_non_exhaustive", "assert_newtype_private")),
)

_EX01_FORBIDDEN_SYNTAX_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("struct", re.compile(r"\bstruct\b")),
    ("enum", re.compile(r"\benum\b")),
    ("impl", re.compile(r"\bimpl\b")),
    ("trait", re.compile(r"\btrait\b")),
    ("RefCell", re.compile(r"\bRefCell\b")),
    ("Cell", re.compile(r"\bCell\b")),
)

_EX01_FN_GENERIC_HEAD_RE = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*<")

_EX01_CLOSURE_RE = re.compile(
    r"\bmove\s*\|"
    r"|(?:[=(,;{\[]|\breturn\b)\s*\|\s*\|"
    r"|(?:[=(,;{\[]|\breturn\b)\s*\|\s*(?:mut\s+)?(?:[A-Za-z_][A-Za-z0-9_]*|\([^)]*\))"
    r"(?:\s*:\s*[^|,]+)?(?:\s*,\s*(?:mut\s+)?(?:[A-Za-z_][A-Za-z0-9_]*|\([^)]*\))"
    r"(?:\s*:\s*[^|,]+)?)*\s*,?\s*\|"
)


def _split_top_level_generic_params(param_list: str) -> List[str]:
    parts: List[str] = []
    depth_angle = 0
    depth_paren = 0
    depth_bracket = 0
    start = 0
    for idx, ch in enumerate(param_list):
        if ch == "<":
            depth_angle += 1
        elif ch == ">" and depth_angle > 0:
            depth_angle -= 1
        elif ch == "(":
            depth_paren += 1
        elif ch == ")" and depth_paren > 0:
            depth_paren -= 1
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]" and depth_bracket > 0:
            depth_bracket -= 1
        elif ch == "," and depth_angle == 0 and depth_paren == 0 and depth_bracket == 0:
            part = param_list[start:idx].strip()
            if part:
                parts.append(part)
            start = idx + 1
    tail = param_list[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_balanced_angle_body(text: str, open_idx: int) -> Optional[str]:
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : idx]
    return None


def verify_ex01_level1_syntax_only(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Level 1 syntax-only gate on `exercises/ex-01-ownership/{src,drills}` via `ex-guard-audit`.

    Forbids `struct`, `enum`, `impl`, `trait`, non-lifetime generic parameters on functions,
    closures, `RefCell`, and `Cell` outside `#[cfg(test)]`, comments, and string literals.
    """
    ex01_dir = repo_root / "exercises" / "ex-01-ownership"
    if not ex01_dir.is_dir():
        return

    target_files: List[pathlib.Path] = []
    for sub in ("src", "drills"):
        sub_dir = ex01_dir / sub
        if sub_dir.is_dir():
            target_files.extend(snapshot_iter_rs_files(sub_dir))

    for rs_path in target_files:
        raw = snapshot_read_text(rs_path)
        lex = lex_rust2024_via_audit(raw)
        chars = list(lex.masked_code)
        n = len(chars)
        for lit_start, lit_end in lex.literal_spans:
            for k in range(max(0, lit_start), min(lit_end, n)):
                if chars[k] != "\n":
                    chars[k] = "0"
        cfg_spans = get_cfg_test_spans_via_audit(raw)
        for start, end in cfg_spans:
            for k in range(max(0, start), min(end, n)):
                if chars[k] != "\n":
                    chars[k] = " "
        non_test = "".join(chars)

        rel = rs_path.relative_to(repo_root).as_posix()
        for label, pattern in _EX01_FORBIDDEN_SYNTAX_PATTERNS:
            m = pattern.search(non_test)
            if m:
                line_no = non_test.count("\n", 0, m.start()) + 1
                errors.append(
                    f"{rel}:{line_no}: level1-syntax-gate: forbidden Level 2+ construct "
                    f"`{label}` in `ex-01-ownership`"
                )

        for m in _EX01_FN_GENERIC_HEAD_RE.finditer(non_test):
            fn_name = m.group(1)
            body = _extract_balanced_angle_body(non_test, m.end() - 1)
            if body is None:
                continue
            for param in _split_top_level_generic_params(body):
                if not param.startswith("'"):
                    line_no = non_test.count("\n", 0, m.start()) + 1
                    errors.append(
                        f"{rel}:{line_no}: level1-syntax-gate: forbidden generic type/const "
                        f"parameter `{param}` on `fn {fn_name}` in `ex-01-ownership`"
                    )
                    break

        cm = _EX01_CLOSURE_RE.search(non_test)
        if cm:
            line_no = non_test.count("\n", 0, cm.start()) + 1
            errors.append(
                f"{rel}:{line_no}: level1-syntax-gate: forbidden closure syntax "
                f"in `ex-01-ownership`"
            )

_EX03_REQUIRED_PATHS: Tuple[Tuple[str, str], ...] = (
    ("build.rs", "Level 3 build-script mastery lab (`build.rs`)"),
    ("ex-03-proc-macro/Cargo.toml", "Level 3 proc-macro companion crate manifest"),
    ("ex-03-proc-macro/src/lib.rs", "Level 3 proc-macro implementation"),
    ("src/mutation_lab.rs", "Level 3 mutation-testing lab module"),
)

_EX03_MUTATION_LAB_REQUIRED_SYMBOLS: Tuple[str, ...] = (
    "MUTANT_PARSERS",
    "assert_fault_catching_suite_kills_all_mutants",
)


def verify_exercise_structural_and_level3_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Level 3 mastery parity and cross-level `ex_guard_kit` structural/streaming guard coverage.

    1. Verifies `exercises/ex-03-errors-and-macros` retains `assert_non_exhaustive`,
       `assert_newtype_private`, `StreamingBudgetReader`, `build.rs`, `ex-03-proc-macro`,
       and mutation-testing lab coverage.
    2. Verifies exercise crates across Levels 1-12 retain their `ex_guard_kit`
       `assert_non_exhaustive` / `assert_newtype_private` / `StreamingBudgetReader` guards.
    """
    exercises_dir = repo_root / "exercises"
    if not exercises_dir.is_dir():
        return

    masked_by_crate: Dict[str, str] = {}
    for crate_name, required_symbols in _EXERCISE_STRUCTURAL_GUARD_EXPECTATIONS:
        crate_dir = exercises_dir / crate_name
        if not crate_dir.is_dir():
            continue
        rs_files = [
            p
            for p in snapshot_iter_rs_files(crate_dir)
            if "target" not in p.relative_to(crate_dir).parts
            and ".git" not in p.relative_to(crate_dir).parts
        ]
        combined_masked = "\n".join(
            _mask_rust_strings_and_comments(snapshot_read_text(p)) for p in rs_files
        )
        masked_by_crate[crate_name] = combined_masked
        for sym in required_symbols:
            if not re.search(rf"\b{re.escape(sym)}\b", combined_masked):
                errors.append(
                    f"exercises/{crate_name}: exercise-guard-parity lint: missing required "
                    f"`ex_guard_kit` guard `{sym}` in `exercises/{crate_name}`"
                )

    ex03_dir = exercises_dir / "ex-03-errors-and-macros"
    if ex03_dir.is_dir():
        for rel_sub, description in _EX03_REQUIRED_PATHS:
            target = ex03_dir / rel_sub
            if not target.is_file():
                errors.append(
                    f"exercises/ex-03-errors-and-macros/{rel_sub}: level3-parity lint: "
                    f"missing required {description}"
                )
        mutation_lab = ex03_dir / "src" / "mutation_lab.rs"
        if mutation_lab.is_file():
            mut_masked = _mask_rust_strings_and_comments(snapshot_read_text(mutation_lab))
            for sym in _EX03_MUTATION_LAB_REQUIRED_SYMBOLS:
                if not re.search(rf"\b{re.escape(sym)}\b", mut_masked):
                    errors.append(
                        f"exercises/ex-03-errors-and-macros/src/mutation_lab.rs: level3-parity lint: "
                        f"mutation-testing lab must retain `{sym}`"
                    )
        ex03_lib = ex03_dir / "src" / "lib.rs"
        if ex03_lib.is_file():
            lib_masked = _mask_rust_strings_and_comments(snapshot_read_text(ex03_lib))
            if "assert_fault_catching_suite_kills_all_mutants" not in lib_masked:
                errors.append(
                    "exercises/ex-03-errors-and-macros/src/lib.rs: level3-parity lint: "
                    "lib test suite must invoke `mutation_lab::assert_fault_catching_suite_kills_all_mutants()`"
                )

    verify_ex01_level1_syntax_only(repo_root, errors)


_EX10_REQUIRED_NON_EXHAUSTIVE_ERROR_ENUMS: Tuple[Tuple[str, str], ...] = (
    ("sandbox.rs", "PathError"),
    ("milestone.rs", "GateError"),
    ("hal.rs", "DriverError"),
)

_EX10_NON_EXHAUSTIVE_ATTR_RE = re.compile(r"#\s*\[\s*non_exhaustive\s*\]")

_EX10_CLEAR_ZEROIZE_CALL_RE = re.compile(r"\.\s*clear_zeroize\s*\(\s*\)")

_EX10_LIB_REQUIRED_XDP_REEXPORTS: Tuple[str, ...] = (
    "ARP_MIN_HLEN",
    "TCP_MIN_HLEN",
    "UDP_MIN_HLEN",
)

_EX10_REQUIRED_XDP_CONSTS: Tuple[Tuple[str, int], ...] = (
    ("ARP_MIN_HLEN", 28),
    ("TCP_MIN_HLEN", 20),
    ("UDP_MIN_HLEN", 8),
)


def _has_ex10_lib_xdp_reexport(lib_prod: str, const_name: str) -> bool:
    """Return True if `lib_prod` re-exports `const_name` from `xdp` at the crate root."""
    pat = re.compile(
        rf"\bpub\s+use\s+(?:(?:self|crate)\s*::\s*)?xdp\s*::\s*"
        rf"(?:{re.escape(const_name)}\b|\*|\{{[^}}]*\b{re.escape(const_name)}\b[^}}]*\}})"
    )
    return bool(pat.search(lib_prod))

_EX10_VLAN_ETHERTYPE_RE = re.compile(r"\b(?:ETH_P_8021Q|ETH_P_8021AD|ETH_P_QINQ1)\b")


def _mask_cfg_test_for_ex10(raw: str, masked: str) -> str:
    """Replace `#[cfg(test)]` items (computed from `raw` via `ex-guard-audit`) with spaces while preserving offsets."""
    spans = get_cfg_test_spans_via_audit(raw)
    if not spans:
        return masked
    chars = list(masked)
    n = len(chars)
    for start, end in spans:
        for k in range(max(0, start), min(end, n)):
            if chars[k] != "\n":
                chars[k] = " "
    return "".join(chars)


def _extract_cfg_test_for_ex10(raw: str, masked: str) -> str:
    """Extract only `#[cfg(test)]` regions from `masked` using spans computed by `ex-guard-audit`."""
    spans = get_cfg_test_spans_via_audit(raw)
    if not spans:
        return ""
    n = len(masked)
    return "\n".join(masked[max(0, start) : min(end, n)] for start, end in spans)


def _resolve_ex10_builder_l3_offset(body: str, ethertype_const: str) -> int:
    """Determine the L3 header start offset in a packet builder body, supporting 0, 1, or N VLAN tags (802.1Q / QinQ)."""
    slice_re = re.compile(
        rf"\[\s*(\d+)\s*\.\.\s*(\d+)\s*\]\s*\.\s*copy_from_slice\s*\(\s*&\s*{re.escape(ethertype_const)}\s*\.\s*to_be_bytes\s*\(\s*\)\s*\)"
    )
    m = slice_re.search(body)
    if m is not None:
        et_lo = int(m.group(1))
        et_hi = int(m.group(2))
        if et_hi == et_lo + 2 and et_hi >= 14 and (et_hi - 14) % 4 == 0:
            return et_hi
    vlan_count = len(_EX10_VLAN_ETHERTYPE_RE.findall(body))
    return 14 + 4 * vlan_count


def _preceding_attr_block_has_non_exhaustive(masked: str, enum_start: int) -> bool:
    """Return True if the contiguous `#[...]` attribute lines immediately above `enum_start` include `#[non_exhaustive]`."""
    prefix_lines = masked[:enum_start].splitlines()
    # If `pub enum` is not at column 0, check the text on the same line before `pub enum` too.
    last_nl = masked.rfind("\n", 0, enum_start)
    same_line_prefix = masked[last_nl + 1 : enum_start]
    if _EX10_NON_EXHAUSTIVE_ATTR_RE.search(same_line_prefix):
        return True
    # Drop the partial current line from prefix_lines if enum_start wasn't right after '\n'.
    if last_nl != enum_start - 1 and prefix_lines:
        prefix_lines = prefix_lines[:-1]

    collected: List[str] = []
    for line in reversed(prefix_lines):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#[") or stripped.startswith("]"):
            collected.append(stripped)
            continue
        # Allow multi-line attribute continuations inside `#[ ... ]`.
        if collected and not stripped.endswith(";") and not stripped.endswith("}"):
            collected.append(stripped)
            continue
        break
    return bool(_EX10_NON_EXHAUSTIVE_ATTR_RE.search("\n".join(reversed(collected))))


_EX10_BUILDER_FN_RE = re.compile(r"\bfn\s+(build_[A-Za-z0-9_]+)\s*\(")
_EX10_INLINE_GUARD_BYPASS_TEST_RE = re.compile(r"\bassert_guard_rejects_bypasses\s*\(")
_EX10_PARSED_SOURCE_LITERAL_RE = re.compile(
    r"\bParsedSource\s*::\s*parse(?:_or_panic|_cached_or_panic)?\s*\(\s*(?:r#*\"|\")"
)


def _extract_braced_fn_body(text: str, fn_start: int) -> Optional[str]:
    """Extract the `{ ... }` body of a Rust function starting at `fn_start`."""
    brace_open = text.find("{", fn_start)
    if brace_open == -1:
        return None
    depth = 0
    for idx in range(brace_open, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[brace_open : idx + 1]
    return None


def _extract_be16_slice_write_value(body: str, start_idx: int, end_idx: int) -> Optional[int]:
    """Return the integer u16 literal written via big-endian slice copy into `[start_idx..end_idx]`, or None."""
    be_re = re.compile(
        rf"\[\s*{start_idx}\s*\.\.\s*{end_idx}\s*\]\s*\.\s*copy_from_slice\s*\(\s*&\s*\(?\s*"
        r"(0x[0-9A-Fa-f_]+|[0-9][0-9_]*)\s*(?:u16)?\s*\)?\s*\.\s*to_be_bytes\s*\(\s*\)\s*\)"
    )
    m = be_re.search(body)
    if m is not None:
        return int(m.group(1).replace("_", ""), 0)
    return None


def _has_nonzero_be16_slice_write(body: str, start_idx: int, end_idx: int) -> bool:
    """Return True if `body` writes a non-zero big-endian u16 into `[start_idx..end_idx]`."""
    val = _extract_be16_slice_write_value(body, start_idx, end_idx)
    if val is not None and val > 0:
        return True
    byte_re = re.compile(
        rf"\[\s*(?:{start_idx}|{start_idx + 1})\s*\]\s*=\s*"
        r"(?:0x[0-9A-Fa-f]*[1-9A-Fa-f][0-9A-Fa-f_]*|[1-9][0-9_]*)\b"
    )
    return bool(byte_re.search(body))


def verify_ex10_nostd_mmio_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify `exercises/ex-10-nostd-mmio` error enums retain `#[non_exhaustive]`,
    `fixed_buf.rs` retains `clear_zeroize` API and test parity, packet builders set
    non-zero L3 lengths, and starter `src/` modules contain no inline AST guard self-tests."""
    ex10_src = repo_root / "exercises" / "ex-10-nostd-mmio" / "src"
    if not ex10_src.is_dir():
        return

    found_non_exhaustive: Set[Tuple[str, str]] = set()
    for rs_file in snapshot_iter_rs_files(ex10_src):
        if not rs_file.is_file():
            continue
        rel_posix = rs_file.relative_to(repo_root).as_posix()
        raw = snapshot_read_text(rs_file)
        masked = lex_rust2024_via_audit(raw).masked_code
        sym_idx = get_rust_symbol_index(rs_file)

        prod_impl_traits: Dict[str, Set[str]] = {}
        for imp in sym_idx.impls:
            if imp.in_cfg_test or imp.in_fn_body or not imp.trait_name or not imp.self_ty:
                continue
            prod_impl_traits.setdefault(imp.self_ty, set()).add(imp.trait_name)

        for en in sym_idx.enums:
            if (
                en.visibility != "pub"
                or en.in_cfg_test
                or en.in_fn_body
                or not (en.name and en.name[0].isupper() and en.name.endswith("Error"))
            ):
                continue
            if en.is_non_exhaustive:
                found_non_exhaustive.add((rs_file.name, en.name))
            else:
                errors.append(
                    f"{rel_posix}:{en.start_line}: ex10-parity lint: public error enum "
                    f"`{en.name}` in `ex-10-nostd-mmio` must retain `#[non_exhaustive]`"
                )
            impl_traits = prod_impl_traits.get(en.name, set())
            if "Display" not in impl_traits:
                errors.append(
                    f"{rel_posix}:{en.start_line}: ex10-parity lint: public error enum "
                    f"`{en.name}` in `ex-10-nostd-mmio` must implement `core::fmt::Display`"
                )
            if "Error" not in impl_traits:
                errors.append(
                    f"{rel_posix}:{en.start_line}: ex10-parity lint: public error enum "
                    f"`{en.name}` in `ex-10-nostd-mmio` must implement `core::error::Error`"
                )

        # Reject inline AST guard self-tests inside starter crate src/ modules so unmodified
        # starter exercises stay at `0 passed` under `verify_starter_tests_fail`.
        for bm in _EX10_INLINE_GUARD_BYPASS_TEST_RE.finditer(masked):
            line_no = raw.count("\n", 0, bm.start()) + 1
            errors.append(
                f"{rel_posix}:{line_no}: ex10-parity lint: inline AST guard self-test "
                "`assert_guard_rejects_bypasses(...)` belongs in `ex-guard-kit/tests/`, "
                "not in starter crate `exercises/ex-10-nostd-mmio/src/`"
            )
        for pm in _EX10_PARSED_SOURCE_LITERAL_RE.finditer(raw):
            if masked[pm.start() : pm.start() + 12] == "ParsedSource":
                line_no = raw.count("\n", 0, pm.start()) + 1
                errors.append(
                    f"{rel_posix}:{line_no}: ex10-parity lint: inline AST guard fixture "
                    "`ParsedSource::parse*(<string literal>)` belongs in `ex-guard-kit/tests/`, "
                    "not in starter crate `exercises/ex-10-nostd-mmio/src/`"
                )

    for fname, enum_name in _EX10_REQUIRED_NON_EXHAUSTIVE_ERROR_ENUMS:
        target = ex10_src / fname
        if not target.is_file():
            errors.append(
                f"exercises/ex-10-nostd-mmio/src/{fname}: ex10-parity lint: missing required "
                f"source file defining `#[non_exhaustive] pub enum {enum_name}`"
            )
        elif (fname, enum_name) not in found_non_exhaustive:
            # Avoid duplicate error if enum existed without #[non_exhaustive] (already reported above).
            target_sym = get_rust_symbol_index(target)
            if not any(
                en.name == enum_name
                and en.visibility == "pub"
                and not en.in_cfg_test
                and not en.in_fn_body
                for en in target_sym.enums
            ):
                errors.append(
                    f"exercises/ex-10-nostd-mmio/src/{fname}: ex10-parity lint: missing required "
                    f"`#[non_exhaustive] pub enum {enum_name}`"
                )

    fixed_buf_path = ex10_src / "fixed_buf.rs"
    if not fixed_buf_path.is_file():
        errors.append(
            "exercises/ex-10-nostd-mmio/src/fixed_buf.rs: ex10-parity lint: missing required "
            "`fixed_buf.rs` module with `clear_zeroize` parity"
        )
    else:
        fb_raw = snapshot_read_text(fixed_buf_path)
        fb_masked = lex_rust2024_via_audit(fb_raw).masked_code
        fb_sym = get_rust_symbol_index(fixed_buf_path)
        fn_defs = [
            fn
            for fn in fb_sym.functions
            if fn.name == "clear_zeroize"
            and fn.visibility == "pub"
            and not fn.in_cfg_test
            and not fn.in_fn_body
        ]
        if len(fn_defs) < 2:
            errors.append(
                "exercises/ex-10-nostd-mmio/src/fixed_buf.rs: ex10-parity lint: both `FixedBuf` "
                "and `FixedStr` must define `pub fn clear_zeroize(&mut self)` "
                f"(found {len(fn_defs)})"
            )
        # Verify #[cfg(test)] suite exercises `.clear_zeroize()` (ignore production calls/comments)
        fb_test = _extract_cfg_test_for_ex10(fb_raw, fb_masked)
        if not _EX10_CLEAR_ZEROIZE_CALL_RE.search(fb_test):
            errors.append(
                "exercises/ex-10-nostd-mmio/src/fixed_buf.rs: ex10-parity lint: missing "
                "`clear_zeroize()` parity test coverage inside `#[cfg(test)]` in `fixed_buf.rs`"
            )

    lib_path = ex10_src / "lib.rs"
    if lib_path.is_file():
        lib_sym = get_rust_symbol_index(lib_path)
        xdp_pub_uses = [
            u
            for u in lib_sym.uses
            if u.visibility == "pub"
            and not u.in_cfg_test
            and not u.in_fn_body
            and (
                u.tree.startswith("xdp::")
                or u.tree.startswith("self::xdp::")
                or u.tree.startswith("crate::xdp::")
            )
        ]
        for const_name in _EX10_LIB_REQUIRED_XDP_REEXPORTS:
            if not any(
                "*" in u.imported_names or "::*" in u.tree or const_name in u.imported_names
                for u in xdp_pub_uses
            ):
                errors.append(
                    "exercises/ex-10-nostd-mmio/src/lib.rs: ex10-parity lint: crate root must "
                    f"re-export `{const_name}` from `xdp` via `pub use xdp::{{..., {const_name}, ...}};`"
                )

    milestone_path = ex10_src / "milestone.rs"
    if milestone_path.is_file():
        ms_raw = snapshot_read_text(milestone_path)
        ms_masked = lex_rust2024_via_audit(ms_raw).masked_code
        for fm in _EX10_BUILDER_FN_RE.finditer(ms_masked):
            fn_name = fm.group(1)
            body = _extract_braced_fn_body(ms_masked, fm.start())
            if body is None:
                continue
            line_no = ms_raw.count("\n", 0, fm.start()) + 1
            if "ETH_P_IPV4" in body:
                l3_off = _resolve_ex10_builder_l3_offset(body, "ETH_P_IPV4")
                lo, hi = l3_off + 2, l3_off + 4
                if not _has_nonzero_be16_slice_write(body, lo, hi):
                    errors.append(
                        f"exercises/ex-10-nostd-mmio/src/milestone.rs:{line_no}: ex10-parity lint: "
                        f"packet builder `{fn_name}` must populate a non-zero IPv4 `total_length` "
                        f"at bytes `[{lo}..{hi}]`"
                    )
                else:
                    tot_len = _extract_be16_slice_write_value(body, lo, hi)
                    if tot_len is not None:
                        if "IPPROTO_TCP" in body and tot_len < 40:
                            errors.append(
                                f"exercises/ex-10-nostd-mmio/src/milestone.rs:{line_no}: ex10-parity lint: "
                                f"IPv4 TCP packet builder `{fn_name}` must set `total_length >= 40` "
                                f"(IPV4_MIN_HLEN + TCP_MIN_HLEN), found {tot_len}"
                            )
                        elif "IPPROTO_UDP" in body and tot_len < 28:
                            errors.append(
                                f"exercises/ex-10-nostd-mmio/src/milestone.rs:{line_no}: ex10-parity lint: "
                                f"IPv4 UDP packet builder `{fn_name}` must set `total_length >= 28` "
                                f"(IPV4_MIN_HLEN + UDP_MIN_HLEN), found {tot_len}"
                            )
            elif "ETH_P_IPV6" in body:
                l3_off = _resolve_ex10_builder_l3_offset(body, "ETH_P_IPV6")
                lo, hi = l3_off + 4, l3_off + 6
                if not _has_nonzero_be16_slice_write(body, lo, hi):
                    errors.append(
                        f"exercises/ex-10-nostd-mmio/src/milestone.rs:{line_no}: ex10-parity lint: "
                        f"packet builder `{fn_name}` must populate a non-zero IPv6 `payload_length` "
                        f"at bytes `[{lo}..{hi}]`"
                    )
                else:
                    pay_len = _extract_be16_slice_write_value(body, lo, hi)
                    if pay_len is not None:
                        ext_min = (
                            8
                            if any(
                                ext in body
                                for ext in (
                                    "IPPROTO_HOPOPTS",
                                    "IPPROTO_ROUTING",
                                    "IPPROTO_DSTOPTS",
                                    "IPPROTO_FRAGMENT",
                                )
                            )
                            else 0
                        )
                        if "IPPROTO_TCP" in body and pay_len < 20 + ext_min:
                            errors.append(
                                f"exercises/ex-10-nostd-mmio/src/milestone.rs:{line_no}: ex10-parity lint: "
                                f"IPv6 TCP packet builder `{fn_name}` must set `payload_length >= {20 + ext_min}` "
                                f"(TCP_MIN_HLEN{' + ext' if ext_min else ''}), found {pay_len}"
                            )
                        elif "IPPROTO_UDP" in body and pay_len < 8 + ext_min:
                            errors.append(
                                f"exercises/ex-10-nostd-mmio/src/milestone.rs:{line_no}: ex10-parity lint: "
                                f"IPv6 UDP packet builder `{fn_name}` must set `payload_length >= {8 + ext_min}` "
                                f"(UDP_MIN_HLEN{' + ext' if ext_min else ''}), found {pay_len}"
                            )
        if "#[cfg(test)]" in ms_masked and "PathError::ControlChar" not in ms_masked:
            errors.append(
                "exercises/ex-10-nostd-mmio/src/milestone.rs: ex10-parity lint: missing "
                "`PathError::ControlChar` audit-log injection test coverage in `milestone.rs`"
            )

    sandbox_path = ex10_src / "sandbox.rs"
    if sandbox_path.is_file():
        sb_raw = snapshot_read_text(sandbox_path)
        sb_masked = lex_rust2024_via_audit(sb_raw).masked_code
        sb_sym = get_rust_symbol_index(sandbox_path)
        has_control_char = any(
            en.name == "PathError"
            and "ControlChar" in en.variants
            and not en.in_cfg_test
            and not en.in_fn_body
            for en in sb_sym.enums
        )
        if not has_control_char:
            errors.append(
                "exercises/ex-10-nostd-mmio/src/sandbox.rs: ex10-parity lint: `PathError` "
                "must define the `ControlChar` variant"
            )
        if "#[cfg(test)]" in sb_masked and "PathError::ControlChar" not in sb_masked:
            errors.append(
                "exercises/ex-10-nostd-mmio/src/sandbox.rs: ex10-parity lint: missing "
                "`PathError::ControlChar` test coverage in `sandbox.rs`"
            )

    xdp_path = ex10_src / "xdp.rs"
    if xdp_path.is_file():
        xdp_raw = snapshot_read_text(xdp_path)
        xdp_masked = lex_rust2024_via_audit(xdp_raw).masked_code
        xdp_sym = get_rust_symbol_index(xdp_path)
        for const_name, const_val in _EX10_REQUIRED_XDP_CONSTS:
            if not any(
                c.name == const_name
                and c.kind == "const"
                and c.visibility == "pub"
                and c.ty.strip() == "usize"
                and c.expr.strip() == str(const_val)
                and not c.in_cfg_test
                and not c.in_fn_body
                for c in xdp_sym.consts
            ):
                errors.append(
                    "exercises/ex-10-nostd-mmio/src/xdp.rs: ex10-parity lint: missing "
                    f"`pub const {const_name}: usize = {const_val};` in `xdp.rs`"
                )
        if "#[cfg(test)]" in xdp_masked:
            if not re.search(r"ARP_MIN_HLEN\s*-\s*1", xdp_masked):
                errors.append(
                    "exercises/ex-10-nostd-mmio/src/xdp.rs: ex10-parity lint: missing "
                    "truncated ARP (`ARP_MIN_HLEN - 1`) test coverage in `xdp.rs`"
                )
            if not re.search(r"\bTCP_MIN_HLEN\s*-\s*1\b", xdp_masked):
                errors.append(
                    "exercises/ex-10-nostd-mmio/src/xdp.rs: ex10-parity lint: missing "
                    "truncated TCP (`TCP_MIN_HLEN - 1`) test coverage in `xdp.rs`"
                )
            if not re.search(r"\bUDP_MIN_HLEN\s*-\s*1\b", xdp_masked):
                errors.append(
                    "exercises/ex-10-nostd-mmio/src/xdp.rs: ex10-parity lint: missing "
                    "truncated UDP (`UDP_MIN_HLEN - 1`) test coverage in `xdp.rs`"
                )
            if not re.search(
                r"443\b[^;]{0,60};[^;]{0,200}0x2000(?:u16)?[^;]{0,80};[^;]{0,200}XdpAction\s*::\s*Drop",
                xdp_masked,
                re.DOTALL,
            ):
                errors.append(
                    "exercises/ex-10-nostd-mmio/src/xdp.rs: ex10-parity lint: missing "
                    "RFC 791 unaligned IPv4 initial-fragment (`0x2000` -> `Drop`) test coverage in `xdp.rs`"
                )
            if not re.search(
                r"IPPROTO_FRAGMENT\b[^;]{0,240};[^;]{0,240}443\b[^;]{0,200};[^;]{0,200}XdpAction\s*::\s*Drop",
                xdp_masked,
                re.DOTALL,
            ):
                errors.append(
                    "exercises/ex-10-nostd-mmio/src/xdp.rs: ex10-parity lint: missing "
                    "RFC 8200 §4.5 unaligned IPv6 initial-fragment (`IPPROTO_FRAGMENT` -> `Drop`) "
                    "test coverage in `xdp.rs`"
                )
            if not re.search(r"\bIPPROTO_ROUTING\b", xdp_masked) or not re.search(
                r"\[\s*0(?:u8)?\s*,\s*0\s*,\s*0\s*,\s*1\b", xdp_masked
            ):
                errors.append(
                    "exercises/ex-10-nostd-mmio/src/xdp.rs: ex10-parity lint: missing "
                    "RFC 5095 RH0 (`routing_type == 0, segments_left > 0`) test coverage in `xdp.rs`"
                )
            if not re.search(
                r"\[\s*0(?:u8)?\s*,\s*0\s*,\s*[1-9]\d*\s*,\s*[1-9]\d*\b[^;]*;"
                r"[^;]*\bIPPROTO_ROUTING\b[^;]*;[^;]*XdpAction\s*::\s*Drop",
                xdp_masked,
                re.DOTALL,
            ):
                errors.append(
                    "exercises/ex-10-nostd-mmio/src/xdp.rs: ex10-parity lint: missing "
                    "RFC 8200 §4.4 active non-RH0 routing header (`routing_type > 0, segments_left > 0` -> `Drop`) "
                    "test coverage in `xdp.rs`"
                )
            if not re.search(
                r"\[\s*0(?:u8)?\s*,\s*0\s*,\s*[1-9]\d*\s*,\s*0\b[^;]*;"
                r"[^;]*\bIPPROTO_ROUTING\b[^;]*;[^;]*XdpAction\s*::\s*Pass",
                xdp_masked,
                re.DOTALL,
            ):
                errors.append(
                    "exercises/ex-10-nostd-mmio/src/xdp.rs: ex10-parity lint: missing "
                    "RFC 8200 §4.4 inactive non-RH0 routing header (`routing_type > 0, segments_left == 0` -> `Pass`) "
                    "test coverage in `xdp.rs`"
                )
            if not re.search(
                r"\(\s*IPPROTO_DSTOPTS\s*,[^)]*\)\s*,\s*\(\s*IPPROTO_HOPOPTS\b",
                xdp_masked,
            ):
                errors.append(
                    "exercises/ex-10-nostd-mmio/src/xdp.rs: ex10-parity lint: missing "
                    "RFC 8200 out-of-order `IPPROTO_HOPOPTS` test coverage in `xdp.rs`"
                )
            xdp_test = _extract_cfg_test_for_ex10(xdp_raw, xdp_masked)
            if not (
                re.search(r"\+\s*12\s*\]\s*=\s*[^;\n]*<<\s*4", xdp_test)
                and "XdpAction::Drop" in xdp_test
            ):
                errors.append(
                    "exercises/ex-10-nostd-mmio/src/xdp.rs: ex10-parity lint: missing "
                    "RFC 9293 §3.1 TCP `data_offset` (`byte[+12] = doff << 4` -> `Drop`) "
                    "test coverage inside `#[cfg(test)]` in `xdp.rs`"
                )
            if not (
                re.search(
                    r"\+\s*4\s*\.\.[^\]]*\+\s*6\s*\]\s*\.\s*copy_from_slice",
                    xdp_test,
                )
                and "IPPROTO_UDP" in xdp_test
                and "XdpAction::Drop" in xdp_test
            ):
                errors.append(
                    "exercises/ex-10-nostd-mmio/src/xdp.rs: ex10-parity lint: missing "
                    "RFC 768 UDP `udp_len` (`[+4..+6].copy_from_slice(...)` -> `Drop`) "
                    "test coverage inside `#[cfg(test)]` in `xdp.rs`"
                )

    example_lib_path = repo_root / "examples" / "level-10-nostd" / "src" / "lib.rs"
    if example_lib_path.is_file():
        ex_lib_raw = snapshot_read_text(example_lib_path)
        if "v6_telnet" in ex_lib_raw and not re.search(
            r"\bv6_telnet\s*\[\s*18\s*\.\.\s*20\s*\]\s*\.\s*copy_from_slice\s*\(\s*&\s*\(?\s*"
            r"(?:0x[0-9A-Fa-f]*[1-9A-Fa-f][0-9A-Fa-f_]*|[1-9][0-9_]*)\s*(?:u16)?\s*\)?\s*\.\s*to_be_bytes\s*\(\s*\)\s*\)",
            ex_lib_raw,
        ):
            errors.append(
                "examples/level-10-nostd/src/lib.rs: ex10-parity lint: doctest packet `v6_telnet` "
                "must populate a non-zero IPv6 `payload_length` at bytes `[18..20]`"
            )


# ---------------------------------------------------------------------------
# Permanent SLOC & Inline `#[cfg(test)]` Anti-Regression Guardrails (Req 6)
# ---------------------------------------------------------------------------

_INLINE_CFG_TEST_UPPER_EXAMPLE_CRATES: Tuple[str, ...] = (
    "examples/level-08-performance",
    "examples/level-09-crypto-pqc",
    "examples/level-09-fuzz",
    "examples/level-10-nostd",
    "examples/level-12-verification",
)

_MAX_INLINE_CFG_TEST_RATIO_PCT: int = 15

_MAX_SRC_FILE_SLOC_BUDGET: int = 600

_MAX_NON_TEST_FN_LINES: int = 150

# Strict monotonic ratchet for pre-existing >150-line functions in locked `examples/` crates.
# Do NOT add new entries; remove an entry as soon as the function is refactored to <= 150 lines.
_MAX_NON_TEST_FN_LINES_RATCHET: Dict[Tuple[str, str], int] = {
    ("examples/level-04-tokio/src/durable_queue/checkpoint.rs", "open_store_blocking_with_limits"): 239,
    ("examples/level-04-tokio/examples/raft_dst_sim.rs", "main"): 165,
    ("examples/level-06-web-security/examples/web_security_demo.rs", "main"): 256,
}

_SLOC_GUARDED_SRC_DIRS: Tuple[str, ...] = (
    "exercises/ex-05-web-db/src",
    "exercises/ex-06-web-security/src",
    "exercises/ex-guard-kit/src",
    "examples/authority-primitives/src",
    "examples/token-primitives/src",
    "examples/ttl-store/src",
)

def _is_dedicated_test_submodule_file(rs_path: pathlib.Path) -> bool:
    """Return True for dedicated sibling test submodule files (`*_tests.rs`, `tests_*.rs`, `tests.rs`)."""
    name = rs_path.name
    return name == "tests.rs" or name.endswith("_tests.rs") or name.startswith("tests_")


def verify_sloc_and_inline_test_guardrails(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce permanent SLOC, inline `#[cfg(test)]`, and per-function size guardrails:

    1. Inline `#[cfg(test)]` ratio strictly `< 15%` of production `src/` SLOC across each of
       the 5 upper-level example crates (`level-08-performance`, `level-09-crypto-pqc`,
       `level-09-fuzz`, `level-10-nostd`, `level-12-verification`).
    2. Maximum `<= 600` SLOC per `src/**/*.rs` file in `exercises/ex-05-web-db/src/`,
       `exercises/ex-06-web-security/src/`, `exercises/ex-guard-kit/src/`,
       `examples/authority-primitives/src/`, `examples/token-primitives/src/`, and
       `examples/ttl-store/src/`.
    3. AST-backed `<= 150` lines per non-test Rust function across `examples/` and
       `exercises/` (with a strict monotonic ratchet for pre-existing oversized functions).
    """
    for crate_rel in _INLINE_CFG_TEST_UPPER_EXAMPLE_CRATES:
        src_dir = repo_root / crate_rel / "src"
        if not src_dir.is_dir():
            continue
        total_prod_sloc = 0
        inline_cfg_test_sloc = 0
        for rs_file in snapshot_iter_rs_files(src_dir):
            if not rs_file.is_file() or _is_dedicated_test_submodule_file(rs_file):
                continue
            raw = snapshot_read_text(rs_file)
            total_prod_sloc += len(raw.splitlines())
            inline_cfg_test_sloc += count_inline_cfg_test_lines_via_audit(raw)

        if (
            total_prod_sloc > 0
            and inline_cfg_test_sloc * 100 >= total_prod_sloc * _MAX_INLINE_CFG_TEST_RATIO_PCT
        ):
            pct = (inline_cfg_test_sloc * 100.0) / total_prod_sloc
            errors.append(
                f"{crate_rel}/src: inline-cfg-test-budget lint: inline #[cfg(test)] accounts for "
                f"{inline_cfg_test_sloc}/{total_prod_sloc} SLOC ({pct:.1f}%), which meets or exceeds "
                f"the strictly < {_MAX_INLINE_CFG_TEST_RATIO_PCT}% budget; extract black-box tests "
                "into `tests/` or private-helper tests into sibling `*_tests.rs` modules"
            )

    for dir_rel in _SLOC_GUARDED_SRC_DIRS:
        src_dir = repo_root / dir_rel
        if not src_dir.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(src_dir):
            if not rs_file.is_file():
                continue
            rel_posix = rs_file.relative_to(repo_root).as_posix()
            line_count = len(snapshot_read_text(rs_file).splitlines())
            if line_count > _MAX_SRC_FILE_SLOC_BUDGET:
                errors.append(
                    f"{rel_posix}:1: src-sloc-budget lint: file has {line_count} SLOC "
                    f"(max <= {_MAX_SRC_FILE_SLOC_BUDGET}); split into focused submodules"
                )

    seen_ratchet_max: Dict[Tuple[str, str], int] = {}
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if not ws_dir.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(ws_dir):
            if not rs_file.is_file() or _is_dedicated_test_submodule_file(rs_file):
                continue
            rel_ws = rs_file.relative_to(ws_dir)
            if "tests" in rel_ws.parts:
                continue
            rel_posix = rs_file.relative_to(repo_root).as_posix()
            sym_idx = get_rust_symbol_index(rs_file)
            for fn in sym_idx.functions:
                if fn.in_cfg_test or fn.is_test or not fn.has_body:
                    continue
                fn_lines = fn.end_line - fn.start_line + 1
                key = (rel_posix, fn.name)
                if key in _MAX_NON_TEST_FN_LINES_RATCHET:
                    budget = _MAX_NON_TEST_FN_LINES_RATCHET[key]
                    if fn_lines > seen_ratchet_max.get(key, 0):
                        seen_ratchet_max[key] = fn_lines
                    if fn_lines > budget:
                        errors.append(
                            f"{rel_posix}:{fn.start_line}: fn-sloc-budget lint: non-test function "
                            f"`{fn.name}` has {fn_lines} lines (exceeds frozen ratchet {budget}; "
                            f"target <= {_MAX_NON_TEST_FN_LINES}); split into focused helpers"
                        )
                elif fn_lines > _MAX_NON_TEST_FN_LINES:
                    errors.append(
                        f"{rel_posix}:{fn.start_line}: fn-sloc-budget lint: non-test function "
                        f"`{fn.name}` has {fn_lines} lines (max <= {_MAX_NON_TEST_FN_LINES}); "
                        "split into focused helpers"
                    )

    for (ratchet_rel, ratchet_fn), budget in sorted(_MAX_NON_TEST_FN_LINES_RATCHET.items()):
        if not (repo_root / ratchet_rel).is_file():
            continue
        observed = seen_ratchet_max.get((ratchet_rel, ratchet_fn), 0)
        if observed <= _MAX_NON_TEST_FN_LINES:
            errors.append(
                f"{ratchet_rel}:1: fn-sloc-budget lint: stale ratchet entry for `{ratchet_fn}` "
                f"(budget {budget}, now {observed} <= {_MAX_NON_TEST_FN_LINES}); remove it from "
                "`_MAX_NON_TEST_FN_LINES_RATCHET`"
            )


_EX04_MULTI_SEED_RE = re.compile(
    r"\bfor\s+[A-Za-z_][A-Za-z0-9_]*\s+in\s+(?:0\s*\.\.=?|1\s*\.\.=?)\s*(?:[1-9]\d+(?:u\d+|usize)?|SEEDS|NUM_SEEDS)\b"
)


def verify_ex04_concurrency_completeness(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Guard Level 4 (`exercises/ex-04-atomics/`) MIT 6.5840 & Rust Atomics and Locks invariants:
    1. `src/milestone.rs`: `loom` check-then-act test for `BoundedPermitPool`.
    2. `src/lock_free.rs`: lock-free data structure (`compare_exchange_weak`/`LockFreeRingQueue`) + `loom::model`.
    3. `src/raft.rs`: hands-on `RaftNode` + `RaftStorage`/`PersistentState` + multi-seed fault-injection DST.
    4. `src/tokio_patterns.rs` & `drills/06_borrowed_permit_across_spawn.rs`: Tokio cancellation/permit drills.
    """
    ex04_dir = repo_root / "exercises" / "ex-04-atomics"
    if not ex04_dir.is_dir():
        return

    # 1. milestone.rs: loom check-then-act test
    milestone_rs = ex04_dir / "src" / "milestone.rs"
    if not milestone_rs.is_file():
        errors.append(
            "exercises/ex-04-atomics/src/milestone.rs: ex04-completeness lint: missing `src/milestone.rs`"
        )
    else:
        m_text = snapshot_read_text(milestone_rs)
        m_masked = lex_rust2024_via_audit(m_text).masked_code
        if "loom::model" not in m_masked or "BoundedPermitPool" not in m_masked:
            errors.append(
                "exercises/ex-04-atomics/src/milestone.rs: ex04-completeness lint: missing `loom::model` "
                "check-then-act race test for `BoundedPermitPool`"
            )

    # 2. lock_free.rs: lock-free structure + loom::model
    lock_free_rs = ex04_dir / "src" / "lock_free.rs"
    if not lock_free_rs.is_file():
        errors.append(
            "exercises/ex-04-atomics/src/lock_free.rs: ex04-completeness lint: missing `src/lock_free.rs` "
            "(lock-free data structure + loom coverage)"
        )
    else:
        lf_text = snapshot_read_text(lock_free_rs)
        lf_masked = lex_rust2024_via_audit(lf_text).masked_code
        if "LockFreeRingQueue" not in lf_masked or "loom::model" not in lf_masked:
            errors.append(
                "exercises/ex-04-atomics/src/lock_free.rs: ex04-completeness lint: must retain "
                "`LockFreeRingQueue` and `loom::model` tests"
            )

    # 3. raft.rs: hands-on Raft with persistence + multi-seed fault-injection DST
    raft_rs = ex04_dir / "src" / "raft.rs"
    if not raft_rs.is_file():
        errors.append(
            "exercises/ex-04-atomics/src/raft.rs: ex04-completeness lint: missing `src/raft.rs` "
            "(hands-on Raft with persistence + multi-seed DST)"
        )
    else:
        r_text = snapshot_read_text(raft_rs)
        r_masked = lex_rust2024_via_audit(r_text).masked_code
        missing_raft = [
            sym
            for sym in ("RaftNode", "RaftStorage", "PersistentState")
            if sym not in r_masked
        ]
        if missing_raft or not _EX04_MULTI_SEED_RE.search(r_masked):
            detail = (
                f"missing {', '.join(missing_raft)}"
                if missing_raft
                else "missing multi-seed fault-injection DST loop"
            )
            errors.append(
                f"exercises/ex-04-atomics/src/raft.rs: ex04-completeness lint: {detail}"
            )

    # 4. tokio_patterns.rs + drills/06_borrowed_permit_across_spawn.rs
    tokio_rs = ex04_dir / "src" / "tokio_patterns.rs"
    if not tokio_rs.is_file():
        errors.append(
            "exercises/ex-04-atomics/src/tokio_patterns.rs: ex04-completeness lint: missing "
            "`src/tokio_patterns.rs` (Tokio cancellation/permit/shutdown drills)"
        )
    else:
        t_text = snapshot_read_text(tokio_rs)
        t_masked = lex_rust2024_via_audit(t_text).masked_code
        if (
            "select_frame_or_interrupt" not in t_masked
            or "BoundedBlockingExecutor" not in t_masked
            or "run_bounded_workers" not in t_masked
        ):
            errors.append(
                "exercises/ex-04-atomics/src/tokio_patterns.rs: ex04-completeness lint: must retain "
                "`select_frame_or_interrupt`, `BoundedBlockingExecutor`, and `run_bounded_workers`"
            )

    drill06 = ex04_dir / "drills" / "06_borrowed_permit_across_spawn.rs"
    if not drill06.is_file():
        errors.append(
            "exercises/ex-04-atomics/drills/06_borrowed_permit_across_spawn.rs: ex04-completeness lint: "
            "missing borrowed-permit-across-spawn drill"
        )



