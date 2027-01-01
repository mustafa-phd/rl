"""Submodule `test_count_helpers` for `verifier.exercise_checks`."""

from __future__ import annotations

import pathlib
import re
import sys
from typing import Dict, List, Optional, Sequence, Set
from verifier.core import (
    ADDITIVE_AFTER_COUNT_RE,
    ADDITIVE_CLAUSE_LINE_RE,
    ARABIC_EXERCISE_COUNT_RE,
    TEST_ATTR_LINE_RE,
    strip_fenced_blocks_for_links,
)
from verifier.rust_audit import lex_rust2024_via_audit
from verifier.snapshot import snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_iter_rs_files, snapshot_read_text, get_active_snapshot, snapshot_rel_posix, snapshot_resolve


_SCRIPTS_DIR = snapshot_resolve(pathlib.Path(__file__)).parents[2]


if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))


CFG_TEST_PATH_MOD_RE = re.compile(
    r"#\[\s*path\s*=([^\]]+)\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*;"
)


def _count_crate_test_functions_by_file(crate_dir: pathlib.Path) -> Dict[str, int]:
    """Map each `src/**/*.rs` and `tests/**/*.rs` relative POSIX path to its test attribute count."""
    counts: Dict[str, int] = {}
    for subdir_name in ("src", "tests"):
        subdir = crate_dir / subdir_name
        if not snapshot_is_dir(subdir):
            continue
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(subdir, crate_dir):
            if not snapshot_is_file(rs_file):
                continue
            cleaned = lex_rust2024_via_audit(snapshot_read_text(rs_file)).masked_code
            count = len(TEST_ATTR_LINE_RE.findall(cleaned))
            if "allocation_budget_suite!" in cleaned and "harness_main" not in cleaned:
                count += 1
            counts[_rel_rs_file] = count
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
        if not snapshot_is_file(rs_file):
            continue
        raw_text = snapshot_read_text(rs_file)
        if "path" not in raw_text:
            continue
        masked = lex_rust2024_via_audit(raw_text).masked_code
        delegated_total = 0
        for m in CFG_TEST_PATH_MOD_RE.finditer(masked):
            raw_path = raw_text[m.start(1) : m.end(1)].strip()
            if len(raw_path) < 2 or raw_path[0] != '"' or raw_path[-1] != '"':
                continue
            target_path = snapshot_resolve(rs_file.parent / raw_path[1:-1])
            try:
                target_rel = (_s.rel_posix(target_path) if (_s := get_active_snapshot(snapshot_resolve(crate_dir))) is not None else snapshot_rel_posix(target_path, snapshot_resolve(crate_dir)))
            except ValueError:
                continue
            delegated_total += per_file_counts.get(target_rel, 0)
        if delegated_total > 0:
            effective[rel].add(direct_count + delegated_total)
    return effective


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
    r"^\s*(?:\*\*|`)?(\d+)(?:\*\*|`)?(?:"
    r"\s*(?:"
    r"(?:اختبارًا|اختبارات|اختبار|تمرينًا|تمارين|تمرين|قياسيًا|فحص|وحدة|تكامل|تخصيص|توثيق|توثيقية|بداية)\b"
    r"|(?:`(?:loom|milestone|drills/)`|\b(?:loom|milestone)\b|\bdrills/)"
    r")"
    r"|\s*$"
    r")"
    r"|^\s*(?:ال)?(?:تمارين|اختبارات)(?:\s+`[^`]+`)?\s+الـ\s*(\d+)\b"
)
PAREN_SUM_PREFIX_RE = re.compile(r"^\s*(?:بمجموع|بإجمالي|مجموع|إجمالي)\s+")
PAREN_DRILLS_TERM_RE = re.compile(r"\bdrills/")
_LEADING_SUBCOUNT_INT_RE = re.compile(r"^\s*(?:\*\*|`)?\d+")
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
    term resolves to either an explicit numeric test count (including numbered `N drills/`,
    `تخصيص`, or bare integers) or unnumbered `drills_compile_and_pass` / `drills/` (1 test);
    returns `None` when the parenthetical is not a complete numeric breakdown.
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
        if "drills_compile_and_pass" in part or (
            PAREN_DRILLS_TERM_RE.search(part) and not _LEADING_SUBCOUNT_INT_RE.match(part)
        ):
            counts.append(1)
            continue
        return None
    return counts


_CFG_FEATURE_TEST_RE = re.compile(
    r"#\[\s*cfg\s*\(\s*feature\s*=[^)]+\)\s*\]\s*"
    r"#\[\s*(?:::)?(?:[A-Za-z_][A-Za-z0-9_]*::)*test\s*(?:\([^)]*\))?\s*\]"
)
_README_DOCTEST_COUNT_RE = re.compile(
    r"(?:(?<![\d.])(?:\*\*|`)?(\d+)(?:\*\*|`)?\s+اختبار(?:ات|ًا)?\s+توثيق(?:ية)?"
    r"|اختبارات\s+التوثيق\s+الـ\s*(\d+))"
)
_README_COMBINED_TOTAL_RE = re.compile(
    r"(?:(?:الإجمالي|بإجمالي)\s*(?:\*\*)?(\d+)(?:\*\*)?(?:\s+(?:اختبارًا|اختبارات|اختبار))?(?:\s+(افتراضيًا))?"
    r"|\s=\s*(?:\*\*)?(\d+)(?:\*\*)?\s+(?:(?:اختبارًا|اختبارات|اختبار)|(افتراضيًا)))"
)


def _count_crate_feature_gated_tests(crate_dir: pathlib.Path) -> int:
    """Count `#[cfg(feature = "...")]` guarding `#[test]` across `src/` and `tests/`."""
    total = 0
    for subdir_name in ("src", "tests"):
        subdir = crate_dir / subdir_name
        if not snapshot_is_dir(subdir):
            continue
        for _rel, rs_file in snapshot_iter_rs_entries(subdir, crate_dir):
            if not snapshot_is_file(rs_file):
                continue
            rs_text = snapshot_read_text(rs_file)
            if "feature" not in rs_text:
                continue
            cleaned = lex_rust2024_via_audit(rs_text).masked_code
            total += len(_CFG_FEATURE_TEST_RE.findall(cleaned))
    return total


def _valid_primary_totals(
    actual_count: int, actual_doctest_count: int, default_count: Optional[int], line: str,
) -> Set[int]:
    valid = {actual_count}
    if actual_doctest_count > 0:
        valid.add(actual_count + actual_doctest_count)
    if default_count is not None and "افتراضيًا" in line:
        valid.add(default_count)
        if actual_doctest_count > 0:
            valid.add(default_count + actual_doctest_count)
    return valid


def _check_doctest_and_combined_counts(
    member: str, actual_count: int, actual_doctest_count: int, default_count: Optional[int],
    rel: str, line_no: int, line: str, errors: List[str],
) -> None:
    """Validate explicit doctest counts and combined totals in a README line."""
    for m in _README_DOCTEST_COUNT_RE.finditer(line):
        claimed = int(m.group(1) or m.group(2))
        if claimed != actual_doctest_count:
            errors.append(
                f"{rel}:{line_no}: exercise-doctest-count lint: README claims "
                f"{claimed} doctest(s) for '{member}', but `src/` has {actual_doctest_count}"
            )
    if actual_doctest_count <= 0:
        return
    combined = actual_count + actual_doctest_count
    default_combined = (default_count + actual_doctest_count) if default_count is not None else None
    for m in _README_COMBINED_TOTAL_RE.finditer(line):
        claimed = int(m.group(1) or m.group(3))
        is_default = bool(m.group(2) or m.group(4))
        expected = default_combined if (is_default and default_combined is not None) else combined
        if claimed != expected:
            errors.append(
                f"{rel}:{line_no}: exercise-combined-total lint: declared combined total "
                f"for '{member}' ({claimed}) does not match tests+doctests on disk ({expected})"
            )


def _check_exercises_readme_count_row(
    member: str, actual_count: int, exercises_readme_lines: Sequence[str],
    errors: List[str], actual_doctest_count: int = 0, default_count: Optional[int] = None,
) -> None:
    """Validate the declared test count row for `member` inside `exercises/README.md`."""
    row_hit = next(
        (
            (idx + 1, line)
            for idx, line in enumerate(exercises_readme_lines)
            if line.lstrip().startswith("|") and re.search(rf"\b{re.escape(member)}\b", line)
        ),
        None,
    )
    if row_hit is None:
        return
    row_line_no, crate_row = row_hit
    valid_totals = _valid_primary_totals(actual_count, actual_doctest_count, default_count, crate_row)
    count_m = ARABIC_EXERCISE_COUNT_RE.search(crate_row)
    if not count_m:
        errors.append(
            f"exercises/README.md:{row_line_no}: exercise-count lint: missing declared test count "
            f"for '{member}' (expected {actual_count})"
        )
    else:
        declared = int(count_m.group(1))
        if declared not in valid_totals:
            errors.append(
                f"exercises/README.md:{row_line_no}: exercise-count lint: declared test count for "
                f"'{member}' ({declared}) does not match #[test] count on disk ({actual_count})"
            )
        if ADDITIVE_AFTER_COUNT_RE.match(crate_row[count_m.end() :]) or ADDITIVE_CLAUSE_LINE_RE.search(crate_row):
            errors.append(
                f"exercises/README.md:{row_line_no}: exercise-count lint: additive test-count phrasing for "
                f"'{member}' implies tests beyond total ({declared}); state clearly that the "
                "total includes drills and milestone tests"
            )
    _check_doctest_and_combined_counts(
        member, actual_count, actual_doctest_count, default_count,
        "exercises/README.md", row_line_no, crate_row, errors,
    )
    for unit_int_m in UNIT_INTEGRATION_SUBCOUNT_RE.finditer(crate_row):
        sub_total = int(unit_int_m.group(1)) + int(unit_int_m.group(2))
        if sub_total != actual_count:
            errors.append(
                f"exercises/README.md:{row_line_no}: exercise-count lint: parenthetical sub-count sum "
                f"for '{member}' ({unit_int_m.group(1)} + {unit_int_m.group(2)} = {sub_total}) "
                f"does not match #[test] count on disk ({actual_count})"
            )
    for inner in _extract_parenthetical_groups(crate_row):
        sub_terms = _parse_plus_subcount_terms(inner)
        if sub_terms is None:
            continue
        expected_sums = {(actual_count + actual_doctest_count) if "توثيق" in inner else actual_count}
        if default_count is not None and "افتراضيًا" in inner:
            expected_sums.add((default_count + actual_doctest_count) if "توثيق" in inner else default_count)
        if sum(sub_terms) not in expected_sums:
            expr = " + ".join(str(v) for v in sub_terms)
            errors.append(
                f"exercises/README.md:{row_line_no}: exercise-count lint: parenthetical sub-count sum "
                f"for '{member}' ({expr} = {sum(sub_terms)}) does not match expected count "
                f"on disk ({max(expected_sums)})"
            )


def _check_level_readme_exercise_counts(
    member: str, actual_count: int, effective_file_counts: Dict[str, Set[int]],
    lvl_rel: str, lvl_text: str, errors: List[str],
    actual_doctest_count: int = 0, default_count: Optional[int] = None,
) -> None:
    """Validate exercise test counts and per-file sub-counts in a `level-NN-*/README.md`."""
    heading_m = re.search(r"^###\s+مختبر البداية العملي[^\n]*", lvl_text, re.M)
    if not heading_m:
        errors.append(
            f"{lvl_rel}: exercise-count lint: missing '### مختبر البداية العملي' heading "
            f"for '{member}' (expected {actual_count})"
        )
        return
    heading_line = heading_m.group(0)
    heading_line_no = lvl_text.count("\n", 0, heading_m.start()) + 1
    count_m = ARABIC_EXERCISE_COUNT_RE.search(heading_line)
    if not count_m:
        errors.append(
            f"{lvl_rel}:{heading_line_no}: exercise-count lint: missing declared test count in exercises heading "
            f"for '{member}' (expected {actual_count})"
        )
    else:
        declared = int(count_m.group(1))
        if declared not in _valid_primary_totals(actual_count, actual_doctest_count, default_count, heading_line):
            errors.append(
                f"{lvl_rel}:{heading_line_no}: exercise-count lint: declared test count for '{member}' "
                f"({declared}) does not match #[test] count on disk ({actual_count})"
            )

    for line_no, line in strip_fenced_blocks_for_links(lvl_text):
        valid_totals = _valid_primary_totals(actual_count, actual_doctest_count, default_count, line)
        checklist_m = CHECKLIST_TOTAL_COUNT_RE.search(line)
        if checklist_m:
            checklist_declared = int(checklist_m.group(1))
            if checklist_declared not in valid_totals:
                errors.append(
                    f"{lvl_rel}:{line_no}: exercise-count lint: checklist total for '{member}' "
                    f"({checklist_declared}) does not match test count on disk ({actual_count + actual_doctest_count})"
                )

        is_lab_heading = bool(re.match(r"^\s*###\s+مختبر البداية العملي", line))
        mentions_member = bool(re.search(rf"\b{re.escape(member)}\b", line))
        if mentions_member or checklist_m or is_lab_heading:
            _check_doctest_and_combined_counts(
                member, actual_count, actual_doctest_count, default_count,
                lvl_rel, line_no, line, errors,
            )
        if mentions_member:
            sum_m = INLINE_SUM_TOTAL_RE.search(line)
            if sum_m:
                sum_declared = int(sum_m.group(1))
                if sum_declared not in valid_totals:
                    errors.append(
                        f"{lvl_rel}:{line_no}: exercise-count lint: declared total for '{member}' "
                        f"({sum_declared}) does not match #[test] count on disk ({actual_count})"
                    )
            else:
                contains_m = INLINE_CONTAINS_TOTAL_RE.search(line)
                if contains_m:
                    inline_declared = int(contains_m.group(1))
                    if inline_declared not in valid_totals:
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
                if sub_terms is None:
                    continue
                expected_sums = {(actual_count + actual_doctest_count) if "توثيق" in inner else actual_count}
                if default_count is not None and "افتراضيًا" in inner:
                    expected_sums.add((default_count + actual_doctest_count) if "توثيق" in inner else default_count)
                if sum(sub_terms) not in expected_sums:
                    expr = " + ".join(str(v) for v in sub_terms)
                    errors.append(
                        f"{lvl_rel}:{line_no}: exercise-count lint: parenthetical sub-count sum "
                        f"for '{member}' ({expr} = {sum(sub_terms)}) does not match expected count "
                        f"on disk ({max(expected_sums)})"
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

        if not (mentions_member or "milestone.rs" in line or "drills/" in line):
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


_COMPILE_FAIL_DOC_FENCE_RE = re.compile(
    r"^\s*(?:///|//!)\s*`{3,}\s*(?:rust\s*,\s*)?compile_fail\b",
    re.M,
)

_README_COMPILE_FAIL_NUMERIC_RE = re.compile(
    r"(?:(?<![\d.])`?(\d+)`?\s+(?:اختبار(?:ات|ًا)?\s+(?:توثيق(?:ية)?\s+)?|حالة\s+)?`?compile_fail`?"
    r"|`?compile_fail`?\s*\(\s*`?(\d+)`?\s*\)"
    r"|`?compile_fail`?(?:\s+(?:التوثيقية|التوثيق))?\s+الـ\s*`?(\d+)`?(?!\d))"
)

_CRATE_README_FILE_SUBCOUNT_RE = re.compile(
    r"`((?:src|tests)/[A-Za-z0-9_/-]+\.rs)`\s*[—–-]\s*(\d+)\s+"
    r"(?:اختبارًا|اختبارات|اختبار|تمرينًا|تمارين|تمرين)"
)


def _count_crate_compile_fail_doctests(crate_dir: pathlib.Path) -> int:
    """Count `///` and `//!` `compile_fail` doc-test fences across `src/**/*.rs`."""
    src_dir = crate_dir / "src"
    if not snapshot_is_dir(src_dir):
        return 0
    total = 0
    for rs_file in snapshot_iter_rs_files(src_dir):
        if snapshot_is_file(rs_file):
            total += len(_COMPILE_FAIL_DOC_FENCE_RE.findall(snapshot_read_text(rs_file)))
    return total


_LEVEL_README_REL_RE = re.compile(r"^level-\d{2}-[^/]+/README\.md$")
_LEVEL_LAB_HEADING_RE = re.compile(r"^###\s+مختبر البداية العملي", re.M)


def _check_level_readme_compile_fail_counts(
    member: str, actual_cf_count: int, lvl_rel: str, lvl_text: str, errors: List[str],
) -> None:
    """Validate numeric `compile_fail` doctest counts in `level-NN-*/README.md` or crate READMEs."""
    found_numeric = False
    for line_no, line in strip_fenced_blocks_for_links(lvl_text):
        if "compile_fail" not in line:
            continue
        for m in _README_COMPILE_FAIL_NUMERIC_RE.finditer(line):
            found_numeric = True
            claimed = int(m.group(1) or m.group(2) or m.group(3))
            if claimed != actual_cf_count:
                errors.append(
                    f"{lvl_rel}:{line_no}: exercise-compile-fail-count lint: README claims "
                    f"{claimed} `compile_fail` doctest(s) for '{member}', but `src/` has {actual_cf_count}"
                )
    if (actual_cf_count > 0 and not found_numeric
            and _LEVEL_README_REL_RE.match(lvl_rel) and _LEVEL_LAB_HEADING_RE.search(lvl_text)):
        errors.append(
            f"{lvl_rel}: exercise-compile-fail-count lint: README omits numeric "
            f"`compile_fail` doctest count for '{member}' (expected {actual_cf_count})"
        )


def _check_crate_readme_exercise_counts(
    member: str, actual_count: int, effective_file_counts: Dict[str, Set[int]],
    readme_rel: str, readme_text: str, errors: List[str],
    actual_doctest_count: int = 0, default_count: Optional[int] = None,
) -> None:
    """Validate declared total and per-file test counts in `exercises/ex-*/README.md`."""
    for line_no, line in strip_fenced_blocks_for_links(readme_text):
        valid_totals = _valid_primary_totals(actual_count, actual_doctest_count, default_count, line)
        _check_doctest_and_combined_counts(
            member, actual_count, actual_doctest_count, default_count,
            readme_rel, line_no, line, errors,
        )
        is_heading = bool(re.match(r"^\s*#{1,6}\s+", line))
        if is_heading and ".rs`" not in line:
            for count_m in ARABIC_EXERCISE_COUNT_RE.finditer(line):
                heading_declared = int(count_m.group(1))
                if heading_declared not in valid_totals and heading_declared != actual_doctest_count:
                    errors.append(
                        f"{readme_rel}:{line_no}: exercise-count lint: heading total for "
                        f"'{member}' ({heading_declared}) does not match #[test] count on disk "
                        f"({actual_count})"
                    )

        checklist_m = CHECKLIST_TOTAL_COUNT_RE.search(line)
        if checklist_m:
            checklist_declared = int(checklist_m.group(1))
            if checklist_declared not in valid_totals:
                errors.append(
                    f"{readme_rel}:{line_no}: exercise-count lint: checklist total for "
                    f"'{member}' ({checklist_declared}) does not match test count on disk "
                    f"({actual_count + actual_doctest_count})"
                )

        sum_m = INLINE_SUM_TOTAL_RE.search(line)
        if sum_m:
            sum_declared = int(sum_m.group(1))
            if sum_declared not in valid_totals:
                errors.append(
                    f"{readme_rel}:{line_no}: exercise-count lint: declared total for "
                    f"'{member}' ({sum_declared}) does not match #[test] count on disk "
                    f"({actual_count})"
                )
        else:
            contains_m = INLINE_CONTAINS_TOTAL_RE.search(line)
            if contains_m:
                inline_declared = int(contains_m.group(1))
                if inline_declared not in valid_totals:
                    errors.append(
                        f"{readme_rel}:{line_no}: exercise-count lint: declared body total for "
                        f"'{member}' ({inline_declared}) does not match #[test] count on disk "
                        f"({actual_count})"
                    )

        for unit_int_m in UNIT_INTEGRATION_SUBCOUNT_RE.finditer(line):
            sub_total = int(unit_int_m.group(1)) + int(unit_int_m.group(2))
            if sub_total != actual_count:
                errors.append(
                    f"{readme_rel}:{line_no}: exercise-count lint: parenthetical sub-count sum "
                    f"for '{member}' ({unit_int_m.group(1)} + {unit_int_m.group(2)} = {sub_total}) "
                    f"does not match #[test] count on disk ({actual_count})"
                )

        if is_heading or checklist_m or member in line:
            for inner in _extract_parenthetical_groups(line):
                sub_terms = _parse_plus_subcount_terms(inner)
                expected_sum = (actual_count + actual_doctest_count) if "توثيق" in inner else actual_count
                if sub_terms is not None and sum(sub_terms) != expected_sum:
                    expr = " + ".join(str(v) for v in sub_terms)
                    errors.append(
                        f"{readme_rel}:{line_no}: exercise-count lint: parenthetical sub-count sum "
                        f"for '{member}' ({expr} = {sum(sub_terms)}) does not match expected count "
                        f"on disk ({expected_sum})"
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
                    f"{readme_rel}:{line_no}: exercise-count lint: declared per-file test count "
                    f"for '{member}/{rel_path}' ({claimed_count}) does not match test count "
                    f"on disk ({expected_display})"
                )

        for dash_m in _CRATE_README_FILE_SUBCOUNT_RE.finditer(line):
            rel_path = dash_m.group(1)
            if rel_path not in effective_file_counts:
                continue
            claimed_count = int(dash_m.group(2))
            allowed_counts = effective_file_counts[rel_path]
            if claimed_count not in allowed_counts:
                expected_display = max(allowed_counts)
                errors.append(
                    f"{readme_rel}:{line_no}: exercise-count lint: declared per-file test count "
                    f"for '{member}/{rel_path}' ({claimed_count}) does not match test count "
                    f"on disk ({expected_display})"
                )
