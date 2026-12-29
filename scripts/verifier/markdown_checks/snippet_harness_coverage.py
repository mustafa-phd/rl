"""Curriculum-wide `rl-snippet-harness` in-process behavioral test coverage gate."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Tuple

from verifier.rust_audit import strip_line_comments
from verifier.snapshot import (
    is_course_track_dir,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iterdir,
    snapshot_read_text,
    snapshot_rel_posix,
)

# Canonical mapping from curriculum track prefix to its behavioral snippet harness crate.
CURRICULUM_SNIPPET_HARNESS_MAP: Dict[str, str] = {
    "level-01": "examples/level-01-basics",
    "level-02": "examples/level-02-auth-fsm",
    "level-03": "examples/level-03-core-lib",
    "level-04": "examples/level-04-tokio",
    "level-05": "examples/level-05-web-db",
    "level-06": "examples/level-06-web-security",
    "level-07": "examples/level-07-unsafe-miri",
    "level-08": "examples/level-08-performance",
    "level-09": "examples/level-09-crypto-pqc",
    "level-10": "examples/level-10-nostd",
    "level-11": "examples/level-11-security",
    "level-12": "examples/level-12-verification",
    "level-20": "examples/level-20-network-edge",
    "principal-judgment": "examples/level-03-core-lib",
}

# Minimum fraction of runnable ```rust / ```rust,lib lesson blocks covered by
# build-time SnippetSpec declarations per curriculum track (anti-regression floor).
MIN_TRACK_BLOCK_COVERAGE_RATIO: Dict[str, float] = {
    "level-01": 0.10,
    "level-02": 0.08,
    "level-03": 0.11,
    "level-04": 0.15,
    "level-05": 0.17,
    "level-06": 0.45,
    "level-07": 0.09,
    "level-08": 0.30,
    "level-09": 0.40,
    "level-10": 0.10,
    "level-11": 0.35,
    "level-12": 0.28,
    "level-20": 0.15,
    "principal-judgment": 0.22,
}

# Opt-in minimum fraction of runnable ```rust / ```rust,lib blocks covered per individual
# lesson file within a track (prevents single-lesson drift masked by high track averages).
MIN_LESSON_BLOCK_COVERAGE_RATIO: Dict[str, float] = {
    "level-09": 0.25,
}

_FORBIDDEN_SUBPROCESS_RE = re.compile(
    r"\b(?:compile_and_run_std_snippet|compile_and_run_cargo_snippet|"
    r"compile_and_run_lib_consumer|compile_and_run_l06_\w+)\b"
)
_SNIPPET_SPEC_PAIR_RE = re.compile(
    r'\bSnippetSpec::new\s*\(\s*"([A-Za-z0-9_]+)"\s*,\s*"([^"]+)"'
)
_TEST_ATTR_RE = re.compile(r"#\[(?:tokio::)?test\]")


def _read_harness_sources(crate_dir: pathlib.Path) -> Tuple[str, str, str]:
    """Return `(build_rs_text, test_rs_text, test_rel_posix)` for an example crate."""
    build_parts: List[str] = []
    build_rs = crate_dir / "build.rs"
    if snapshot_is_file(build_rs):
        build_parts.append(snapshot_read_text(build_rs))
    build_specs_dir = crate_dir / "build_specs"
    if snapshot_is_dir(build_specs_dir):
        for child in sorted(snapshot_iterdir(build_specs_dir)):
            if snapshot_is_file(child) and child.suffix == ".rs":
                build_parts.append(snapshot_read_text(child))

    test_rs = crate_dir / "tests" / "lesson_snippets.rs"
    test_parts: List[str] = []
    if snapshot_is_file(test_rs):
        test_parts.append(snapshot_read_text(test_rs))
    sub_dir = crate_dir / "tests" / "lesson_snippets"
    if snapshot_is_dir(sub_dir):
        for child in sorted(snapshot_iterdir(sub_dir)):
            if snapshot_is_file(child) and child.suffix == ".rs":
                test_parts.append(snapshot_read_text(child))
    return "\n".join(build_parts), "\n".join(test_parts), test_rs.as_posix()


def _track_key_for_dir(track_name: str) -> str:
    if track_name == "principal-judgment":
        return "principal-judgment"
    return track_name[:8]


def _count_runnable_rust_blocks(md_text: str) -> int:
    """Count runnable ```rust / ```rust,lib blocks (excluding `// ❌` compile-fail blocks)."""
    count = 0
    in_rust = False
    first_non_empty: str | None = None
    for line in md_text.splitlines():
        stripped = line.strip()
        if not in_rust:
            if stripped in ("```rust", "```rust,lib"):
                in_rust = True
                first_non_empty = None
        else:
            if stripped == "```":
                if first_non_empty is None or not first_non_empty.startswith("// ❌"):
                    count += 1
                in_rust = False
            elif first_non_empty is None and stripped:
                first_non_empty = stripped
    return count


def _check_crate_harness_invariants(
    crate_rel: str,
    test_rel: str,
    build_text: str,
    test_text: str,
    spec_pairs: List[Tuple[str, str]],
    errors: List[str],
) -> None:
    """Enforce in-process `lesson_snippets_gen.rs` usage and ban runnable subprocess calls."""
    if "lesson_snippets_gen.rs" not in test_text:
        errors.append(
            f"{test_rel}:1: snippet-harness-coverage lint: must include generated "
            "`lesson_snippets_gen.rs` from `OUT_DIR` for in-process snippet compilation"
        )
    forbidden = sorted(set(_FORBIDDEN_SUBPROCESS_RE.findall(test_text)))
    if forbidden:
        errors.append(
            f"{test_rel}:1: snippet-harness-coverage lint: runnable snippets must compile "
            f"in-process via `lesson_snippets_gen.rs` (remove subprocess call(s): "
            f"{', '.join(forbidden)}; only `assert_std_snippet_compile_fails` may spawn rustc)"
        )
    if not _TEST_ATTR_RE.search(test_text):
        errors.append(
            f"{test_rel}:1: snippet-harness-coverage lint: must define at least one "
            "`#[test]` or `#[tokio::test]` exercising extracted lesson snippets"
        )
    declared_snippets = sorted({name for name, _ in spec_pairs})
    includes_gen = "lesson_snippets_gen.rs" in test_text
    unused_snippets = [
        name
        for name in declared_snippets
        if f"{name}.rs" not in test_text
        and not (includes_gen and re.search(rf"\b{re.escape(name)}\b", test_text))
    ]
    if unused_snippets:
        errors.append(
            f"{test_rel}:1: snippet-harness-coverage lint: extracted snippet(s) "
            f"from `{crate_rel}/build.rs` are not included/tested in `{test_rel}`: "
            f"{', '.join(unused_snippets)}"
        )


def verify_curriculum_snippet_harness_coverage(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce in-process `rl-snippet-harness` coverage across Levels 1-12, Level 20, and `principal-judgment/`."""
    if not snapshot_is_file(repo_root / "examples" / "Cargo.toml"):
        return
    track_dirs = sorted(
        p
        for p in snapshot_iterdir(repo_root)
        if snapshot_is_dir(p) and is_course_track_dir(p.name)
    )
    if not track_dirs:
        return

    checked_crates: set[str] = set()
    for track_dir in track_dirs:
        track_key = _track_key_for_dir(track_dir.name)
        crate_rel = CURRICULUM_SNIPPET_HARNESS_MAP.get(track_key)
        if crate_rel is None:
            errors.append(
                f"{track_dir.name}:1: snippet-harness-coverage lint: curriculum track "
                f"`{track_dir.name}` has no registered `rl-snippet-harness` example crate"
            )
            continue

        crate_dir = repo_root / crate_rel
        test_rs = crate_dir / "tests" / "lesson_snippets.rs"
        test_rel = f"{crate_rel}/tests/lesson_snippets.rs"
        if not snapshot_is_file(test_rs):
            errors.append(
                f"{test_rel}:1: snippet-harness-coverage lint: missing behavioral snippet "
                f"harness test file for `{track_dir.name}`"
            )
            continue

        raw_build_text, raw_test_text, _ = _read_harness_sources(crate_dir)
        build_text = strip_line_comments(raw_build_text)
        test_text = strip_line_comments(raw_test_text)
        spec_pairs = _SNIPPET_SPEC_PAIR_RE.findall(build_text)
        if crate_rel not in checked_crates:
            checked_crates.add(crate_rel)
            _check_crate_harness_invariants(
                crate_rel, test_rel, build_text, test_text, spec_pairs, errors
            )

        combined = f"{build_text}\n{test_text}"
        lesson_files = sorted(
            p
            for p in snapshot_iterdir(track_dir)
            if snapshot_is_file(p) and p.suffix == ".md" and p.name != "README.md"
        )
        missing_lessons = [
            snapshot_rel_posix(lf, repo_root)
            for lf in lesson_files
            if lf.name not in combined
        ]
        if missing_lessons:
            errors.append(
                f"{test_rel}:1: snippet-harness-coverage lint: track `{track_dir.name}` has "
                f"lesson(s) without `rl-snippet-harness` coverage: {', '.join(missing_lessons)}"
            )

        lesson_names = {lf.name for lf in lesson_files}
        total_runnable = sum(
            _count_runnable_rust_blocks(snapshot_read_text(lf)) for lf in lesson_files
        )
        covered_blocks = len(
            {
                name
                for name, lesson_arg in spec_pairs
                if not name.endswith("_raw")
                and pathlib.PurePosixPath(lesson_arg).name in lesson_names
            }
        )
        min_ratio = MIN_TRACK_BLOCK_COVERAGE_RATIO.get(track_key, 0.08)
        if total_runnable > 0 and (covered_blocks / total_runnable) < min_ratio:
            actual_pct = (covered_blocks / total_runnable) * 100.0
            min_pct = min_ratio * 100.0
            errors.append(
                f"{test_rel}:1: snippet-harness-coverage lint: track `{track_dir.name}` "
                f"block-level snippet coverage {covered_blocks}/{total_runnable} "
                f"({actual_pct:.1f}%) is below required floor {min_pct:.1f}%"
            )

        min_lesson_ratio = MIN_LESSON_BLOCK_COVERAGE_RATIO.get(track_key)
        if min_lesson_ratio is not None:
            for lf in lesson_files:
                lesson_runnable = _count_runnable_rust_blocks(snapshot_read_text(lf))
                if lesson_runnable == 0:
                    continue
                lesson_covered = len(
                    {
                        name
                        for name, lesson_arg in spec_pairs
                        if not name.endswith("_raw")
                        and pathlib.PurePosixPath(lesson_arg).name == lf.name
                    }
                )
                if (lesson_covered / lesson_runnable) < min_lesson_ratio:
                    actual_pct = (lesson_covered / lesson_runnable) * 100.0
                    min_pct = min_lesson_ratio * 100.0
                    lesson_rel = snapshot_rel_posix(lf, repo_root)
                    errors.append(
                        f"{test_rel}:1: snippet-harness-coverage lint: lesson `{lesson_rel}` "
                        f"block-level snippet coverage {lesson_covered}/{lesson_runnable} "
                        f"({actual_pct:.1f}%) is below required per-lesson floor {min_pct:.1f}%"
                    )
