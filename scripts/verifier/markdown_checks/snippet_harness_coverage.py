"""Curriculum-wide `rl-snippet-harness` behavioral test coverage gate."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Tuple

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

_HARNESS_CALL_RE = re.compile(
    r"\brl_snippet_harness::(?:compile_and_run_std_snippet|"
    r"compile_and_run_lib_consumer|assert_std_snippet_compile_fails)\b"
)
_SNIPPET_SPEC_NAME_RE = re.compile(r'\bSnippetSpec::new\s*\(\s*"([A-Za-z0-9_]+)"')


def _read_harness_sources(crate_dir: pathlib.Path) -> Tuple[str, str, str]:
    """Return `(build_rs_text, test_rs_text, test_rel_posix)` for an example crate."""
    build_rs = crate_dir / "build.rs"
    build_text = snapshot_read_text(build_rs) if snapshot_is_file(build_rs) else ""

    test_rs = crate_dir / "tests" / "lesson_snippets.rs"
    test_parts: List[str] = []
    if snapshot_is_file(test_rs):
        test_parts.append(snapshot_read_text(test_rs))
    sub_dir = crate_dir / "tests" / "lesson_snippets"
    if snapshot_is_dir(sub_dir):
        for child in sorted(snapshot_iterdir(sub_dir)):
            if snapshot_is_file(child) and child.suffix == ".rs":
                test_parts.append(snapshot_read_text(child))
    return build_text, "\n".join(test_parts), test_rs.as_posix()


def _track_key_for_dir(track_name: str) -> str:
    if track_name == "principal-judgment":
        return "principal-judgment"
    return track_name[:8]


def verify_curriculum_snippet_harness_coverage(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce `rl-snippet-harness` behavioral test coverage across Levels 1-12, Level 20, and `principal-judgment/`."""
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

        build_text, test_text, _ = _read_harness_sources(crate_dir)
        if crate_rel not in checked_crates:
            checked_crates.add(crate_rel)
            if not _HARNESS_CALL_RE.search(test_text):
                errors.append(
                    f"{test_rel}:1: snippet-harness-coverage lint: must invoke "
                    "`rl_snippet_harness::compile_and_run_std_snippet` (or "
                    "`compile_and_run_lib_consumer` / `assert_std_snippet_compile_fails`)"
                )
            if "#[test]" not in test_text:
                errors.append(
                    f"{test_rel}:1: snippet-harness-coverage lint: must define at least one "
                    "`#[test]` exercising extracted lesson snippets"
                )
            # Every SnippetSpec::new("<name>", ...) declared in build.rs must be tested in
            # tests/lesson_snippets.rs (or tests/lesson_snippets/*.rs), either via `<name>.rs`
            # or via a module identifier reference when `lesson_snippets_gen.rs` is included.
            declared_snippets = sorted(set(_SNIPPET_SPEC_NAME_RE.findall(build_text)))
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
