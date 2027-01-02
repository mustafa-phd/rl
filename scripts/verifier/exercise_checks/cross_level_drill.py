"""Submodule `cross_level_drill` for `verifier.exercise_checks`."""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import tempfile
from typing import Dict, List, Optional, Sequence, Set, Tuple
from verifier.cargo_checks import (
    NON_CRATE_RUST_SYMBOLS, STARTER_LAB_MARKER_RE, extract_linked_exercise_crates,
)
from verifier.core import (
    ACTIVE_NO_STD_RE, BLOCKQUOTE_PREFIX_RE, BRACKETED_RS_FILE_RE, CARGO_TOML_PACKAGE_NAME_RE,
    DETAILS_OPEN_TAG_RE, HTML_DETAILS_SUMMARY_RE, MARKDOWN_HEADING_RE, MARKDOWN_HR_RE,
    MARKDOWN_LIST_ITEM_RE, RUST_IDENT_WORD_RE, extract_fenced_blocks,
)
from verifier.core.shared_patterns import NONEMPTY_BACKTICK_SPAN_RE
from verifier.rust_audit import classify_block, find_ast_enums, find_ast_structs, lex_rust2024_via_audit
from verifier.snapshot import snapshot_glob_files, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_iterdir, snapshot_read_text, get_active_snapshot, snapshot_rel_posix, snapshot_resolve

from .drill_comment_spoilers import discover_anti_spoiler_level_mappings
from .exercise_test_counts import parse_cargo_test_output
from .extract_challenge_requested import (
    _collect_unified_drill_symbols, _extract_top_level_rust_symbols,
)


_L1_DRILL_FORBIDDEN_L2_SYNTAX_RE = re.compile(
    r"\b(?:Option|Some|None|Result)\b|\bif\s+let\b"
)


def verify_level01_drill_pure_syntax(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Forbid Level 2+ syntax (`Option`, `Some`, `None`, `Result`, `if let`) in
    `exercises/ex-01-ownership/drills/*.rs`."""
    drills_dir = repo_root / "exercises" / "ex-01-ownership" / "drills"
    if not snapshot_is_dir(drills_dir):
        return
    for drill_file in sorted(snapshot_glob_files(drills_dir, "*.rs")):
        if not snapshot_is_file(drill_file):
            continue
        rel_drill = snapshot_rel_posix(drill_file, repo_root)
        masked = lex_rust2024_via_audit(snapshot_read_text(drill_file)).masked_code
        for line_no, code_line in enumerate(masked.splitlines(), 1):
            for match in _L1_DRILL_FORBIDDEN_L2_SYNTAX_RE.finditer(code_line):
                errors.append(
                    f"{rel_drill}:{line_no}: level01-drill-syntax lint: forbidden Level 2+ "
                    f"construct `{match.group(0).strip()}` in Level 1 drill; "
                    "rewrite using pure Level 1 syntax"
                )


def verify_cross_level_drill_anti_spoilers(
    repo_root: pathlib.Path, errors: List[str], level_mappings: Optional[Sequence[Tuple[str, str]]] = None,
) -> None:
    """Unified 12-level drill anti-spoiler gate.

    Dynamically extracts top-level drill symbols (`fn`, `struct`, `enum`, `trait`) from
    every level's `exercises/ex-*/drills/*.rs` (and any `exercises/ex-*/src/*drill*.rs`
    modules) and fails if any compilable (non-`compile_fail`/non-`runtime_fail`) Rust
    block in that level's lessons defines a colliding drill symbol.
    """
    verify_level01_drill_pure_syntax(repo_root, errors)
    if level_mappings is None:
        resolved_mappings: Sequence[Tuple[str, str]] = discover_anti_spoiler_level_mappings(
            repo_root, []
        )
    else:
        resolved_mappings = level_mappings

    for level_dir_rel, exercise_src_rel in resolved_mappings:
        level_dir = repo_root / level_dir_rel
        crate_dir = (repo_root / exercise_src_rel).parent
        if not snapshot_is_dir(level_dir) or not snapshot_is_dir(crate_dir):
            continue

        drill_symbols = _collect_unified_drill_symbols(crate_dir, repo_root)
        if not drill_symbols:
            continue

        for md_file in snapshot_glob_files(level_dir, "*.md"):
            if not snapshot_is_file(md_file) or md_file.name == "README.md":
                continue
            text = snapshot_read_text(md_file)
            rel_md = (_s.rel_posix(md_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(md_file, repo_root))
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
    r"\b(?:add_lib_with_driver|add_lib_with_driver_contract|add_lib_drills_with_contracts|compile_and_run_driver)\s*\("
)


_DRILL_LEGACY_BINARY_RE = re.compile(
    r"\b(?:add_binary_contract|add_binary|binary_drills)\s*\(|\bDrillKind\s*::\s*Binary\b"
)


def verify_drill_harness_guard_coverage(
    repo_root: pathlib.Path, errors: List[str], *, scoped_crates: Optional[Set[str]] = None,
) -> None:
    """Verify every `exercises/ex-*` crate with `drills/*.rs` isolates behavioral assertions
    in an immutable crate-owned driver (`add_lib_with_driver(...)`,
    `add_lib_with_driver_contract(...)`, or `compile_and_run_driver(...)`) and rejects
    legacy self-hosted binary drill APIs (`add_binary_contract`, `add_binary`,
    `binary_drills`, `DrillKind::Binary`) with zero exemptions."""
    exercises_dir = repo_root / "exercises"
    if not snapshot_is_dir(exercises_dir):
        return

    for crate_dir in sorted(snapshot_iterdir(exercises_dir)):
        if not snapshot_is_dir(crate_dir) or not crate_dir.name.startswith("ex-"):
            continue
        if scoped_crates is not None and crate_dir.name not in scoped_crates:
            continue
        drills_dir = crate_dir / "drills"
        if not snapshot_is_dir(drills_dir):
            continue
        drill_files = snapshot_glob_files(drills_dir, "*.rs")
        if not drill_files:
            continue

        has_driver_guard = False
        legacy_binary_hits: List[str] = []

        for subdir_name in ("src", "tests"):
            subdir = crate_dir / subdir_name
            if not snapshot_is_dir(subdir):
                continue
            for _rel_rs_file, rs_file in snapshot_iter_rs_entries(subdir, repo_root):
                if not snapshot_is_file(rs_file):
                    continue
                masked = lex_rust2024_via_audit(snapshot_read_text(rs_file)).masked_code
                if _DRILL_HARNESS_DRIVER_RE.search(masked):
                    has_driver_guard = True
                match = _DRILL_LEGACY_BINARY_RE.search(masked)
                if match:
                    rel_path = _rel_rs_file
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
    repo_root: pathlib.Path, errors: List[str], *, scoped_crates: Optional[Set[str]] = None,
) -> None:
    """Ban `standalone_fallback` modules and `#[cfg(not(test))]` engine branches in `exercises/ex-*/tests/`."""
    exercises_dir = repo_root / "exercises"
    if not snapshot_is_dir(exercises_dir):
        return

    for crate_dir in sorted(snapshot_iterdir(exercises_dir)):
        if not snapshot_is_dir(crate_dir) or not crate_dir.name.startswith("ex-"):
            continue
        if scoped_crates is not None and crate_dir.name not in scoped_crates:
            continue
        tests_dir = crate_dir / "tests"
        if not snapshot_is_dir(tests_dir):
            continue
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(tests_dir, repo_root):
            if not snapshot_is_file(rs_file):
                continue
            masked = lex_rust2024_via_audit(snapshot_read_text(rs_file)).masked_code
            m = _EXERCISE_TEST_FALLBACK_RE.search(masked)
            if m is not None:
                rel = _rel_rs_file
                errors.append(
                    f"{rel}: exercise-test-fallback lint: forbidden `{m.group(0).strip()}` "
                    "dual/fallback test engine branch in `exercises/ex-*/tests/`; use a single "
                    "`ex_guard_kit::ParsedSource` verifier unconditionally"
                )

def _copy_if_changed(src: str, dst: str) -> str:
    """Copy `src` to `dst` preserving metadata only when size or mtime changed."""
    src_st = os.stat(src)
    try:
        dst_st = os.stat(dst)
        if dst_st.st_size == src_st.st_size and dst_st.st_mtime_ns == src_st.st_mtime_ns:
            return dst
    except OSError:
        pass
    return shutil.copy2(src, dst)


def _drill_test_target_name(crate_dir: pathlib.Path) -> Optional[str]:
    """Return the Cargo `--test` target name hosting `drills_compile_and_pass`, if present."""
    if snapshot_is_file(crate_dir / "tests" / "drills.rs"):
        return "drills"
    if snapshot_is_file(crate_dir / "tests" / "drill_harness.rs"):
        return "drill_harness"
    return None


def verify_drill_stub_rejection_for_crates(
    repo_root: pathlib.Path, errors: List[str], *,
    selected_crate_names: Optional[Set[str]] = None, verbose: bool = False,
) -> None:
    """Sync `exercises/` into a deterministic staging cache, pre-build `--test drills`
    binaries once into a shared `--target-dir`, then stub ONE `drills/*.rs` file at a time
    (`fn main() {}` or `#![no_std]`), restore it in `try/finally`, and assert `cargo test
    -p <crate> --test drills drills_compile_and_pass` fails closed and reports that drill."""
    exercises_dir = repo_root / "exercises"
    if not snapshot_is_file(exercises_dir / "Cargo.toml"):
        return

    staging_root = repo_root / "exercises" / "target" / "drill-stub-staging"
    staging_exercises = staging_root / "exercises"
    shutil.copytree(
        exercises_dir, staging_exercises,
        ignore=shutil.ignore_patterns("target"), copy_function=_copy_if_changed, dirs_exist_ok=True,
    )

    examples_dir = repo_root / "examples"
    if snapshot_is_dir(examples_dir):
        staging_examples = staging_root / "examples"
        resolved_examples = snapshot_resolve(examples_dir)
        needs_link = not (staging_examples.is_symlink() and os.readlink(staging_examples) == str(resolved_examples))
        if needs_link:
            if staging_examples.is_symlink():
                staging_examples.unlink(missing_ok=True)
            elif snapshot_is_dir(staging_examples):
                shutil.rmtree(staging_examples, ignore_errors=True)
            try:
                staging_examples.symlink_to(resolved_examples, target_is_directory=True)
            except OSError:
                shutil.copytree(
                    examples_dir, staging_examples,
                    ignore=shutil.ignore_patterns("target"), copy_function=_copy_if_changed, dirs_exist_ok=True,
                )

    shared_target_dir = repo_root / "exercises" / "target" / "drill-stub-cache"
    shared_target_dir.mkdir(parents=True, exist_ok=True)
    staging_manifest = staging_exercises / "Cargo.toml"
    has_lockfile = snapshot_is_file(staging_exercises / "Cargo.lock")

    crates_with_drills: List[Tuple[str, str, List[pathlib.Path], Optional[str], bool]] = []
    if selected_crate_names is not None:
        candidate_dirs = [staging_exercises / name for name in sorted(selected_crate_names)]
    else:
        candidate_dirs = [
            d for d in sorted(snapshot_iterdir(staging_exercises))
            if snapshot_is_dir(d) and d.name.startswith("ex-")
        ]

    for crate_dir in candidate_dirs:
        if not snapshot_is_dir(crate_dir):
            continue
        drills_dir = crate_dir / "drills"
        if not snapshot_is_dir(drills_dir):
            continue
        drill_files = snapshot_glob_files(drills_dir, "*.rs")
        if not drill_files:
            continue

        pkg_name = crate_dir.name
        crate_manifest = crate_dir / "Cargo.toml"
        if snapshot_is_file(crate_manifest):
            m = CARGO_TOML_PACKAGE_NAME_RE.search(snapshot_read_text(crate_manifest))
            if m:
                pkg_name = m.group(1)

        test_target = _drill_test_target_name(crate_dir)
        test_target_rs = (
            crate_dir / "tests" / f"{test_target}.rs" if test_target is not None else None
        )
        has_self_checks = (
            test_target_rs is not None
            and snapshot_is_file(test_target_rs)
            and "fn drill_harness_self_checks(" in snapshot_read_text(test_target_rs)
        )
        crates_with_drills.append((crate_dir.name, pkg_name, drill_files, test_target, has_self_checks))

    if not crates_with_drills:
        if selected_crate_names:
            errors.append(
                f"exercises: drill-stub-rejection lint: selected crate(s) {sorted(selected_crate_names)} "
                "yielded zero discovered drills under staging (fail-closed)"
            )
        elif any(
            snapshot_is_file(f) and f.suffix == ".rs"
            for d in candidate_dirs if snapshot_is_dir(d / "drills")
            for f in snapshot_iterdir(d / "drills")
        ):
            errors.append(
                "exercises: drill-stub-rejection lint: staging contains drills/*.rs "
                "files that discovery missed (fail-closed)"
            )
        return

    prebuild_groups: Dict[Optional[str], List[str]] = {}
    for _, pkg_name, _, test_target, _ in crates_with_drills:
        prebuild_groups.setdefault(test_target, []).append(pkg_name)

    for test_target, pkg_names in prebuild_groups.items():
        prebuild_cmd = ["cargo", "test"]
        if has_lockfile:
            prebuild_cmd.append("--locked")
        prebuild_cmd.extend(["--manifest-path", str(staging_manifest), "--target-dir", str(shared_target_dir)])
        for pkg_name in pkg_names:
            prebuild_cmd.extend(["-p", pkg_name])
        if test_target is not None:
            prebuild_cmd.extend(["--test", test_target])
        prebuild_cmd.append("--no-run")
        try:
            prebuild_proc = subprocess.run(prebuild_cmd, capture_output=True, text=True, timeout=600)
        except subprocess.TimeoutExpired:
            scope_desc = "scoped `cargo test --no-run`" if selected_crate_names is not None else "workspace `cargo test --no-run`"
            errors.append(f"exercises: drill-stub-rejection lint: pre-building {scope_desc} timed out after 600s")
            return

        if prebuild_proc.returncode != 0:
            detail_raw = (prebuild_proc.stderr or prebuild_proc.stdout or "").strip()
            detail_snippet = detail_raw[:400] if detail_raw else f"exit code {prebuild_proc.returncode}"
            errors.append(
                "exercises: drill-stub-rejection lint: pre-building test binaries "
                f"with `{' '.join(prebuild_cmd[:2])} ... --no-run` failed (rc={prebuild_proc.returncode}): {detail_snippet}"
            )
            return

    for crate_dir_name, pkg_name, drill_files, test_target, has_self_checks in crates_with_drills:
        if has_self_checks and test_target is not None:
            _run_crate_drill_self_checks(
                staging_manifest, shared_target_dir, has_lockfile,
                crate_dir_name, pkg_name, test_target, errors, verbose=verbose,
            )
        _run_crate_drill_stub_rejection(
            staging_manifest, shared_target_dir, has_lockfile,
            crate_dir_name, pkg_name, drill_files, errors,
            test_target=test_target, verbose=verbose,
        )


def _run_crate_drill_self_checks(
    tmp_manifest: pathlib.Path, shared_target_dir: pathlib.Path, has_lockfile: bool,
    crate_dir_name: str, pkg_name: str, test_target: str, errors: List[str], *, verbose: bool = False,
) -> None:
    rel_target = f"exercises/{crate_dir_name}/tests/{test_target}.rs"
    cmd = ["cargo", "test"]
    if has_lockfile:
        cmd.append("--locked")
    cmd.extend([
        "--manifest-path", str(tmp_manifest), "--target-dir", str(shared_target_dir),
        "-p", pkg_name, "--test", test_target, "drill_harness_self_checks",
    ])
    try:
        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        errors.append(
            f"{rel_target}: drill-harness-self-checks lint: "
            "`cargo test drill_harness_self_checks` timed out after 300s"
        )
        return
    if comp.returncode != 0:
        detail = ((comp.stderr or "") + "\n" + (comp.stdout or "")).strip()[:400] or f"exit code {comp.returncode}"
        errors.append(
            f"{rel_target}: drill-harness-self-checks lint: "
            f"`cargo test drill_harness_self_checks` failed (rc={comp.returncode}): {detail}"
        )
        return
    summary = parse_cargo_test_output(comp.stdout or "", comp.stderr or "")
    if summary.summaries_found < 1 or summary.passed < 1 or summary.failed > 0 or summary.ignored > 0:
        detail = ((comp.stderr or "") + "\n" + (comp.stdout or "")).strip()[:400] or "missing cargo test summary"
        errors.append(
            f"{rel_target}: drill-harness-self-checks lint: "
            "`cargo test drill_harness_self_checks` must run >= 1 passing test with 0 ignored "
            f"(summaries={summary.summaries_found}, passed={summary.passed}, "
            f"failed={summary.failed}, ignored={summary.ignored}): {detail}"
        )
    elif verbose:
        print(f"  [OK drill-harness-self-checks] {rel_target} ({pkg_name}): {summary.passed} passed")


def _run_crate_drill_stub_rejection(
    tmp_manifest: pathlib.Path, shared_target_dir: pathlib.Path, has_lockfile: bool,
    crate_dir_name: str, pkg_name: str, drill_files: List[pathlib.Path], errors: List[str],
    *, test_target: Optional[str] = None, verbose: bool = False,
) -> None:
    cmd = ["cargo", "test"]
    if has_lockfile:
        cmd.append("--locked")
    cmd.extend(["--manifest-path", str(tmp_manifest), "--target-dir", str(shared_target_dir), "-p", pkg_name])
    if test_target is not None:
        cmd.extend(["--test", test_target])
    cmd.append("drills_compile_and_pass")
    for df in drill_files:
        orig_stat = df.stat()
        original = snapshot_read_text(df)
        stub = "#![no_std]\n" if ACTIVE_NO_STD_RE.search(original) else "fn main() {}\n"
        try:
            df.write_text(stub, encoding="utf-8")
            drill_env = {**os.environ, "EX_GUARD_DRILL_FILTER": df.name}
            try:
                comp = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=300, env=drill_env
                )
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
            reported_failed = set(BRACKETED_RS_FILE_RE.findall(combined_out))
            if not reported_failed:
                snippet = combined_out.strip()[:300]
                errors.append(
                    f"exercises/{crate_dir_name}/drills/{df.name}: drill-stub-rejection lint: "
                    f"`cargo test drills_compile_and_pass` exited non-zero (rc={comp.returncode}) "
                    f"without reporting any `[<drill>.rs]` failure (fail-closed): {snippet}"
                )
            elif df.name not in reported_failed:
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
            os.utime(df, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))


def verify_drill_stub_rejection(repo_root: pathlib.Path, errors: List[str], verbose: bool = False) -> None:
    """Verify drill stub rejection across all `exercises/ex-*` crates."""
    verify_drill_stub_rejection_for_crates(repo_root, errors, selected_crate_names=None, verbose=verbose)

_PROSE_DRIFT_BACKTICK_SPAN_RE = NONEMPTY_BACKTICK_SPAN_RE
_PROSE_DRIFT_LAB_MENTION_RE = re.compile(
    r"(?:Starter\s+Lab|المختبر|بالمختبر|مختبره|التمارين|تمرين|exercises/|examples/)", re.IGNORECASE
)
_PROSE_DRIFT_NAV_LINE_RE = re.compile(r"^\*\*المصادر:\*\*")
_PROSE_DRIFT_CHALLENGE_HEADING_RE = re.compile(r"^##\s+تحد[يٍ]")
_PROSE_DRIFT_DETAILS_OPEN_RE = DETAILS_OPEN_TAG_RE
_PROSE_DRIFT_DETAILS_CLOSE_RE = re.compile(r"</details>", re.IGNORECASE)


# Generic stdlib, trait, or common English/domain names that should never be
# flagged as crate-specific starter-lab symbols in lesson prose or diagrams.
PROSE_SYMBOL_DRIFT_GENERIC_EXEMPTIONS: frozenset[str] = frozenset({
    "OutputPin", "SpiDevice", "Write", "Error", "Pool",
    "Secret", "Token", "Unauthenticated", "Committed", "Endianness",
})


def _collect_exercise_public_types(
    exercise_src_dir: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
) -> Dict[str, str]:
    """Return `{TypeName: rel_path}` for `pub struct` / `pub enum` definitions in an
    exercise crate's `src/` tree, excluding generic stdlib/trait names and `*Error` types."""
    if not snapshot_is_dir(exercise_src_dir):
        return {}
    exempt = NON_CRATE_RUST_SYMBOLS | PROSE_SYMBOL_DRIFT_GENERIC_EXEMPTIONS
    result: Dict[str, str] = {}
    for _rel_rs_file, rs_file in snapshot_iter_rs_entries(exercise_src_dir, repo_root):
        if not snapshot_is_file(rs_file):
            continue
        source = snapshot_read_text(rs_file)
        if repo_root is not None:
            try:
                rel_src = _rel_rs_file
            except ValueError:
                rel_src = rs_file.as_posix()
        else:
            rel_src = rs_file.as_posix()
        for item in (*find_ast_structs(source, public_only=True), *find_ast_enums(source, public_only=True)):
            if item.visibility != "pub":
                continue
            type_name = item.name
            if not type_name or not type_name[0].isupper():
                continue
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
        ex_crates, has_examples = extract_linked_exercise_crates(line, md_file, repo_root)
        is_lab_callout = bool(
            ex_crates or has_examples or STARTER_LAB_MARKER_RE.search(line)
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
