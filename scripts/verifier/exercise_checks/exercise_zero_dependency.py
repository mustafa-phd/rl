"""Submodule `exercise_zero_dependency` for `verifier.exercise_checks`."""

from __future__ import annotations

import concurrent.futures
import pathlib
import re
import subprocess
from typing import List, Optional, Set, Tuple
from verifier.cargo_checks import discover_helper_exercise_crates
from verifier.core import (
    EX_CRATE_NAME_RE, REQUIRED_WORKSPACE_EDITION, RUSTC_EMITTED_ERROR_CODE_RE,
    RUSTC_ERROR_CODE_RE, Stats, ZERO_DEPENDENCY_CLAIM_RE, ZERO_DEP_DEFAULT_SCOPE_RE,
    ZERO_DEP_RUNTIME_SCOPE_RE, find_matching_paren_end, parse_workspace_members,
    rustc_worker_count, collect_markdown_files, first_diagnostic_line,
    strip_fenced_blocks_for_links,
)
from verifier.core.shared_patterns import WHERE_SELF_SIZED_RE
from verifier.snapshot import snapshot_glob_files, snapshot_is_dir, snapshot_read_text, get_active_snapshot, snapshot_rel_posix

from .level09_structural_anti import (
    _classify_exercise_external_deps, _lockfile_has_external_packages,
)


def verify_exercise_zero_dependency_claims(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject blanket zero-dependency claims about `exercises/` or crates with external dependencies."""
    exercises_dir = repo_root / "exercises"
    if not snapshot_is_dir(exercises_dir):
        return

    members = parse_workspace_members(exercises_dir / "Cargo.toml")
    helper_crates = {pkg for pkg, _ in discover_helper_exercise_crates(repo_root)}
    (
        workspace_pkgs,
        crates_with_any_deps,
        crates_with_unconditional_deps,
        crates_with_runtime_deps,
        exercise_crates_with_runtime_deps,
        crates_with_direct_deps,
    ) = _classify_exercise_external_deps(exercises_dir, members, helper_crates, repo_root)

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
        rel = pathlib.PurePosixPath((_s.rel_posix(md_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(md_file, repo_root)))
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
    if not snapshot_is_dir(exercises_dir):
        return []
    return sorted(
        path
        for path in snapshot_glob_files(exercises_dir, "*/drills/*.rs")
    )


_DRILL_HEADER_LITERAL_HINT_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        WHERE_SELF_SIZED_RE,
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
    rel = (_s.rel_posix(drill_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(drill_path, repo_root))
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

    workers = min(rustc_worker_count(), len(drill_files))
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
    close_end = find_matching_paren_end(masked, open_paren_idx)
    if close_end is None:
        return None
    raw_inner = raw_text[open_paren_idx + 1 : close_end - 1].strip()
    if not raw_inner:
        return None
    decoded = _extract_rust_string_literal(raw_inner)
    if decoded is not None:
        return decoded
    return re.sub(r"\s+", " ", raw_inner)
