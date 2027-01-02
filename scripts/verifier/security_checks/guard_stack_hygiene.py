"""Anti-regression hygiene checks for the AST/guard crate stack (Waves 38B & 38C).

Enforces four permanent invariants across `exercises/`:
1. No wave-numbered test files (`wave*.rs`) under `exercises/**/tests/`; tests must
   live in topic-grouped regression suites (`<= 600` SLOC).
2. No manual `enter_scope` / `leave_scope` calls or definitions anywhere under
   `exercises/` outside `exercises/ex-ast-core/src/ast/scope.rs`; callers must use
   unwind-safe RAII scope guards (`in_scope`, `push_scope`, `with_owner_scope`,
   `with_dual_owner_scope`, `with_owner_scope_and_saved`).
3. No `.ident.to_string()` calls under `exercises/ex-ast-core/src/` or
   `exercises/ex-guard-audit/src/` outside `exercises/ex-ast-core/src/shared/ident.rs`;
   callers must use zero-alloc `ex_ast_core::shared` ident helpers.
4. Every quoted repo-relative path (`examples/...`, `exercises/...`, `capstones/...`,
   `level-NN-.../...` ending in `.rs`, `.md`, or `.toml`) inside
   `exercises/ex-{ast-core,guard-audit,guard-kit}/tests/**/*.rs` must exist on disk.
"""

from __future__ import annotations

import pathlib
from typing import Dict, List, Tuple

from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    count_inline_cfg_test_lines_via_audit,
    get_cfg_test_spans_via_audit,
    lex_rust2024_via_audit,
)
from verifier.snapshot import (
    is_course_track_dir,
    load_manifest,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_manifests,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .guard_walker_boundaries import verify_guard_walker_boundaries
from .hot_clone_guard import verify_hot_clone_guard
from .rust_scan_utils import line_number_at

_ALLOWED_SCOPE_FILE = "exercises/ex-ast-core/src/ast/scope.rs"
_ALLOWED_IDENT_TO_STRING_FILE = "exercises/ex-ast-core/src/shared/ident.rs"
_IDENT_TO_STRING_SRC_PREFIXES = (
    "exercises/ex-ast-core/src/",
    "exercises/ex-guard-audit/src/",
)
_GUARD_TEST_PATH_PREFIXES = (
    "exercises/ex-ast-core/tests/",
    "exercises/ex-guard-audit/tests/",
    "exercises/ex-guard-kit/tests/",
)
_REPO_PATH_ROOTS = ("examples/", "exercises/", "capstones/")
_REPO_PATH_EXTS = (".rs", ".md", ".toml")


def _is_repo_relative_path_candidate(val: str) -> bool:
    if not val or any(ch.isspace() or ch == '"' for ch in val):
        return False
    if not val.endswith(_REPO_PATH_EXTS):
        return False
    if val.startswith(_REPO_PATH_ROOTS):
        return "/" in val[val.index("/") + 1 :] or val.count("/") >= 1
    slash = val.find("/")
    if slash > 0 and slash + 1 < len(val):
        first = val[:slash]
        if is_course_track_dir(first):
            if first == "principal-judgment" or (
                len(first) > 9 and first[6:8].isdigit() and first[8] == "-"
            ):
                return True
    return False


def _extract_quoted_repo_paths(lit_text: str) -> List[Tuple[int, str]]:
    """Extract `(rel_offset, repo_path)` pairs from quoted substrings inside a Rust literal."""
    results: List[Tuple[int, str]] = []
    idx = 0
    n = len(lit_text)
    while idx < n:
        q1 = lit_text.find('"', idx)
        if q1 == -1:
            break
        q2 = lit_text.find('"', q1 + 1)
        if q2 == -1:
            break
        candidate = lit_text[q1 + 1 : q2]
        if _is_repo_relative_path_candidate(candidate):
            results.append((q1, candidate))
        idx = q2 + 1
    return results


def _disabled_test_harnesses_by_crate(
    repo_root: pathlib.Path,
    exercises_dir: pathlib.Path,
) -> Dict[str, Tuple[bool, bool, bool]]:
    """Map each `exercises/<crate>` dir name to `(lib_disabled, bin_disabled, has_lib)`."""
    harnesses: Dict[str, Tuple[bool, bool, bool]] = {}
    for cargo_toml in sorted(snapshot_iter_manifests(exercises_dir)):
        rel_posix = snapshot_rel_posix(cargo_toml, repo_root)
        parts = pathlib.PurePosixPath(rel_posix).parts
        if len(parts) != 3 or parts[0] != "exercises" or parts[2] != "Cargo.toml":
            continue
        crate_dir = parts[1]
        try:
            manifest = load_manifest(cargo_toml)
        except (OSError, ValueError):
            continue
        lib_section = manifest.get("lib")
        lib_disabled = isinstance(lib_section, dict) and lib_section.get("test") is False
        bin_sections = manifest.get("bin")
        bin_disabled = (
            isinstance(bin_sections, list)
            and bool(bin_sections)
            and all(isinstance(entry, dict) and entry.get("test") is False for entry in bin_sections)
        )
        if not lib_disabled and not bin_disabled:
            continue
        has_lib = isinstance(lib_section, dict) or snapshot_is_file(
            cargo_toml.parent / "src" / "lib.rs"
        )
        harnesses[crate_dir] = (lib_disabled, bin_disabled, has_lib)
    return harnesses


def verify_guard_stack_hygiene(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Verify RAII scope-guard exclusivity, topic-grouped tests, StackIdentBuf, dead cfg(test) ban, walker boundaries, and test repo paths."""
    exercises_dir = repo_root / "exercises"
    if not snapshot_is_dir(exercises_dir):
        return

    verify_guard_walker_boundaries(repo_root, errors)
    verify_hot_clone_guard(repo_root, errors)

    disabled_harnesses = _disabled_test_harnesses_by_crate(repo_root, exercises_dir)

    for rs_path in sorted(snapshot_iter_rs_files(exercises_dir)):
        rel_posix = snapshot_rel_posix(rs_path, repo_root)
        rel_parts = pathlib.PurePosixPath(rel_posix).parts
        lower_name = rs_path.name.lower()

        if "tests" in rel_parts and lower_name.startswith("wave") and lower_name.endswith(".rs"):
            errors.append(
                f"{rel_posix}: wave-numbered test file is forbidden under exercises/**/tests/; "
                "place tests in a topic-grouped regression suite (<= 600 SLOC)."
            )

        check_scope = rel_posix != _ALLOWED_SCOPE_FILE
        check_ident = (
            rel_posix.startswith(_IDENT_TO_STRING_SRC_PREFIXES)
            and rel_posix != _ALLOWED_IDENT_TO_STRING_FILE
        )
        check_test_paths = rel_posix.startswith(_GUARD_TEST_PATH_PREFIXES)
        dead_cfg_crate: str | None = None
        if len(rel_parts) >= 4 and rel_parts[0] == "exercises" and rel_parts[2] == "src":
            crate_harness = disabled_harnesses.get(rel_parts[1])
            if crate_harness is not None:
                lib_disabled, bin_disabled, has_lib = crate_harness
                is_bin_src = (
                    (not has_lib)
                    or rel_parts[3] == "bin"
                    or (len(rel_parts) == 4 and rel_parts[3] == "main.rs")
                )
                if bin_disabled if is_bin_src else lib_disabled:
                    dead_cfg_crate = rel_parts[1]
        check_dead_cfg_test = dead_cfg_crate is not None
        if not check_scope and not check_ident and not check_test_paths and not check_dead_cfg_test:
            continue

        text = snapshot_read_text(rs_path)
        if check_dead_cfg_test and dead_cfg_crate is not None and "cfg" in text and "test" in text:
            if count_inline_cfg_test_lines_via_audit(text) > 0:
                crate_rel = f"exercises/{dead_cfg_crate}"
                for span_start, span_end in get_cfg_test_spans_via_audit(text):
                    if "test" not in text[span_start:span_end]:
                        continue
                    line_no = line_number_at(text, span_start)
                    errors.append(
                        f"{rel_posix}:{line_no}: forbidden `#[cfg(test)]` under "
                        f"`{crate_rel}/src/` while `{crate_rel}/Cargo.toml` "
                        f"sets `test = false`; move unit tests into `{crate_rel}/tests/`."
                    )
        has_scope_token = check_scope and ("enter_scope" in text or "leave_scope" in text)
        has_ident_to_string = check_ident and "ident" in text and "to_string" in text
        has_test_path_hint = check_test_paths and (
            ".rs" in text or ".md" in text or ".toml" in text
        )
        if not has_scope_token and not has_ident_to_string and not has_test_path_hint:
            continue

        if has_scope_token or has_ident_to_string:
            for finding in audit_ast_checks_via_audit(
                text, ("guard_hygiene_extra",), skip_cfg_test=False
            ):
                kind = str(finding.get("kind", ""))
                line_no = int(finding.get("line", 1))
                if has_scope_token and kind == "manual_scope_token":
                    tok = str(finding.get("item_name", "enter_scope"))
                    errors.append(
                        f"{rel_posix}:{line_no}: forbidden manual `{tok}` outside "
                        f"`{_ALLOWED_SCOPE_FILE}`; use RAII scope guards (`in_scope`, `push_scope`, "
                        "`with_owner_scope`, `with_dual_owner_scope`, `with_owner_scope_and_saved`)."
                    )
                elif has_ident_to_string and kind == "ident_to_string":
                    errors.append(
                        f"{rel_posix}:{line_no}: forbidden `.ident.to_string()` outside "
                        f"`{_ALLOWED_IDENT_TO_STRING_FILE}`; use zero-alloc `ex_ast_core::shared` "
                        "ident helpers (`with_raw_ident`, `with_stripped_ident`, `ident_eq_raw`, "
                        "`ident_in_raw`, `ident_in_string_set`, `push_ident`, `push_stripped_ident`, "
                        "or explicit `ident_to_owned`)."
                    )

        if has_test_path_hint:
            lex = lex_rust2024_via_audit(text)
            for lit_start, lit_end in lex.literal_spans:
                lit_text = text[lit_start:lit_end]
                for rel_off, ref_rel in _extract_quoted_repo_paths(lit_text):
                    if not snapshot_is_file(repo_root / ref_rel):
                        line_no = line_number_at(text, lit_start + rel_off)
                        errors.append(
                            f"{rel_posix}:{line_no}: stale repo-relative path `{ref_rel}` "
                            "does not exist on disk."
                        )
