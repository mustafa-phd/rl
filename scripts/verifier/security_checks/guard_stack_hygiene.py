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
   callers must use zero-alloc `ex_ast_core::shared` ident helpers (`with_raw_ident`,
   `with_stripped_ident`, `ident_eq_raw`, `ident_in_raw`, `ident_in_string_set`,
   `push_ident`, `push_stripped_ident`, or explicit `ident_to_owned`).
4. Every quoted repo-relative path (`examples/...`, `exercises/...`, `capstones/...`,
   `level-NN-.../...` ending in `.rs`, `.md`, or `.toml`) inside
   `exercises/ex-{ast-core,guard-audit,guard-kit}/tests/**/*.rs` must exist on disk.
"""

from __future__ import annotations

import pathlib
import re
from typing import List

from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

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
_WAVE_TEST_FILENAME_RE = re.compile(r"^wave.*\.rs$", re.IGNORECASE)
_MANUAL_SCOPE_TOKEN_RE = re.compile(r"\b(?:enter_scope|leave_scope)\b")
_IDENT_TO_STRING_RE = re.compile(r"\.ident\.to_string\(\)")
_GUARD_TEST_REPO_PATH_RE = re.compile(
    r'"((?:examples|exercises|capstones|level-\d{2}-[^"/\s]+)/[^"\s]+\.(?:rs|md|toml))"'
)


def verify_guard_stack_hygiene(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Verify RAII scope-guard exclusivity, topic-grouped tests, StackIdentBuf, and test repo paths."""
    exercises_dir = repo_root / "exercises"
    if not snapshot_is_dir(exercises_dir):
        return

    for rs_path in sorted(snapshot_iter_rs_files(exercises_dir)):
        rel_posix = snapshot_rel_posix(rs_path, repo_root)
        rel_parts = pathlib.PurePosixPath(rel_posix).parts

        if "tests" in rel_parts and _WAVE_TEST_FILENAME_RE.match(rs_path.name):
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
        if not check_scope and not check_ident and not check_test_paths:
            continue

        text = snapshot_read_text(rs_path)
        has_scope_token = check_scope and ("enter_scope" in text or "leave_scope" in text)
        has_ident_to_string = check_ident and ".ident.to_string()" in text
        has_test_path_hint = check_test_paths and (
            ".rs" in text or ".md" in text or ".toml" in text
        )
        if not has_scope_token and not has_ident_to_string and not has_test_path_hint:
            continue

        for line_no, line in enumerate(text.splitlines(), start=1):
            if has_scope_token:
                match = _MANUAL_SCOPE_TOKEN_RE.search(line)
                if match is not None:
                    errors.append(
                        f"{rel_posix}:{line_no}: forbidden manual `{match.group(0)}` outside "
                        f"`{_ALLOWED_SCOPE_FILE}`; use RAII scope guards (`in_scope`, `push_scope`, "
                        "`with_owner_scope`, `with_dual_owner_scope`, `with_owner_scope_and_saved`)."
                    )
            if has_ident_to_string and _IDENT_TO_STRING_RE.search(line) is not None:
                errors.append(
                    f"{rel_posix}:{line_no}: forbidden `.ident.to_string()` outside "
                    f"`{_ALLOWED_IDENT_TO_STRING_FILE}`; use zero-alloc `ex_ast_core::shared` "
                    "ident helpers (`with_raw_ident`, `with_stripped_ident`, `ident_eq_raw`, "
                    "`ident_in_raw`, `ident_in_string_set`, `push_ident`, `push_stripped_ident`, "
                    "or explicit `ident_to_owned`)."
                )
            if has_test_path_hint:
                for path_match in _GUARD_TEST_REPO_PATH_RE.finditer(line):
                    ref_rel = path_match.group(1)
                    if not snapshot_is_file(repo_root / ref_rel):
                        errors.append(
                            f"{rel_posix}:{line_no}: stale repo-relative path `{ref_rel}` "
                            "does not exist on disk."
                        )
