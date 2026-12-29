"""Anti-regression hygiene checks for the AST/guard crate stack (Wave 38B).

Enforces two permanent invariants across `exercises/`:
1. No wave-numbered test files (`wave*.rs`) under `exercises/**/tests/`; tests must
   live in topic-grouped regression suites (`<= 600` SLOC).
2. No manual `enter_scope` / `leave_scope` calls or definitions anywhere under
   `exercises/` outside `exercises/ex-ast-core/src/ast/scope.rs`; callers must use
   unwind-safe RAII scope guards (`in_scope`, `push_scope`, `with_owner_scope`,
   `with_dual_owner_scope`, `with_owner_scope_and_saved`).
"""

from __future__ import annotations

import pathlib
import re
from typing import List

from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_iter_rs_files,
    snapshot_read_text,
    snapshot_rel_posix,
)

_ALLOWED_SCOPE_FILE = "exercises/ex-ast-core/src/ast/scope.rs"
_WAVE_TEST_FILENAME_RE = re.compile(r"^wave.*\.rs$", re.IGNORECASE)
_MANUAL_SCOPE_TOKEN_RE = re.compile(r"\b(?:enter_scope|leave_scope)\b")


def verify_guard_stack_hygiene(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Verify RAII scope-guard exclusivity and topic-grouped test naming under `exercises/`."""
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

        if rel_posix == _ALLOWED_SCOPE_FILE:
            continue

        text = snapshot_read_text(rs_path)
        if "enter_scope" not in text and "leave_scope" not in text:
            continue

        for line_no, line in enumerate(text.splitlines(), start=1):
            match = _MANUAL_SCOPE_TOKEN_RE.search(line)
            if match is not None:
                errors.append(
                    f"{rel_posix}:{line_no}: forbidden manual `{match.group(0)}` outside "
                    f"`{_ALLOWED_SCOPE_FILE}`; use RAII scope guards (`in_scope`, `push_scope`, "
                    "`with_owner_scope`, `with_dual_owner_scope`, `with_owner_scope_and_saved`)."
                )
