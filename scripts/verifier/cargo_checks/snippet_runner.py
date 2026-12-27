"""Submodule `snippet_runner` for `verifier.cargo_checks`.

Shared edition-fence validation and subprocess execution helpers for
`miri_block` and `rust_block` snippet verifiers.
"""

from __future__ import annotations

import pathlib
import subprocess
import sys
from typing import List, Optional

from verifier.core import (
    CodeBlock,
    REQUIRED_WORKSPACE_EDITION,
    find_disallowed_block_editions,
    find_redundant_block_editions,
)
from verifier.snapshot import snapshot_rel_posix


def validate_snippet_block_editions(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
) -> Optional[str]:
    """Validate that a Rust code block has no legacy or redundant edition fence tags.

    Returns the formatted `rel:line_no` location string when valid, or `None` after
    appending a diagnostic message to `errors`.
    """
    rel = pathlib.PurePosixPath(snapshot_rel_posix(block.file_path, repo_root))
    loc = f"{rel}:{block.line_no}"

    disallowed_editions = find_disallowed_block_editions(block)
    if disallowed_editions:
        errors.append(
            f"{loc}: disallowed legacy Rust edition fence tag(s) {disallowed_editions}; "
            f"only Rust {REQUIRED_WORKSPACE_EDITION} is supported"
        )
        return None

    redundant_editions = find_redundant_block_editions(block)
    if redundant_editions:
        errors.append(
            f"{loc}: redundant Rust edition fence tag(s) {redundant_editions}; "
            f"use plain ```rust fences because Rust {REQUIRED_WORKSPACE_EDITION} is the sole course edition"
        )
        return None

    return loc


def run_snippet_subprocess(
    cmd: List[str],
    *,
    loc: str,
    timeout: int,
    timeout_label: str,
    errors: List[str],
    cwd: Optional[pathlib.Path] = None,
) -> Optional[subprocess.CompletedProcess[str]]:
    """Run a snippet compilation/execution subprocess with timeout reporting.

    Dispatches through `sys.modules["verifier.cargo_checks"].subprocess.run`
    so existing test monkeypatches on `verifier.cargo_checks.subprocess` continue to work.
    """
    kwargs: dict[str, object] = {
        "capture_output": True,
        "text": True,
        "timeout": timeout,
    }
    if cwd is not None:
        kwargs["cwd"] = cwd
    try:
        return sys.modules["verifier.cargo_checks"].subprocess.run(cmd, **kwargs)
    except subprocess.TimeoutExpired:
        errors.append(f"{loc}: {timeout_label} timed out after {timeout}s")
        return None
