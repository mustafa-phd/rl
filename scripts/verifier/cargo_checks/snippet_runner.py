"""Submodule `snippet_runner` for `verifier.cargo_checks`.

Shared edition-fence validation and subprocess execution helpers for
`miri_block` and `rust_block` snippet verifiers.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys
from typing import List, Optional, Sequence

from verifier.core import (
    CodeBlock,
    REQUIRED_WORKSPACE_EDITION,
    find_disallowed_block_editions,
    find_redundant_block_editions,
)
from verifier.snapshot import (
    TOMLDecodeError,
    load_toml_text,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iterdir,
    snapshot_read_text,
    snapshot_rel_posix,
    snapshot_resolve,
)

_LIB_AUTO_VERIFIED_WRAPPERS = frozenset(
    {"run_fn", "run_fn_return", "module_and_run_from", "auto_module_and_run"}
)
_FN_MAIN_DECL_RE = re.compile(r"\b(?:async\s+)?fn\s+main\s*\(")
_HARNESS_STDOUT_CAPTURE_RE = re.compile(
    r"\b(?:capture_stdout(?:_spawned)?(?:_async)?|run_captured(?:_async)?)\b"
)


def _read_crate_lesson_snippet_tests(crate_dir: pathlib.Path) -> str:
    tests_dir = crate_dir / "tests"
    if not snapshot_is_dir(tests_dir):
        return ""
    chunks: List[str] = []
    entry_rs = tests_dir / "lesson_snippets.rs"
    if snapshot_is_file(entry_rs):
        chunks.append(snapshot_read_text(entry_rs))
    sub_dir = tests_dir / "lesson_snippets"
    if snapshot_is_dir(sub_dir):
        for child in sorted(snapshot_iterdir(sub_dir), key=lambda p: p.name):
            if snapshot_is_file(child) and child.suffix == ".rs":
                chunks.append(snapshot_read_text(child))
    return "\n".join(chunks)


def verify_lib_block_stdout_coverage(
    block: CodeBlock,
    repo_root: pathlib.Path,
    loc: str,
    expected_stdout: Sequence[str],
) -> Optional[str]:
    """Verify that a `lib` block with expected stdout comments is covered by
    `examples/*/snippets.toml` and harness stdout verification (or explicitly opted out)."""
    if not expected_stdout:
        return None
    examples_dir = repo_root / "examples"
    if not snapshot_is_dir(examples_dir):
        return (
            f"{loc}: lib block declares expected stdout comment(s) {list(expected_stdout)!r} "
            "but is not covered by any examples/*/snippets.toml manifest entry"
        )
    block_resolved = snapshot_resolve(block.file_path)
    matched_entry: Optional[tuple[pathlib.Path, dict[str, object]]] = None
    for crate_dir in sorted(snapshot_iterdir(examples_dir), key=lambda p: p.name):
        manifest = crate_dir / "snippets.toml"
        if not snapshot_is_file(manifest):
            continue
        try:
            data = load_toml_text(snapshot_read_text(manifest))
        except (OSError, TOMLDecodeError):
            continue
        lessons_rel = str(data.get("lessons_dir", ""))
        if not lessons_rel:
            continue
        lessons_dir = snapshot_resolve(crate_dir / lessons_rel)
        for entry in data.get("snippet", []):
            if not isinstance(entry, dict):
                continue
            if str(entry.get("wrapper", "module")) == "raw_only":
                continue
            lesson = str(entry.get("lesson", ""))
            needles = [str(n) for n in entry.get("needles", [])]
            if not lesson or not needles:
                continue
            if snapshot_resolve(lessons_dir / lesson) != block_resolved:
                continue
            if all(needle in block.body for needle in needles):
                matched_entry = (crate_dir, entry)
                break
        if matched_entry is not None:
            break

    if matched_entry is None:
        return (
            f"{loc}: lib block declares expected stdout comment(s) {list(expected_stdout)!r} "
            "but is not covered by any examples/*/snippets.toml manifest entry"
        )

    crate_dir, entry = matched_entry
    module_name = str(entry.get("module", ""))
    if entry.get("skip_stdout_check") is True:
        reason = entry.get("skip_stdout_reason")
        if not isinstance(reason, str) or not reason.strip():
            return (
                f"{loc}: snippet `{module_name}` in `examples/{crate_dir.name}/snippets.toml` "
                "sets `skip_stdout_check = true` without a non-empty `skip_stdout_reason`"
            )
        return None

    wrapper = str(entry.get("wrapper", "module"))
    tests_text = _read_crate_lesson_snippet_tests(crate_dir)
    if not module_name or module_name not in tests_text:
        return (
            f"{loc}: lib block `{module_name}` declares expected stdout comment(s) "
            f"{list(expected_stdout)!r} but is not exercised in "
            f"`examples/{crate_dir.name}/tests/lesson_snippets`"
        )
    if wrapper in _LIB_AUTO_VERIFIED_WRAPPERS or _FN_MAIN_DECL_RE.search(block.body):
        return None

    for stmt in tests_text.split(";"):
        if module_name in stmt and _HARNESS_STDOUT_CAPTURE_RE.search(stmt):
            return None
    return (
        f"{loc}: lib block `{module_name}` declares expected stdout comment(s) "
        f"{list(expected_stdout)!r} without captured-stdout assertion in "
        f"`examples/{crate_dir.name}/tests/lesson_snippets`"
    )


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
