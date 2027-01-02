"""Workspace panic/indexing Clippy lint hygiene and workspace-wide Clippy enforcement."""

from __future__ import annotations

import pathlib
import subprocess
import sys
from typing import Dict, List, Optional, Tuple

from verifier.core import first_diagnostic_line
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS,
    TOMLDecodeError,
    load_manifest,
    snapshot_is_file,
)

REQUIRED_WORKSPACE_PANIC_CLIPPY_LINTS: Tuple[str, ...] = (
    "unwrap_used",
    "expect_used",
    "panic",
    "indexing_slicing",
)

ALLOWED_PANIC_CLIPPY_LINT_LEVELS: frozenset[str] = frozenset({"deny", "forbid"})

REQUIRED_CLIPPY_TOML_TEST_EXEMPTIONS: Tuple[str, ...] = (
    "allow-unwrap-in-tests",
    "allow-expect-in-tests",
    "allow-panic-in-tests",
    "allow-indexing-slicing-in-tests",
)


def _extract_level(lint_entry: object) -> Optional[str]:
    if isinstance(lint_entry, str):
        return lint_entry
    if isinstance(lint_entry, dict):
        level = lint_entry.get("level")
        if isinstance(level, str):
            return level
    return None


def verify_workspace_panic_clippy_lints(
    ws_name: str,
    ws_dir: pathlib.Path,
    manifest_rel: str,
    ws_clippy_lints: object,
    errors: List[str],
) -> None:
    """Enforce the 4 panic/indexing Clippy denies and `clippy.toml` test exemptions."""
    for lint_name in REQUIRED_WORKSPACE_PANIC_CLIPPY_LINTS:
        level = (
            _extract_level(ws_clippy_lints.get(lint_name))
            if isinstance(ws_clippy_lints, dict)
            else None
        )
        if level not in ALLOWED_PANIC_CLIPPY_LINT_LEVELS:
            errors.append(
                f"{manifest_rel}: manifest-hygiene lint: [workspace.lints.clippy] must set "
                f"{lint_name} to one of {sorted(ALLOWED_PANIC_CLIPPY_LINT_LEVELS)}, "
                f"found {level!r}"
            )

    clippy_toml = ws_dir / "clippy.toml"
    clippy_rel = f"{ws_name}/clippy.toml"
    if not snapshot_is_file(clippy_toml):
        errors.append(
            f"{clippy_rel}: manifest-hygiene lint: missing workspace `clippy.toml` "
            "declaring test-only panic/indexing exemptions"
        )
        return
    try:
        clippy_data: Dict[str, object] = load_manifest(clippy_toml)
    except TOMLDecodeError as exc:
        errors.append(f"{clippy_rel}: manifest-hygiene lint: invalid TOML: {exc}")
        return
    for key in REQUIRED_CLIPPY_TOML_TEST_EXEMPTIONS:
        if clippy_data.get(key) is not True:
            errors.append(
                f"{clippy_rel}: manifest-hygiene lint: must set `{key} = true`, "
                f"found {clippy_data.get(key)!r}"
            )


def verify_workspace_clippy(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    verbose: bool = False,
) -> int:
    """Run `cargo clippy --locked --workspace --all-targets -- -D warnings` on all 3 workspaces."""
    passed = 0
    for ws_name in RUST_WORKSPACE_ROOTS:
        manifest_path = repo_root / ws_name / "Cargo.toml"
        if not snapshot_is_file(manifest_path):
            continue
        rel_manifest = f"{ws_name}/Cargo.toml"
        cmd = [
            "cargo",
            "clippy",
            "--locked",
            "--manifest-path",
            str(manifest_path),
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ]
        try:
            res = sys.modules["verifier.cargo_checks"].subprocess.run(
                cmd, capture_output=True, text=True, timeout=600
            )
        except subprocess.TimeoutExpired:
            errors.append(
                f"{rel_manifest}: workspace-clippy lint: `cargo clippy --workspace --all-targets` "
                "timed out after 600s"
            )
            continue
        except FileNotFoundError as exc:
            errors.append(
                f"{rel_manifest}: workspace-clippy lint: failed to invoke `cargo clippy`: {exc}"
            )
            continue
        if res.returncode != 0:
            detail = first_diagnostic_line(res.stderr or res.stdout) or f"exit {res.returncode}"
            errors.append(f"{rel_manifest}: workspace-clippy lint: {detail}")
        else:
            passed += 1
            if verbose:
                print(f"  [OK workspace-clippy] {rel_manifest}")
    return passed
