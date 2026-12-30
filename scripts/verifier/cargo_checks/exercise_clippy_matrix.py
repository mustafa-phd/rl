"""Per-crate and helper feature-matrix Clippy verification for `exercises/`."""

from __future__ import annotations

import pathlib
import subprocess
import sys
from typing import List, Optional, Set, Tuple

from verifier.core import crate_package_name, first_diagnostic_line, parse_workspace_members
from verifier.snapshot import TOMLDecodeError, load_manifest, snapshot_is_dir, snapshot_is_file, snapshot_iterdir


_FEATURE_MATRIX_CRATES: Tuple[str, ...] = ("ex-ast-core", "ex-guard-audit")


def _discover_crate_features(exercises_dir: pathlib.Path, crate_name: str) -> List[str]:
    """Return sorted non-`default` feature names declared in `exercises/<crate_name>/Cargo.toml`."""
    manifest = exercises_dir / crate_name / "Cargo.toml"
    if not snapshot_is_file(manifest):
        return []
    try:
        data = load_manifest(manifest)
    except (OSError, TOMLDecodeError):
        return []
    features = data.get("features")
    if not isinstance(features, dict):
        return []
    return sorted(k for k in features if isinstance(k, str) and k != "default")


def build_exercises_clippy_matrix_commands(
    repo_root: pathlib.Path,
    *,
    scoped_crates: Optional[Set[str]] = None,
) -> List[Tuple[str, List[str]]]:
    """Build deterministic `--locked` per-crate and `ex-ast-core` feature-matrix Clippy commands.

    All invocations share `exercises/target` via `--target-dir` to bound runtime and disk overhead.
    """
    exercises_dir = repo_root / "exercises"
    ws_manifest = exercises_dir / "Cargo.toml"
    if not snapshot_is_file(ws_manifest):
        return []
    target_dir = exercises_dir / "target"
    members = parse_workspace_members(ws_manifest)
    crate_dirs = (
        [exercises_dir / m for m in members]
        if members
        else [
            d
            for d in sorted(snapshot_iterdir(exercises_dir))
            if snapshot_is_dir(d) and d.name not in ("target", ".git") and snapshot_is_file(d / "Cargo.toml")
        ]
    )
    if scoped_crates is not None:
        crate_dirs = [d for d in crate_dirs if d.name in scoped_crates]
    pkg_names = sorted(
        {
            crate_package_name(d)
            for d in crate_dirs
            if snapshot_is_file(d / "Cargo.toml")
        }
    )

    def _clippy_cmd(pkg: str, extra_args: List[str]) -> List[str]:
        return [
            "cargo",
            "clippy",
            "--locked",
            "--manifest-path",
            str(ws_manifest),
            "--target-dir",
            str(target_dir),
            "-p",
            pkg,
            *extra_args,
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ]

    commands: List[Tuple[str, List[str]]] = []
    for pkg in pkg_names:
        commands.append((f"{pkg} (default)", _clippy_cmd(pkg, [])))

    for matrix_pkg in _FEATURE_MATRIX_CRATES:
        if matrix_pkg in pkg_names:
            commands.append(
                (f"{matrix_pkg} (--no-default-features)", _clippy_cmd(matrix_pkg, ["--no-default-features"]))
            )
            for feat in _discover_crate_features(exercises_dir, matrix_pkg):
                commands.append(
                    (
                        f"{matrix_pkg} (--no-default-features --features {feat})",
                        _clippy_cmd(matrix_pkg, ["--no-default-features", "--features", feat]),
                    )
                )
            commands.append(
                (f"{matrix_pkg} (--all-features)", _clippy_cmd(matrix_pkg, ["--all-features"]))
            )

    return commands


def verify_exercises_clippy_matrix(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    verbose: bool = False,
    scoped_crates: Optional[Set[str]] = None,
) -> int:
    """Run per-crate and `ex-ast-core` feature-matrix `cargo clippy --locked` checks on `exercises/`."""
    commands = build_exercises_clippy_matrix_commands(repo_root, scoped_crates=scoped_crates)
    passed = 0
    for label, cmd in commands:
        try:
            res = sys.modules["verifier.cargo_checks"].subprocess.run(
                cmd, capture_output=True, text=True, timeout=300
            )
        except subprocess.TimeoutExpired:
            errors.append(
                f"exercises/Cargo.toml: exercise-clippy-matrix lint ({label}): "
                "cargo clippy timed out after 300s"
            )
            continue
        if res.returncode != 0:
            detail = first_diagnostic_line(res.stderr or res.stdout)
            errors.append(
                f"exercises/Cargo.toml: exercise-clippy-matrix lint ({label}): {detail}"
            )
        else:
            passed += 1
            if verbose:
                print(f"  [OK exercise-clippy-matrix] {label}")
    return passed
