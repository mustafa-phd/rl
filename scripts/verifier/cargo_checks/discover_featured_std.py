"""Submodule `discover_featured_std` for `verifier.cargo_checks`."""

from __future__ import annotations

import pathlib
from typing import Dict, List, Optional, Sequence, Tuple
from verifier.core import crate_package_name, parse_workspace_members
from verifier.snapshot import snapshot_is_dir, snapshot_is_file, snapshot_iterdir, snapshot_read_text, snapshot_rel_posix

from .discover_loom_exercise import (
    _cargo_args_has_option_value, _cargo_command_matches_helper_test,
    _cargo_command_matches_miri_test, _crate_declares_features,
    _iter_step_cargo_commands_with_env, discover_nostd_crates,
)


def _cargo_command_matches_nostd_check(
    cargo_args: List[str],
    ws_name: str,
    pkg_name: str,
    require_no_default_features: bool,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "check":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if not (
        _cargo_args_has_option_value(sub_args, ("--manifest-path",), f"{ws_name}/Cargo.toml")
        and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)
    ):
        return False
    if require_no_default_features and "--no-default-features" not in sub_args:
        return False
    return True


def discover_featured_std_example_crates(
    repo_root: pathlib.Path,
    nostd_crates: Optional[Sequence[Tuple[str, str, pathlib.Path, bool]]] = None,
) -> List[Tuple[str, pathlib.Path]]:
    """Discover non-`no_std` crates in `examples/` that declare a non-empty `[features]` table."""
    examples_dir = repo_root / "examples"
    if not snapshot_is_dir(examples_dir):
        return []
    resolved_nostd = (
        discover_nostd_crates(repo_root) if nostd_crates is None else nostd_crates
    )
    nostd_example_pkgs = {pkg for ws, pkg, _, _ in resolved_nostd if ws == "examples"}
    members = parse_workspace_members(examples_dir / "Cargo.toml")
    candidate_dirs = (
        [examples_dir / m for m in members]
        if members
        else [
            d
            for d in sorted(snapshot_iterdir(examples_dir))
            if snapshot_is_dir(d) and d.name not in ("target", ".git")
        ]
    )
    found: List[Tuple[str, pathlib.Path]] = []
    for crate_dir in candidate_dirs:
        manifest = crate_dir / "Cargo.toml"
        if not snapshot_is_file(manifest):
            continue
        pkg_name = crate_package_name(crate_dir)
        if pkg_name in nostd_example_pkgs:
            continue
        if _crate_declares_features(manifest):
            found.append((pkg_name, manifest))
    return found


def _cargo_command_matches_examples_workspace_test(
    cargo_args: List[str],
    *,
    all_features: bool,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "test":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if "--no-run" in sub_args or "--doc" in sub_args:
        return False
    if not _cargo_args_has_option_value(
        sub_args, ("--manifest-path",), "examples/Cargo.toml"
    ):
        return False
    if "--workspace" not in sub_args:
        return False
    if all_features:
        return "--all-features" in sub_args
    return (
        "--all-features" not in sub_args
        and "--no-default-features" not in sub_args
        and not any(a == "--features" or a.startswith("--features=") for a in sub_args)
    )


def _cargo_command_matches_no_default_features_test(
    cargo_args: List[str],
    pkg_name: str,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "test":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if "--no-run" in sub_args or "--doc" in sub_args:
        return False
    return (
        _cargo_args_has_option_value(sub_args, ("--manifest-path",), "examples/Cargo.toml")
        and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)
        and "--no-default-features" in sub_args
    )


def discover_featured_std_exercise_crates(
    repo_root: pathlib.Path,
    nostd_crates: Optional[Sequence[Tuple[str, str, pathlib.Path, bool]]] = None,
) -> List[Tuple[str, pathlib.Path]]:
    """Discover non-`no_std` crates in `exercises/` that declare a non-empty `[features]` table."""
    exercises_dir = repo_root / "exercises"
    if not snapshot_is_dir(exercises_dir):
        return []
    resolved_nostd = (
        discover_nostd_crates(repo_root) if nostd_crates is None else nostd_crates
    )
    nostd_exercise_pkgs = {pkg for ws, pkg, _, _ in resolved_nostd if ws == "exercises"}
    members = parse_workspace_members(exercises_dir / "Cargo.toml")
    candidate_dirs = (
        [exercises_dir / m for m in members]
        if members
        else [
            d
            for d in sorted(snapshot_iterdir(exercises_dir))
            if snapshot_is_dir(d) and d.name not in ("target", ".git")
        ]
    )
    found: List[Tuple[str, pathlib.Path]] = []
    for crate_dir in candidate_dirs:
        manifest = crate_dir / "Cargo.toml"
        if not snapshot_is_file(manifest):
            continue
        pkg_name = crate_package_name(crate_dir)
        if pkg_name in nostd_exercise_pkgs:
            continue
        if _crate_declares_features(manifest):
            found.append((pkg_name, manifest))
    return found


def _cargo_command_matches_fetch(cargo_args: List[str], manifest_path: str) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "fetch":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    return "--locked" in sub_args and _cargo_args_has_option_value(
        sub_args, ("--manifest-path",), manifest_path
    )


def _cargo_command_matches_workspace_clippy(
    cargo_args: List[str],
    ws_name: str,
    *,
    all_features: bool,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "clippy":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if not _cargo_args_has_option_value(
        sub_args, ("--manifest-path",), f"{ws_name}/Cargo.toml"
    ):
        return False
    if "--workspace" not in sub_args:
        return False
    if all_features:
        return "--all-features" in sub_args
    return (
        "--all-features" not in sub_args
        and "--no-default-features" not in sub_args
        and not any(a == "--features" or a.startswith("--features=") for a in sub_args)
    )


def _cargo_command_matches_exercises_workspace_doc(
    cargo_args: List[str],
    *,
    all_features: bool,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "test":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if "--doc" not in sub_args or "--no-run" in sub_args:
        return False
    if not _cargo_args_has_option_value(
        sub_args, ("--manifest-path",), "exercises/Cargo.toml"
    ):
        return False
    if "--workspace" not in sub_args:
        return False
    if all_features:
        return "--all-features" in sub_args
    return (
        "--all-features" not in sub_args
        and "--no-default-features" not in sub_args
        and not any(a == "--features" or a.startswith("--features=") for a in sub_args)
    )


def _cargo_command_matches_exercise_no_default_features(
    cargo_args: List[str],
    pkg_name: str,
    mode: str,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx:
        return False
    subcmd = cargo_args[subcmd_idx]
    sub_args = cargo_args[subcmd_idx + 1 :]
    if not (
        _cargo_args_has_option_value(sub_args, ("--manifest-path",), "exercises/Cargo.toml")
        and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)
        and "--no-default-features" in sub_args
    ):
        return False
    if mode == "no_run":
        return subcmd == "test" and "--no-run" in sub_args and "--doc" not in sub_args
    if mode == "doc":
        return subcmd == "test" and "--doc" in sub_args and "--no-run" not in sub_args
    if mode == "clippy":
        return subcmd == "clippy"
    return False


def _verify_ci_per_crate_matrix_parity(
    repo_root: pathlib.Path,
    workflow_rel: str,
    all_cargo_commands: Sequence[Tuple[Dict[str, str], List[str]]],
    featured_std_crates: Sequence[Tuple[str, pathlib.Path]],
    featured_std_exercise_crates: Sequence[Tuple[str, pathlib.Path]],
    helper_crates: Sequence[Tuple[str, pathlib.Path]],
    miri_crates: Sequence[Tuple[str, pathlib.Path]],
    nostd_crates: Sequence[Tuple[str, str, pathlib.Path, bool]],
    errors: List[str],
) -> None:
    """Validate per-crate minimal-features, helper, Miri, and no_std CI coverage."""
    for pkg_name, manifest in featured_std_crates:
        rel_manifest = snapshot_rel_posix(manifest, repo_root)
        if not any(
            _cargo_command_matches_no_default_features_test(cargo_args, pkg_name)
            for _cmd_env, cargo_args in all_cargo_commands
        ):
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing minimal-features test step "
                f"`cargo test --locked --manifest-path examples/Cargo.toml -p {pkg_name} "
                f"--no-default-features` for {rel_manifest}"
            )

    for pkg_name, manifest in featured_std_exercise_crates:
        rel_manifest = snapshot_rel_posix(manifest, repo_root)
        if not any(
            _cargo_command_matches_exercise_no_default_features(cargo_args, pkg_name, "no_run")
            for _cmd_env, cargo_args in all_cargo_commands
        ):
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing minimal-features compile step "
                f"`cargo test --locked --manifest-path exercises/Cargo.toml -p {pkg_name} "
                f"--no-default-features --no-run` for {rel_manifest}"
            )
        if not any(
            _cargo_command_matches_exercise_no_default_features(cargo_args, pkg_name, "doc")
            for _cmd_env, cargo_args in all_cargo_commands
        ):
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing minimal-features doctest step "
                f"`cargo test --locked --manifest-path exercises/Cargo.toml -p {pkg_name} "
                f"--no-default-features --doc` for {rel_manifest}"
            )
        if not any(
            _cargo_command_matches_exercise_no_default_features(cargo_args, pkg_name, "clippy")
            for _cmd_env, cargo_args in all_cargo_commands
        ):
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing minimal-features Clippy step "
                f"`cargo clippy --locked --manifest-path exercises/Cargo.toml -p {pkg_name} "
                f"--no-default-features --all-targets -- -D warnings` for {rel_manifest}"
            )

    for pkg_name, manifest in helper_crates:
        rel_manifest = snapshot_rel_posix(manifest, repo_root)
        if not any(
            _cargo_command_matches_helper_test(cargo_args, pkg_name)
            for _cmd_env, cargo_args in all_cargo_commands
        ):
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing helper crate test step "
                f"`cargo test ... --manifest-path exercises/Cargo.toml -p {pkg_name}` for {rel_manifest}"
            )

    for pkg_name, manifest in miri_crates:
        rel_manifest = snapshot_rel_posix(manifest, repo_root)
        if not any(
            _cargo_command_matches_miri_test(cmd_env, cargo_args, pkg_name, False)
            for cmd_env, cargo_args in all_cargo_commands
        ):
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing default Miri test step "
                f"`cargo +nightly miri test ... --manifest-path examples/Cargo.toml -p {pkg_name}` "
                f"for {rel_manifest}"
            )
        if not any(
            _cargo_command_matches_miri_test(cmd_env, cargo_args, pkg_name, True)
            for cmd_env, cargo_args in all_cargo_commands
        ):
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing Tree Borrows + Strict Provenance Miri "
                f"test step (`MIRIFLAGS=\"-Zmiri-tree-borrows -Zmiri-strict-provenance\"`) for "
                f"`{pkg_name}` ({rel_manifest})"
            )

    for ws_name, pkg_name, lib_rs, has_features in nostd_crates:
        rel_lib = snapshot_rel_posix(lib_rs, repo_root)
        if not any(
            _cargo_command_matches_nostd_check(cargo_args, ws_name, pkg_name, has_features)
            for _cmd_env, cargo_args in all_cargo_commands
        ):
            extra_flag = " --no-default-features" if has_features else ""
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing no_std check step "
                f"`cargo check ... --manifest-path {ws_name}/Cargo.toml -p {pkg_name}{extra_flag}` "
                f"for {rel_lib}"
            )


def _cargo_command_matches_exercises_workspace_no_run(
    cargo_args: List[str],
    *,
    all_features: bool,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "test":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if "--no-run" not in sub_args or "--doc" in sub_args or "--workspace" not in sub_args:
        return False
    if not _cargo_args_has_option_value(sub_args, ("--manifest-path",), "exercises/Cargo.toml"):
        return False
    if all_features:
        return "--all-features" in sub_args
    return (
        "--all-features" not in sub_args
        and "--no-default-features" not in sub_args
        and not any(a == "--features" or a.startswith("--features=") for a in sub_args)
    )


def _verify_workspace_feature_matrix_ci_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify `.github/workflows/verify-lessons.yml` covers default-features + `--all-features` matrix."""
    workflow_path = repo_root / ".github" / "workflows" / "verify-lessons.yml"
    if not snapshot_is_file(workflow_path):
        return
    workflow_rel = ".github/workflows/verify-lessons.yml"
    cargo_cmds: List[List[str]] = []
    for raw_line in snapshot_read_text(workflow_path).splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or "cargo" not in stripped:
            continue
        if stripped.startswith("- "):
            stripped = stripped[2:].strip()
        if stripped.startswith("run:"):
            stripped = stripped[4:].strip()
        for _env, args in _iter_step_cargo_commands_with_env({}, stripped):
            cargo_cmds.append(args)

    if snapshot_is_file(repo_root / "examples" / "Cargo.toml"):
        checks = [
            (
                _cargo_command_matches_examples_workspace_test,
                False,
                "default-features examples workspace test (`cargo test --locked --manifest-path examples/Cargo.toml --workspace`)",
            ),
            (
                _cargo_command_matches_examples_workspace_test,
                True,
                "all-features examples workspace test (`cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features`)",
            ),
        ]
        for matcher, all_feat, desc in checks:
            if not any(matcher(args, all_features=all_feat) for args in cargo_cmds):
                errors.append(f"{workflow_rel}: feature-matrix lint: missing {desc}")
        for all_feat, label in ((False, "default-features"), (True, "all-features")):
            if not any(
                _cargo_command_matches_workspace_clippy(args, "examples", all_features=all_feat)
                for args in cargo_cmds
            ):
                flag = " --all-features" if all_feat else ""
                errors.append(
                    f"{workflow_rel}: feature-matrix lint: missing {label} examples Clippy "
                    f"(`cargo clippy --locked --manifest-path examples/Cargo.toml --workspace --all-targets{flag} -- -D warnings`)"
                )

    if snapshot_is_file(repo_root / "exercises" / "Cargo.toml"):
        for all_feat, label in ((False, "default-features"), (True, "all-features")):
            flag = " --all-features" if all_feat else ""
            if not any(
                _cargo_command_matches_exercises_workspace_no_run(args, all_features=all_feat)
                for args in cargo_cmds
            ):
                errors.append(
                    f"{workflow_rel}: feature-matrix lint: missing {label} exercises compile "
                    f"(`cargo test --locked --manifest-path exercises/Cargo.toml --workspace{flag} --no-run`)"
                )
            if not any(
                _cargo_command_matches_exercises_workspace_doc(args, all_features=all_feat)
                for args in cargo_cmds
            ):
                errors.append(
                    f"{workflow_rel}: feature-matrix lint: missing {label} exercises doctest "
                    f"(`cargo test --locked --manifest-path exercises/Cargo.toml --workspace{flag} --doc`)"
                )
            if not any(
                _cargo_command_matches_workspace_clippy(args, "exercises", all_features=all_feat)
                for args in cargo_cmds
            ):
                errors.append(
                    f"{workflow_rel}: feature-matrix lint: missing {label} exercises Clippy "
                    f"(`cargo clippy --locked --manifest-path exercises/Cargo.toml --workspace --all-targets{flag} -- -D warnings`)"
                )
