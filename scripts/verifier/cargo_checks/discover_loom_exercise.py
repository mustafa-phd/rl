"""Submodule `discover_loom_exercise` for `verifier.cargo_checks`."""

from __future__ import annotations

import pathlib
import re
import shlex
from typing import Dict, List, Tuple
from verifier.core import ALLOWED_UNSAFE_CRATES, crate_package_name, parse_workspace_members
from verifier.rust_audit import get_rust_crate_attrs
from verifier.snapshot import RUST_WORKSPACE_ROOTS, TOMLDecodeError, load_manifest, snapshot_is_dir, snapshot_is_file, snapshot_iterdir, snapshot_read_text, snapshot_rel_posix

from .ci_example_parity import _crate_has_cfg_loom_dev_deps, _extract_workflow_step_runs


def _split_shell_logical_commands(script: str) -> List[str]:
    """Split a shell script into logical commands on newlines and unquoted shell operators."""
    commands: List[str] = []
    buf: List[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(script)

    def _flush() -> None:
        cmd = "".join(buf).strip()
        if cmd:
            commands.append(cmd)
        buf.clear()

    while i < n:
        ch = script[i]
        if in_single:
            if ch == "'":
                in_single = False
            buf.append(ch)
            i += 1
            continue

        if ch == "\\":
            if i + 1 < n and script[i + 1] == "\n":
                i += 2
                continue
            if i + 2 < n and script[i + 1] == "\r" and script[i + 2] == "\n":
                i += 3
                continue
            if i + 1 < n:
                buf.append(ch)
                buf.append(script[i + 1])
                i += 2
                continue
            buf.append(ch)
            i += 1
            continue

        if in_double:
            if ch == '"':
                in_double = False
            buf.append(ch)
            i += 1
            continue

        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue

        if ch == "#" and (not buf or buf[-1].isspace()):
            while i < n and script[i] != "\n":
                i += 1
            continue

        if ch in ("\n", "\r", ";"):
            _flush()
            i += 1
            continue

        if ch in ("&", "|"):
            if i + 1 < n and script[i + 1] == ch:
                _flush()
                i += 2
                continue
            _flush()
            i += 1
            continue

        buf.append(ch)
        i += 1

    _flush()
    return commands


def _iter_step_cargo_commands_with_env(
    effective_env: Dict[str, str],
    run_script: str,
) -> List[Tuple[Dict[str, str], List[str]]]:
    """Return `(effective_env_dict, cargo_args_before_double_dash)` for each `cargo` command in a step."""
    active_env: Dict[str, str] = dict(effective_env)
    cargo_commands: List[Tuple[Dict[str, str], List[str]]] = []
    env_assign_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)

    for cmd in _split_shell_logical_commands(run_script):
        try:
            tokens = shlex.split(cmd, posix=True)
        except ValueError:
            tokens = cmd.split()
        if not tokens:
            continue

        if tokens[0] == "export":
            for tok in tokens[1:]:
                m = env_assign_re.match(tok)
                if m:
                    active_env[m.group(1)] = m.group(2)
            continue

        if tokens[0] == "unset":
            for tok in tokens[1:]:
                active_env.pop(tok, None)
            continue

        inline_env: Dict[str, str] = {}
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "env" and idx + 1 < len(tokens):
                idx += 1
                continue
            m = env_assign_re.match(tok)
            if m:
                inline_env[m.group(1)] = m.group(2)
                idx += 1
                continue
            break

        rest = tokens[idx:]
        if not rest or rest[0] != "cargo":
            continue

        if "--" in rest:
            cargo_args = rest[: rest.index("--")]
        else:
            cargo_args = rest

        cmd_env = dict(active_env)
        cmd_env.update(inline_env)
        cargo_commands.append((cmd_env, cargo_args))

    return cargo_commands


def _iter_step_cargo_commands(
    effective_env: Dict[str, str],
    run_script: str,
) -> List[Tuple[str, List[str]]]:
    """Return `(effective_rustflags, cargo_args_before_double_dash)` for each `cargo` command in a step."""
    return [
        (cmd_env.get("RUSTFLAGS", ""), cargo_args)
        for cmd_env, cargo_args in _iter_step_cargo_commands_with_env(effective_env, run_script)
    ]


def _cargo_args_has_option_value(
    args: List[str],
    flags: Tuple[str, ...],
    expected_value: str,
) -> bool:
    for idx, tok in enumerate(args):
        if tok in flags and idx + 1 < len(args) and args[idx + 1] == expected_value:
            return True
        for flag in flags:
            if tok == f"{flag}={expected_value}":
                return True
    return False


def _cargo_command_matches_loom_step(
    rustflags: str,
    cargo_args: List[str],
    pkg_name: str,
    subcommand: str,
    required_flag: str,
) -> bool:
    if not re.search(r"(?:^|\s)--cfg(?:=|\s+)loom(?:\s|$)", rustflags):
        return False
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != subcommand:
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    return (
        _cargo_args_has_option_value(sub_args, ("--manifest-path",), "exercises/Cargo.toml")
        and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)
        and required_flag in sub_args
    )


def discover_loom_exercise_crates(
    repo_root: pathlib.Path,
) -> List[Tuple[str, pathlib.Path]]:
    """Discover all `exercises/*` crates declaring `[target.'cfg(loom)'.dev-dependencies]`
    (or `dependencies`), returning `[(package_name, manifest_path), ...]`."""
    exercises_dir = repo_root / "exercises"
    if not snapshot_is_dir(exercises_dir):
        return []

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

    loom_crates: List[Tuple[str, pathlib.Path]] = []
    for crate_dir in candidate_dirs:
        manifest = crate_dir / "Cargo.toml"
        if _crate_has_cfg_loom_dev_deps(manifest):
            loom_crates.append((crate_package_name(crate_dir), manifest))
    return loom_crates


def verify_ci_exercise_loom_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure every `exercises/*` crate declaring `[target.'cfg(loom)'.dev-dependencies]` has
    matching `RUSTFLAGS="--cfg loom"` compile (`--no-run`) and `cargo clippy` steps in CI."""
    loom_crates = discover_loom_exercise_crates(repo_root)
    if not loom_crates:
        return

    workflow_path = repo_root / ".github" / "workflows" / "verify-lessons.yml"
    workflow_rel = ".github/workflows/verify-lessons.yml"
    if not snapshot_is_file(workflow_path):
        errors.append(
            f"{workflow_rel}: ci-parity lint: workflow file is missing while `exercises/` "
            f"declares cfg(loom) dev-dependencies in {', '.join(p for p, _ in loom_crates)}"
        )
        return

    step_runs = _extract_workflow_step_runs(snapshot_read_text(workflow_path))
    all_cargo_commands: List[Tuple[str, List[str]]] = []
    for effective_env, run_script in step_runs:
        all_cargo_commands.extend(_iter_step_cargo_commands(effective_env, run_script))

    for pkg_name, manifest in loom_crates:
        has_compile = any(
            _cargo_command_matches_loom_step(rustflags, cargo_args, pkg_name, "test", "--no-run")
            for rustflags, cargo_args in all_cargo_commands
        )
        has_clippy = any(
            _cargo_command_matches_loom_step(
                rustflags, cargo_args, pkg_name, "clippy", "--all-targets"
            )
            for rustflags, cargo_args in all_cargo_commands
        )
        rel_manifest = snapshot_rel_posix(manifest, repo_root)
        if not has_compile:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing `RUSTFLAGS=\"--cfg loom\" cargo test "
                f"... --manifest-path exercises/Cargo.toml -p {pkg_name} --no-run` step for {rel_manifest}"
            )
        if not has_clippy:
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing `RUSTFLAGS=\"--cfg loom\" cargo clippy "
                f"... --manifest-path exercises/Cargo.toml -p {pkg_name} --all-targets ...` step for {rel_manifest}"
            )


def _load_crate_rl_metadata(manifest_path: pathlib.Path) -> Dict[str, object]:
    """Return `[package.metadata.rl]` from a crate `Cargo.toml`, or `{}` if absent."""
    if not snapshot_is_file(manifest_path):
        return {}
    try:
        data = load_manifest(manifest_path)
    except TOMLDecodeError:
        return {}
    pkg = data.get("package")
    if not isinstance(pkg, dict):
        return {}
    metadata = pkg.get("metadata")
    if not isinstance(metadata, dict):
        return {}
    rl_meta = metadata.get("rl")
    return rl_meta if isinstance(rl_meta, dict) else {}


def _crate_declares_features(manifest_path: pathlib.Path) -> bool:
    """Return True if a crate `Cargo.toml` declares a non-empty `[features]` table."""
    if not snapshot_is_file(manifest_path):
        return False
    try:
        data = load_manifest(manifest_path)
    except TOMLDecodeError:
        return False
    features = data.get("features")
    return isinstance(features, dict) and bool(features)


def discover_helper_exercise_crates(
    repo_root: pathlib.Path,
) -> List[Tuple[str, pathlib.Path]]:
    """Discover all `exercises/*` crates declaring `[package.metadata.rl] role = "helper"`."""
    exercises_dir = repo_root / "exercises"
    if not snapshot_is_dir(exercises_dir):
        return []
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
    helpers: List[Tuple[str, pathlib.Path]] = []
    for crate_dir in candidate_dirs:
        manifest = crate_dir / "Cargo.toml"
        meta = _load_crate_rl_metadata(manifest)
        if meta.get("role") == "helper":
            helpers.append((crate_package_name(crate_dir), manifest))
    return helpers


def discover_miri_eligible_unsafe_crates(
    repo_root: pathlib.Path,
) -> List[Tuple[str, pathlib.Path]]:
    """Discover Miri-eligible `examples/*` unsafe crates from `ALLOWED_UNSAFE_CRATES`,
    skipping crates with `[package.metadata.rl] miri = false`."""
    miri_crates: List[Tuple[str, pathlib.Path]] = []
    for rel_crate in sorted(ALLOWED_UNSAFE_CRATES):
        if not rel_crate.startswith("examples/"):
            continue
        crate_dir = repo_root / rel_crate
        manifest = crate_dir / "Cargo.toml"
        if not snapshot_is_file(manifest):
            continue
        meta = _load_crate_rl_metadata(manifest)
        if meta.get("miri") is False:
            continue
        miri_crates.append((crate_package_name(crate_dir), manifest))
    return miri_crates


def discover_nostd_crates(
    repo_root: pathlib.Path,
) -> List[Tuple[str, str, pathlib.Path, bool]]:
    """Discover `no_std` crates across `examples/` and `exercises/` by scanning
    comment/string-stripped `src/lib.rs` for `#![no_std]` or `#![cfg_attr(..., no_std)]`.
    Returns `[(workspace_name, package_name, lib_rs_path, has_features), ...]`."""
    found: List[Tuple[str, str, pathlib.Path, bool]] = []
    for ws_name in RUST_WORKSPACE_ROOTS:
        ws_dir = repo_root / ws_name
        if not snapshot_is_dir(ws_dir):
            continue
        members = parse_workspace_members(ws_dir / "Cargo.toml")
        candidate_dirs = (
            [ws_dir / m for m in members]
            if members
            else [
                d
                for d in sorted(snapshot_iterdir(ws_dir))
                if snapshot_is_dir(d) and d.name not in ("target", ".git")
            ]
        )
        for crate_dir in candidate_dirs:
            lib_rs = crate_dir / "src" / "lib.rs"
            manifest = crate_dir / "Cargo.toml"
            if not snapshot_is_file(lib_rs) or not snapshot_is_file(manifest):
                continue
            crate_attrs = get_rust_crate_attrs(lib_rs)
            if crate_attrs.no_std or crate_attrs.cfg_attr_no_std:
                found.append(
                    (
                        ws_name,
                        crate_package_name(crate_dir),
                        lib_rs,
                        _crate_declares_features(manifest),
                    )
                )
    return found


def _cargo_command_matches_helper_test(cargo_args: List[str], pkg_name: str) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if len(cargo_args) <= subcmd_idx or cargo_args[subcmd_idx] != "test":
        return False
    sub_args = cargo_args[subcmd_idx + 1 :]
    if "--no-run" in sub_args or "--doc" in sub_args:
        return False
    return _cargo_args_has_option_value(
        sub_args, ("--manifest-path",), "exercises/Cargo.toml"
    ) and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)


def _cargo_command_matches_miri_test(
    cmd_env: Dict[str, str],
    cargo_args: List[str],
    pkg_name: str,
    tree_borrows_strict_provenance: bool,
) -> bool:
    subcmd_idx = 2 if (len(cargo_args) > 1 and cargo_args[1].startswith("+")) else 1
    if (
        len(cargo_args) <= subcmd_idx + 1
        or cargo_args[subcmd_idx] != "miri"
        or cargo_args[subcmd_idx + 1] != "test"
    ):
        return False
    sub_args = cargo_args[subcmd_idx + 2 :]
    if "--no-run" in sub_args or "--doc" in sub_args:
        return False
    if not (
        _cargo_args_has_option_value(sub_args, ("--manifest-path",), "examples/Cargo.toml")
        and _cargo_args_has_option_value(sub_args, ("-p", "--package"), pkg_name)
    ):
        return False
    miriflags = cmd_env.get("MIRIFLAGS", "")
    has_tb = "-Zmiri-tree-borrows" in miriflags
    has_sp = "-Zmiri-strict-provenance" in miriflags
    if tree_borrows_strict_provenance:
        return has_tb and has_sp
    return not has_tb
