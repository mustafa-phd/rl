"""Offline Cargo.lock drift verification for workspace and standalone crates."""

from __future__ import annotations

import concurrent.futures
import os
import pathlib
import shutil
import subprocess
from typing import Dict, List, Optional, Sequence, Set, Tuple

from verifier.snapshot import RUST_POLICY_WORKSPACE_ROOTS, TOMLDecodeError, load_manifest, snapshot_is_dir, snapshot_is_file, snapshot_iter_manifests, snapshot_rel_posix


def _iter_manifest_dep_names(mdata: Dict[str, object]) -> Set[str]:
    names: Set[str] = set()
    for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
        tbl = mdata.get(sec)
        if not isinstance(tbl, dict):
            continue
        for key, spec in tbl.items():
            dep_name = spec.get("package", key) if isinstance(spec, dict) else key
            if isinstance(dep_name, str):
                names.add(dep_name)
    return names


def _check_single_lockfile_toml(
    manifest_path: pathlib.Path,
    lock_path: pathlib.Path,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    lock_rel = snapshot_rel_posix(lock_path, repo_root)
    try:
        lock_data = load_manifest(lock_path)
        manifest_data = load_manifest(manifest_path)
    except TOMLDecodeError as exc:
        errors.append(f"{lock_rel}: lockfile-drift lint: invalid TOML: {exc}")
        return

    pkgs: Set[Tuple[str, str]] = set()
    pkg_names: Set[str] = set()
    raw_pkgs = lock_data.get("package")
    if isinstance(raw_pkgs, list):
        for pkg in raw_pkgs:
            if not isinstance(pkg, dict):
                continue
            name = pkg.get("name")
            version = pkg.get("version")
            if isinstance(name, str) and isinstance(version, str):
                pkgs.add((name, version))
                pkg_names.add(name)

    ws_table = manifest_data.get("workspace")
    ws_pkg = ws_table.get("package") if isinstance(ws_table, dict) else None
    ws_version = ws_pkg.get("version") if isinstance(ws_pkg, dict) else None
    members_raw = ws_table.get("members") if isinstance(ws_table, dict) else None
    if isinstance(members_raw, list) and members_raw:
        member_manifests = [
            lock_path.parent / str(m) / "Cargo.toml"
            for m in members_raw
            if isinstance(m, str) and "*" not in m
        ]
    else:
        member_manifests = [manifest_path]

    for member_manifest in member_manifests:
        if not snapshot_is_file(member_manifest):
            continue
        try:
            mdata = load_manifest(member_manifest)
        except TOMLDecodeError:
            continue
        pkg = mdata.get("package")
        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
            pname = pkg["name"]
            pver = pkg.get("version")
            if isinstance(pver, dict) and pver.get("workspace") is True:
                pver = ws_version
            if isinstance(pver, str) and (pname, pver) not in pkgs:
                errors.append(
                    f"{lock_rel}: lockfile-drift lint: package `{pname}` v{pver} from "
                    f"`{snapshot_rel_posix(member_manifest, repo_root)}` is missing or "
                    "out of sync in Cargo.lock"
                )
        for dep_name in sorted(_iter_manifest_dep_names(mdata)):
            if dep_name not in pkg_names:
                errors.append(
                    f"{lock_rel}: lockfile-drift lint: dependency `{dep_name}` declared in "
                    f"`{snapshot_rel_posix(member_manifest, repo_root)}` is missing from Cargo.lock"
                )


_LOCKFILE_DRIFT_MARKERS: Tuple[str, ...] = (
    "needs to be updated",
    "cannot update the lock file",
    "failed to parse lock file",
)

_OFFLINE_CACHE_MISS_MARKERS: Tuple[str, ...] = (
    "failed to download",
    "no matching package named",
    "attempting to make an http request, but --offline was specified",
    "offline mode (via `--offline`)",
    "cannot access the network in offline mode",
    "network access is disabled",
)


def _is_offline_cache_miss_stderr(stderr_lower: str) -> bool:
    return any(marker in stderr_lower for marker in _OFFLINE_CACHE_MISS_MARKERS)


def verify_offline_lockfile_drift(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    workspace_roots: Optional[Sequence[str]] = None,
) -> None:
    """Detect Cargo.toml vs Cargo.lock drift offline across workspace, capstone, and tool crates."""
    checked_roots: Set[pathlib.Path] = set()
    candidates: List[pathlib.Path] = []
    roots = workspace_roots if workspace_roots is not None else RUST_POLICY_WORKSPACE_ROOTS
    for ws_name in roots:
        ws_dir = repo_root / ws_name
        if not snapshot_is_dir(ws_dir):
            continue
        for manifest in snapshot_iter_manifests(ws_dir):
            lock_path = manifest.with_name("Cargo.lock")
            if snapshot_is_file(lock_path) and manifest.parent not in checked_roots:
                checked_roots.add(manifest.parent)
                candidates.append(manifest)

    cargo_bin = shutil.which("cargo")
    cargo_targets: List[Tuple[pathlib.Path, pathlib.Path]] = []
    for manifest in sorted(candidates):
        lock_path = manifest.with_name("Cargo.lock")
        before = len(errors)
        _check_single_lockfile_toml(manifest, lock_path, repo_root, errors)
        if len(errors) > before or cargo_bin is None:
            continue
        cargo_targets.append((manifest, lock_path))

    if not cargo_targets or cargo_bin is None:
        return

    def _run_cargo_metadata(pair: Tuple[pathlib.Path, pathlib.Path]) -> Optional[str]:
        manifest, lock_path = pair
        proc = subprocess.run(
            [
                cargo_bin,
                "metadata",
                "--locked",
                "--offline",
                "--format-version",
                "1",
                "--manifest-path",
                str(manifest),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if proc.returncode == 0:
            return None
        lock_rel = snapshot_rel_posix(lock_path, repo_root)
        stderr_text = proc.stderr or ""
        stderr_lower = stderr_text.lower()
        if any(marker in stderr_lower for marker in _LOCKFILE_DRIFT_MARKERS):
            return (
                f"{lock_rel}: lockfile-drift lint: Cargo.lock is out of sync with "
                f"`{snapshot_rel_posix(manifest, repo_root)}` (`cargo metadata --locked --offline`)"
            )
        if _is_offline_cache_miss_stderr(stderr_lower):
            return None
        first_line = next(
            (ln.strip() for ln in stderr_text.splitlines() if ln.strip()),
            "",
        ) or next(
            (ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()),
            f"exit code {proc.returncode}",
        )
        return (
            f"{lock_rel}: lockfile-drift lint: `cargo metadata --locked --offline` failed "
            f"for `{snapshot_rel_posix(manifest, repo_root)}` ({first_line})"
        )

    workers = min(len(cargo_targets), max(1, os.cpu_count() or 4))
    if workers <= 1:
        for pair in cargo_targets:
            err = _run_cargo_metadata(pair)
            if err is not None:
                errors.append(err)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            for err in pool.map(_run_cargo_metadata, cargo_targets):
                if err is not None:
                    errors.append(err)
