"""Submodule `rust_comment_span` for `verifier.rust_audit`."""

from __future__ import annotations

import os
import pathlib
import stat
import subprocess
import weakref
from typing import Dict, Optional, Tuple
from verifier.snapshot import get_active_snapshot, snapshot_iter_rs_files

from .rust_symbol_types import (
    RustCommentSpan,
    RustConstSymbol,
    RustCrateAttrs,
    RustEnumSymbol,
    RustFnSymbol,
    RustImplSymbol,
    RustLexResult,
    RustMacroSymbol,
    RustModSymbol,
    RustStructField,
    RustStructSymbol,
    RustSymbolIndex,
    RustTraitSymbol,
    RustTypeAliasSymbol,
    RustUseSymbol,
    _EMPTY_SYMBOL_INDEX,
    _decode_lex_result,
    _reconstruct_masked_code,
    compute_line_ranges,
)


_EX_GUARD_AUDIT_BIN_ENV = "RL_EX_GUARD_AUDIT_BIN"


_EX_GUARD_AUDIT_NO_BUILD_ENV = "RL_EX_GUARD_AUDIT_NO_BUILD"


_REAL_SUBPROCESS_RUN = subprocess.run


_REAL_SUBPROCESS_POPEN = subprocess.Popen


_EX_GUARD_AUDIT_BIN_CACHE: Dict[pathlib.Path, pathlib.Path] = {}


_EX_GUARD_AUDIT_SRC_MAX_MTIME_NS_CACHE: Dict[pathlib.Path, int] = {}


_SNAPSHOT_AUDIT_BIN_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[Tuple[pathlib.Path, str], pathlib.Path]]" = (
    weakref.WeakKeyDictionary()
)


_DEFAULT_REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]


def _find_exercises_workspace_for_audit(repo_root: pathlib.Path) -> pathlib.Path:
    """Locate the `exercises/` workspace containing `ex-guard-audit`."""
    candidate = repo_root / "exercises"
    if (candidate / "ex-guard-audit" / "Cargo.toml").is_file():
        return candidate
    fallback = _DEFAULT_REPO_ROOT / "exercises"
    if (fallback / "ex-guard-audit" / "Cargo.toml").is_file():
        return fallback
    raise RuntimeError(
        f"ex-guard-audit crate not found under {candidate} or {fallback}; "
        "cannot run ex-guard-audit"
    )


def _compute_ex_guard_audit_src_max_mtime_ns(exercises_dir: pathlib.Path) -> int:
    """Walk `ex-ast-core`, `ex-guard-kit`, and `ex-guard-audit` sources and return max `st_mtime_ns`."""
    tracked = [exercises_dir / "Cargo.toml"]
    for crate_name in ("ex-ast-core", "ex-guard-kit", "ex-guard-audit"):
        crate_dir = exercises_dir / crate_name
        tracked.append(crate_dir / "Cargo.toml")
        src_dir = crate_dir / "src"
        if src_dir.is_dir():
            tracked.extend(snapshot_iter_rs_files(src_dir))
    max_mtime_ns = 0
    for src_file in tracked:
        try:
            st = src_file.stat()
            if stat.S_ISREG(st.st_mode) and st.st_mtime_ns > max_mtime_ns:
                max_mtime_ns = st.st_mtime_ns
        except OSError:
            continue
    return max_mtime_ns


def _get_cached_ex_guard_audit_src_max_mtime_ns(exercises_dir: pathlib.Path) -> int:
    """Return cached source-tree max `st_mtime_ns` for `exercises_dir` (computed once per process)."""
    resolved = exercises_dir.resolve()
    cached = _EX_GUARD_AUDIT_SRC_MAX_MTIME_NS_CACHE.get(resolved)
    if cached is not None:
        return cached
    max_mtime_ns = _compute_ex_guard_audit_src_max_mtime_ns(resolved)
    _EX_GUARD_AUDIT_SRC_MAX_MTIME_NS_CACHE[resolved] = max_mtime_ns
    return max_mtime_ns


def _is_bin_fresh_against_src_mtime(bin_path: pathlib.Path, src_max_mtime_ns: int) -> bool:
    """Validate candidate binary freshness against `src_max_mtime_ns` using a single `stat` call."""
    try:
        st = bin_path.stat()
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_mtime_ns >= src_max_mtime_ns


def reset_ex_guard_audit_freshness_cache(
    exercises_dir: Optional[pathlib.Path] = None,
) -> None:
    """Clear cached audit source mtime fingerprints and binary paths (all or for one `exercises_dir`)."""
    if exercises_dir is None:
        _EX_GUARD_AUDIT_SRC_MAX_MTIME_NS_CACHE.clear()
        _EX_GUARD_AUDIT_BIN_CACHE.clear()
        return
    resolved = exercises_dir.resolve()
    _EX_GUARD_AUDIT_SRC_MAX_MTIME_NS_CACHE.pop(resolved, None)
    _EX_GUARD_AUDIT_BIN_CACHE.pop(resolved, None)


def _is_ex_guard_audit_fresh(
    bin_path: pathlib.Path,
    exercises_dir: pathlib.Path,
    *,
    src_max_mtime_ns: Optional[int] = None,
) -> bool:
    if src_max_mtime_ns is None:
        src_max_mtime_ns = _compute_ex_guard_audit_src_max_mtime_ns(exercises_dir)
    return _is_bin_fresh_against_src_mtime(bin_path, src_max_mtime_ns)


def find_prebuilt_ex_guard_audit_bin(
    repo_root: Optional[pathlib.Path] = None,
) -> Optional[pathlib.Path]:
    """Return path to a fresh prebuilt `ex-guard-audit` binary without invoking `cargo build`."""
    snap = get_active_snapshot(repo_root)
    env_override = os.environ.get(_EX_GUARD_AUDIT_BIN_ENV, "").strip()
    base_root = (
        snap.resolved_root
        if (snap is not None and repo_root is None)
        else (repo_root if repo_root is not None else _DEFAULT_REPO_ROOT)
    )
    exercises_dir = _find_exercises_workspace_for_audit(base_root).resolve()
    src_max_mtime_ns = _get_cached_ex_guard_audit_src_max_mtime_ns(exercises_dir)

    if env_override:
        override_path = pathlib.Path(env_override).expanduser()
        if _is_ex_guard_audit_fresh(override_path, exercises_dir, src_max_mtime_ns=src_max_mtime_ns):
            return override_path

    cached = _EX_GUARD_AUDIT_BIN_CACHE.get(exercises_dir)
    if cached is not None and _is_ex_guard_audit_fresh(cached, exercises_dir, src_max_mtime_ns=src_max_mtime_ns):
        return cached

    exe_name = "ex-guard-audit.exe" if os.name == "nt" else "ex-guard-audit"
    bin_path = exercises_dir / "target" / "release" / exe_name
    if _is_ex_guard_audit_fresh(bin_path, exercises_dir, src_max_mtime_ns=src_max_mtime_ns):
        _EX_GUARD_AUDIT_BIN_CACHE[exercises_dir] = bin_path
        return bin_path
    return None


def resolve_ex_guard_audit_bin(
    repo_root: Optional[pathlib.Path] = None,
) -> pathlib.Path:
    """Return path to an up-to-date `ex-guard-audit` binary, building it if missing or stale."""
    snap = get_active_snapshot(repo_root)
    env_override = os.environ.get(_EX_GUARD_AUDIT_BIN_ENV, "").strip()
    snap_cache_key: Optional[Tuple[pathlib.Path, str]] = None
    if snap is not None:
        snap_cache_key = (snap.resolved_root, env_override)
        cached_snap_bin = _SNAPSHOT_AUDIT_BIN_CACHE.get(snap, {}).get(snap_cache_key)
        if cached_snap_bin is not None:
            return cached_snap_bin

    base_root = (
        snap.resolved_root
        if (snap is not None and repo_root is None)
        else (repo_root if repo_root is not None else _DEFAULT_REPO_ROOT)
    )
    exercises_dir = _find_exercises_workspace_for_audit(base_root).resolve()
    src_max_mtime_ns = _get_cached_ex_guard_audit_src_max_mtime_ns(exercises_dir)

    resolved_bin: Optional[pathlib.Path] = None
    if env_override:
        override_path = pathlib.Path(env_override).expanduser()
        if _is_ex_guard_audit_fresh(override_path, exercises_dir, src_max_mtime_ns=src_max_mtime_ns):
            resolved_bin = override_path

    if resolved_bin is None:
        cached = _EX_GUARD_AUDIT_BIN_CACHE.get(exercises_dir)
        if cached is not None and _is_ex_guard_audit_fresh(cached, exercises_dir, src_max_mtime_ns=src_max_mtime_ns):
            resolved_bin = cached

    if resolved_bin is None:
        exe_name = "ex-guard-audit.exe" if os.name == "nt" else "ex-guard-audit"
        bin_path = exercises_dir / "target" / "release" / exe_name
        if not _is_ex_guard_audit_fresh(bin_path, exercises_dir, src_max_mtime_ns=src_max_mtime_ns):
            if os.environ.get(_EX_GUARD_AUDIT_NO_BUILD_ENV, "").strip().lower() in (
                "1",
                "true",
                "yes",
            ):
                import unittest

                raise unittest.SkipTest(
                    "ex-guard-audit release binary is not prebuilt and "
                    f"{_EX_GUARD_AUDIT_NO_BUILD_ENV}=1 is set; run `--tier slow` or `--tier all` "
                    "to build and execute Rust-audit-backed tests"
                )
            manifest = exercises_dir / "Cargo.toml"
            proc = subprocess.run(
                [
                    "cargo",
                    "build",
                    "--release",
                    "--locked",
                    "--manifest-path",
                    str(manifest),
                    "-p",
                    "ex-guard-audit",
                    "--bin",
                    "ex-guard-audit",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0 or not bin_path.is_file():
                detail = (proc.stderr or proc.stdout or "").strip()
                raise RuntimeError(
                    f"failed to build ex-guard-audit binary (exit {proc.returncode}): {detail}"
                )
            reset_ex_guard_audit_freshness_cache(exercises_dir)

        _EX_GUARD_AUDIT_BIN_CACHE[exercises_dir] = bin_path
        resolved_bin = bin_path

    if snap is not None and snap_cache_key is not None:
        _SNAPSHOT_AUDIT_BIN_CACHE.setdefault(snap, {})[snap_cache_key] = resolved_bin
    return resolved_bin
