"""Submodule `run_ex_guard` for `verifier.rust_audit`."""

from __future__ import annotations

import sys

import pathlib
from typing import Dict, List, Sequence
from verifier.snapshot import get_active_snapshot, snapshot_rel_posix

from .close_snapshot_audit import run_ex_guard_audit_batch
from .crate_id_for import (
    _SNAPSHOT_AST_FINDINGS_CACHE, _SNAPSHOT_LEX_CACHE, _canonical_cache_key,
    _ensure_snapshot_rs_batch,
)
from .lex_rust2024_via import _filter_cached_findings


def run_ex_guard_audit_files(
    repo_root: pathlib.Path,
    files: Sequence[pathlib.Path],
    *,
    mode: str = "all",
) -> Dict[str, object]:
    """Run `safety` / `verifier` audits over `files` via unified `--batch-stdin` (reusing `RepoSnapshot` cache)."""
    if not files:
        return {"schema_version": 1, "files_audited": 0, "findings": []}
    if mode == "all":
        checks = ["safety", "verifier"]
    elif mode in ("safety", "verifier"):
        checks = [mode]
    else:
        raise ValueError(f"unknown ex-guard-audit mode: {mode!r}")

    snap = get_active_snapshot(repo_root)
    if snap is not None:
        if snap not in _SNAPSHOT_LEX_CACHE:
            _ensure_snapshot_rs_batch(snap)
        sec_cache = _SNAPSHOT_AST_FINDINGS_CACHE.get(snap, {})
        all_findings: List[Dict[str, object]] = []
        uncached_requests: List[Dict[str, object]] = []
        base_root = snap.resolved_root
        for fpath in sorted(set(files)):
            rel_posix = snap.rel_posix(fpath)
            if rel_posix is None:
                try:
                    rel_posix = snapshot_rel_posix(fpath, base_root)
                except ValueError:
                    rel_posix = snapshot_rel_posix(fpath, repo_root)
            try:
                text = snap.read_text(fpath)
            except OSError:
                uncached_requests.append(
                    {"id": rel_posix, "path": str(fpath), "checks": checks}
                )
                continue
            cached = sec_cache.get((_canonical_cache_key(text), False, True, True, None))
            if cached is not None and set(checks).issubset(cached.executed_checks):
                for finding in _filter_cached_findings(cached.findings, checks):
                    copied = dict(finding)
                    copied["file"] = rel_posix
                    all_findings.append(copied)
            elif cached is not None:
                covered = [c for c in checks if c in cached.executed_checks]
                missing = [c for c in checks if c not in cached.executed_checks]
                if covered:
                    for finding in _filter_cached_findings(cached.findings, covered):
                        copied = dict(finding)
                        copied["file"] = rel_posix
                        all_findings.append(copied)
                uncached_requests.append(
                    {"id": rel_posix, "source": text, "checks": missing}
                )
            else:
                uncached_requests.append(
                    {"id": rel_posix, "source": text, "checks": checks}
                )
        if uncached_requests:
            batch_res = sys.modules["verifier.rust_audit"].run_ex_guard_audit_batch(uncached_requests, repo_root=base_root)
            for req in uncached_requests:
                item = batch_res.get(str(req["id"]), {})
                for finding in item.get("findings", []):
                    if isinstance(finding, dict):
                        all_findings.append(finding)
        all_findings.sort(
            key=lambda f: (
                str(f.get("file", "")),
                int(f.get("line", 0)),
                str(f.get("kind", "")),
                str(f.get("item_name", "")),
                str(f.get("audit", "")),
            )
        )
        return {
            "schema_version": 1,
            "files_audited": len(set(files)),
            "findings": all_findings,
        }

    unique_files = sorted(set(files))
    requests = []
    for fpath in unique_files:
        try:
            rel_posix = snapshot_rel_posix(fpath, repo_root)
        except ValueError:
            rel_posix = fpath.as_posix()
        requests.append({"id": rel_posix, "path": str(fpath), "checks": checks})

    batch_res = sys.modules["verifier.rust_audit"].run_ex_guard_audit_batch(requests, repo_root=repo_root)
    all_findings = []
    for req in requests:
        item = batch_res.get(str(req["id"]), {})
        for finding in item.get("findings", []):
            if isinstance(finding, dict):
                all_findings.append(finding)
    all_findings.sort(
        key=lambda f: (
            str(f.get("file", "")),
            int(f.get("line", 0)),
            str(f.get("kind", "")),
            str(f.get("item_name", "")),
            str(f.get("audit", "")),
        )
    )
    return {
        "schema_version": 1,
        "files_audited": len(unique_files),
        "findings": all_findings,
    }
