"""Coherent external-crate artifact graph resolution for `verifier.cargo_checks`."""

from __future__ import annotations

import dataclasses
import json
import pathlib
import re
from typing import Dict, List, Mapping, Optional, Sequence, Set, Tuple

from verifier.core import first_diagnostic_line
from verifier.snapshot import (
    TOMLDecodeError,
    load_manifest,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iterdir,
    snapshot_read_text,
)

_ARTIFACT_HASH_RE = re.compile(r"-([0-9a-f]{16})(?:\.(?:rlib|rmeta|so|dylib))?$")


@dataclasses.dataclass(frozen=True)
class _CargoArtifactCandidate:
    """Single Cargo compiler artifact candidate with profile and dependency-graph metadata."""

    ws_priority: int
    ver_tuple: Tuple[int, int, int]
    preferred_ext: bool
    has_debuginfo: int
    feat_count: int
    artifact_path: str
    crate_name: str
    is_proc_macro: bool = False
    fingerprint_hash: Optional[int] = None
    dep_fingerprints: Tuple[Tuple[str, int], ...] = ()


def _parse_fingerprint_hex_u64(fp_file: pathlib.Path) -> Optional[int]:
    try:
        raw = snapshot_read_text(fp_file).strip()
        if len(raw) == 16:
            return int.from_bytes(bytes.fromhex(raw), "little")
    except (OSError, ValueError):
        return None
    return None


def _parse_fingerprint_deps(fp_json: pathlib.Path) -> Tuple[Tuple[str, int], ...]:
    try:
        data = json.loads(snapshot_read_text(fp_json))
    except (OSError, json.JSONDecodeError):
        return ()
    raw_deps = data.get("deps")
    if not isinstance(raw_deps, list):
        return ()
    deps: List[Tuple[str, int]] = []
    for entry in raw_deps:
        if (
            isinstance(entry, list)
            and len(entry) >= 4
            and isinstance(entry[1], str)
            and isinstance(entry[3], int)
            and entry[1] != "build_script_build"
        ):
            deps.append((entry[1].replace("-", "_"), entry[3]))
    return tuple(deps)


def _locate_fingerprint_dir(artifact_path: str, package_name: str) -> Optional[pathlib.Path]:
    """Locate Cargo's per-artifact fingerprint directory for both build-dir and classic layouts."""
    art = pathlib.Path(artifact_path)
    # Cargo 1.95+/1.100+ layout: .../target/debug/build/<pkg>/<hash>/out/lib<crate>-<hash>.rlib
    if art.parent.name == "out":
        candidate = art.parent.parent / "fingerprint"
        if snapshot_is_dir(candidate):
            return candidate
    # Classic Cargo layout: .../target/debug/deps/lib<crate>-<hash>.rlib
    if art.parent.name == "deps":
        m = _ARTIFACT_HASH_RE.search(art.name)
        if m and package_name:
            candidate = art.parent.parent / ".fingerprint" / f"{package_name}-{m.group(1)}"
            if snapshot_is_dir(candidate):
                return candidate
    return None


def _extract_package_name_from_id(package_id: str) -> str:
    if "#" in package_id:
        tail = package_id.rsplit("#", 1)[-1]
        return tail.split("@", 1)[0]
    return package_id.split(" ", 1)[0]


def read_cargo_fingerprint_metadata(
    artifact_path: str,
    crate_name: str,
    raw_target_name: str,
    package_id: str = "",
) -> Tuple[Optional[int], Tuple[Tuple[str, int], ...]]:
    """Read `(fingerprint_hash, dep_fingerprints)` for a compiled Cargo artifact if present."""
    fp_dir = _locate_fingerprint_dir(artifact_path, _extract_package_name_from_id(package_id))
    if fp_dir is None:
        return None, ()
    stems = [f"lib-{crate_name}"]
    alt_stem = f"lib-{raw_target_name}"
    if alt_stem not in stems:
        stems.append(alt_stem)
    fp_hash: Optional[int] = None
    deps: Tuple[Tuple[str, int], ...] = ()
    for stem in stems:
        if fp_hash is None:
            fp_file = fp_dir / stem
            if snapshot_is_file(fp_file):
                fp_hash = _parse_fingerprint_hex_u64(fp_file)
        if not deps:
            fp_json = fp_dir / f"{stem}.json"
            if snapshot_is_file(fp_json):
                deps = _parse_fingerprint_deps(fp_json)
    return fp_hash, deps


def _collect_proc_macro_host_fps(
    candidates: Mapping[str, Sequence[_CargoArtifactCandidate]],
) -> Set[Tuple[str, int]]:
    """Collect `(crate_name, fingerprint_hash)` pairs transitively required by proc-macro crates."""
    by_fp: Dict[Tuple[str, int], List[_CargoArtifactCandidate]] = {}
    queue: List[Tuple[str, int]] = []
    host_fps: Set[Tuple[str, int]] = set()
    for crate_name, cands in candidates.items():
        for cand in cands:
            if cand.fingerprint_hash is not None:
                by_fp.setdefault((crate_name, cand.fingerprint_hash), []).append(cand)
            if cand.is_proc_macro:
                for dep_name, dep_fp in cand.dep_fingerprints:
                    key = (dep_name, dep_fp)
                    if key not in host_fps:
                        host_fps.add(key)
                        queue.append(key)
    while queue:
        cur_key = queue.pop()
        for cand in by_fp.get(cur_key, ()):
            for dep_name, dep_fp in cand.dep_fingerprints:
                nxt = (dep_name, dep_fp)
                if nxt not in host_fps:
                    host_fps.add(nxt)
                    queue.append(nxt)
    return host_fps


def _base_sort_key(
    cand: _CargoArtifactCandidate,
    pref: Optional[Tuple[int, ...]],
    *,
    is_host_artifact: bool = False,
) -> Tuple[int, int, int, int, Tuple[int, int, int], int, int]:
    matches_pref = 1 if (pref is not None and cand.ver_tuple[: len(pref)] == pref) else 0
    return (
        matches_pref,
        1 if cand.preferred_ext else 0,
        0 if is_host_artifact else 1,
        cand.ws_priority,
        cand.ver_tuple,
        cand.has_debuginfo,
        cand.feat_count,
    )


def select_coherent_workspace_externs(
    candidates: Mapping[str, Sequence[_CargoArtifactCandidate]],
    ws_dep_versions: Mapping[str, Tuple[int, ...]],
) -> Dict[str, str]:
    """Select one coherent artifact per crate so linked crates share a single dependency graph."""
    host_fps = _collect_proc_macro_host_fps(candidates)
    ordered: Dict[str, List[_CargoArtifactCandidate]] = {}
    selected: Dict[str, _CargoArtifactCandidate] = {}
    for crate_name, cands in candidates.items():
        if not cands:
            continue
        pref = ws_dep_versions.get(crate_name)
        sorted_cands = sorted(
            cands,
            key=lambda c: _base_sort_key(
                c,
                pref,
                is_host_artifact=(
                    not c.is_proc_macro
                    and c.fingerprint_hash is not None
                    and (crate_name, c.fingerprint_hash) in host_fps
                ),
            ),
            reverse=True,
        )
        ordered[crate_name] = sorted_cands
        selected[crate_name] = sorted_cands[0]

    multi_crates = [
        name for name, cands in ordered.items()
        if len(cands) > 1 and not cands[0].is_proc_macro
    ]
    if not multi_crates:
        return {name: cand.artifact_path for name, cand in selected.items()}

    # Fixed-point directed coherence propagation across non-proc-macro target library crates.
    max_iters = min(12, max(4, len(multi_crates) + 2))
    for _ in range(max_iters):
        consumer_votes: Dict[Tuple[str, int], int] = {}
        for consumer_name, consumer in selected.items():
            if consumer.is_proc_macro or not consumer.dep_fingerprints:
                continue
            is_host_consumer = (
                consumer.fingerprint_hash is not None
                and (consumer_name, consumer.fingerprint_hash) in host_fps
            )
            if is_host_consumer and not (
                consumer_name in ws_dep_versions and len(ordered[consumer_name]) == 1
            ):
                continue
            if consumer.has_debuginfo and consumer_name in ws_dep_versions:
                weight = 100
            elif consumer.has_debuginfo:
                weight = 10
            else:
                weight = 1
            for dep_name, dep_fp in consumer.dep_fingerprints:
                key = (dep_name, dep_fp)
                consumer_votes[key] = consumer_votes.get(key, 0) + weight

        changed = False
        for crate_name in multi_crates:
            pref = ws_dep_versions.get(crate_name)
            cands = ordered[crate_name]

            def _coherent_key(
                cand: _CargoArtifactCandidate,
                _crate: str = crate_name,
                _pref: Optional[Tuple[int, ...]] = pref,
            ) -> Tuple[int, int, int, int, int, int, int, Tuple[int, int, int], int, int]:
                matches_pref = 1 if (_pref is not None and cand.ver_tuple[: len(_pref)] == _pref) else 0
                non_host = (
                    0
                    if (
                        cand.fingerprint_hash is not None
                        and (_crate, cand.fingerprint_hash) in host_fps
                    )
                    else 1
                )
                direct_score = (
                    consumer_votes.get((_crate, cand.fingerprint_hash), 0)
                    if cand.fingerprint_hash is not None
                    else 0
                )
                dep_score = 0
                dep_mismatch = 0
                for sub_dep, sub_fp in cand.dep_fingerprints:
                    sel = selected.get(sub_dep)
                    if sel is None or sel.fingerprint_hash is None:
                        continue
                    if sel.fingerprint_hash == sub_fp:
                        dep_score += 1
                    else:
                        dep_mismatch += 1
                return (
                    matches_pref,
                    1 if cand.preferred_ext else 0,
                    non_host,
                    direct_score,
                    -dep_mismatch,
                    dep_score,
                    cand.ws_priority,
                    cand.ver_tuple,
                    cand.has_debuginfo,
                    cand.feat_count,
                )

            best = max(cands, key=_coherent_key)
            if best.artifact_path != selected[crate_name].artifact_path:
                selected[crate_name] = best
                changed = True
        if not changed:
            break

    return {name: cand.artifact_path for name, cand in selected.items()}


def extract_cargo_json_error_detail(stdout: str, stderr: str) -> str:
    """Extract the first structured Cargo JSON compiler error, falling back to plain stderr/stdout."""
    for line in (stdout or "").splitlines():
        raw = line.strip()
        if not raw or not raw.startswith("{"):
            continue
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if msg.get("reason") != "compiler-message":
            continue
        inner = msg.get("message")
        if not isinstance(inner, dict) or inner.get("level") != "error":
            continue
        code_obj = inner.get("code")
        code = code_obj.get("code") if isinstance(code_obj, dict) else None
        text = str(inner.get("message") or "").strip()
        if text:
            return f"error[{code}]: {text}" if isinstance(code, str) and code else f"error: {text}"
        rendered = str(inner.get("rendered") or "").strip()
        if rendered:
            first_rendered = next((ln.strip() for ln in rendered.splitlines() if ln.strip()), "")
            if first_rendered:
                return first_rendered
    return first_diagnostic_line(stderr or stdout)


def _manifest_declared_crate_names(mdata: Mapping[str, object]) -> Set[str]:
    names: Set[str] = set()
    for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
        tbl = mdata.get(sec)
        if not isinstance(tbl, dict):
            continue
        for key, spec in tbl.items():
            if isinstance(key, str):
                names.add(key.replace("-", "_"))
            if isinstance(spec, dict) and isinstance(spec.get("package"), str):
                names.add(spec["package"].replace("-", "_"))
    return names


def select_required_workspace_packages(
    repo_root: pathlib.Path,
    referenced_crates: Set[str],
) -> Optional[Tuple[str, ...]]:
    """Map referenced external crate roots to the minimal `examples/` package set, or `None` to build all."""
    if not referenced_crates:
        return None
    examples_dir = repo_root / "examples"
    examples_manifest = examples_dir / "Cargo.toml"
    if not snapshot_is_file(examples_manifest):
        return None
    try:
        ws_data = load_manifest(examples_manifest)
    except TOMLDecodeError:
        return None
    ws_table = ws_data.get("workspace")
    members_raw = ws_table.get("members") if isinstance(ws_table, dict) else None
    if isinstance(members_raw, list) and members_raw:
        member_dirs = [
            examples_dir / str(m)
            for m in members_raw
            if isinstance(m, str) and "*" not in m
        ]
    else:
        member_dirs = [p for p in sorted(snapshot_iterdir(examples_dir)) if snapshot_is_dir(p)]

    lib_to_pkg: Dict[str, str] = {}
    dep_to_pkgs: Dict[str, List[str]] = {}
    for mdir in member_dirs:
        mpath = mdir / "Cargo.toml"
        if not snapshot_is_file(mpath):
            continue
        try:
            mdata = load_manifest(mpath)
        except TOMLDecodeError:
            continue
        pkg = mdata.get("package")
        if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
            continue
        pkg_name = pkg["name"]
        lib_tbl = mdata.get("lib")
        lib_raw = lib_tbl.get("name") if isinstance(lib_tbl, dict) and isinstance(lib_tbl.get("name"), str) else pkg_name
        lib_to_pkg[lib_raw.replace("-", "_")] = pkg_name
        for dep_crate in _manifest_declared_crate_names(mdata):
            dep_to_pkgs.setdefault(dep_crate, []).append(pkg_name)

    harness_crates: Set[str] = set()
    harness_manifest = repo_root / "tools" / "rl-snippet-externs" / "Cargo.toml"
    if snapshot_is_file(harness_manifest):
        try:
            harness_crates = _manifest_declared_crate_names(load_manifest(harness_manifest))
        except TOMLDecodeError:
            harness_crates = set()

    selected: Set[str] = set()
    for crate in sorted(referenced_crates):
        if crate in lib_to_pkg:
            selected.add(lib_to_pkg[crate])
        elif crate in dep_to_pkgs:
            selected.add(sorted(dep_to_pkgs[crate])[0])
        elif crate in harness_crates:
            continue
        else:
            return None
    return tuple(sorted(selected))
