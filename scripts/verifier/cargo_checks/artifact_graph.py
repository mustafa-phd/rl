"""Coherent external-crate artifact graph resolution for `verifier.cargo_checks`."""

from __future__ import annotations

import dataclasses
import json
import pathlib
import re
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from verifier.snapshot import snapshot_is_dir, snapshot_is_file, snapshot_read_text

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


def _base_sort_key(
    cand: _CargoArtifactCandidate,
    pref: Optional[Tuple[int, ...]],
) -> Tuple[int, int, Tuple[int, int, int], int, int, int]:
    matches_pref = 1 if (pref is not None and cand.ver_tuple[: len(pref)] == pref) else 0
    return (
        matches_pref,
        cand.ws_priority,
        cand.ver_tuple,
        1 if cand.preferred_ext else 0,
        cand.has_debuginfo,
        cand.feat_count,
    )


def select_coherent_workspace_externs(
    candidates: Mapping[str, Sequence[_CargoArtifactCandidate]],
    ws_dep_versions: Mapping[str, Tuple[int, ...]],
) -> Dict[str, str]:
    """Select one coherent artifact per crate so linked crates share a single dependency graph."""
    ordered: Dict[str, List[_CargoArtifactCandidate]] = {}
    selected: Dict[str, _CargoArtifactCandidate] = {}
    for crate_name, cands in candidates.items():
        if not cands:
            continue
        pref = ws_dep_versions.get(crate_name)
        sorted_cands = sorted(cands, key=lambda c: _base_sort_key(c, pref), reverse=True)
        ordered[crate_name] = sorted_cands
        selected[crate_name] = sorted_cands[0]

    multi_crates = [
        name for name, cands in ordered.items()
        if len(cands) > 1 and not cands[0].is_proc_macro
    ]
    if not multi_crates:
        return {name: cand.artifact_path for name, cand in selected.items()}

    # Fixed-point coherence propagation across non-proc-macro library crates.
    for _ in range(4):
        consumer_votes: Dict[Tuple[str, int], int] = {}
        for consumer_name, consumer in selected.items():
            if consumer.is_proc_macro or not consumer.dep_fingerprints:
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
            ) -> Tuple[int, int, Tuple[int, int, int], int, int, int, int, int]:
                matches_pref = 1 if (_pref is not None and cand.ver_tuple[: len(_pref)] == _pref) else 0
                direct_score = (
                    consumer_votes.get((_crate, cand.fingerprint_hash), 0)
                    if cand.fingerprint_hash is not None
                    else 0
                )
                dep_score = sum(
                    1
                    for sub_dep, sub_fp in cand.dep_fingerprints
                    if (sel := selected.get(sub_dep)) is not None
                    and sel.fingerprint_hash == sub_fp
                )
                return (
                    matches_pref,
                    cand.ws_priority,
                    cand.ver_tuple,
                    1 if cand.preferred_ext else 0,
                    direct_score,
                    dep_score,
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
