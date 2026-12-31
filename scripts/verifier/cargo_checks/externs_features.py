"""Level-scoped feature selection and manifest dependency version helpers for `rl-snippet-externs`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, Optional, Set, Tuple

from verifier.core import normalize_level_prefixes
from verifier.snapshot import TOMLDecodeError, load_manifest

RL_SNIPPET_EXTERNS_LEVEL_FEATURES = frozenset(
    {
        "level-03",
        "level-04",
        "level-05",
        "level-06",
        "level-07",
        "level-08",
        "level-09",
        "level-10",
        "level-11",
        "level-12",
        "level-20",
    }
)


def resolve_harness_features_for_levels(
    only_levels: Optional[Set[str]],
) -> Optional[Tuple[str, ...]]:
    """Map `--only-level` prefixes to sorted `rl-snippet-externs` Cargo feature names.

    Returns `None` when `only_levels` is `None` or empty (unscoped runs), causing Cargo
    to use the default `all-levels` feature set. Returns `()` when `only_levels` is
    non-empty and matches zero entries in `RL_SNIPPET_EXTERNS_LEVEL_FEATURES`, causing
    Cargo to build with `--no-default-features` and no extra `--features`.
    """
    if not only_levels:
        return None
    normalized = normalize_level_prefixes(only_levels)
    matched = sorted(lv for lv in normalized if lv in RL_SNIPPET_EXTERNS_LEVEL_FEATURES)
    return tuple(matched)


def collect_ws_dep_versions(manifest: pathlib.Path) -> Dict[str, Tuple[int, ...]]:
    """Read preferred semver prefixes from a Cargo.toml's `[workspace.dependencies]` or `[dependencies]`."""
    ws_dep_versions: Dict[str, Tuple[int, ...]] = {}
    try:
        ws_data = load_manifest(manifest)
        for table in (
            ws_data.get("workspace", {}).get("dependencies", {}),
            ws_data.get("dependencies", {}),
        ):
            if not isinstance(table, dict):
                continue
            for dep_name, dep_spec in table.items():
                cname = dep_name.replace("-", "_")
                if cname in ws_dep_versions:
                    continue
                ver_str = (
                    dep_spec
                    if isinstance(dep_spec, str)
                    else (dep_spec.get("version") if isinstance(dep_spec, dict) else None)
                )
                if isinstance(ver_str, str):
                    parts = tuple(int(p) for p in re.findall(r"\d+", ver_str))
                    if parts:
                        ws_dep_versions[cname] = parts
    except (OSError, TOMLDecodeError):
        pass
    return ws_dep_versions
