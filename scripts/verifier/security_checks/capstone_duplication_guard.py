"""Permanent anti-duplication guard for the Mini-CMS capstone workspace.

Prevents regressing to verbatim duplication between `capstones/mini-cms/src/` and
`capstones/mini-cms-reference/src/` after extracting shared infrastructure into
`capstones/mini-cms-core/`.
"""

from __future__ import annotations

import pathlib
from collections import Counter
from typing import List, Tuple

from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_read_text,
)

SHARED_INFRASTRUCTURE_FILES: Tuple[str, ...] = (
    "error.rs",
    "db/models.rs",
    "routes/mod.rs",
    "main.rs",
    "lib.rs",
    "routes/extractors.rs",
    "hooks.rs",
    "blocking.rs",
)

# Pure non-stage modules that must remain thin re-export shims over `mini_cms_core`.
NON_STAGE_CORE_SHIM_FILES: Tuple[str, ...] = (
    "error.rs",
    "db/models.rs",
)

# Tight per-file ceiling for non-stage re-export shims (currently 2 shared lines each).
MAX_NON_STAGE_SHIM_SHARED_LINES = 15

# Ceiling for total verbatim shared non-empty lines across all 8 infrastructure files
# (pre-extraction baseline was 1,274 non-empty / 1,483 raw lines; post-extraction is ~441).
MAX_TOTAL_SHARED_INFRA_LINES = 500


def _non_empty_lines(text: str) -> List[str]:
    return [line.strip() for line in text.splitlines() if line.strip()]


def count_verbatim_shared_lines(starter_text: str, reference_text: str) -> int:
    """Return the multiset intersection count of stripped non-empty lines."""
    starter_counts = Counter(_non_empty_lines(starter_text))
    reference_counts = Counter(_non_empty_lines(reference_text))
    return sum((starter_counts & reference_counts).values())


def verify_capstone_duplication_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce that Mini-CMS starter and reference crates share infrastructure via `mini-cms-core`."""
    starter_root = repo_root / "capstones" / "mini-cms"
    reference_root = repo_root / "capstones" / "mini-cms-reference"
    core_root = repo_root / "capstones" / "mini-cms-core"
    workspace_manifest = repo_root / "capstones" / "Cargo.toml"

    if not (snapshot_is_dir(starter_root / "src") and snapshot_is_dir(reference_root / "src")):
        return

    if snapshot_is_file(workspace_manifest) and not snapshot_is_file(core_root / "Cargo.toml"):
        errors.append(
            "capstones/mini-cms-core/Cargo.toml:1: capstone-duplication-guard lint: "
            "`capstones/Cargo.toml` exists but shared core crate `capstones/mini-cms-core/Cargo.toml` is missing"
        )

    for rel_manifest in (
        "capstones/mini-cms/Cargo.toml",
        "capstones/mini-cms-reference/Cargo.toml",
    ):
        manifest_path = repo_root / rel_manifest
        if snapshot_is_file(manifest_path):
            manifest_text = snapshot_read_text(manifest_path)
            if "mini-cms-core" not in manifest_text:
                errors.append(
                    f"{rel_manifest}:1: capstone-duplication-guard lint: "
                    f"`{rel_manifest}` must depend on `mini-cms-core` instead of duplicating shared infrastructure"
                )

    total_shared = 0
    for rel_file in SHARED_INFRASTRUCTURE_FILES:
        starter_file = starter_root / "src" / rel_file
        reference_file = reference_root / "src" / rel_file
        if not (snapshot_is_file(starter_file) and snapshot_is_file(reference_file)):
            continue
        shared = count_verbatim_shared_lines(
            snapshot_read_text(starter_file),
            snapshot_read_text(reference_file),
        )
        total_shared += shared
        if rel_file in NON_STAGE_CORE_SHIM_FILES and shared > MAX_NON_STAGE_SHIM_SHARED_LINES:
            errors.append(
                f"capstones/mini-cms/src/{rel_file}:1: capstone-duplication-guard lint: "
                f"non-stage module shares {shared} verbatim lines with `mini-cms-reference` "
                f"(ceiling: {MAX_NON_STAGE_SHIM_SHARED_LINES}); keep shared definitions in "
                "`capstones/mini-cms-core` and re-export them instead"
            )

    if total_shared > MAX_TOTAL_SHARED_INFRA_LINES:
        errors.append(
            "capstones/mini-cms/src/lib.rs:1: capstone-duplication-guard lint: "
            f"shared infrastructure files duplicate {total_shared} verbatim non-empty lines "
            f"across `mini-cms` and `mini-cms-reference` (ceiling: {MAX_TOTAL_SHARED_INFRA_LINES}); "
            "extract shared non-stage plumbing into `capstones/mini-cms-core`"
        )
