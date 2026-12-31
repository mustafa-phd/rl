"""Guard ensuring public error/violation enums in `examples/`, `exercises/`, and `capstones/` carry `#[non_exhaustive]`."""

from __future__ import annotations

import pathlib
from typing import List

from verifier.rust_audit import get_rust_symbol_index
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS,
    snapshot_is_dir,
    snapshot_iter_rs_files,
    snapshot_iterdir,
    snapshot_rel_posix,
)

__all__ = ["verify_example_error_enums_non_exhaustive"]


def verify_example_error_enums_non_exhaustive(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Fail when any production `pub enum` ending in `Error` or `Violation` under
    `examples/*/src/**/*.rs`, `exercises/*/src/**/*.rs`, or `capstones/*/src/**/*.rs`
    omits `#[non_exhaustive]`."""
    for workspace_root in RUST_WORKSPACE_ROOTS:
        ws_dir = repo_root / workspace_root
        if not snapshot_is_dir(ws_dir):
            continue
        for crate_dir in sorted(snapshot_iterdir(ws_dir)):
            src_dir = crate_dir / "src"
            if not snapshot_is_dir(src_dir):
                continue
            for rs_file in snapshot_iter_rs_files(src_dir):
                sym_idx = get_rust_symbol_index(rs_file)
                rel = snapshot_rel_posix(rs_file, repo_root)
                for enum_sym in sym_idx.enums:
                    if (
                        enum_sym.visibility == "pub"
                        and not enum_sym.in_cfg_test
                        and not enum_sym.in_fn_body
                        and enum_sym.name.endswith(("Error", "Violation"))
                        and not enum_sym.is_non_exhaustive
                    ):
                        errors.append(
                            f"{rel}:{enum_sym.start_line}: example-error-non-exhaustive lint: "
                            f"public enum `{enum_sym.name}` must carry `#[non_exhaustive]`"
                        )
