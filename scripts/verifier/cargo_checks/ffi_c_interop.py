"""Anti-regression check ensuring C-FFI boundary example crates link real C code."""

from __future__ import annotations

import os
import pathlib
from typing import List


def _dir_has_c_source(crate_dir: pathlib.Path) -> bool:
    for dirpath, dirnames, filenames in os.walk(crate_dir):
        dirnames[:] = [d for d in dirnames if d not in ("target", ".git")]
        if any(name.endswith(".c") for name in filenames):
            return True
    return False


def verify_ffi_c_interop_crates(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Require any `examples/` crate with `examples/c_ffi_boundary.rs` to compile real C via `build.rs`."""
    examples_dir = repo_root / "examples"
    if not examples_dir.is_dir():
        return

    for entry in sorted(examples_dir.iterdir()):
        if not entry.is_dir():
            continue
        if not (entry / "examples" / "c_ffi_boundary.rs").is_file():
            continue
        rel_crate = entry.relative_to(repo_root).as_posix()
        if not (entry / "build.rs").is_file():
            errors.append(
                f"{rel_crate}: ffi-c-interop lint: crate exposes `examples/c_ffi_boundary.rs` "
                "without a `build.rs` build script to compile and link real C code"
            )
        if not _dir_has_c_source(entry):
            errors.append(
                f"{rel_crate}: ffi-c-interop lint: crate exposes `examples/c_ffi_boundary.rs` "
                "without any `.c` source file to verify real Rust <-> C ABI interoperability"
            )
