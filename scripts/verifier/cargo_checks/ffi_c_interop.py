"""Anti-regression check ensuring C-FFI boundary example and exercise crates link real C code."""

from __future__ import annotations

import os
import pathlib
import re
from typing import List, Optional, Set

from verifier.rust_audit import lex_rust2024_via_audit
from verifier.snapshot import snapshot_is_dir, snapshot_is_file, snapshot_iter_files, snapshot_iter_rs_files, snapshot_iterdir, snapshot_read_text, snapshot_rel_posix

_CC_BUILD_CALL_RE = re.compile(r"\bcc\s*::\s*Build\s*::\s*new\s*\(")
_WARNINGS_INTO_ERRORS_RE = re.compile(r"\.\s*warnings_into_errors\s*\(\s*true\s*\)")
_C_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)
_C_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_C_FN_DEF_RE = re.compile(
    r"^(?!\s*(?:static|if|for|while|switch|else|return)\b)"
    r"\s*(?:[A-Za-z_]\w*[\s\*]+)+([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{",
    re.M,
)
_EXTERN_C_BLOCK_RE = re.compile(r'(?:unsafe\s+)?extern\s+"C"\s*\{([^}]*)\}', re.S)
_IDENT_TOKEN_RE = re.compile(r"[A-Za-z_]\w*|\(")
_REPR_C_RE = re.compile(r"#\[\s*repr\s*\(\s*C\b")
_EXTERN_C_ANY_RE = re.compile(r'\bextern\s+"C"')


def _collect_c_source_files(crate_dir: pathlib.Path) -> List[pathlib.Path]:
    return snapshot_iter_files(crate_dir, suffix=".c")


def _extract_c_exported_functions(c_files: List[pathlib.Path]) -> Set[str]:
    exported: Set[str] = set()
    for c_file in c_files:
        text = snapshot_read_text(c_file)
        stripped = _C_LINE_COMMENT_RE.sub("", _C_BLOCK_COMMENT_RE.sub("", text))
        for m in _C_FN_DEF_RE.finditer(stripped):
            name = m.group(1)
            if name != "main":
                exported.add(name)
    return exported


def _collect_extern_c_fn_decls(src_dir: pathlib.Path) -> Set[str]:
    decls: Set[str] = set()
    if not snapshot_is_dir(src_dir):
        return decls
    for rs_file in snapshot_iter_rs_files(src_dir):
        if not snapshot_is_file(rs_file):
            continue
        raw = snapshot_read_text(rs_file)
        # Keep string literals so `extern "C"` stays recognizable while comments are masked.
        # Strip comments via simple line/block scan? Better: use lex_rust2024_via_audit on raw
        # and match against raw at non-comment offsets, or match `extern "C"` directly on raw
        # after verifying via lex_rust2024_via_audit that `extern` is real code.
        masked = lex_rust2024_via_audit(raw).masked_code
        for block_m in _EXTERN_C_BLOCK_RE.finditer(raw):
            # Confirm the `extern` keyword is not inside a comment/string using masked_code.
            if "extern" not in masked[block_m.start() : block_m.start() + 16]:
                continue
            body = masked[block_m.start(1) : block_m.end(1)]
            tokens = _IDENT_TOKEN_RE.findall(body)
            for idx in range(len(tokens) - 2):
                if tokens[idx] == "fn" and tokens[idx + 2] == "(" and tokens[idx + 1] != "(":
                    decls.add(tokens[idx + 1])
    return decls


def _has_real_extern_c(raw: str, masked: Optional[str] = None) -> bool:
    """Return True if `raw` contains an `extern "C"` item outside comments and string literals."""
    code = masked if masked is not None else lex_rust2024_via_audit(raw).masked_code
    for m in _EXTERN_C_ANY_RE.finditer(raw):
        if code[m.start() : m.start() + len("extern")] == "extern":
            return True
    return False


def _verify_ex07_ffi_coverage(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Verify `exercises/ex-07-unsafe-ffi/` retains real `#[repr(C)]` and `extern "C"` FFI coverage."""
    ex07_dir = repo_root / "exercises" / "ex-07-unsafe-ffi"
    if not snapshot_is_dir(ex07_dir):
        return
    ffi_rs = ex07_dir / "src" / "ffi.rs"
    if not snapshot_is_file(ffi_rs):
        errors.append(
            "exercises/ex-07-unsafe-ffi/src/ffi.rs: ffi-c-interop lint: missing `src/ffi.rs` "
            "FFI exercise module"
        )
    else:
        raw = snapshot_read_text(ffi_rs)
        masked = lex_rust2024_via_audit(raw).masked_code
        if not _REPR_C_RE.search(masked) or not _has_real_extern_c(raw, masked):
            errors.append(
                "exercises/ex-07-unsafe-ffi/src/ffi.rs: ffi-c-interop lint: `src/ffi.rs` must "
                'retain `#[repr(C)]` and `extern "C"` FFI boundary coverage'
            )

    drills_dir = ex07_dir / "drills"
    has_ffi_drill = False
    if snapshot_is_dir(drills_dir):
        for rs_file in snapshot_iter_rs_files(drills_dir):
            if snapshot_is_file(rs_file) and _has_real_extern_c(snapshot_read_text(rs_file)):
                has_ffi_drill = True
                break
    if not has_ffi_drill:
        errors.append(
            'exercises/ex-07-unsafe-ffi/drills: ffi-c-interop lint: missing an `extern "C"` '
            "FFI drill under `exercises/ex-07-unsafe-ffi/drills/`"
        )


def verify_ffi_c_interop_crates(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Require `examples/` C-FFI crates to compile real C via `cc::Build` with
    `.warnings_into_errors(true)` and matching `extern "C"` declarations, and verify
    `exercises/ex-07-unsafe-ffi/` FFI coverage."""
    examples_dir = repo_root / "examples"
    if snapshot_is_dir(examples_dir):
        for entry in sorted(snapshot_iterdir(examples_dir)):
            if not snapshot_is_dir(entry) or not snapshot_is_file(entry / "examples" / "c_ffi_boundary.rs"):
                continue
            rel_crate = snapshot_rel_posix(entry, repo_root)
            build_rs = entry / "build.rs"
            if not snapshot_is_file(build_rs):
                errors.append(
                    f"{rel_crate}: ffi-c-interop lint: crate exposes `examples/c_ffi_boundary.rs` "
                    "without a `build.rs` build script to compile and link real C code"
                )
            else:
                build_masked = lex_rust2024_via_audit(snapshot_read_text(build_rs)).masked_code
                if not _CC_BUILD_CALL_RE.search(build_masked):
                    errors.append(
                        f"{rel_crate}/build.rs: ffi-c-interop lint: `build.rs` must invoke "
                        "`cc::Build::new()` to compile and link C sources"
                    )
                if not _WARNINGS_INTO_ERRORS_RE.search(build_masked):
                    errors.append(
                        f"{rel_crate}/build.rs: ffi-c-interop lint: `build.rs` must enable "
                        "`.warnings_into_errors(true)` on `cc::Build`"
                    )

            c_files = _collect_c_source_files(entry)
            if not c_files:
                errors.append(
                    f"{rel_crate}: ffi-c-interop lint: crate exposes `examples/c_ffi_boundary.rs` "
                    "without any `.c` source file to verify real Rust <-> C ABI interoperability"
                )
            else:
                c_syms = _extract_c_exported_functions(c_files)
                extern_syms = _collect_extern_c_fn_decls(entry / "src")
                missing = sorted(c_syms - extern_syms)
                if not c_syms or missing:
                    errors.append(
                        f"{rel_crate}: ffi-c-interop lint: `src/` is missing `extern \"C\"` "
                        f"declaration(s) matching C symbol(s): {', '.join(missing) or '<none>'}"
                    )

    _verify_ex07_ffi_coverage(repo_root, errors)
