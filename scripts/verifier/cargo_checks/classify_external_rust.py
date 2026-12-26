"""Submodule `classify_external_rust` for `verifier.cargo_checks`."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys
import tomllib
from typing import Dict, List, Optional, Sequence, Set, Tuple
from verifier.core import (
    CodeBlock, REQUIRED_WORKSPACE_EDITION, RUSTC_EMITTED_ERROR_CODE_RE,
    _mask_rust_strings_and_comments, extract_block_expected_error_codes, first_diagnostic_line,
    has_uncoded_compile_fail_marker, should_skip_block,
)
from verifier.rust_audit import symbol_index_via_audit
from verifier.snapshot import snapshot_read_text

from .rust_block import (
    LEVEL10_HOST_EXTERNAL_CRATES, PREEXISTING_EXTERNAL_COMPILE_ALLOWLIST,
    _EXAMPLES_EXTERNS_CACHE, _EXAMPLES_EXTERNS_CACHE_LOCK, _EXT_FN_MAIN_RE, _EXT_IDENT_RE,
    _EXT_NIGHTLY_FEATURE_RE, _EXT_PKG_VER_RE, _EXT_PROC_MACRO_RE, _EXT_TOP_LEVEL_ITEM_RE,
    _has_unavailable_external_crate, _snippet_sha256_prefix,
)


_BUILD_RS_TOOL_TAG_RE = re.compile(
    r"^//\s*\[أداة:.*\bbuild\.rs\b",
    re.IGNORECASE,
)


def classify_external_rust_block(
    block: CodeBlock,
    *,
    available_externs: Optional[Set[str]] = None,
) -> Optional[str]:
    """Return `'test'`, `'bin'`, `'lib'`, `'proc-macro'`, or `'compile_fail'` if a skipped Rust block
    should be compiled against the `examples/` workspace, or `None` if genuinely non-compilable.

    When `available_externs` is supplied (from `resolve_examples_workspace_externs`),
    host-available Level 10 crates present in the locked workspace are accepted while
    crates absent from the lockfile are cleanly skipped.
    """
    tokens = block.info_tokens
    if not tokens or tokens[0] != "rust":
        return None
    if should_skip_block(block) is None:
        return None

    is_compile_fail = "compile_fail" in tokens or "// ❌" in block.body
    if is_compile_fail and "ignore" in tokens:
        return None

    first_nonempty = next(
        (line.strip() for line in block.body.splitlines() if line.strip()), ""
    )
    if first_nonempty.startswith(("// [ليلي:", "// [no_std:")):
        return None
    if first_nonempty.startswith("// [أداة:") and not _BUILD_RS_TOOL_TAG_RE.match(first_nonempty):
        return None

    masked = _mask_rust_strings_and_comments(block.body)
    if not masked.strip():
        return None
    if _EXT_NIGHTLY_FEATURE_RE.search(masked):
        return None
    if _has_unavailable_external_crate(masked, available_externs, raw_code=block.body):
        return None

    if is_compile_fail:
        return "compile_fail"

    if "ignore" in tokens:
        # Allow host-compilable Level 10 external blocks tagged `rust,ignore` when their
        # Level 10 host crate(s) are explicitly present in `available_externs`.
        if available_externs is None or not first_nonempty.startswith("// [خارجي:"):
            return None
        masked_idents = set(_EXT_IDENT_RE.findall(masked))
        if not (masked_idents & (LEVEL10_HOST_EXTERNAL_CRATES & available_externs)):
            return None

    sym_idx = symbol_index_via_audit(block.body)
    if sym_idx.parse_ok:
        if any(fn.is_test for fn in sym_idx.functions):
            return "test"
        if any(fn.name == "main" and not fn.in_fn_body for fn in sym_idx.functions):
            return "bin"
        if any(fn.is_proc_macro for fn in sym_idx.functions):
            return "proc-macro"
        if (
            sym_idx.functions
            or sym_idx.structs
            or sym_idx.enums
            or sym_idx.traits
            or sym_idx.impls
            or sym_idx.type_aliases
            or sym_idx.consts
            or sym_idx.mods
            or sym_idx.uses
            or sym_idx.macros
        ):
            return "lib"
        return None

    if "#[test]" in masked or "::test]" in masked:
        return "test"
    if _EXT_FN_MAIN_RE.search(masked):
        return "bin"
    if _EXT_PROC_MACRO_RE.search(masked):
        return "proc-macro"
    if _EXT_TOP_LEVEL_ITEM_RE.search(masked):
        return "lib"
    return None


def resolve_examples_workspace_externs(
    repo_root: pathlib.Path,
    *,
    need_rlib: bool = False,
) -> Tuple[Dict[str, str], Tuple[str, ...]]:
    """Build/check `examples/` workspace artifacts once and return `(extern_map, dep_dirs)`.

    When `need_rlib=True`, runs `cargo build --locked` so linkable `.rlib` artifacts are
    produced for runtime execution of external `#[test]` binaries. Otherwise runs fast
    `cargo check --locked` for `.rmeta` metadata-only checking.

    Results are cached per `(examples/Cargo.toml, examples/Cargo.lock mtime, need_rlib)`
    so repeated invocations within the same process incur zero extra Cargo overhead.
    """
    manifest = (repo_root / "examples" / "Cargo.toml").resolve()
    lockfile = manifest.parent / "Cargo.lock"
    lock_mtime = lockfile.stat().st_mtime_ns if lockfile.is_file() else 0
    cache_key = (str(manifest), lock_mtime, bool(need_rlib))

    with _EXAMPLES_EXTERNS_CACHE_LOCK:
        cached = _EXAMPLES_EXTERNS_CACHE.get(cache_key)
        if cached is not None:
            return cached

    ws_dep_versions: Dict[str, Tuple[int, ...]] = {}
    try:
        ws_data = tomllib.loads(snapshot_read_text(manifest))
        for dep_name, dep_spec in (
            ws_data.get("workspace", {}).get("dependencies", {}).items()
        ):
            cname = dep_name.replace("-", "_")
            ver_str = (
                dep_spec
                if isinstance(dep_spec, str)
                else (dep_spec.get("version") if isinstance(dep_spec, dict) else None)
            )
            if isinstance(ver_str, str):
                parts = tuple(int(p) for p in re.findall(r"\d+", ver_str))
                if parts:
                    ws_dep_versions[cname] = parts
    except (OSError, tomllib.TOMLDecodeError):
        pass

    cargo_subcmd = "build" if need_rlib else "check"
    cmd = [
        "cargo",
        cargo_subcmd,
        "--locked",
        "--manifest-path",
        str(manifest),
        "--all-targets",
        "--message-format=json",
    ]
    res = sys.modules["verifier.cargo_checks"].subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if res.returncode != 0:
        detail = first_diagnostic_line(res.stderr or res.stdout)
        raise RuntimeError(f"failed to build examples/ workspace artifacts: {detail}")

    dep_dirs: Set[str] = set()
    candidates: Dict[str, List[Tuple[Tuple[int, int, int], bool, str]]] = {}
    for line in res.stdout.splitlines():
        if not line.strip():
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("reason") != "compiler-artifact":
            continue
        target = msg.get("target") or {}
        kinds = target.get("kind") or []
        if not any(k in ("lib", "rlib", "proc-macro") for k in kinds):
            continue
        raw_name = target.get("name")
        if not isinstance(raw_name, str):
            continue
        crate_name = raw_name.replace("-", "_")
        is_proc_macro = "proc-macro" in kinds
        allowed_exts = (".so", ".dylib") if is_proc_macro else (".rmeta", ".rlib")
        raw_filenames = [
            fn
            for fn in (msg.get("filenames") or [])
            if isinstance(fn, str) and fn.endswith(allowed_exts)
        ]
        if not raw_filenames:
            continue
        if is_proc_macro:
            artifact_path = raw_filenames[0]
        elif need_rlib:
            rlibs = [fn for fn in raw_filenames if fn.endswith(".rlib")]
            artifact_path = rlibs[0] if rlibs else raw_filenames[0]
        else:
            rmetas = [fn for fn in raw_filenames if fn.endswith(".rmeta")]
            artifact_path = rmetas[0] if rmetas else raw_filenames[0]
        dep_dirs.add(str(pathlib.Path(artifact_path).parent))
        ver_match = _EXT_PKG_VER_RE.search(str(msg.get("package_id") or ""))
        ver_tuple = (
            (int(ver_match.group(1)), int(ver_match.group(2)), int(ver_match.group(3)))
            if ver_match
            else (0, 0, 0)
        )
        preferred_ext = (
            artifact_path.endswith((".so", ".dylib"))
            if is_proc_macro
            else (artifact_path.endswith(".rlib") if need_rlib else artifact_path.endswith(".rmeta"))
        )
        candidates.setdefault(crate_name, []).append(
            (ver_tuple, preferred_ext, artifact_path)
        )

    extern_map: Dict[str, str] = {}
    for crate_name, cands in candidates.items():
        pref = ws_dep_versions.get(crate_name)

        def _sort_key(
            item: Tuple[Tuple[int, int, int], bool, str],
            _pref: Optional[Tuple[int, ...]] = pref,
        ) -> Tuple[int, Tuple[int, int, int], int]:
            vt, is_preferred_ext, _ = item
            matches_pref = 1 if (_pref is not None and vt[: len(_pref)] == _pref) else 0
            return (matches_pref, vt, 1 if is_preferred_ext else 0)

        cands.sort(key=_sort_key, reverse=True)
        extern_map[crate_name] = cands[0][2]

    result = (extern_map, tuple(sorted(dep_dirs)))
    with _EXAMPLES_EXTERNS_CACHE_LOCK:
        _EXAMPLES_EXTERNS_CACHE[cache_key] = result
    return result


_EXTERNAL_BIN_BLOCKING_RE = re.compile(
    r"\b(?:TcpListener|UdpSocket|UnixListener|axum::serve|Server::builder|"
    r"hyper::server|tonic::transport::Server)\b|\.serve\s*\(|\.bind\s*\(|std::io::stdin"
)


def _should_execute_external_bin(
    block: CodeBlock,
    rel_posix: str,
    masked: str,
    used_idents: Set[str],
) -> bool:
    """Return True when an external `bin` snippet is safe to link and run (not allowlisted,
    not `trybuild`, and not a blocking network server/listener or stdin reader)."""
    if (rel_posix, _snippet_sha256_prefix(block.body)) in PREEXISTING_EXTERNAL_COMPILE_ALLOWLIST:
        return False
    if "trybuild" in used_idents or "cc" in used_idents:
        return False
    first_nonempty = next(
        (line.strip() for line in block.body.splitlines() if line.strip()), ""
    )
    if _BUILD_RS_TOOL_TAG_RE.match(first_nonempty):
        return False
    if _EXTERNAL_BIN_BLOCKING_RE.search(masked):
        return False
    return True


def _build_external_rustc_cmd(
    crate_type: str,
    run_test_binary: bool,
    run_bin_binary: bool,
    masked: str,
    block_tmp: pathlib.Path,
    src_path: pathlib.Path,
    dep_flags: Sequence[str],
    used_idents: Set[str],
    extern_map: Dict[str, pathlib.Path],
) -> Tuple[List[str], pathlib.Path]:
    """Construct the `rustc` command and output path for an external-crate snippet."""
    if run_test_binary:
        out_path = block_tmp / "snippet_test_bin"
        cmd = [
            "rustc", "--edition", REQUIRED_WORKSPACE_EDITION, "--test",
            "-W", "unsafe_op_in_unsafe_fn", "-A", "dead_code", "-D", "warnings",
            "-o", str(out_path), str(src_path),
        ]
    elif run_bin_binary:
        out_path = block_tmp / "snippet_bin"
        cmd = [
            "rustc", "--edition", REQUIRED_WORKSPACE_EDITION, "--crate-type", "bin",
            "-W", "unsafe_op_in_unsafe_fn", "-A", "dead_code", "-D", "warnings",
            "-o", str(out_path), str(src_path),
        ]
    elif crate_type == "test":
        out_path = block_tmp / "libsnippet.rmeta"
        cmd = [
            "rustc", "--edition", REQUIRED_WORKSPACE_EDITION, "--emit=metadata", "--test",
            "-W", "unsafe_op_in_unsafe_fn", "-A", "dead_code", "-D", "warnings",
            "-o", str(out_path), str(src_path),
        ]
    elif crate_type == "compile_fail":
        out_path = block_tmp / "libsnippet.rmeta"
        cmd = [
            "rustc", "--edition", REQUIRED_WORKSPACE_EDITION, "--emit=metadata",
            "-o", str(out_path), str(src_path),
        ]
        if "#[test]" in masked or "::test]" in masked:
            cmd.append("--test")
        elif _EXT_FN_MAIN_RE.search(masked):
            cmd.extend(["--crate-type", "bin"])
        else:
            cmd.extend(["--crate-type", "lib"])
    else:
        out_path = block_tmp / "libsnippet.rmeta"
        cmd = [
            "rustc", "--edition", REQUIRED_WORKSPACE_EDITION, "--emit=metadata",
            "-W", "unsafe_op_in_unsafe_fn", "-A", "dead_code", "-D", "warnings",
            "-o", str(out_path), str(src_path), "--crate-type", crate_type,
        ]
        if crate_type == "proc-macro":
            cmd.extend(["--extern", "proc_macro"])

    cmd.extend(dep_flags)
    for ident in sorted(used_idents):
        if ident in extern_map:
            cmd.extend(["--extern", f"{ident}={extern_map[ident]}"])
    return cmd, out_path


def _compile_one_external_block(
    idx: int,
    block: CodeBlock,
    crate_type: str,
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    dep_flags: Sequence[str],
    extern_map: Dict[str, pathlib.Path],
    base_env: Dict[str, str],
    verbose: bool,
) -> Tuple[int, Optional[str], Optional[str]]:
    """Compile (and execute if runnable) one workspace-eligible external-crate Rust snippet."""
    rel = block.file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    loc = f"{rel}:{block.line_no}"
    block_tmp = tmp_dir / f"ext_snippet_{idx}"
    block_tmp.mkdir(parents=True, exist_ok=True)
    src_path = block_tmp / "snippet.rs"
    src_path.write_text(block.body, encoding="utf-8")

    masked = _mask_rust_strings_and_comments(block.body)
    used_idents = set(_EXT_IDENT_RE.findall(masked))
    run_test_binary = crate_type == "test" and "trybuild" not in used_idents
    run_bin_binary = crate_type == "bin" and _should_execute_external_bin(
        block, rel_posix, masked, used_idents
    )
    cmd, out_path = _build_external_rustc_cmd(
        crate_type, run_test_binary, run_bin_binary, masked, block_tmp,
        src_path, dep_flags, used_idents, extern_map,
    )

    try:
        comp = sys.modules["verifier.cargo_checks"].subprocess.run(
            cmd, capture_output=True, text=True, timeout=30, env=base_env
        )
    except subprocess.TimeoutExpired:
        return 0, f"{loc}: external-crate rustc timed out after 30s", None

    if crate_type == "compile_fail":
        if comp.returncode == 0:
            return 0, f"{loc}: external-crate compile_fail block unexpectedly compiled", None
        expected_codes = extract_block_expected_error_codes(block)
        if not expected_codes:
            if not has_uncoded_compile_fail_marker(block):
                return (
                    0,
                    f"{loc}: external-crate compile_fail block must specify expected "
                    "rustc error code(s) (`E0xxx`) or declare "
                    "`<!-- verify: uncoded-compile-fail -->`",
                    None,
                )
            note = f"  [OK external:compile_fail(uncoded)] {loc}" if verbose else None
            return 1, None, note
        emitted = set(RUSTC_EMITTED_ERROR_CODE_RE.findall(comp.stderr))
        missing_codes = [c for c in expected_codes if c not in emitted]
        if missing_codes:
            detail = first_diagnostic_line(comp.stderr)
            observed = ", ".join(sorted(emitted)) if emitted else "uncoded diagnostic"
            return (
                0,
                f"{loc}: external-crate compile_fail missing expected error code(s) "
                f"{', '.join(missing_codes)} (emitted: {observed}; got: {detail})",
                None,
            )
        note = f"  [OK external:compile_fail:{','.join(expected_codes)}] {loc}" if verbose else None
        return 1, None, note

    if comp.returncode == 0:
        if run_test_binary or run_bin_binary:
            exec_timeout = 30 if run_test_binary else 15
            exec_kind = "test" if run_test_binary else "bin"
            try:
                run_res = sys.modules["verifier.cargo_checks"].subprocess.run(
                    [str(out_path)], capture_output=True, text=True, timeout=exec_timeout, env=base_env
                )
            except subprocess.TimeoutExpired:
                return 0, f"{loc}: external-crate {exec_kind} binary timed out after {exec_timeout}s", None
            if run_res.returncode != 0:
                detail = first_diagnostic_line(run_res.stderr or run_res.stdout)
                return 0, f"{loc}: external-crate {exec_kind} execution failed: {detail}", None
        note = f"  [OK external:{crate_type}] {loc}" if verbose else None
        return 1, None, note

    snippet_hash = _snippet_sha256_prefix(block.body)
    if (rel_posix, snippet_hash) in PREEXISTING_EXTERNAL_COMPILE_ALLOWLIST:
        note = f"  [ALLOWLIST external:{crate_type}] {loc} ({snippet_hash})" if verbose else None
        return 0, None, note

    detail = first_diagnostic_line(comp.stderr)
    return 0, f"{loc}: external-crate compilation failed ({crate_type}): {detail}", None
