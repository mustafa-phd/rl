"""Submodule `classify_external_rust` for `verifier.cargo_checks`."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys
from typing import Dict, List, Optional, Sequence, Set, Tuple
from verifier.core import (
    CodeBlock,
    REQUIRED_WORKSPACE_EDITION,
    RUNTIME_MARKER_RE,
    RUSTC_EMITTED_ERROR_CODE_RE,
    first_diagnostic_line,
    has_uncoded_compile_fail_marker,
)
from verifier.rust_audit import (
    extract_block_expected_error_codes,
    has_rust_item_keyword_token,
    lex_rust2024_via_audit,
    should_skip_block,
    symbol_index_via_audit,
)
from verifier.snapshot import snapshot_is_file, snapshot_iterdir, snapshot_read_text, snapshot_rel_posix, snapshot_resolve

from .artifact_graph import (
    _CargoArtifactCandidate, extract_cargo_json_error_detail, read_cargo_fingerprint_metadata,
    select_coherent_workspace_externs,
)
from .externs_features import collect_ws_dep_versions
from .rust_block import (
    LEVEL10_HOST_EXTERNAL_CRATES, PREEXISTING_EXTERNAL_COMPILE_ALLOWLIST,
    _EXAMPLES_EXTERNS_CACHE, _EXAMPLES_EXTERNS_CACHE_LOCK, _EXT_FN_MAIN_RE, _EXT_IDENT_RE,
    _EXT_NIGHTLY_FEATURE_RE, _EXT_PKG_VER_RE, _EXT_PROC_MACRO_RE,
    _extract_crate_root_refs, _has_unavailable_external_crate, _snippet_sha256_prefix,
    extract_expected_stdout_lines, has_nondeterministic_stdout_marker, verify_captured_stdout,
)
from .snippet_runner import verify_lib_block_stdout_coverage


_BUILD_RS_TOOL_TAG_RE = re.compile(
    r"^//\s*\[أداة:.*\bbuild\.rs\b",
    re.IGNORECASE,
)

_EXT_ASSERT_MACRO_RE = re.compile(r"\bassert(?:_eq|_ne)?\s*!")


def _find_uncalled_lib_assertion_fn(code: str, masked: str) -> Optional[str]:
    """Return the name of a private uncalled function containing `assert!`/`assert_eq!`/`assert_ne!`
    in an external `lib` snippet, or `None` if exempt (comments/strings, `pub fn`, or called helper)."""
    if not _EXT_ASSERT_MACRO_RE.search(masked):
        return None
    sym_idx = symbol_index_via_audit(code)
    masked_lines = masked.splitlines()
    if sym_idx.parse_ok:
        for fn in sym_idx.functions:
            if not fn.has_body or fn.in_fn_body or fn.is_test or fn.is_proc_macro:
                continue
            if fn.visibility != "private":
                continue
            start_idx = max(0, fn.start_line - 1)
            end_idx = min(len(masked_lines), fn.end_line)
            fn_masked = "\n".join(masked_lines[start_idx:end_idx])
            if not _EXT_ASSERT_MACRO_RE.search(fn_masked):
                continue
            other_masked = "\n".join(masked_lines[:start_idx] + masked_lines[end_idx:])
            if re.search(rf"\b{re.escape(fn.name)}\s*\(", other_masked):
                continue
            return fn.name
        return None
    if not re.search(r"\bpub\b[^;{]*\bfn\b", masked):
        return "<uncalled>"
    return None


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

    is_runtime_marker = bool(RUNTIME_MARKER_RE.search(block.body)) or ("runtime_fail" in tokens)
    is_compile_fail = "compile_fail" in tokens or ("// ❌" in block.body and not is_runtime_marker)
    if is_compile_fail and "ignore" in tokens:
        return None

    first_nonempty = next(
        (line.strip() for line in block.body.splitlines() if line.strip()), ""
    )
    if first_nonempty.startswith(("// [ليلي:", "// [no_std:")):
        return None

    masked = lex_rust2024_via_audit(block.body).masked_code
    if not masked.strip():
        return None
    if first_nonempty.startswith("// [أداة:") and not _BUILD_RS_TOOL_TAG_RE.match(first_nonempty):
        host_l10_hit = bool(
            available_externs is not None
            and (set(_EXT_IDENT_RE.findall(masked)) & (LEVEL10_HOST_EXTERNAL_CRATES & available_externs))
        )
        if not host_l10_hit:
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
        if available_externs is None or not first_nonempty.startswith(("// [خارجي:", "// [أداة:")):
            return None
        masked_idents = set(_EXT_IDENT_RE.findall(masked))
        if not (masked_idents & (LEVEL10_HOST_EXTERNAL_CRATES & available_externs)):
            return None

    sym_idx = symbol_index_via_audit(block.body)
    if sym_idx.parse_ok:
        if any(fn.is_test for fn in sym_idx.functions):
            return "test"
        if re.search(r"\bproptest!\s*\{", masked) and re.search(r"#\s*\[\s*test\s*\]", masked):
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
    if has_rust_item_keyword_token(masked):
        return "lib"
    return None


def _build_artifact_commands(
    manifest: pathlib.Path, *, need_rlib: bool, packages: Optional[Sequence[str]], features: Optional[Sequence[str]],
) -> List[List[str]]:
    """Build cargo commands resolving lib/proc-macro/dev-dep artifacts without integration tests."""
    feat = (["--no-default-features", *(["--features", ",".join(features)] if features else [])] if features is not None else [])
    pkg_args = [a for p in (packages or ()) for a in ("--package", p)]
    cmds = [["cargo", "build" if need_rlib else "check", "--locked", "--manifest-path", str(manifest), "--message-format=json", *feat, *pkg_args]]
    has_dev = lambda p: snapshot_is_file(p / "Cargo.toml") and "[dev-dependencies]" in snapshot_read_text(p / "Cargo.toml")
    is_lib_dev = lambda pkg: has_dev(manifest.parent / pkg) and (snapshot_is_file(manifest.parent / pkg / "src" / "lib.rs") or "[lib]" in snapshot_read_text(manifest.parent / pkg / "Cargo.toml"))
    dev_pkgs = [p for p in packages if is_lib_dev(p)] if packages else []
    need_ws_dev = (not packages) and (has_dev(manifest.parent) or any(has_dev(d) for d in snapshot_iterdir(manifest.parent)))
    if dev_pkgs or need_ws_dev:
        extra = ["test", "--locked", "--manifest-path", str(manifest), "--no-run", "--lib"] if need_rlib else ["check", "--locked", "--manifest-path", str(manifest), "--profile", "test", "--lib"]
        cmds.append(["cargo", *extra, "--message-format=json", *feat, *(a for p in dev_pkgs for a in ("--package", p))])
    return cmds


def _collect_cargo_artifacts(
    manifest: pathlib.Path,
    *,
    need_rlib: bool,
    ws_priority: int,
    dep_dirs: Set[str],
    candidates: Dict[str, List[_CargoArtifactCandidate]],
    packages: Optional[Sequence[str]] = None,
    features: Optional[Sequence[str]] = None,
) -> None:
    """Run `cargo` on `manifest` (lib/proc-macro targets, skipping integration tests) and record artifacts."""
    stdout_chunks: List[str] = []
    for cmd in _build_artifact_commands(manifest, need_rlib=need_rlib, packages=packages, features=features):
        res = sys.modules["verifier.cargo_checks"].subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        if res.returncode != 0:
            detail = extract_cargo_json_error_detail(res.stdout, res.stderr)
            raise RuntimeError(f"failed to build {manifest.parent.name}/ workspace artifacts: {detail}")
        stdout_chunks.append(res.stdout)

    for line in "\n".join(stdout_chunks).splitlines():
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
        pkg_id = str(msg.get("package_id") or "")
        ver_match = _EXT_PKG_VER_RE.search(pkg_id)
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
        profile = msg.get("profile") or {}
        has_debuginfo = 1 if profile.get("debuginfo") else 0
        feat_count = len(msg.get("features") or ())
        fp_hash, dep_fps = read_cargo_fingerprint_metadata(
            artifact_path, crate_name, raw_name, pkg_id
        )
        candidates.setdefault(crate_name, []).append(
            _CargoArtifactCandidate(
                ws_priority=ws_priority,
                ver_tuple=ver_tuple,
                preferred_ext=preferred_ext,
                has_debuginfo=has_debuginfo,
                feat_count=feat_count,
                artifact_path=artifact_path,
                crate_name=crate_name,
                is_proc_macro=is_proc_macro,
                fingerprint_hash=fp_hash,
                dep_fingerprints=dep_fps,
            )
        )


_WORKSPACE_EXTERNS_CACHE: Dict[
    Tuple[str, int, bool, Optional[Tuple[str, ...]], Optional[Tuple[str, ...]]],
    Tuple[Dict[str, str], Tuple[str, ...]],
] = {}


def _resolve_single_workspace_externs(
    manifest: pathlib.Path,
    *,
    need_rlib: bool = False,
    packages: Optional[Sequence[str]] = None,
    features: Optional[Sequence[str]] = None,
) -> Tuple[Dict[str, str], Tuple[str, ...]]:
    """Build/check a single Cargo workspace manifest with `--locked` and return `(extern_map, dep_dirs)`."""
    resolved = snapshot_resolve(manifest)
    lockfile = resolved.parent / "Cargo.lock"
    lock_mtime = lockfile.stat().st_mtime_ns if snapshot_is_file(lockfile) else 0
    pkg_key = tuple(sorted(packages)) if packages is not None else None
    feat_key = tuple(sorted(features)) if features is not None else None
    cache_key = (str(resolved), lock_mtime, bool(need_rlib), pkg_key, feat_key)

    with _EXAMPLES_EXTERNS_CACHE_LOCK:
        cached = _WORKSPACE_EXTERNS_CACHE.get(cache_key)
        if cached is not None:
            return cached

    ws_dep_versions = collect_ws_dep_versions(resolved)
    dep_dirs: Set[str] = set()
    candidates: Dict[str, List[_CargoArtifactCandidate]] = {}
    _collect_cargo_artifacts(
        resolved, need_rlib=need_rlib, ws_priority=1, dep_dirs=dep_dirs,
        candidates=candidates, packages=pkg_key, features=feat_key,
    )

    extern_map = select_coherent_workspace_externs(candidates, ws_dep_versions)
    result = (extern_map, tuple(sorted(dep_dirs)))
    with _EXAMPLES_EXTERNS_CACHE_LOCK:
        _WORKSPACE_EXTERNS_CACHE[cache_key] = result
    return result


def resolve_examples_workspace_externs(
    repo_root: pathlib.Path,
    *,
    need_rlib: bool = False,
    packages: Optional[Sequence[str]] = None,
    harness_features: Optional[Sequence[str]] = None,
) -> Tuple[Dict[str, str], Tuple[str, ...]]:
    """Build/check `examples/` (optionally scoped to `packages`) and `tools/rl-snippet-externs/`."""
    manifest = snapshot_resolve(repo_root / "examples" / "Cargo.toml")
    lockfile = manifest.parent / "Cargo.lock"
    lock_mtime = lockfile.stat().st_mtime_ns if snapshot_is_file(lockfile) else 0
    harness_manifest = snapshot_resolve(repo_root / "tools" / "rl-snippet-externs" / "Cargo.toml")
    harness_lockfile = harness_manifest.parent / "Cargo.lock"
    harness_lock_mtime = harness_lockfile.stat().st_mtime_ns if snapshot_is_file(harness_lockfile) else 0
    pkg_key = tuple(sorted(packages)) if packages is not None else None
    feat_key = tuple(sorted(harness_features)) if harness_features is not None else None
    cache_key = (str(manifest), (lock_mtime, harness_lock_mtime), bool(need_rlib), pkg_key, feat_key)

    with _EXAMPLES_EXTERNS_CACHE_LOCK:
        cached = _EXAMPLES_EXTERNS_CACHE.get(cache_key)
        if cached is not None:
            return cached

    if pkg_key is not None and len(pkg_key) == 0 and snapshot_is_file(harness_manifest):
        ex_map, ex_dirs = {}, ()
    else:
        ex_map, ex_dirs = _resolve_single_workspace_externs(
            manifest, need_rlib=need_rlib, packages=pkg_key or None
        )
    merged_map = dict(ex_map)
    merged_dirs: Set[str] = set(ex_dirs)
    if snapshot_is_file(harness_manifest):
        h_map, h_dirs = _resolve_single_workspace_externs(
            harness_manifest, need_rlib=need_rlib, features=feat_key
        )
        for cname, path in h_map.items():
            merged_map.setdefault(cname, path)
        merged_dirs.update(h_dirs)

    result = (merged_map, tuple(sorted(merged_dirs)))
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
    harness_ctx: Optional[Tuple[Sequence[str], Dict[str, str]]] = None,
    staged: Optional[Tuple[pathlib.Path, str]] = None,
) -> Tuple[int, Optional[str], Optional[str]]:
    """Compile (and execute if runnable) one workspace-eligible external-crate Rust snippet."""
    rel = pathlib.PurePosixPath(snapshot_rel_posix(block.file_path, repo_root))
    rel_posix = rel.as_posix()
    loc = f"{rel}:{block.line_no}"
    block_tmp = tmp_dir / f"ext_snippet_{idx}"
    block_tmp.mkdir(parents=True, exist_ok=True)
    masked = lex_rust2024_via_audit(block.body).masked_code
    if staged is not None:
        src_path, extra_code = staged
    else:
        src_path = block_tmp / "snippet.rs"
        src_path.write_text(block.body, encoding="utf-8")
        extra_code = ""
    if crate_type == "lib":
        uncalled_assert_fn = _find_uncalled_lib_assertion_fn(block.body, masked)
        if uncalled_assert_fn is not None:
            return (
                0,
                f"{loc}: external-crate lib block has unexecuted assertion(s) in uncalled "
                f"private function `{uncalled_assert_fn}`; convert it to `fn main()` or `#[test]` "
                "so the verifier executes the assertions",
                None,
            )
    used_idents = set(_EXT_IDENT_RE.findall(masked))
    if extra_code:
        used_idents.update(_EXT_IDENT_RE.findall(lex_rust2024_via_audit(extra_code).masked_code))
    run_test_binary = crate_type == "test" and "trybuild" not in used_idents
    run_bin_binary = crate_type == "bin" and _should_execute_external_bin(
        block, rel_posix, masked, used_idents
    )
    active_dep_flags = dep_flags
    active_extern_map = extern_map
    fallback_harness = False
    if harness_ctx is not None:
        h_dep_flags, h_extern_map = harness_ctx
        crate_roots = _extract_crate_root_refs(block.body, masked)
        needs_harness = any(
            ident in h_extern_map and ident not in extern_map for ident in crate_roots
        )
        if needs_harness:
            active_dep_flags = h_dep_flags
            active_extern_map = h_extern_map
        elif crate_type != "compile_fail" and any(ident in h_extern_map for ident in crate_roots):
            fallback_harness = True

    cmd, out_path = _build_external_rustc_cmd(
        crate_type, run_test_binary, run_bin_binary, masked, block_tmp,
        src_path, active_dep_flags, used_idents, active_extern_map,
    )

    try:
        comp = sys.modules["verifier.cargo_checks"].subprocess.run(
            cmd, capture_output=True, text=True, timeout=30, env=base_env
        )
    except subprocess.TimeoutExpired:
        return 0, f"{loc}: external-crate rustc timed out after 30s", None

    if comp.returncode != 0 and fallback_harness and harness_ctx is not None:
        h_dep_flags, h_extern_map = harness_ctx
        h_cmd, h_out_path = _build_external_rustc_cmd(
            crate_type, run_test_binary, run_bin_binary, masked, block_tmp,
            src_path, h_dep_flags, used_idents, h_extern_map,
        )
        try:
            h_comp = sys.modules["verifier.cargo_checks"].subprocess.run(
                h_cmd, capture_output=True, text=True, timeout=30, env=base_env
            )
            if h_comp.returncode == 0:
                comp = h_comp
                out_path = h_out_path
        except subprocess.TimeoutExpired:
            pass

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
            if run_bin_binary:
                stdout_err = verify_captured_stdout(block, run_res.stdout, loc)
                if stdout_err is not None:
                    return 0, stdout_err, None
        elif crate_type == "lib" and not has_nondeterministic_stdout_marker(block):
            expected_out = extract_expected_stdout_lines(block.body)
            if expected_out:
                cov_err = verify_lib_block_stdout_coverage(block, repo_root, loc, expected_out)
                if cov_err is not None:
                    return 0, cov_err, None
        note = f"  [OK external:{crate_type}] {loc}" if verbose else None
        return 1, None, note

    snippet_hash = _snippet_sha256_prefix(block.body)
    if (rel_posix, snippet_hash) in PREEXISTING_EXTERNAL_COMPILE_ALLOWLIST:
        note = f"  [ALLOWLIST external:{crate_type}] {loc} ({snippet_hash})" if verbose else None
        return 0, None, note

    detail = first_diagnostic_line(comp.stderr)
    return 0, f"{loc}: external-crate compilation failed ({crate_type}): {detail}", None
