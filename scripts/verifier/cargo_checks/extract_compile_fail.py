"""Submodule `extract_compile_fail` for `verifier.cargo_checks`."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys
from typing import Dict, List, Optional, Set, Tuple
from verifier.core import (
    CompileFailDoctest, DOCTEST_CRATE_ATTR_RE, DOCTEST_FN_MAIN_RE, REQUIRED_WORKSPACE_EDITION,
    RUSTC_EMITTED_ERROR_CODE_RE, UNCODED_COMPILE_FAIL_MARKER_RE, is_fence_close,
    parse_fence_open, first_diagnostic_line,
)
from verifier.snapshot import load_manifest, snapshot_is_dir, snapshot_is_file, snapshot_read_text, snapshot_rel_posix, snapshot_resolve


def extract_compile_fail_doctests(
    file_path: pathlib.Path,
    text: str,
) -> List[CompileFailDoctest]:
    """Extract `compile_fail` fenced doctests (coded and bare) from `///` and `//!` doc comments."""
    results: List[CompileFailDoctest] = []
    lines = text.splitlines()
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_prefix = ""
    fence_start_line = 0
    expected_codes: List[str] = []
    allow_uncoded = False
    body_lines: List[str] = []
    pending_uncoded_prefix = ""

    def _reset() -> None:
        nonlocal in_fence, fence_char, fence_len, fence_prefix, fence_start_line
        nonlocal expected_codes, allow_uncoded, body_lines
        in_fence = False
        fence_char = ""
        fence_len = 0
        fence_prefix = ""
        fence_start_line = 0
        expected_codes = []
        allow_uncoded = False
        body_lines = []

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.lstrip()
        prefix = ""
        if stripped.startswith("///") and not stripped.startswith("////"):
            prefix = "///"
        elif stripped.startswith("//!"):
            prefix = "//!"

        if not prefix:
            pending_uncoded_prefix = ""
            if in_fence:
                _reset()
            continue

        if in_fence and prefix != fence_prefix:
            _reset()
            pending_uncoded_prefix = ""

        doc_line = stripped[3:]
        if doc_line.startswith(" "):
            doc_line = doc_line[1:]

        if in_fence:
            if is_fence_close(doc_line, fence_char, fence_len):
                results.append(
                    CompileFailDoctest(
                        file_path=file_path,
                        line_no=fence_start_line,
                        expected_codes=tuple(expected_codes),
                        body="\n".join(body_lines) + "\n",
                        allow_uncoded=allow_uncoded,
                    )
                )
                _reset()
            else:
                body_lines.append(doc_line)
            pending_uncoded_prefix = ""
            continue

        if UNCODED_COMPILE_FAIL_MARKER_RE.fullmatch(doc_line.strip()):
            pending_uncoded_prefix = prefix
            continue

        opened = parse_fence_open(doc_line)
        if opened is None:
            pending_uncoded_prefix = ""
            continue
        marker_matches = pending_uncoded_prefix == prefix
        pending_uncoded_prefix = ""
        f_char, f_len, info = opened
        tokens = [tok.strip() for tok in re.split(r"[,\s]+", info) if tok.strip()]
        lower_tokens = [tok.lower() for tok in tokens]
        if "compile_fail" in lower_tokens:
            codes = []
            for tok in tokens:
                upper = tok.upper()
                if re.fullmatch(r"E\d{4}", upper) and upper not in codes:
                    codes.append(upper)
            in_fence = True
            fence_char = f_char
            fence_len = f_len
            fence_prefix = prefix
            fence_start_line = line_no
            expected_codes = codes
            allow_uncoded = marker_matches
            body_lines = []

    return results


def prepare_doctest_source(body: str) -> str:
    """Apply rustdoc hidden-line stripping and `fn main()` wrapping to a doctest body."""
    unhidden_lines: List[str] = []
    for line in body.splitlines():
        if line == "#":
            unhidden_lines.append("")
        elif line.startswith("# "):
            unhidden_lines.append(line[2:])
        else:
            unhidden_lines.append(line)

    unhidden = "\n".join(unhidden_lines) + "\n"
    if DOCTEST_FN_MAIN_RE.search(unhidden):
        return unhidden

    crate_attrs: List[str] = []
    body_stmts: List[str] = []
    for line in unhidden_lines:
        if DOCTEST_CRATE_ATTR_RE.match(line):
            crate_attrs.append(line)
        else:
            body_stmts.append(line)

    parts: List[str] = []
    if crate_attrs:
        parts.append("\n".join(crate_attrs))
    parts.append("fn main() {")
    parts.extend(body_stmts)
    parts.append("}")
    return "\n".join(parts) + "\n"


def _find_owning_crate_and_workspace(
    rs_file: pathlib.Path,
    repo_root: pathlib.Path,
) -> Optional[Tuple[pathlib.Path, str, str]]:
    """Return `(manifest_path, package_name, lib_name)` for `rs_file`, or `None` if standalone."""
    resolved_root = snapshot_resolve(repo_root)
    crate_manifest: Optional[pathlib.Path] = None
    package_name = ""
    lib_name = ""

    cur = snapshot_resolve(rs_file).parent
    while True:
        candidate = cur / "Cargo.toml"
        if snapshot_is_file(candidate):
            data = load_manifest(candidate)
            pkg = data.get("package")
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                crate_manifest = candidate
                package_name = pkg["name"]
                lib_cfg = data.get("lib")
                if isinstance(lib_cfg, dict) and isinstance(lib_cfg.get("name"), str):
                    lib_name = lib_cfg["name"].replace("-", "_")
                else:
                    lib_name = package_name.replace("-", "_")
                break
        if cur == resolved_root or cur.parent == cur:
            break
        cur = cur.parent

    if crate_manifest is None:
        return None

    workspace_manifest = crate_manifest
    cur = crate_manifest.parent.parent
    while True:
        candidate = cur / "Cargo.toml"
        if snapshot_is_file(candidate):
            data = load_manifest(candidate)
            if isinstance(data.get("workspace"), dict):
                workspace_manifest = candidate
                break
        if cur == resolved_root or cur.parent == cur:
            break
        cur = cur.parent

    return (workspace_manifest, package_name, lib_name)


POST_MONOMORPHIZATION_DOCTEST_ERROR_CODES = frozenset({"E0080"})


def _build_crate_metadata_for_doctests(
    manifest_path: pathlib.Path,
    package_names: List[str],
    target_dir: pathlib.Path,
    require_mir: bool = False,
) -> Tuple[Dict[str, pathlib.Path], Dict[str, Dict[str, pathlib.Path]], List[pathlib.Path], Optional[str]]:
    """Run `cargo check` (or `cargo build` when `require_mir=True`) `--lib --all-features` into
    `target_dir` and resolve direct non-build dependency extern artifacts via
    `cargo metadata --format-version 1`.

    Returns `({lib_name: artifact}, {pkg_name: {dep_crate_name: artifact}}, dep_dirs, err)`.
    """
    has_lockfile = snapshot_is_file(manifest_path.parent / "Cargo.lock")
    unique_pkgs = sorted(set(package_names))
    cargo_subcmd = "build" if require_mir else "check"
    cmd = ["cargo", cargo_subcmd]
    if has_lockfile:
        cmd.append("--locked")
    cmd.extend(
        [
            "--manifest-path",
            str(manifest_path),
            "--lib",
            "--all-features",
            "--message-format=json",
            "--target-dir",
            str(target_dir),
        ]
    )
    for pkg in unique_pkgs:
        cmd.extend(["-p", pkg])

    try:
        comp = sys.modules["verifier.cargo_checks"].subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return {}, {}, [], f"cargo {cargo_subcmd} timed out after 300s"

    if comp.returncode != 0:
        detail = first_diagnostic_line(comp.stderr or comp.stdout)
        return {}, {}, [], detail

    artifacts: Dict[str, pathlib.Path] = {}
    pkg_id_to_artifact: Dict[str, pathlib.Path] = {}
    dep_dirs: Set[pathlib.Path] = set()
    default_deps = target_dir / "debug" / "deps"
    if snapshot_is_dir(default_deps):
        dep_dirs.add(default_deps)

    for line in comp.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("reason") != "compiler-artifact":
            continue
        filenames = msg.get("filenames") or []
        for fname in filenames:
            parent = pathlib.Path(fname).parent
            if snapshot_is_dir(parent):
                dep_dirs.add(parent)
        target = msg.get("target") or {}
        kinds = target.get("kind") or []
        if not any(k in ("lib", "rlib", "proc-macro") for k in kinds):
            continue
        chosen_artifact: Optional[pathlib.Path] = None
        if "proc-macro" in kinds:
            for fname in filenames:
                if fname.endswith((".so", ".dylib", ".dll")):
                    chosen_artifact = pathlib.Path(fname)
                    break
            if chosen_artifact is None and filenames:
                chosen_artifact = pathlib.Path(filenames[0])
        elif require_mir:
            for ext in (".rlib", ".rmeta"):
                for fname in filenames:
                    if fname.endswith(ext):
                        chosen_artifact = pathlib.Path(fname)
                        break
                if chosen_artifact is not None:
                    break
        else:
            for fname in filenames:
                if fname.endswith((".rmeta", ".rlib")):
                    chosen_artifact = pathlib.Path(fname)
                    break
        if chosen_artifact is None:
            continue
        pkg_id = msg.get("package_id")
        if isinstance(pkg_id, str):
            pkg_id_to_artifact[pkg_id] = chosen_artifact
        name = target.get("name")
        if isinstance(name, str):
            lib_key = name.replace("-", "_")
            artifacts[lib_key] = chosen_artifact

    direct_dep_externs: Dict[str, Dict[str, pathlib.Path]] = {}
    meta_cmd = ["cargo", "metadata", "--format-version", "1", "--manifest-path", str(manifest_path)]
    if has_lockfile:
        meta_cmd.append("--locked")
    try:
        meta_comp = sys.modules["verifier.cargo_checks"].subprocess.run(meta_cmd, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        meta_comp = None

    if meta_comp is not None and meta_comp.returncode == 0:
        try:
            metadata = json.loads(meta_comp.stdout)
        except json.JSONDecodeError:
            metadata = {}
        workspace_member_ids = set(metadata.get("workspace_members") or [])
        pkg_name_to_id: Dict[str, str] = {}
        for pkg in metadata.get("packages") or []:
            p_name = pkg.get("name")
            p_id = pkg.get("id")
            if isinstance(p_name, str) and isinstance(p_id, str):
                if p_id in workspace_member_ids or p_name not in pkg_name_to_id:
                    pkg_name_to_id[p_name] = p_id
        resolve_nodes = (metadata.get("resolve") or {}).get("nodes") or []
        node_by_id = {
            node["id"]: node
            for node in resolve_nodes
            if isinstance(node, dict) and isinstance(node.get("id"), str)
        }
        for pkg_name in unique_pkgs:
            pkg_id = pkg_name_to_id.get(pkg_name)
            if not pkg_id:
                continue
            node = node_by_id.get(pkg_id)
            if not node:
                continue
            dep_map: Dict[str, pathlib.Path] = {}
            for dep in node.get("deps") or []:
                dep_kinds = dep.get("dep_kinds") or []
                if dep_kinds and all(dk.get("kind") == "build" for dk in dep_kinds):
                    continue
                dep_crate_name = dep.get("name")
                dep_pkg_id = dep.get("pkg")
                if not isinstance(dep_crate_name, str) or not isinstance(dep_pkg_id, str):
                    continue
                dep_artifact = pkg_id_to_artifact.get(dep_pkg_id)
                if dep_artifact is not None:
                    dep_map.setdefault(dep_crate_name, dep_artifact)
            direct_dep_externs[pkg_name] = dep_map

    return artifacts, direct_dep_externs, sorted(dep_dirs), None


def _execute_compile_fail_doctest_task(
    ws_idx: int,
    task: Tuple[int, Tuple[CompileFailDoctest, Optional[Tuple[str, str]]]],
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    *,
    emit_mir: bool,
    artifacts: Dict[str, pathlib.Path],
    direct_dep_externs: Dict[str, Dict[str, pathlib.Path]],
    dep_dirs: List[pathlib.Path],
    verbose: bool,
) -> Tuple[int, List[str], Optional[str], bool]:
    """Run `rustc` on one `compile_fail` doctest task and verify expected error codes."""
    item_idx, (dt, owner) = task
    rel = snapshot_rel_posix(dt.file_path, repo_root)
    local_errors: List[str] = []
    suffix = "_mir" if emit_mir else ""
    src_path = tmp_dir / f"doctest_check_{ws_idx}_{item_idx}{suffix}.rs"
    out_ext = "mir" if emit_mir else "rmeta"
    out_path = tmp_dir / f"doctest_check_{ws_idx}_{item_idx}{suffix}.{out_ext}"
    src_path.write_text(prepare_doctest_source(dt.body), encoding="utf-8")
    cmd = [
        "rustc",
        "--edition",
        REQUIRED_WORKSPACE_EDITION,
        "--emit=mir" if emit_mir else "--emit=metadata",
        "--crate-type=bin",
        str(src_path),
        "-o",
        str(out_path),
    ]
    if owner is not None:
        pkg_name, lib_name = owner
        artifact = artifacts.get(lib_name)
        if artifact is None:
            local_errors.append(
                f"{rel}:{dt.line_no}: could not locate compiled library metadata for "
                f"crate '{lib_name}'"
            )
            return 0, local_errors, None, False
        cmd.extend(["--extern", f"{lib_name}={artifact}"])
        for dep_name, dep_artifact in sorted(direct_dep_externs.get(pkg_name, {}).items()):
            if dep_name != lib_name:
                cmd.extend(["--extern", f"{dep_name}={dep_artifact}"])
        for dep_dir in dep_dirs:
            cmd.extend(["-L", f"dependency={dep_dir}"])

    try:
        comp = sys.modules["verifier.cargo_checks"].subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        local_errors.append(
            f"{rel}:{dt.line_no}: rustc timed out after 30s while verifying compile_fail doctest"
        )
        return 0, local_errors, None, False

    if comp.returncode == 0:
        if not emit_mir:
            return 0, [], None, True
        if dt.expected_codes:
            local_errors.append(
                f"{rel}:{dt.line_no}: compile_fail doctest declaring "
                f"{','.join(dt.expected_codes)} unexpectedly compiled cleanly"
            )
        else:
            local_errors.append(
                f"{rel}:{dt.line_no}: uncoded compile_fail doctest unexpectedly compiled cleanly"
            )
        return 0, local_errors, None, False

    emitted = sorted(set(RUSTC_EMITTED_ERROR_CODE_RE.findall(comp.stderr)))
    emitted_set = set(emitted)
    failed = False
    if not dt.expected_codes:
        if "E0463" in emitted_set or "can't find crate" in comp.stderr:
            local_errors.append(
                f"{rel}:{dt.line_no}: uncoded compile_fail doctest hit crate-resolution error "
                f"({first_diagnostic_line(comp.stderr)})"
            )
            failed = True
    else:
        for expected_code in dt.expected_codes:
            if expected_code not in emitted_set:
                observed = ", ".join(emitted) if emitted else "uncoded diagnostic"
                local_errors.append(
                    f"{rel}:{dt.line_no}: compile_fail doctest declares {expected_code}, but "
                    f"rustc --edition {REQUIRED_WORKSPACE_EDITION} emitted {observed} "
                    f"({first_diagnostic_line(comp.stderr)})"
                )
                failed = True

    if not failed:
        kind = "compile_fail doctest" if dt.expected_codes else "uncoded compile_fail doctest"
        msg = f"  [OK {kind}] {rel}:{dt.line_no}" if verbose else None
        return 1, local_errors, msg, False
    return 0, local_errors, None, False
