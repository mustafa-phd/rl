"""Submodule `external_rust_blocks` for `verifier.cargo_checks`."""

from __future__ import annotations

import concurrent.futures
import dataclasses
import os
import pathlib
import sys
import re
import subprocess
from typing import Dict, List, Sequence, Set, Tuple
from verifier.core import (
    CARGO_PACKAGE_ARG_RE, CodeBlock, INLINE_CODE_RE, LEVEL_CD_INSTRUCTION_RE,
    MARKDOWN_LINK_TARGET_SUB_RE, PARENT_EXAMPLES_SCRIPT_RE, ROOT_MANIFEST_PARENT_RE, Stats,
    is_fence_close, parse_fence_open,
    parse_workspace_members, rustc_worker_count,
)
from verifier.rust_audit import lex_rust2024_via_audit
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS, TOMLDecodeError, is_course_lesson_path, is_course_track_readme,
    load_manifest, snapshot_read_text, snapshot_rel_posix,
)

from .rust_block import (
    LEVEL10_HOST_EXTERNAL_CRATES, _EXT_IDENT_RE, OPTIONAL_NON_WORKSPACE_CRATES,
    _collect_declared_examples_deps,
)
from .classify_external_rust import (
    _compile_one_external_block, _resolve_single_workspace_externs,
    _should_execute_external_bin, classify_external_rust_block,
    resolve_examples_workspace_externs,
)


def verify_external_rust_blocks(
    blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool = False,
) -> None:
    """Compile workspace-eligible external-crate Rust blocks as the reader sees them."""
    manifest = repo_root / "examples" / "Cargo.toml"
    if not manifest.is_file():
        return

    prospective_with_types = [
        (block, ctype)
        for block in blocks
        if (
            ctype := classify_external_rust_block(
                block,
                available_externs=set(LEVEL10_HOST_EXTERNAL_CRATES)
                | set(OPTIONAL_NON_WORKSPACE_CRATES),
            )
        )
        is not None
    ]
    if not prospective_with_types:
        return

    has_runnable_blocks = False
    for block, ctype in prospective_with_types:
        if ctype == "test":
            has_runnable_blocks = True
            break
        if ctype == "bin":
            rel_posix = snapshot_rel_posix(block.file_path, repo_root)
            masked = lex_rust2024_via_audit(block.body).masked_code
            used_idents = set(_EXT_IDENT_RE.findall(masked))
            if _should_execute_external_bin(block, rel_posix, masked, used_idents):
                has_runnable_blocks = True
                break
    try:
        extern_map, dep_dirs = sys.modules["verifier.cargo_checks"].resolve_examples_workspace_externs(
            repo_root, need_rlib=has_runnable_blocks
        )
    except (RuntimeError, subprocess.TimeoutExpired, OSError) as exc:
        errors.append(f"examples/Cargo.toml: external-crate compile setup failed: {exc}")
        return

    declared_deps = _collect_declared_examples_deps(repo_root)
    available_externs = set(extern_map.keys()) - (
        LEVEL10_HOST_EXTERNAL_CRATES - declared_deps
    )
    eligible: List[Tuple[CodeBlock, str]] = []
    for block, _ in prospective_with_types:
        crate_type = classify_external_rust_block(
            block, available_externs=available_externs
        )
        if crate_type is not None:
            eligible.append((block, crate_type))
    if not eligible:
        return

    harness_dir = (repo_root / "tools" / "rl-snippet-externs").resolve()
    harness_manifest = harness_dir / "Cargo.toml"
    primary_extern_map = extern_map
    primary_dep_dirs = dep_dirs
    harness_ctx = None
    if harness_manifest.is_file() and any(str(harness_dir) in d for d in dep_dirs):
        primary_extern_map, primary_dep_dirs = _resolve_single_workspace_externs(
            manifest, need_rlib=has_runnable_blocks
        )
        h_extern_map, h_dep_dirs = _resolve_single_workspace_externs(
            harness_manifest, need_rlib=has_runnable_blocks
        )
        h_dep_flags: List[str] = []
        for dep_dir in h_dep_dirs:
            h_dep_flags.extend(["-L", f"dependency={dep_dir}"])
        harness_ctx = (h_dep_flags, h_extern_map)

    dep_flags: List[str] = []
    for dep_dir in primary_dep_dirs:
        dep_flags.extend(["-L", f"dependency={dep_dir}"])

    base_env = dict(os.environ)
    base_env.setdefault("CARGO_PKG_VERSION", "0.1.0")
    base_env.setdefault("CARGO_PKG_NAME", "snippet")
    base_env["CARGO_TARGET_DIR"] = str((tmp_dir / "cargo-target").resolve())
    if (harness_dir / ".sqlx").is_dir():
        base_env.setdefault("SQLX_OFFLINE", "true")
        base_env.setdefault("CARGO_MANIFEST_DIR", str(harness_dir))

    workers = min(rustc_worker_count(), len(eligible))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        for ok_inc, err_msg, verbose_note in executor.map(
            lambda task: _compile_one_external_block(
                task[0], task[1][0], task[1][1],
                repo_root, tmp_dir, dep_flags, primary_extern_map, base_env, verbose,
                harness_ctx=harness_ctx,
            ),
            enumerate(eligible),
        ):
            stats.external_ok += ok_inc
            if ok_inc > 0 and stats.skipped > 0:
                stats.skipped = max(0, stats.skipped - ok_inc)
            if err_msg is not None:
                errors.append(err_msg)
            if verbose_note is not None:
                print(verbose_note)


def verify_root_manifest_paths(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject parent-relative `--manifest-path ../`, `../examples/*.sh`, and `cd level-NN-...` in level docs."""
    rel = pathlib.PurePosixPath(snapshot_rel_posix(file_path, repo_root))
    if not (is_course_lesson_path(rel) or is_course_track_readme(rel)):
        return

    is_level_readme = rel.name == "README.md"
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line_no, line in enumerate(text.splitlines(), start=1):
        if in_fence:
            if is_fence_close(line, fence_char, fence_len):
                in_fence = False
                fence_char = ""
                fence_len = 0
                continue
            if ROOT_MANIFEST_PARENT_RE.search(line):
                errors.append(
                    f"{rel}:{line_no}: root-path lint: parent-relative '--manifest-path ../' "
                    "is forbidden; use repository-root paths ('examples/Cargo.toml' or 'exercises/Cargo.toml')"
                )
            if PARENT_EXAMPLES_SCRIPT_RE.search(line):
                errors.append(
                    f"{rel}:{line_no}: root-path lint: parent-relative '../examples/*.sh' "
                    "script invocation is forbidden; use repository-root './examples/...' path"
                )
            if is_level_readme and LEVEL_CD_INSTRUCTION_RE.search(line):
                errors.append(
                    f"{rel}:{line_no}: root-path lint: 'cd level-NN-...' is forbidden in level READMEs; "
                    "document repository-root execution instead"
                )
            continue

        opened = parse_fence_open(line)
        if opened is not None:
            in_fence = True
            fence_char, fence_len, _info = opened
            continue

        line_no_md_links = MARKDOWN_LINK_TARGET_SUB_RE.sub("]()", line)
        if ROOT_MANIFEST_PARENT_RE.search(line_no_md_links):
            errors.append(
                f"{rel}:{line_no}: root-path lint: parent-relative '--manifest-path ../' "
                "is forbidden; use repository-root paths ('examples/Cargo.toml' or 'exercises/Cargo.toml')"
            )
        if PARENT_EXAMPLES_SCRIPT_RE.search(line_no_md_links):
            errors.append(
                f"{rel}:{line_no}: root-path lint: parent-relative '../examples/*.sh' "
                "script invocation is forbidden; use repository-root './examples/...' path"
            )
        if is_level_readme and LEVEL_CD_INSTRUCTION_RE.search(line_no_md_links):
            errors.append(
                f"{rel}:{line_no}: root-path lint: 'cd level-NN-...' is forbidden in level READMEs; "
                "document repository-root execution instead"
            )


def collect_crate_features_map(repo_root: pathlib.Path) -> Dict[str, bool]:
    """Map each workspace crate name in `examples/` and `exercises/` to whether it defines `[features]`."""
    features_map: Dict[str, bool] = {}
    for ws_name in RUST_WORKSPACE_ROOTS:
        ws_dir = repo_root / ws_name
        members = parse_workspace_members(ws_dir / "Cargo.toml")
        if not members:
            continue
        for member in members:
            manifest = ws_dir / member / "Cargo.toml"
            if not manifest.is_file():
                continue
            try:
                data = load_manifest(manifest)
            except TOMLDecodeError:
                continue
            pkg = data.get("package")
            pkg_name = pkg.get("name") if isinstance(pkg, dict) and isinstance(pkg.get("name"), str) else member
            raw_features = data.get("features")
            has_features = isinstance(raw_features, dict) and len(raw_features) > 0
            features_map[pkg_name] = has_features
            features_map[member] = has_features
    return features_map


def _check_all_features_command(
    cmd_text: str,
    rel: pathlib.Path,
    line_no: int,
    crate_features_map: Dict[str, bool],
    errors: List[str],
) -> None:
    """Validate `--all-features` usage on individual command segments."""
    if "--all-features" not in cmd_text:
        return
    for segment in re.split(r"&&|\|\||;|\|", cmd_text):
        if "--all-features" not in segment:
            continue
        if "--workspace" in segment:
            continue
        pkgs = CARGO_PACKAGE_ARG_RE.findall(segment)
        known_pkgs = [p for p in pkgs if p in crate_features_map]
        if not known_pkgs:
            continue
        if not any(crate_features_map[p] for p in known_pkgs):
            joined = ", ".join(known_pkgs)
            errors.append(
                f"{rel}:{line_no}: all-features lint: '--all-features' passed to crate(s) "
                f"without a [features] table in Cargo.toml: {joined}"
            )


def verify_all_features_flag_usage(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    crate_features_map: Dict[str, bool],
    errors: List[str],
) -> None:
    """Reject `--all-features` on `-p <crate>` commands in Markdown when the crate defines no `[features]` section."""
    if not crate_features_map or "--all-features" not in text:
        return
    rel = pathlib.PurePosixPath(snapshot_rel_posix(file_path, repo_root))
    lines = text.splitlines()
    in_fence = False
    fence_char = ""
    fence_len = 0
    buf = ""
    buf_start_line = 0

    for line_no, line in enumerate(lines, start=1):
        if in_fence:
            if is_fence_close(line, fence_char, fence_len):
                if buf:
                    _check_all_features_command(buf, rel, buf_start_line, crate_features_map, errors)
                    buf = ""
                in_fence = False
                fence_char = ""
                fence_len = 0
                continue
            stripped = line.rstrip()
            if not buf:
                buf_start_line = line_no
            if stripped.endswith("\\"):
                buf += stripped[:-1] + " "
            else:
                buf += stripped
                _check_all_features_command(buf, rel, buf_start_line, crate_features_map, errors)
                buf = ""
            continue

        opened = parse_fence_open(line)
        if opened is not None:
            in_fence = True
            fence_char, fence_len, _info = opened
            buf = ""
            continue

        for m in INLINE_CODE_RE.finditer(line):
            span = m.group(0).strip("`")
            _check_all_features_command(span, rel, line_no, crate_features_map, errors)


NON_SHELL_FENCE_LANGS = frozenset(
    {
        "rust",
        "rs",
        "toml",
        "json",
        "yaml",
        "yml",
        "c",
        "cpp",
        "c++",
        "h",
        "python",
        "py",
        "sql",
        "html",
        "xml",
        "http",
        "dockerfile",
        "docker",
        "asm",
        "x86asm",
        "nasm",
        "diff",
        "markdown",
        "md",
        "proto",
        "protobuf",
        "graphql",
        "text",
        "txt",
        "ini",
        "cfg",
    }
)


ENV_ASSIGN_TOKEN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")


CARGO_PLACEHOLDER_RE = re.compile(r"^(?:<[^>]+>|\.{3}|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)$")


@dataclasses.dataclass(frozen=True)
class WorkspaceCrateMeta:
    workspace: str
    manifest_path: str
    package_name: str
    member_dir: str
    bins: frozenset[str]
    examples: frozenset[str]
    features: frozenset[str]


@dataclasses.dataclass(frozen=True)
class WorkspaceCargoCatalog:
    by_name: Dict[str, WorkspaceCrateMeta]
    by_workspace: Dict[str, Dict[str, WorkspaceCrateMeta]]
    manifest_to_workspace: Dict[str, str]


def collect_workspace_cargo_metadata(repo_root: pathlib.Path) -> WorkspaceCargoCatalog:
    """Inspect `examples/Cargo.toml` and `exercises/Cargo.toml` members, targets, and features."""
    by_name: Dict[str, WorkspaceCrateMeta] = {}
    by_workspace: Dict[str, Dict[str, WorkspaceCrateMeta]] = {}
    manifest_to_workspace: Dict[str, str] = {}

    for ws_name in RUST_WORKSPACE_ROOTS:
        ws_dir = repo_root / ws_name
        ws_manifest = ws_dir / "Cargo.toml"
        members = parse_workspace_members(ws_manifest)
        if members is None:
            continue
        manifest_rel = f"{ws_name}/Cargo.toml"
        manifest_to_workspace[manifest_rel] = ws_name
        ws_crates: Dict[str, WorkspaceCrateMeta] = {}

        for member in members:
            crate_dir = ws_dir / member
            crate_manifest = crate_dir / "Cargo.toml"
            if not crate_manifest.is_file():
                continue
            try:
                data = load_manifest(crate_manifest)
            except TOMLDecodeError:
                continue

            pkg = data.get("package")
            pkg_dict = pkg if isinstance(pkg, dict) else {}
            pkg_name = (
                pkg_dict.get("name")
                if isinstance(pkg_dict.get("name"), str)
                else member
            )

            features: Set[str] = set()
            raw_features = data.get("features")
            if isinstance(raw_features, dict):
                for feat_name in raw_features:
                    if isinstance(feat_name, str):
                        features.add(feat_name)
            for dep_table_key in ("dependencies", "dev-dependencies", "build-dependencies"):
                dep_table = data.get(dep_table_key)
                if isinstance(dep_table, dict):
                    for dep_name, dep_spec in dep_table.items():
                        if isinstance(dep_spec, dict) and dep_spec.get("optional") is True:
                            features.add(dep_name)

            bins: Set[str] = set()
            raw_bins = data.get("bin")
            if isinstance(raw_bins, list):
                for entry in raw_bins:
                    if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                        bins.add(entry["name"])
            if pkg_dict.get("autobins", True) is not False:
                if (crate_dir / "src" / "main.rs").is_file():
                    bins.add(pkg_name)
                src_bin_dir = crate_dir / "src" / "bin"
                if src_bin_dir.is_dir():
                    for child in src_bin_dir.iterdir():
                        if child.is_file() and child.suffix == ".rs":
                            bins.add(child.stem)
                        elif child.is_dir() and (child / "main.rs").is_file():
                            bins.add(child.name)

            examples: Set[str] = set()
            raw_examples = data.get("example")
            if isinstance(raw_examples, list):
                for entry in raw_examples:
                    if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                        examples.add(entry["name"])
            if pkg_dict.get("autoexamples", True) is not False:
                ex_dir = crate_dir / "examples"
                if ex_dir.is_dir():
                    for child in ex_dir.iterdir():
                        if child.is_file() and child.suffix == ".rs":
                            examples.add(child.stem)
                        elif child.is_dir() and (child / "main.rs").is_file():
                            examples.add(child.name)

            meta = WorkspaceCrateMeta(
                workspace=ws_name,
                manifest_path=manifest_rel,
                package_name=pkg_name,
                member_dir=member,
                bins=frozenset(bins),
                examples=frozenset(examples),
                features=frozenset(features),
            )
            by_name[pkg_name] = meta
            by_name[member] = meta
            ws_crates[pkg_name] = meta
            ws_crates[member] = meta

        by_workspace[ws_name] = ws_crates

    return WorkspaceCargoCatalog(
        by_name=by_name,
        by_workspace=by_workspace,
        manifest_to_workspace=manifest_to_workspace,
    )
