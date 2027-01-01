"""Submodule `external_rust_blocks` for `verifier.cargo_checks`."""

from __future__ import annotations

import concurrent.futures
import dataclasses
import os
import pathlib
import sys
import re
import subprocess
from typing import Dict, List, Sequence, Set, Tuple, Optional
from verifier.core import (
    CARGO_PACKAGE_ARG_RE, CodeBlock, INLINE_CODE_RE, LEVEL_CD_INSTRUCTION_RE,
    MARKDOWN_LINK_TARGET_SUB_RE, PARENT_EXAMPLES_SCRIPT_RE, ROOT_MANIFEST_PARENT_RE, Stats,
    parse_workspace_members, rustc_worker_count,
)
from verifier.rust_audit import lex_rust2024_via_audit
from verifier.snapshot import RUST_WORKSPACE_ROOTS, TOMLDecodeError, get_parsed_markdown_view, is_course_lesson_path, is_course_track_readme, load_manifest, snapshot_is_dir, snapshot_is_file, snapshot_iterdir, snapshot_read_text, snapshot_rel_posix, snapshot_resolve

from .artifact_graph import select_required_workspace_packages
from .rust_block import (
    LEVEL10_HOST_EXTERNAL_CRATES, OPTIONAL_NON_WORKSPACE_CRATES,
    _CRATE_ROOT_ATTR_PATH_RE, _CRATE_ROOT_EXTERN_CRATE_RE, _CRATE_ROOT_PATH_PREFIX_RE,
    _CRATE_ROOT_USE_PREFIX_RE, _CRATE_ROOT_USE_STMT_RE, _EXT_IDENT_RE,
    _RUST_NON_CRATE_ROOT_KEYWORDS, _collect_declared_examples_deps,
)
from .classify_external_rust import (
    _compile_one_external_block, _resolve_single_workspace_externs,
    _should_execute_external_bin, classify_external_rust_block,
    resolve_examples_workspace_externs,
)
from .externs_features import resolve_harness_features_for_levels


_LOCAL_MOD_DECL_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{"
)
_USE_ROOT_MOD_RE = re.compile(
    r"\buse\s+(?:crate::|self::|super::)?([A-Za-z_][A-Za-z0-9_]*)::"
)
_STD_CRATE_ROOTS = frozenset({"std", "core", "alloc", "proc_macro", "test"})
_EXT_CRATE_MOD_PATH_RE = re.compile(r"\b([a-z][a-z0-9_-]*)/src/([a-z_][a-z0-9_]*)\.rs\b")


def _extract_external_crate_mod(body: str) -> Optional[Tuple[str, str]]:
    """Extract `(crate_name, mod_name)` from a leading `// [خارجي: ... <crate>/src/<mod>.rs ...]` comment."""
    first = next((ln.strip() for ln in body.splitlines() if ln.strip()), "")
    if not first.startswith("//"):
        return None
    m = _EXT_CRATE_MOD_PATH_RE.search(first)
    return (m.group(1), m.group(2)) if m else None


def _build_external_crate_modules(
    blocks: Sequence[CodeBlock],
) -> Dict[Tuple[pathlib.Path, str], Dict[str, str]]:
    """Group sibling `<crate>/src/<mod>.rs` external blocks per Markdown file."""
    grouped: Dict[Tuple[pathlib.Path, str], Dict[str, str]] = {}
    for blk in blocks:
        info = _extract_external_crate_mod(blk.body)
        if info is not None:
            crate_name, mod_name = info
            grouped.setdefault((blk.file_path, crate_name), {}).setdefault(mod_name, blk.body)
    return grouped


def _stage_external_block_source(
    block_tmp: pathlib.Path,
    body: str,
    masked: str,
    sibling_mods: Optional[Tuple[str, Dict[str, str]]],
) -> Tuple[pathlib.Path, str]:
    """Write `snippet.rs` (and sibling crate modules) into `block_tmp`; return `(src_path, extra_code)`."""
    block_tmp.mkdir(parents=True, exist_ok=True)
    src_path = block_tmp / "snippet.rs"
    if not sibling_mods:
        src_path.write_text(body, encoding="utf-8")
        return src_path, ""
    mod_name, siblings = sibling_mods
    extra_parts: List[str] = []
    for sib_name, sib_body in siblings.items():
        if sib_name != mod_name and sib_name not in ("main", "lib"):
            (block_tmp / f"{sib_name}.rs").write_text(sib_body, encoding="utf-8")
            extra_parts.append(sib_body)
    if mod_name not in ("main", "lib"):
        ref_sibs = [
            s for s in sorted(siblings)
            if s != mod_name and s not in ("main", "lib") and f"crate::{s}" in masked
        ]
        if ref_sibs:
            (block_tmp / f"{mod_name}.rs").write_text(body, encoding="utf-8")
            lines = [f"#[allow(dead_code)] mod {s};" for s in ref_sibs] + [f"pub mod {mod_name};"]
            src_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return src_path, "\n".join(extra_parts)
    src_path.write_text(body, encoding="utf-8")
    return src_path, "\n".join(extra_parts)


def verify_no_cross_block_local_mod_imports(
    blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    known_external_crates: frozenset[str] = frozenset(),
) -> None:
    """Detect fenced Rust blocks importing a `mod` declared only in another fenced block of the same file."""
    by_file: Dict[pathlib.Path, List[CodeBlock]] = {}
    for blk in blocks:
        by_file.setdefault(blk.file_path, []).append(blk)
    for file_path, file_blocks in by_file.items():
        if len(file_blocks) < 2:
            continue
        rel = snapshot_rel_posix(file_path, repo_root)
        per_block_mods: List[Set[str]] = []
        declared_in_file: Dict[str, int] = {}
        for blk in file_blocks:
            masked = lex_rust2024_via_audit(blk.body).masked_code
            local_mods = set(_LOCAL_MOD_DECL_RE.findall(masked))
            per_block_mods.append(local_mods)
            for mod_name in local_mods:
                declared_in_file.setdefault(mod_name, blk.line_no)
        if not declared_in_file:
            continue
        for blk, local_mods in zip(file_blocks, per_block_mods):
            if "compile_fail" in {tok.lower() for tok in blk.info_tokens}:
                continue
            masked = lex_rust2024_via_audit(blk.body).masked_code
            reported: Set[str] = set()
            for m in _USE_ROOT_MOD_RE.finditer(masked):
                root_mod = m.group(1)
                if (
                    root_mod in declared_in_file
                    and root_mod not in local_mods
                    and root_mod not in _STD_CRATE_ROOTS
                    and root_mod not in known_external_crates
                    and root_mod not in reported
                ):
                    reported.add(root_mod)
                    errors.append(
                        f"{rel}:{blk.line_no}: cross-block-local-mod-import lint: block imports "
                        f"`{root_mod}::...` declared only in another fenced block (line "
                        f"{declared_in_file[root_mod]}); keep each fenced snippet self-contained "
                        "or import from a verified workspace crate"
                    )


def _dispatch_external_block_compiles(
    blocks: Sequence[CodeBlock],
    eligible: Sequence[Tuple[CodeBlock, str]],
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    dep_flags: Sequence[str],
    primary_extern_map: Dict[str, pathlib.Path],
    base_env: Dict[str, str],
    verbose: bool,
    harness_ctx: Optional[Tuple[Sequence[str], Dict[str, str]]],
    stats: Stats,
    errors: List[str],
) -> None:
    """Compile all eligible external Rust blocks in parallel, staging sibling crate modules."""
    crate_modules = _build_external_crate_modules(blocks)
    workers = min(rustc_worker_count(), len(eligible))

    def _run_task(task: Tuple[int, Tuple[CodeBlock, str]]) -> Tuple[int, Optional[str], Optional[str]]:
        idx, (blk, ctype) = task
        mod_info = _extract_external_crate_mod(blk.body)
        staged = None
        if mod_info is not None:
            sibs = crate_modules.get((blk.file_path, mod_info[0]))
            if sibs and len(sibs) > 1:
                masked_blk = lex_rust2024_via_audit(blk.body).masked_code
                staged = _stage_external_block_source(
                    tmp_dir / f"ext_snippet_{idx}", blk.body, masked_blk, (mod_info[1], sibs)
                )
        return _compile_one_external_block(
            idx, blk, ctype,
            repo_root, tmp_dir, dep_flags, primary_extern_map, base_env, verbose,
            harness_ctx=harness_ctx, staged=staged,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        for ok_inc, err_msg, verbose_note in executor.map(_run_task, enumerate(eligible)):
            stats.external_ok += ok_inc
            if ok_inc > 0 and stats.skipped > 0:
                stats.skipped = max(0, stats.skipped - ok_inc)
            if err_msg is not None:
                errors.append(err_msg)
            if verbose_note is not None:
                print(verbose_note)


def verify_external_rust_blocks(
    blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool = False,
    *,
    only_levels: Optional[Set[str]] = None,
) -> None:
    """Compile workspace-eligible external-crate Rust blocks as the reader sees them."""
    manifest = repo_root / "examples" / "Cargo.toml"
    if not snapshot_is_file(manifest):
        return

    verify_no_cross_block_local_mod_imports(
        blocks,
        repo_root,
        errors,
        known_external_crates=frozenset(LEVEL10_HOST_EXTERNAL_CRATES)
        | frozenset(OPTIONAL_NON_WORKSPACE_CRATES),
    )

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
    referenced_crates: Set[str] = set()
    for block, ctype in prospective_with_types:
        masked = lex_rust2024_via_audit(block.body).masked_code
        for m in _CRATE_ROOT_USE_PREFIX_RE.finditer(masked):
            ident = m.group(1)
            if ident not in _RUST_NON_CRATE_ROOT_KEYWORDS and ident not in _STD_CRATE_ROOTS:
                referenced_crates.add(ident)
        non_use_masked = _CRATE_ROOT_USE_STMT_RE.sub(" ", masked)
        for pat in (_CRATE_ROOT_EXTERN_CRATE_RE, _CRATE_ROOT_ATTR_PATH_RE, _CRATE_ROOT_PATH_PREFIX_RE):
            for m in pat.finditer(non_use_masked):
                ident = m.group(1)
                if ident not in _RUST_NON_CRATE_ROOT_KEYWORDS and ident not in _STD_CRATE_ROOTS:
                    referenced_crates.add(ident)
        if not has_runnable_blocks:
            if ctype == "test":
                has_runnable_blocks = True
            elif ctype == "bin":
                rel_posix = snapshot_rel_posix(block.file_path, repo_root)
                used_idents = set(_EXT_IDENT_RE.findall(masked))
                if _should_execute_external_bin(block, rel_posix, masked, used_idents):
                    has_runnable_blocks = True

    selected_packages = select_required_workspace_packages(repo_root, referenced_crates)
    harness_features = resolve_harness_features_for_levels(only_levels)
    resolver = sys.modules["verifier.cargo_checks"].resolve_examples_workspace_externs
    try:
        resolver_kwargs: Dict[str, object] = {"need_rlib": has_runnable_blocks}
        if selected_packages is not None:
            resolver_kwargs["packages"] = selected_packages
        if harness_features is not None:
            resolver_kwargs["harness_features"] = harness_features
        try:
            extern_map, dep_dirs = resolver(repo_root, **resolver_kwargs)
        except TypeError:
            resolver_kwargs.pop("harness_features", None)
            try:
                extern_map, dep_dirs = resolver(repo_root, **resolver_kwargs)
            except TypeError:
                extern_map, dep_dirs = resolver(repo_root, need_rlib=has_runnable_blocks)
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

    harness_dir = snapshot_resolve(repo_root / "tools" / "rl-snippet-externs")
    harness_manifest = harness_dir / "Cargo.toml"
    primary_extern_map = extern_map
    primary_dep_dirs = dep_dirs
    harness_ctx = None
    if snapshot_is_file(harness_manifest) and any(str(harness_dir) in d for d in dep_dirs):
        if selected_packages is not None and len(selected_packages) == 0:
            primary_extern_map, primary_dep_dirs = {}, ()
        else:
            primary_extern_map, primary_dep_dirs = _resolve_single_workspace_externs(
                manifest, need_rlib=has_runnable_blocks, packages=selected_packages or None
            )
        h_extern_map, h_dep_dirs = _resolve_single_workspace_externs(
            harness_manifest, need_rlib=has_runnable_blocks, features=harness_features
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
    base_env["CARGO_TARGET_DIR"] = str(snapshot_resolve(tmp_dir / "cargo-target"))
    if snapshot_is_dir(harness_dir / ".sqlx"):
        base_env.setdefault("SQLX_OFFLINE", "true")
        base_env.setdefault("CARGO_MANIFEST_DIR", str(harness_dir))

    _dispatch_external_block_compiles(
        blocks, eligible, repo_root, tmp_dir, dep_flags, primary_extern_map,
        base_env, verbose, harness_ctx, stats, errors,
    )


def verify_root_manifest_paths(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Reject parent-relative `--manifest-path ../`, `../examples/*.sh`, and `cd level-NN-...` in level docs."""
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    if not (is_course_lesson_path(rel) or is_course_track_readme(rel)):
        return

    is_level_readme = rel.name == "README.md"
    view = get_parsed_markdown_view(file_path, text)
    fenced_lines = {
        ln
        for start_line, _fl, _info, _body, end_line in view.raw_fenced_blocks
        for ln in range(start_line + 1, end_line)
    }
    fence_delims = {
        ln
        for start_line, _fl, _info, _body, end_line in view.raw_fenced_blocks
        for ln in (start_line, end_line)
    }
    if view.unclosed_fence_start is not None:
        fence_delims.add(view.unclosed_fence_start)
        fenced_lines.update(range(view.unclosed_fence_start + 1, len(view.lines) + 1))

    for line_no, line in enumerate(view.lines, start=1):
        if line_no in fence_delims:
            continue
        target = line if line_no in fenced_lines else MARKDOWN_LINK_TARGET_SUB_RE.sub("]()", line)
        if ROOT_MANIFEST_PARENT_RE.search(target):
            errors.append(
                f"{rel}:{line_no}: root-path lint: parent-relative '--manifest-path ../' "
                "is forbidden; use repository-root paths ('examples/Cargo.toml' or 'exercises/Cargo.toml')"
            )
        if PARENT_EXAMPLES_SCRIPT_RE.search(target):
            errors.append(
                f"{rel}:{line_no}: root-path lint: parent-relative '../examples/*.sh' "
                "script invocation is forbidden; use repository-root './examples/...' path"
            )
        if is_level_readme and LEVEL_CD_INSTRUCTION_RE.search(target):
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
            if not snapshot_is_file(manifest):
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
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Reject `--all-features` on `-p <crate>` commands in Markdown when the crate defines no `[features]` section."""
    if not crate_features_map or "--all-features" not in text:
        return
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    view = get_parsed_markdown_view(file_path, text)
    for start_line, _fl, _info, body, _end_line in view.raw_fenced_blocks:
        if "--all-features" not in body:
            continue
        buf = ""
        buf_start_line = 0
        for offset, line in enumerate(body.splitlines(), start=1):
            line_no = start_line + offset
            stripped = line.rstrip()
            if not buf:
                buf_start_line = line_no
            if stripped.endswith("\\"):
                buf += stripped[:-1] + " "
            else:
                buf += stripped
                _check_all_features_command(buf, rel, buf_start_line, crate_features_map, errors)
                buf = ""
        if buf:
            _check_all_features_command(buf, rel, buf_start_line, crate_features_map, errors)
    for line_no, line in view.non_fenced_lines:
        if "--all-features" not in line:
            continue
        for m in INLINE_CODE_RE.finditer(line):
            span = m.group(0).strip("`")
            _check_all_features_command(span, rel, line_no, crate_features_map, errors)


NON_SHELL_FENCE_LANGS = frozenset({
    "rust", "rs", "toml", "json", "yaml", "yml", "c", "cpp", "c++", "h",
    "python", "py", "sql", "html", "xml", "http", "dockerfile", "docker",
    "asm", "x86asm", "nasm", "diff", "markdown", "md", "proto", "protobuf",
    "graphql", "text", "txt", "ini", "cfg",
})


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
            if not snapshot_is_file(crate_manifest):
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
                if snapshot_is_file(crate_dir / "src" / "main.rs"):
                    bins.add(pkg_name)
                src_bin_dir = crate_dir / "src" / "bin"
                if snapshot_is_dir(src_bin_dir):
                    for child in snapshot_iterdir(src_bin_dir):
                        if snapshot_is_file(child) and child.suffix == ".rs":
                            bins.add(child.stem)
                        elif snapshot_is_dir(child) and snapshot_is_file(child / "main.rs"):
                            bins.add(child.name)

            examples: Set[str] = set()
            raw_examples = data.get("example")
            if isinstance(raw_examples, list):
                for entry in raw_examples:
                    if isinstance(entry, dict) and isinstance(entry.get("name"), str):
                        examples.add(entry["name"])
            if pkg_dict.get("autoexamples", True) is not False:
                ex_dir = crate_dir / "examples"
                if snapshot_is_dir(ex_dir):
                    for child in snapshot_iterdir(ex_dir):
                        if snapshot_is_file(child) and child.suffix == ".rs":
                            examples.add(child.stem)
                        elif snapshot_is_dir(child) and snapshot_is_file(child / "main.rs"):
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
