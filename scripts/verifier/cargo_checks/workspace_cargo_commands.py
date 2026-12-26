"""Submodule `workspace_cargo_commands` for `verifier.cargo_checks`."""

from __future__ import annotations

import pathlib
import re
import tomllib
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple
from verifier.core import (
    ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS, ALLOWED_UNSAFE_OP_LINT_LEVELS,
    BLOCKQUOTE_PREFIX_RE, INLINE_CODE_RE, MIN_LEVEL12_DOCKER_RUST_VERSION,
    REQUIRED_WORKSPACE_EDITION, REQUIRED_WORKSPACE_RESOLVER, REQUIRED_WORKSPACE_RUST_VERSION,
    RUST_BOOKWORM_IMAGE_RE, RUST_DOCKER_IMAGE_OVERRIDE_RE, ZEROIZE_REQUIRED_CRYPTO_CRATES,
    _is_fence_close, _parse_fence_open,
)
from verifier.snapshot import snapshot_iter_manifests, snapshot_read_text

from .external_rust_blocks import NON_SHELL_FENCE_LANGS, WorkspaceCargoCatalog
from .part_04 import _validate_cargo_command_line


def verify_workspace_cargo_commands(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    catalog: WorkspaceCargoCatalog,
    errors: List[str],
) -> None:
    """Validate documented workspace `cargo` commands (`--manifest-path`, `-p`, `--example`, `--bin`, `--features`)."""
    if not catalog.by_name and not catalog.by_workspace:
        return
    if "cargo" not in text:
        return

    rel = file_path.relative_to(repo_root)
    lines = text.splitlines()
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_is_shell = False
    cwd_ws: Optional[str] = None
    buf = ""
    buf_start_line = 0

    for line_no, raw_line in enumerate(lines, start=1):
        bq_stripped = BLOCKQUOTE_PREFIX_RE.sub("", raw_line)
        if in_fence:
            if _is_fence_close(bq_stripped, fence_char, fence_len):
                if fence_is_shell and buf:
                    _validate_cargo_command_line(buf, rel, buf_start_line, cwd_ws, catalog, errors)
                    buf = ""
                in_fence = False
                fence_char = ""
                fence_len = 0
                fence_is_shell = False
                cwd_ws = None
                continue
            if not fence_is_shell:
                continue
            stripped = bq_stripped.rstrip()
            if not buf:
                buf_start_line = line_no
            if stripped.endswith("\\"):
                buf += stripped[:-1] + " "
            else:
                buf += stripped
                cwd_ws = _validate_cargo_command_line(buf, rel, buf_start_line, cwd_ws, catalog, errors)
                buf = ""
            continue

        opened = _parse_fence_open(bq_stripped)
        if opened is not None:
            in_fence = True
            fence_char, fence_len, info = opened
            lang = info.strip().split()[0].lower() if info.strip() else ""
            fence_is_shell = lang not in NON_SHELL_FENCE_LANGS
            cwd_ws = None
            buf = ""
            continue

        for m in INLINE_CODE_RE.finditer(raw_line):
            span = m.group(0).strip("`")
            if "cargo" in span:
                _validate_cargo_command_line(span, rel, line_no, None, catalog, errors)


def _extract_lint_level(lint_entry: object) -> Optional[str]:
    """Return the lint level string from a Cargo `[workspace.lints.*]` entry."""
    if isinstance(lint_entry, str):
        return lint_entry
    if isinstance(lint_entry, dict):
        level = lint_entry.get("level")
        if isinstance(level, str):
            return level
    return None


def _dep_enables_zeroize(
    dep_spec: object,
    ws_deps: Dict[str, object],
    crate_name: str,
) -> bool:
    """Return True if a Cargo dependency specification enables the `zeroize` feature."""
    if not isinstance(dep_spec, dict):
        return False
    features = dep_spec.get("features")
    if isinstance(features, list) and "zeroize" in features:
        return True
    if dep_spec.get("workspace") is True:
        ws_spec = ws_deps.get(crate_name)
        if isinstance(ws_spec, dict):
            ws_features = ws_spec.get("features")
            if isinstance(ws_features, list) and "zeroize" in ws_features:
                return True
    return False


def _verify_level12_docker_pin_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Level 12 Docker image pin hygiene across README.md and verify_formal.sh."""
    l12_dir = repo_root / "examples" / "level-12-verification"
    l12_readme = l12_dir / "README.md"
    l12_script = l12_dir / "verify_formal.sh"
    pinned_tags_by_file: Dict[str, Set[str]] = {}
    for fpath in (l12_readme, l12_script):
        if not fpath.is_file():
            continue
        rel = fpath.relative_to(repo_root).as_posix()
        text = snapshot_read_text(fpath)
        matches = list(RUST_BOOKWORM_IMAGE_RE.finditer(text))
        if not matches:
            errors.append(
                f"{rel}: manifest-hygiene lint: missing pinned 'rust:<major>.<minor>-bookworm' "
                "Docker image tag"
            )
            continue
        tags: Set[str] = set()
        for m in matches:
            ver = (int(m.group(1)), int(m.group(2)))
            tag = m.group(0)
            tags.add(tag)
            if ver < MIN_LEVEL12_DOCKER_RUST_VERSION:
                errors.append(
                    f"{rel}: manifest-hygiene lint: stale Docker image pin '{tag}' "
                    f"(minimum supported is rust:{MIN_LEVEL12_DOCKER_RUST_VERSION[0]}."
                    f"{MIN_LEVEL12_DOCKER_RUST_VERSION[1]}-bookworm)"
                )
        pinned_tags_by_file[rel] = tags
        if fpath == l12_script and not RUST_DOCKER_IMAGE_OVERRIDE_RE.search(text):
            errors.append(
                f"{rel}: manifest-hygiene lint: verify_formal.sh must support optional "
                'RUST_DOCKER_IMAGE override (e.g. RUST_DOCKER_IMAGE="${RUST_DOCKER_IMAGE:-rust:1.100-bookworm}")'
            )

    if len(pinned_tags_by_file) == 2:
        tag_sets = list(pinned_tags_by_file.values())
        if tag_sets[0] != tag_sets[1]:
            errors.append(
                "examples/level-12-verification: manifest-hygiene lint: Docker image pin mismatch "
                f"between README.md ({sorted(tag_sets[0])}) and verify_formal.sh ({sorted(tag_sets[1])})"
            )


def _iter_member_dep_tables(
    mdata: Dict[str, object],
) -> Iterable[Tuple[str, Dict[str, object]]]:
    """Yield `(section_name, dep_table)` pairs from a member `Cargo.toml` dict."""
    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
        tbl = mdata.get(key)
        if isinstance(tbl, dict):
            yield key, tbl
    targets = mdata.get("target")
    if isinstance(targets, dict):
        for target_cfg, target_tbl in targets.items():
            if not isinstance(target_tbl, dict):
                continue
            for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                tbl = target_tbl.get(key)
                if isinstance(tbl, dict):
                    yield f"target.{target_cfg}.{key}", tbl


def _verify_centralized_workspace_dependencies(
    parsed_members: Sequence[Tuple[str, Dict[str, object]]],
    ws_deps: Dict[str, object],
    errors: List[str],
) -> None:
    """Flag any dependency declared in >= 2 workspace members without `workspace = true`."""
    members_by_dep: Dict[str, Set[str]] = {}
    non_ws_decls: Dict[str, List[Tuple[str, str]]] = {}

    for member_rel, mdata in parsed_members:
        for section, dep_tbl in _iter_member_dep_tables(mdata):
            for dep_key, dep_spec in dep_tbl.items():
                is_ws = isinstance(dep_spec, dict) and dep_spec.get("workspace") is True
                pkg_name = dep_key
                if isinstance(dep_spec, dict) and isinstance(dep_spec.get("package"), str):
                    pkg_name = dep_spec["package"]
                elif is_ws:
                    ws_spec = ws_deps.get(dep_key)
                    if isinstance(ws_spec, dict) and isinstance(ws_spec.get("package"), str):
                        pkg_name = ws_spec["package"]
                members_by_dep.setdefault(pkg_name, set()).add(member_rel)
                if not is_ws:
                    non_ws_decls.setdefault(pkg_name, []).append((member_rel, section))

    for dep_name in sorted(members_by_dep):
        member_count = len(members_by_dep[dep_name])
        if member_count < 2:
            continue
        for member_rel, section in non_ws_decls.get(dep_name, ()):
            errors.append(
                f"{member_rel}: manifest-hygiene lint: [{section}] '{dep_name}' is declared in "
                f"{member_count} workspace members and must inherit from [workspace.dependencies] "
                "via `workspace = true`"
            )


def _verify_workspace_member_manifest_hygiene(
    ws_name: str,
    ws_dir: pathlib.Path,
    members: Sequence[object],
    ws_deps: Dict[str, object],
    checked_manifests: Set[pathlib.Path],
    errors: List[str],
) -> None:
    """Validate edition, rust-version, workspace lints, crypto zeroize, and centralized deps."""
    parsed_members: List[Tuple[str, Dict[str, object]]] = []
    for member in members:
        if not isinstance(member, str):
            continue
        member_manifest = ws_dir / member / "Cargo.toml"
        if not member_manifest.is_file():
            continue
        checked_manifests.add(member_manifest.resolve())
        member_rel = f"{ws_name}/{member}/Cargo.toml"
        try:
            mdata = tomllib.loads(snapshot_read_text(member_manifest))
        except tomllib.TOMLDecodeError as exc:
            errors.append(f"{member_rel}: manifest-hygiene lint: invalid TOML: {exc}")
            continue
        parsed_members.append((member_rel, mdata))

        mpkg = mdata.get("package")
        medition = mpkg.get("edition") if isinstance(mpkg, dict) else None
        if not (medition == REQUIRED_WORKSPACE_EDITION or (isinstance(medition, dict) and medition.get("workspace") is True)):
            errors.append(
                f"{member_rel}: manifest-hygiene lint: [package] edition must inherit "
                f"workspace or be '{REQUIRED_WORKSPACE_EDITION}', found {medition!r}"
            )
        mrust_version = mpkg.get("rust-version") if isinstance(mpkg, dict) else None
        if not (mrust_version == REQUIRED_WORKSPACE_RUST_VERSION or (isinstance(mrust_version, dict) and mrust_version.get("workspace") is True)):
            errors.append(
                f"{member_rel}: manifest-hygiene lint: [package] rust-version must inherit "
                f"workspace or be '{REQUIRED_WORKSPACE_RUST_VERSION}', found {mrust_version!r}"
            )
        mlints = mdata.get("lints")
        if not (isinstance(mlints, dict) and mlints.get("workspace") is True):
            errors.append(
                f"{member_rel}: manifest-hygiene lint: missing '[lints] workspace = true' inheritance"
            )
        for dep_section in ("dependencies", "dev-dependencies"):
            deps = mdata.get(dep_section)
            if not isinstance(deps, dict):
                continue
            for crypto_crate in ZEROIZE_REQUIRED_CRYPTO_CRATES:
                if crypto_crate in deps and not _dep_enables_zeroize(
                    deps[crypto_crate], ws_deps, crypto_crate
                ):
                    errors.append(
                        f"{member_rel}: manifest-hygiene lint: [{dep_section}] '{crypto_crate}' "
                        "must enable the 'zeroize' feature (directly or via [workspace.dependencies])"
                    )

    _verify_centralized_workspace_dependencies(parsed_members, ws_deps, errors)


def verify_workspace_manifest_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Rust 2024 edition, rust-version 1.100.1, resolver 3, workspace lint inheritance, crypto zeroize features, and Level 12 Docker pins."""
    checked_manifests: Set[pathlib.Path] = set()
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        manifest = ws_dir / "Cargo.toml"
        if not manifest.is_file():
            continue
        checked_manifests.add(manifest.resolve())
        manifest_rel = f"{ws_name}/Cargo.toml"
        try:
            data = tomllib.loads(snapshot_read_text(manifest))
        except tomllib.TOMLDecodeError as exc:
            errors.append(f"{manifest_rel}: manifest-hygiene lint: invalid TOML: {exc}")
            continue

        ws_table = data.get("workspace")
        if not isinstance(ws_table, dict):
            errors.append(f"{manifest_rel}: manifest-hygiene lint: missing [workspace] table")
            continue

        resolver = ws_table.get("resolver")
        if resolver != REQUIRED_WORKSPACE_RESOLVER:
            errors.append(
                f"{manifest_rel}: manifest-hygiene lint: [workspace] resolver must be "
                f"'{REQUIRED_WORKSPACE_RESOLVER}', found {resolver!r}"
            )

        ws_pkg = ws_table.get("package")
        ws_edition = ws_pkg.get("edition") if isinstance(ws_pkg, dict) else None
        if ws_edition != REQUIRED_WORKSPACE_EDITION:
            errors.append(
                f"{manifest_rel}: manifest-hygiene lint: [workspace.package] edition must be "
                f"'{REQUIRED_WORKSPACE_EDITION}', found {ws_edition!r}"
            )

        ws_rust_version = ws_pkg.get("rust-version") if isinstance(ws_pkg, dict) else None
        if ws_rust_version != REQUIRED_WORKSPACE_RUST_VERSION:
            errors.append(
                f"{manifest_rel}: manifest-hygiene lint: [workspace.package] rust-version must be "
                f"'{REQUIRED_WORKSPACE_RUST_VERSION}', found {ws_rust_version!r}"
            )

        ws_lints = ws_table.get("lints")
        ws_rust_lints = ws_lints.get("rust") if isinstance(ws_lints, dict) else None
        unsafe_op_level = (
            _extract_lint_level(ws_rust_lints.get("unsafe_op_in_unsafe_fn"))
            if isinstance(ws_rust_lints, dict)
            else None
        )
        if unsafe_op_level not in ALLOWED_UNSAFE_OP_LINT_LEVELS:
            errors.append(
                f"{manifest_rel}: manifest-hygiene lint: [workspace.lints.rust] must set "
                f"unsafe_op_in_unsafe_fn to one of {sorted(ALLOWED_UNSAFE_OP_LINT_LEVELS)}, "
                f"found {unsafe_op_level!r}"
            )

        ws_clippy_lints = ws_lints.get("clippy") if isinstance(ws_lints, dict) else None
        undocumented_unsafe_level = (
            _extract_lint_level(ws_clippy_lints.get("undocumented_unsafe_blocks"))
            if isinstance(ws_clippy_lints, dict)
            else None
        )
        if undocumented_unsafe_level not in ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS:
            errors.append(
                f"{manifest_rel}: manifest-hygiene lint: [workspace.lints.clippy] must set "
                f"undocumented_unsafe_blocks to one of "
                f"{sorted(ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS)}, "
                f"found {undocumented_unsafe_level!r}"
            )

        ws_deps_raw = ws_table.get("dependencies")
        ws_deps: Dict[str, object] = ws_deps_raw if isinstance(ws_deps_raw, dict) else {}
        members = ws_table.get("members")
        if isinstance(members, list):
            _verify_workspace_member_manifest_hygiene(
                ws_name, ws_dir, members, ws_deps, checked_manifests, errors
            )

    for extra_manifest in snapshot_iter_manifests(repo_root):
        if any(part in (".git", "target") for part in extra_manifest.parts):
            continue
        if extra_manifest.resolve() in checked_manifests:
            continue
        extra_rel = extra_manifest.relative_to(repo_root).as_posix()
        try:
            edata = tomllib.loads(snapshot_read_text(extra_manifest))
        except tomllib.TOMLDecodeError as exc:
            errors.append(f"{extra_rel}: manifest-hygiene lint: invalid TOML: {exc}")
            continue
        epkg = edata.get("package")
        if isinstance(epkg, dict):
            eedition = epkg.get("edition")
            if not (eedition == REQUIRED_WORKSPACE_EDITION or (isinstance(eedition, dict) and eedition.get("workspace") is True)):
                errors.append(
                    f"{extra_rel}: manifest-hygiene lint: [package] edition must be "
                    f"'{REQUIRED_WORKSPACE_EDITION}' (or inherit workspace), found {eedition!r}"
                )

    _verify_level12_docker_pin_hygiene(repo_root, errors)


def _verify_counting_allocator_miri_steps(
    active_lines: Sequence[str],
    workflow_rel: str,
    errors: List[str],
) -> None:
    """Verify default and Tree Borrows Miri steps for `counting_allocator` in CI."""
    miri_cmd_re = re.compile(
        r"\bcargo\s+\+nightly\s+miri\s+run\b[^\n]*?(?:-p|--package)\s+level-07-unsafe-miri\b[^\n]*?--example\s+counting_allocator(?:\s|$)"
    )
    step_blocks: List[str] = []
    current_step: List[str] = []
    for line in active_lines:
        if re.match(r"^\s*-\s+(?:name|run|uses|env):", line):
            if current_step:
                step_blocks.append("\n".join(current_step))
            current_step = [line]
        else:
            current_step.append(line)
    if current_step:
        step_blocks.append("\n".join(current_step))

    has_default_miri = False
    has_tree_borrows_miri = False
    for step in step_blocks:
        if not miri_cmd_re.search(step):
            continue
        has_tb = "-Zmiri-tree-borrows" in step
        has_sp = "-Zmiri-strict-provenance" in step
        if has_tb and has_sp:
            has_tree_borrows_miri = True
        elif not has_tb:
            has_default_miri = True

    if not has_default_miri:
        errors.append(
            f"{workflow_rel}: ci-parity lint: missing default Miri step "
            "`cargo +nightly miri run ... -p level-07-unsafe-miri --example counting_allocator`"
        )
    if not has_tree_borrows_miri:
        errors.append(
            f"{workflow_rel}: ci-parity lint: missing Tree Borrows + Strict Provenance Miri step "
            "`MIRIFLAGS=\"-Zmiri-tree-borrows -Zmiri-strict-provenance\"` for "
            "`level-07-unsafe-miri --example counting_allocator`"
        )
