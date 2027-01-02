"""Submodule `workspace_cargo_commands` for `verifier.cargo_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple
from verifier.core import (
    ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS, ALLOWED_UNSAFE_OP_LINT_LEVELS,
    BLOCKQUOTE_PREFIX_RE, INLINE_CODE_RE, MIN_LEVEL12_DOCKER_RUST_VERSION,
    REQUIRED_WORKSPACE_EDITION, REQUIRED_WORKSPACE_RESOLVER, REQUIRED_WORKSPACE_RUST_VERSION,
    RUST_BOOKWORM_IMAGE_RE, RUST_DOCKER_IMAGE_OVERRIDE_RE, ZEROIZE_REQUIRED_CRYPTO_CRATES,
)
from verifier.core.basic_syntax_reteach_rule import ZEROIZE_TRANSITIVE_CRYPTO_CRATES
from verifier.rust_audit import lex_rust2024_via_audit, strip_cfg_test_via_audit
from verifier.snapshot import RUST_WORKSPACE_ROOTS, TOMLDecodeError, get_parsed_markdown_view, load_manifest, snapshot_glob_files, snapshot_is_dir, snapshot_is_file, snapshot_iter_manifests, snapshot_iter_rs_entries, snapshot_read_text, snapshot_rel_posix, snapshot_resolve

from .external_rust_blocks import NON_SHELL_FENCE_LANGS, WorkspaceCargoCatalog
from .cargo_command_validation import _validate_cargo_command_line
from .lockfile_freshness import verify_offline_lockfile_drift
from .workspace_lint_hygiene import verify_workspace_panic_clippy_lints


def verify_workspace_cargo_commands(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    catalog: WorkspaceCargoCatalog,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Validate documented workspace `cargo` commands (`--manifest-path`, `-p`, `--example`, `--bin`, `--features`)."""
    if not catalog.by_name and not catalog.by_workspace:
        return
    if "cargo" not in text:
        return

    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    view = get_parsed_markdown_view(file_path, text)
    if any(line.lstrip().startswith(">") and ("```" in line or "~~~" in line) for _, line in view.non_fenced_lines):
        bq_text = "\n".join(BLOCKQUOTE_PREFIX_RE.sub("", ln) for ln in view.lines)
        view = get_parsed_markdown_view(pathlib.Path(f"{file_path}.bq"), bq_text)
    for start_line, _fl, info, body, _end_line in view.raw_fenced_blocks:
        lang = info.strip().split()[0].lower() if info.strip() else ""
        if lang in NON_SHELL_FENCE_LANGS or "cargo" not in body:
            continue
        cwd_ws: Optional[str] = None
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
                cwd_ws = _validate_cargo_command_line(buf, rel, buf_start_line, cwd_ws, catalog, errors)
                buf = ""
        if buf:
            _validate_cargo_command_line(buf, rel, buf_start_line, cwd_ws, catalog, errors)
    for line_no, raw_line in view.non_fenced_lines:
        if "cargo" not in raw_line:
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
        if not snapshot_is_file(fpath):
            continue
        rel = snapshot_rel_posix(fpath, repo_root)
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


EXAMPLES_LOCKFILE_MAX_DUPLICATES = 35
EXAMPLES_LOCKFILE_ZERO_DUP_CRATES: Tuple[str, ...] = (
    "axum",
    "hashbrown",
    "hmac",
    "rand",
    "tower",
)
_ALLOWED_SYSTEM_TIME_UNIX_EPOCH_FILES: frozenset[str] = frozenset(
    {
        "examples/ttl-store/src/clock.rs",
        "examples/level-04-tokio/src/durable_queue/wal.rs",
    }
)
_SYSTEM_TIME_UNIX_EPOCH_RE = re.compile(
    r"\bSystemTime\s*::\s*now\s*\(\s*\)\s*\.\s*duration_since\s*\(\s*(?:std\s*::\s*time\s*::\s*)?UNIX_EPOCH\b",
    re.S,
)


def _verify_examples_lockfile_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce duplicate-crate ceiling and zero core-crate duplicates on `examples/Cargo.lock`."""
    lock_path = repo_root / "examples" / "Cargo.lock"
    if not snapshot_is_file(lock_path):
        return
    try:
        lock_data = load_manifest(lock_path)
    except TOMLDecodeError as exc:
        errors.append(f"examples/Cargo.lock: manifest-hygiene lint: invalid TOML: {exc}")
        return

    versions_by_name: Dict[str, Set[str]] = {}
    packages = lock_data.get("package")
    if isinstance(packages, list):
        for pkg in packages:
            if not isinstance(pkg, dict):
                continue
            name = pkg.get("name")
            version = pkg.get("version")
            if isinstance(name, str) and isinstance(version, str):
                versions_by_name.setdefault(name, set()).add(version)

    duplicates = {
        name: sorted(vers) for name, vers in versions_by_name.items() if len(vers) > 1
    }
    if len(duplicates) > EXAMPLES_LOCKFILE_MAX_DUPLICATES:
        errors.append(
            f"examples/Cargo.lock: manifest-hygiene lint: resolves {len(duplicates)} duplicate "
            f"crates, exceeding ceiling of {EXAMPLES_LOCKFILE_MAX_DUPLICATES}"
        )
    for core_crate in EXAMPLES_LOCKFILE_ZERO_DUP_CRATES:
        if core_crate in duplicates:
            errors.append(
                f"examples/Cargo.lock: manifest-hygiene lint: core crate '{core_crate}' must "
                f"resolve to a single version, found {duplicates[core_crate]}"
            )


def _verify_no_adhoc_auth_system_time(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Forbid ad-hoc `SystemTime::now().duration_since(UNIX_EPOCH)` outside `ttl-store::clock`."""
    examples_dir = repo_root / "examples"
    if not snapshot_is_dir(examples_dir):
        return
    for rel_posix, rs_path in snapshot_iter_rs_entries(examples_dir, repo_root):
        parts = rel_posix.split("/")
        if len(parts) < 4 or parts[2] != "src":
            continue
        if rel_posix in _ALLOWED_SYSTEM_TIME_UNIX_EPOCH_FILES:
            continue
        raw_src = snapshot_read_text(rs_path)
        non_test = lex_rust2024_via_audit(strip_cfg_test_via_audit(raw_src)).masked_code
        if _SYSTEM_TIME_UNIX_EPOCH_RE.search(non_test):
            errors.append(
                f"{rel_posix}: manifest-hygiene lint: ad-hoc "
                "`SystemTime::now().duration_since(UNIX_EPOCH)` is forbidden outside "
                "`examples/ttl-store/src/clock.rs`; use `ttl_store::clock` instead"
            )


def _verify_centralized_workspace_dependencies(
    parsed_members: Sequence[Tuple[str, Dict[str, object]]],
    ws_deps: Dict[str, object],
    errors: List[str],
) -> None:
    """Flag any workspace member dependency declared without `workspace = true`."""
    for member_rel, mdata in parsed_members:
        for section, dep_tbl in _iter_member_dep_tables(mdata):
            for dep_key, dep_spec in dep_tbl.items():
                is_ws = isinstance(dep_spec, dict) and dep_spec.get("workspace") is True
                if is_ws:
                    continue
                pkg_name = dep_key
                if isinstance(dep_spec, dict) and isinstance(dep_spec.get("package"), str):
                    pkg_name = dep_spec["package"]
                errors.append(
                    f"{member_rel}: manifest-hygiene lint: [{section}] '{pkg_name}' must "
                    "inherit from [workspace.dependencies] via `workspace = true`"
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
        if not snapshot_is_file(member_manifest):
            continue
        checked_manifests.add(snapshot_resolve(member_manifest))
        member_rel = f"{ws_name}/{member}/Cargo.toml"
        try:
            mdata = load_manifest(member_manifest)
        except TOMLDecodeError as exc:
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
            for transitive_crate, backing_crates in ZEROIZE_TRANSITIVE_CRYPTO_CRATES.items():
                if transitive_crate not in deps:
                    continue
                for backing_crate in backing_crates:
                    has_backing_zeroize = (
                        backing_crate in deps
                        and _dep_enables_zeroize(deps[backing_crate], ws_deps, backing_crate)
                    ) or (
                        backing_crate in ws_deps
                        and _dep_enables_zeroize(ws_deps[backing_crate], ws_deps, backing_crate)
                    )
                    if not has_backing_zeroize:
                        errors.append(
                            f"{member_rel}: manifest-hygiene lint: [{dep_section}] '{transitive_crate}' "
                            f"requires '{backing_crate}' to enable the 'zeroize' feature for transitive zeroization"
                        )

    _verify_centralized_workspace_dependencies(parsed_members, ws_deps, errors)


def verify_workspace_manifest_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Rust 2024 edition, rust-version 1.100.1, resolver 3, workspace lint inheritance, crypto zeroize features, and Level 12 Docker pins."""
    checked_manifests: Set[pathlib.Path] = set()
    for ws_name in RUST_WORKSPACE_ROOTS:
        ws_dir = repo_root / ws_name
        manifest = ws_dir / "Cargo.toml"
        if not snapshot_is_file(manifest):
            continue
        checked_manifests.add(snapshot_resolve(manifest))
        manifest_rel = f"{ws_name}/Cargo.toml"
        try:
            data = load_manifest(manifest)
        except TOMLDecodeError as exc:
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
        unsafe_code_level = (
            _extract_lint_level(ws_rust_lints.get("unsafe_code"))
            if isinstance(ws_rust_lints, dict)
            else None
        )
        missing_safety_doc_level = (
            _extract_lint_level(ws_clippy_lints.get("missing_safety_doc"))
            if isinstance(ws_clippy_lints, dict)
            else None
        )
        if (
            unsafe_code_level != "forbid"
            and missing_safety_doc_level not in ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS
        ):
            errors.append(
                f"{manifest_rel}: manifest-hygiene lint: [workspace.lints.clippy] must set "
                f"missing_safety_doc to one of {sorted(ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS)}, "
                f"found {missing_safety_doc_level!r}"
            )
        verify_workspace_panic_clippy_lints(ws_name, ws_dir, manifest_rel, ws_clippy_lints, errors)

        ws_deps_raw = ws_table.get("dependencies")
        ws_deps: Dict[str, object] = ws_deps_raw if isinstance(ws_deps_raw, dict) else {}
        for crypto_crate in ZEROIZE_REQUIRED_CRYPTO_CRATES:
            if crypto_crate in ws_deps and not _dep_enables_zeroize(
                ws_deps[crypto_crate], ws_deps, crypto_crate
            ):
                errors.append(
                    f"{manifest_rel}: manifest-hygiene lint: [workspace.dependencies] '{crypto_crate}' "
                    "must enable the 'zeroize' feature"
                )
        for transitive_crate, backing_crates in ZEROIZE_TRANSITIVE_CRYPTO_CRATES.items():
            if transitive_crate not in ws_deps:
                continue
            for backing_crate in backing_crates:
                if backing_crate not in ws_deps or not _dep_enables_zeroize(
                    ws_deps[backing_crate], ws_deps, backing_crate
                ):
                    errors.append(
                        f"{manifest_rel}: manifest-hygiene lint: [workspace.dependencies] '{transitive_crate}' "
                        f"requires '{backing_crate}' to enable the 'zeroize' feature for transitive zeroization"
                    )
        members = ws_table.get("members")
        if isinstance(members, list):
            _verify_workspace_member_manifest_hygiene(
                ws_name, ws_dir, members, ws_deps, checked_manifests, errors
            )

    for extra_manifest in snapshot_iter_manifests(repo_root):
        if any(part in (".git", "target") for part in extra_manifest.parts):
            continue
        if snapshot_resolve(extra_manifest) in checked_manifests:
            continue
        extra_rel = snapshot_rel_posix(extra_manifest, repo_root)
        try:
            edata = load_manifest(extra_manifest)
        except TOMLDecodeError as exc:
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

    _verify_examples_lockfile_hygiene(repo_root, errors)
    _verify_no_adhoc_auth_system_time(repo_root, errors)
    _verify_level12_docker_pin_hygiene(repo_root, errors)
    _verify_exercises_alloc_budget_coverage(repo_root, errors)
    from .discover_featured_std import _verify_workspace_feature_matrix_ci_parity
    _verify_workspace_feature_matrix_ci_parity(repo_root, errors)


def _verify_exercises_alloc_budget_coverage(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure every top-level crate in `exercises/Cargo.toml` declares `rl-alloc-counter` budget tests."""
    ex_ws = repo_root / "exercises" / "Cargo.toml"
    if not snapshot_is_file(ex_ws):
        return
    try:
        ws_data = load_manifest(ex_ws)
    except TOMLDecodeError:
        return
    ws_table = ws_data.get("workspace")
    if not isinstance(ws_table, dict):
        return
    ws_deps = ws_table.get("dependencies")
    if not (isinstance(ws_deps, dict) and "rl-alloc-counter" in ws_deps):
        return
    members = ws_table.get("members")
    if not isinstance(members, list):
        return
    for member in members:
        if not isinstance(member, str) or "/" in member:
            continue
        crate_dir = repo_root / "exercises" / member
        manifest = crate_dir / "Cargo.toml"
        if not snapshot_is_file(manifest):
            continue
        rel = snapshot_rel_posix(manifest, repo_root)
        try:
            mdata = load_manifest(manifest)
        except TOMLDecodeError:
            continue
        dev_deps = mdata.get("dev-dependencies")
        if not (isinstance(dev_deps, dict) and "rl-alloc-counter" in dev_deps):
            errors.append(
                f"{rel}: manifest-hygiene lint: exercise workspace crate '{member}' must "
                "declare `rl-alloc-counter` in [dev-dependencies] for allocation budget coverage"
            )
        tests_dir = crate_dir / "tests"
        has_alloc_test = False
        if snapshot_is_dir(tests_dir):
            for tf in snapshot_glob_files(tests_dir, "*.rs"):
                txt = snapshot_read_text(tf)
                if ("#[global_allocator]" in txt and "CountingAllocator" in txt) or (
                    "allocation_budget_suite!" in txt
                ):
                    has_alloc_test = True
                    break
        if not has_alloc_test:
            errors.append(
                f"exercises/{member}/tests: manifest-hygiene lint: crate '{member}' must "
                "provide a deterministic `CountingAllocator` (`#[global_allocator]`) budget test"
            )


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
