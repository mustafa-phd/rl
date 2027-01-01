"""Submodule `toml_block_split` for `verifier.cargo_checks`."""

from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys
from typing import Dict, List, Optional, Sequence, Set, Tuple
from verifier.core import (
    ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS,
    ALLOWED_UNSAFE_OP_LINT_LEVELS,
    CodeBlock,
    EX_CRATE_LEVEL_RE,
    LEVEL_DIR_NUM_RE,
    REQUIRED_WORKSPACE_EDITION,
    REQUIRED_WORKSPACE_RUST_VERSION,
    first_diagnostic_line,
    normalize_level_prefixes,
    parse_workspace_members,
)
from verifier.rust_audit import get_rust_symbol_index
from verifier.snapshot import TOMLDecodeError, iter_rust_workspace_roots, load_manifest, snapshot_is_dir, snapshot_is_file, snapshot_iter_manifests, snapshot_iterdir, snapshot_read_text, snapshot_rel_posix, snapshot_resolve

from .compile_fail_doctests import _check_profile_release_split_debuginfo


def verify_toml_block_split_debuginfo(
    md_file: pathlib.Path,
    all_blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Scan `toml` blocks in `level-*/**/*.md` for `[profile.release]` `split-debuginfo` without `debug`."""
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(md_file, repo_root)))
    if not (rel.parts and rel.parts[0].startswith("level-") and rel.suffix == ".md"):
        return
    for block in all_blocks:
        if not block.info_tokens or block.info_tokens[0].lower() != "toml":
            continue
        if "# ❌" in block.body or "// ❌" in block.body:
            continue
        _check_profile_release_split_debuginfo(block.body, f"{rel}:{block.line_no}", errors)


def verify_manifest_split_debuginfo(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Scan workspace `Cargo.toml` files for `[profile.release]` `split-debuginfo` without `debug`."""
    manifests: List[pathlib.Path] = []
    root_manifest = repo_root / "Cargo.toml"
    if snapshot_is_file(root_manifest):
        manifests.append(root_manifest)
    for _ws_name, ws_dir in iter_rust_workspace_roots(repo_root):
        manifests.extend(snapshot_iter_manifests(ws_dir))
    for manifest in manifests:
        rel = snapshot_rel_posix(manifest, repo_root)
        _check_profile_release_split_debuginfo(snapshot_read_text(manifest), rel, errors)


_ENCAPSULATED_PROTOCOL_STRUCTS: Tuple[Tuple[str, str], ...] = (
    ("examples/level-05-web-db/src/rest_patterns.rs", "EntityTag"),
    ("examples/level-05-web-db/src/rest_patterns.rs", "EntityTagRef"),
    ("examples/level-05-web-db/src/auth/jwks.rs", "JwkEntry"),
    ("examples/level-06-web-security/src/modern_auth/webauthn.rs", "StoredPasskey"),
    ("examples/level-05-web-db/src/grpc_web.rs", "GrpcWebCorsPolicy"),
)


_COMPILE_FAIL_E0451_FENCE_RE = re.compile(
    r"^\s*///\s*`{3,}\s*(?:rust\s*,\s*)?compile_fail\s*,\s*E0451\b"
)


def _extract_preceding_doc_block(raw_text: str, decl_offset: int) -> str:
    """Collect the contiguous `///` doc-comment block above a struct declaration (skipping attributes and blank lines)."""
    prefix = raw_text[:decl_offset]
    lines = prefix.splitlines()
    last_nl = raw_text.rfind("\n", 0, decl_offset)
    if last_nl != decl_offset - 1 and lines:
        lines = lines[:-1]

    doc_lines: List[str] = []
    seen_doc = False
    for line in reversed(lines):
        stripped = line.strip()
        if not stripped:
            if seen_doc:
                break
            continue
        if stripped.startswith("///"):
            seen_doc = True
            doc_lines.append(line)
            continue
        if not seen_doc and (stripped.startswith("#[") or stripped.startswith("]")):
            continue
        if not seen_doc and not stripped.endswith(";") and not stripped.endswith("}"):
            # Multi-line attribute continuation above the struct declaration.
            continue
        break
    return "\n".join(reversed(doc_lines))


def verify_protocol_struct_encapsulation(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify encapsulated L5/L6 protocol structs (`EntityTag`, `EntityTagRef`, `JwkEntry`,
    `StoredPasskey`, `GrpcWebCorsPolicy`) keep exclusively private fields and retain a
    `compile_fail,E0451` doctest guarding against direct struct-literal forgery."""
    for rel_posix, struct_name in _ENCAPSULATED_PROTOCOL_STRUCTS:
        rel_path = pathlib.Path(rel_posix)
        crate_dir = repo_root / rel_path.parts[0] / rel_path.parts[1]
        if not snapshot_is_dir(crate_dir):
            continue
        target_file = repo_root / rel_path
        if not snapshot_is_file(target_file):
            errors.append(
                f"{rel_posix}: protocol-encapsulation lint: missing required source file "
                f"defining encapsulated struct `{struct_name}`"
            )
            continue

        raw = snapshot_read_text(target_file)
        sym_idx = get_rust_symbol_index(target_file)
        st = next(
            (
                s
                for s in sym_idx.structs
                if s.name == struct_name
                and s.visibility == "pub"
                and not s.in_cfg_test
                and not s.in_fn_body
            ),
            None,
        )
        if st is None:
            errors.append(
                f"{rel_posix}: protocol-encapsulation lint: missing required public struct "
                f"`{struct_name}`"
            )
            continue

        # Locate the exact `pub struct <Name>` line inside the item's span
        # (syn's item span starts at the first `///` doc comment or `#[...]` attribute).
        raw_lines = raw.splitlines(keepends=True)
        decl_line_no = st.start_line
        decl_offset = 0
        running_offset = 0
        for idx, raw_line in enumerate(raw_lines, start=1):
            if idx == st.start_line:
                decl_offset = running_offset
            if st.start_line <= idx <= st.end_line:
                stripped_line = raw_line.lstrip()
                if not stripped_line.startswith(("///", "//!", "#[")) and re.search(
                    rf"\bpub\s+struct\s+{re.escape(struct_name)}\b", raw_line
                ):
                    decl_line_no = idx
                    decl_offset = running_offset
                    break
            running_offset += len(raw_line)

        if st.kind == "unit":
            errors.append(
                f"{rel_posix}:{decl_line_no}: protocol-encapsulation lint: could not parse fields "
                f"of `{struct_name}`"
            )
            continue

        has_pub_field = any(f.visibility.startswith("pub") for f in st.fields)
        if has_pub_field:
            errors.append(
                f"{rel_posix}:{decl_line_no}: protocol-encapsulation lint: `{struct_name}` must keep "
                "all fields private to prevent invariant bypass"
            )

        doc_block = _extract_preceding_doc_block(raw, decl_offset)
        has_e0451_doctest = bool(
            any(_COMPILE_FAIL_E0451_FENCE_RE.match(ln) for ln in doc_block.splitlines())
            and re.search(rf"\b{re.escape(struct_name)}\b", doc_block)
        )
        if not has_e0451_doctest:
            errors.append(
                f"{rel_posix}:{decl_line_no}: protocol-encapsulation lint: `{struct_name}` must "
                "retain a `compile_fail,E0451` doctest guarding its private fields"
            )


def _collect_formatting_manifests(repo_root: pathlib.Path) -> List[Tuple[str, pathlib.Path]]:
    """Collect workspace, capstone, and standalone tool `Cargo.toml` manifests for `cargo fmt -- --check`."""
    targets: List[Tuple[str, pathlib.Path]] = []
    for ws_name, ws_dir in iter_rust_workspace_roots(repo_root):
        ws_manifest = ws_dir / "Cargo.toml"
        if snapshot_is_file(ws_manifest):
            targets.append((f"{ws_name}/Cargo.toml", ws_manifest))
        elif ws_name == "capstones":
            for entry in sorted(snapshot_iterdir(ws_dir)):
                if snapshot_is_dir(entry) and snapshot_is_file(entry / "Cargo.toml"):
                    targets.append((f"{ws_name}/{entry.name}/Cargo.toml", entry / "Cargo.toml"))
    tools_manifest = repo_root / "tools" / "rl-snippet-externs" / "Cargo.toml"
    if snapshot_is_file(tools_manifest):
        targets.append(("tools/rl-snippet-externs/Cargo.toml", tools_manifest))
    return targets


def verify_capstone_manifest_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Rust 2024 edition, MSRV, and unsafe-lint hygiene on standalone `capstones/*` manifests."""
    capstones_dir = repo_root / "capstones"
    if not snapshot_is_dir(capstones_dir):
        return
    for manifest in snapshot_iter_manifests(capstones_dir):
        if any(part in (".git", "target") for part in manifest.parts):
            continue
        rel = snapshot_rel_posix(manifest, repo_root)
        try:
            data = load_manifest(manifest)
        except TOMLDecodeError as exc:
            errors.append(f"{rel}: manifest-hygiene lint: invalid TOML: {exc}")
            continue
        pkg = data.get("package")
        if not isinstance(pkg, dict):
            continue
        edition = pkg.get("edition")
        if not (edition == REQUIRED_WORKSPACE_EDITION or (isinstance(edition, dict) and edition.get("workspace") is True)):
            errors.append(
                f"{rel}: manifest-hygiene lint: [package] edition must be "
                f"'{REQUIRED_WORKSPACE_EDITION}' (or inherit workspace), found {edition!r}"
            )
        rust_ver = pkg.get("rust-version")
        if not (rust_ver == REQUIRED_WORKSPACE_RUST_VERSION or (isinstance(rust_ver, dict) and rust_ver.get("workspace") is True)):
            errors.append(
                f"{rel}: manifest-hygiene lint: [package] rust-version must be "
                f"'{REQUIRED_WORKSPACE_RUST_VERSION}' (or inherit workspace), found {rust_ver!r}"
            )
        lints = data.get("lints")
        if not (isinstance(lints, dict) and lints.get("workspace") is True):
            rust_lints = lints.get("rust") if isinstance(lints, dict) else None
            clippy_lints = lints.get("clippy") if isinstance(lints, dict) else None
            op_entry = rust_lints.get("unsafe_op_in_unsafe_fn") if isinstance(rust_lints, dict) else None
            op_level = op_entry if isinstance(op_entry, str) else (op_entry.get("level") if isinstance(op_entry, dict) else None)
            if op_level not in ALLOWED_UNSAFE_OP_LINT_LEVELS:
                errors.append(
                    f"{rel}: manifest-hygiene lint: [lints.rust] unsafe_op_in_unsafe_fn must be "
                    f"one of {sorted(ALLOWED_UNSAFE_OP_LINT_LEVELS)}, found {op_level!r}"
                )
            undoc_entry = clippy_lints.get("undocumented_unsafe_blocks") if isinstance(clippy_lints, dict) else None
            undoc_level = undoc_entry if isinstance(undoc_entry, str) else (undoc_entry.get("level") if isinstance(undoc_entry, dict) else None)
            if undoc_level not in ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS:
                errors.append(
                    f"{rel}: manifest-hygiene lint: [lints.clippy] undocumented_unsafe_blocks must be "
                    f"one of {sorted(ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS)}, found {undoc_level!r}"
                )
            unsafe_code_entry = rust_lints.get("unsafe_code") if isinstance(rust_lints, dict) else None
            unsafe_code_level = unsafe_code_entry if isinstance(unsafe_code_entry, str) else (unsafe_code_entry.get("level") if isinstance(unsafe_code_entry, dict) else None)
            safety_doc_entry = clippy_lints.get("missing_safety_doc") if isinstance(clippy_lints, dict) else None
            safety_doc_level = safety_doc_entry if isinstance(safety_doc_entry, str) else (safety_doc_entry.get("level") if isinstance(safety_doc_entry, dict) else None)
            if (
                unsafe_code_level != "forbid"
                and safety_doc_level not in ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS
            ):
                errors.append(
                    f"{rel}: manifest-hygiene lint: [lints.clippy] missing_safety_doc must be "
                    f"one of {sorted(ALLOWED_UNDOCUMENTED_UNSAFE_LINT_LEVELS)}, found {safety_doc_level!r}"
                )


_CAPSTONE_OWNING_LEVELS: frozenset[str] = frozenset({"level-12"})


def _resolve_scoped_workspace_packages(
    manifest_path: pathlib.Path,
    scoped_crates: Optional[Set[str]],
    norm_levels: Set[str],
) -> List[str]:
    """Resolve `[package].name` for workspace members matching `scoped_crates` or `norm_levels`."""
    members = parse_workspace_members(manifest_path)
    if not members:
        return []
    ws_dir = manifest_path.parent
    matched: Set[str] = set()
    for member in members:
        member_parts = pathlib.PurePosixPath(member).parts
        top_dir = member_parts[0] if member_parts else member
        leaf_name = member_parts[-1] if member_parts else member
        member_manifest = ws_dir / member / "Cargo.toml"
        pkg_name = leaf_name
        if snapshot_is_file(member_manifest):
            try:
                data = load_manifest(member_manifest)
            except (TOMLDecodeError, OSError):
                data = {}
            pkg = data.get("package")
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                pkg_name = pkg["name"]

        is_match = False
        if scoped_crates is not None:
            is_match = (
                member in scoped_crates
                or top_dir in scoped_crates
                or leaf_name in scoped_crates
                or pkg_name in scoped_crates
            )
        elif norm_levels:
            m_ex = EX_CRATE_LEVEL_RE.match(top_dir)
            m_lv = LEVEL_DIR_NUM_RE.match(top_dir)
            if m_ex and f"level-{int(m_ex.group(1)):02d}" in norm_levels:
                is_match = True
            elif m_lv and f"level-{int(m_lv.group(1)):02d}" in norm_levels:
                is_match = True
        if is_match:
            matched.add(pkg_name)
    return sorted(matched)


def verify_workspace_formatting(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    scoped_crates: Optional[Set[str]] = None,
    only_levels: Optional[Set[str]] = None,
) -> None:
    """Verify `examples/`, `exercises/`, and `capstones/` pass `cargo fmt -- --check`."""
    root_prefix = str(snapshot_resolve(repo_root)) + os.sep
    is_scoped = scoped_crates is not None or only_levels is not None
    norm_levels = normalize_level_prefixes(only_levels) if only_levels else set()
    include_capstones = bool(norm_levels & _CAPSTONE_OWNING_LEVELS)

    for rel_manifest, manifest_path in _collect_formatting_manifests(repo_root):
        pkg_flags: List[str] = []
        if is_scoped:
            if rel_manifest.startswith("capstones/") or rel_manifest == "tools/rl-snippet-externs/Cargo.toml":
                if not include_capstones:
                    continue
            else:
                matched_pkgs = _resolve_scoped_workspace_packages(
                    manifest_path, scoped_crates, norm_levels
                )
                if not matched_pkgs:
                    continue
                for pkg_name in matched_pkgs:
                    pkg_flags.extend(["-p", pkg_name])

        cmd = [
            "cargo",
            "fmt",
            "--manifest-path",
            str(manifest_path),
            *pkg_flags,
            "--",
            "--check",
        ]
        try:
            res = sys.modules["verifier.cargo_checks"].subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            errors.append(
                f"{rel_manifest}: workspace-fmt lint: `cargo fmt -- --check` timed out after 60s"
            )
            continue
        except FileNotFoundError as exc:
            errors.append(
                f"{rel_manifest}: workspace-fmt lint: failed to invoke `cargo fmt`: {exc}"
            )
            continue

        if res.returncode != 0:
            diff_headers = [
                line.strip().replace(root_prefix, "")
                for line in res.stdout.splitlines()
                if line.startswith("Diff in ")
            ]
            if diff_headers:
                preview = "; ".join(diff_headers[:5])
                if len(diff_headers) > 5:
                    preview += f" (+{len(diff_headers) - 5} more)"
                summary = f"{len(diff_headers)} diff(s): {preview}"
            else:
                summary = first_diagnostic_line(res.stderr or res.stdout) or f"exit {res.returncode}"
            errors.append(
                f"{rel_manifest}: workspace-fmt lint: unformatted Rust code detected ({summary}); "
                f"run `cargo fmt --manifest-path {rel_manifest}`"
            )


_CAPSTONE_STALE_TYPE_RE = re.compile(r"\b(TempFileGuard|RequestBodyLimitLayer)\b")
_CAPSTONE_STALE_TYPE_REPLACEMENTS: Dict[str, str] = {
    "TempFileGuard": "FileCleanupGuard",
    "RequestBodyLimitLayer": "DefaultBodyLimit",
}
_CAPSTONE_NONCE_HTML_LINE_RE = re.compile(r"(?=.*nonce)(?=.*HTML)", re.I)
_CAPSTONE_PUBLIC_CACHE_RE = re.compile(r"Cache-Control:\s*public\s*,\s*max-age", re.I)
_CAPSTONE_NO_STORE_RE = re.compile(r"Cache-Control:\s*no-store", re.I)


def verify_capstone_readme_security(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify capstone READMEs enforce `Cache-Control: no-store` for nonce-bearing HTML
    and never regress to stale renamed type names (`TempFileGuard`, `RequestBodyLimitLayer`)."""
    capstones_dir = repo_root / "capstones"
    if not snapshot_is_dir(capstones_dir):
        return
    for entry in sorted(snapshot_iterdir(capstones_dir)):
        readme = entry / "README.md"
        if not snapshot_is_dir(entry) or not snapshot_is_file(readme):
            continue
        rel = snapshot_rel_posix(readme, repo_root)
        text = snapshot_read_text(readme)
        has_nonce_html = False
        has_nonce_no_store = False
        for line_no, raw_line in enumerate(text.splitlines(), start=1):
            for m in _CAPSTONE_STALE_TYPE_RE.finditer(raw_line):
                stale = m.group(1)
                repl = _CAPSTONE_STALE_TYPE_REPLACEMENTS[stale]
                errors.append(
                    f"{rel}:{line_no}: capstone-readme-security lint: stale type name `{stale}` "
                    f"found in capstone README; use `{repl}` instead"
                )
            if _CAPSTONE_NONCE_HTML_LINE_RE.search(raw_line):
                has_nonce_html = True
                if _CAPSTONE_NO_STORE_RE.search(raw_line):
                    has_nonce_no_store = True
                elif _CAPSTONE_PUBLIC_CACHE_RE.search(raw_line):
                    errors.append(
                        f"{rel}:{line_no}: capstone-readme-security lint: nonce-bearing HTML "
                        "route must specify `Cache-Control: no-store`, not `public, max-age`"
                    )
        if has_nonce_html and not has_nonce_no_store:
            errors.append(
                f"{rel}:1: capstone-readme-security lint: capstone README documents nonce-bearing "
                "HTML routes without requiring `Cache-Control: no-store`"
            )

