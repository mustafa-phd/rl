"""Submodule `toml_block_split` for `verifier.cargo_checks`."""

from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys
from typing import List, Sequence, Tuple
from verifier.core import CodeBlock, first_diagnostic_line
from verifier.rust_audit import get_rust_symbol_index
from verifier.snapshot import snapshot_iter_manifests, snapshot_read_text

from .compile_fail_doctests import _check_profile_release_split_debuginfo


def verify_toml_block_split_debuginfo(
    md_file: pathlib.Path,
    all_blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Scan `toml` blocks in `level-*/**/*.md` for `[profile.release]` `split-debuginfo` without `debug`."""
    rel = md_file.relative_to(repo_root)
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
    if root_manifest.is_file():
        manifests.append(root_manifest)
    for ws_name in ("examples", "exercises"):
        ws_dir = repo_root / ws_name
        if ws_dir.is_dir():
            manifests.extend(snapshot_iter_manifests(ws_dir))
    for manifest in manifests:
        rel = manifest.relative_to(repo_root).as_posix()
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
        if not crate_dir.is_dir():
            continue
        target_file = repo_root / rel_path
        if not target_file.is_file():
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


def verify_workspace_formatting(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify `examples/` and `exercises/` workspaces pass `cargo fmt --all -- --check`."""
    root_prefix = str(repo_root.resolve()) + os.sep
    for rel_manifest in ("examples/Cargo.toml", "exercises/Cargo.toml"):
        manifest_path = repo_root / rel_manifest
        if not manifest_path.is_file():
            continue

        cmd = [
            "cargo",
            "fmt",
            "--manifest-path",
            str(manifest_path),
            "--all",
            "--",
            "--check",
        ]
        try:
            res = sys.modules["verifier.cargo_checks"].subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            errors.append(
                f"{rel_manifest}: workspace-fmt lint: `cargo fmt --all -- --check` timed out after 60s"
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
                f"run `cargo fmt --manifest-path {rel_manifest} --all`"
            )
