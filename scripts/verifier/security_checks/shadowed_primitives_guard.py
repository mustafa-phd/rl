"""Anti-regression guard banning shadowed definitions of canonical workspace primitives
and unsafe derives on secret/digest structs in Markdown lessons.

Flags local `struct` definitions of:
- `BoundedBlockingExecutor` outside `capstones/mini-cms-core/`
  (narrowly allowing the standalone Level 4 Tokio concurrency exercise
  `exercises/ex-04-atomics/src/tokio_patterns.rs`),
- `IdempotencyLease` outside `examples/idempotency-primitives/`,
- `Secret` outside `examples/secret-primitives/`, and
- `CtDigest32` outside `examples/secret-primitives/`.

Also scans all `level-*` Markdown lessons (skipping vulnerable/compile_fail demos via
`is_vulnerable_demo_block`) and flags non-vulnerable Rust blocks that shadow `CtDigest32`
or define `CtDigest*` / `Secret*` structs deriving `Debug`, `Clone`, `Copy`, `PartialEq`,
`Eq`, or `Serialize`.
"""

from __future__ import annotations

import pathlib
import re
from typing import Dict, Iterable, List, Tuple

from verifier.core import extract_fenced_blocks
from verifier.core.rust_text_helpers import preceding_attr_block
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import get_rust_symbol_index, lex_rust2024_via_audit
from verifier.snapshot import (
    RUST_POLICY_WORKSPACE_ROOTS,
    is_course_track_dir,
    snapshot_is_dir,
    snapshot_iter_files,
    snapshot_iter_rs_files,
    snapshot_iterdir,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .constant_time_helper import is_vulnerable_demo_block
from .rust_scan_utils import line_number_at

__all__ = [
    "CANONICAL_PRIMITIVE_OWNERS",
    "FORBIDDEN_SECRET_DERIVES",
    "verify_shadowed_primitives_guard",
]

# Maps canonical struct name -> (canonical_crate_prefix, allowed_exact_paths, canonical_import_hint)
CANONICAL_PRIMITIVE_OWNERS: Dict[str, Tuple[str, frozenset[str], str]] = {
    "BoundedBlockingExecutor": (
        "capstones/mini-cms-core/",
        frozenset({"exercises/ex-04-atomics/src/tokio_patterns.rs"}),
        "mini_cms_core::blocking::BoundedBlockingExecutor",
    ),
    "IdempotencyLease": (
        "examples/idempotency-primitives/",
        frozenset(),
        "idempotency_primitives::IdempotencyLease",
    ),
    "Secret": (
        "examples/secret-primitives/",
        frozenset(),
        "secret_primitives::Secret",
    ),
    "CtDigest32": (
        "examples/secret-primitives/",
        frozenset(),
        "secret_primitives::CtDigest32",
    ),
}

FORBIDDEN_SECRET_DERIVES: frozenset[str] = frozenset(
    {"Debug", "Clone", "Copy", "PartialEq", "Eq", "Serialize"}
)

_SHADOWED_STRUCT_FALLBACK_RE = re.compile(
    r"\bstruct\s+(BoundedBlockingExecutor|IdempotencyLease|Secret|CtDigest32)\b"
)
_MARKDOWN_SECRET_STRUCT_RE = re.compile(
    r"\bstruct\s+((?:CtDigest|Secret)[A-Za-z0-9_]*)\b"
)
_SECRET_DERIVE_ATTR_RE = re.compile(r"#\s*\[\s*derive\s*\(([^)]*)\)\s*\]")


def _is_non_production_rs_path(rel_posix: str) -> bool:
    """Return True for test harnesses, standalone drill fixtures, and split unit-test files."""
    parts = rel_posix.split("/")
    if any(part in ("tests", "drills", "mini-cms-tests") for part in parts):
        return True
    name = parts[-1] if parts else ""
    return name.endswith("_tests.rs") or name == "tests.rs"


def _is_allowed_owner(struct_name: str, rel_posix: str) -> bool:
    canonical_prefix, allowed_exact, _ = CANONICAL_PRIMITIVE_OWNERS[struct_name]
    return rel_posix.startswith(canonical_prefix) or rel_posix in allowed_exact


def _normalize_forbidden_derives(derives: Iterable[str]) -> List[str]:
    found: List[str] = []
    for raw_derive in derives:
        leaf = raw_derive.rsplit("::", 1)[-1].strip()
        if leaf in FORBIDDEN_SECRET_DERIVES and leaf not in found:
            found.append(leaf)
    return found


def _extract_markdown_secret_structs(
    body: str,
) -> List[Tuple[str, int, Tuple[str, ...]]]:
    """Return `(struct_name, 1-based line_in_block, derives)` for non-test structs."""
    sym_idx = get_rust_symbol_index(body)
    line_offset = 0
    if not sym_idx.parse_ok:
        wrapped = f"fn __rl_shadowed_primitives_wrap__() {{\n{body}\n}}\n"
        wrapped_idx = get_rust_symbol_index(wrapped)
        if wrapped_idx.parse_ok:
            sym_idx = wrapped_idx
            line_offset = -1

    if sym_idx.parse_ok:
        return [
            (st.name, max(1, st.start_line + line_offset), st.derives)
            for st in sym_idx.structs
            if not st.in_cfg_test and st.name.startswith(("CtDigest", "Secret"))
        ]

    masked = lex_rust2024_via_audit(body).masked_code
    results: List[Tuple[str, int, Tuple[str, ...]]] = []
    for match in _MARKDOWN_SECRET_STRUCT_RE.finditer(masked):
        name = match.group(1)
        attrs = preceding_attr_block(masked, match.start())
        derives: List[str] = []
        for derive_match in _SECRET_DERIVE_ATTR_RE.finditer(attrs):
            for item in derive_match.group(1).split(","):
                tok = item.strip()
                if tok:
                    derives.append(tok)
        results.append((name, line_number_at(masked, match.start()), tuple(derives)))
    return results


def _verify_markdown_secret_struct_guard(
    repo_root: pathlib.Path, errors: List[str]
) -> None:
    """Flag shadowed `CtDigest32` and unsafe derives on `CtDigest*`/`Secret*` in `level-*` lessons."""
    for entry in snapshot_iterdir(repo_root):
        if not is_course_track_dir(entry.name) or not snapshot_is_dir(entry):
            continue
        for md_file in snapshot_iter_files(entry, suffix=".md"):
            text = snapshot_read_text(md_file)
            if "CtDigest" not in text and "Secret" not in text:
                continue
            rel_posix = snapshot_rel_posix(md_file, repo_root)
            for block in extract_fenced_blocks(md_file, text, repo_root=repo_root):
                if not is_rust_fence_info(block.info):
                    continue
                if is_vulnerable_demo_block(block):
                    continue
                if "CtDigest" not in block.body and "Secret" not in block.body:
                    continue
                for name, rel_line, derives in _extract_markdown_secret_structs(block.body):
                    line_no = block.line_no + rel_line
                    if name == "CtDigest32":
                        _, _, import_hint = CANONICAL_PRIMITIVE_OWNERS["CtDigest32"]
                        errors.append(
                            f"{rel_posix}:{line_no}: shadowed-primitives-guard lint: "
                            f"shadowed `struct CtDigest32` is forbidden in lesson snippets; "
                            f"reuse `{import_hint}` instead"
                        )
                    bad_derives = _normalize_forbidden_derives(derives)
                    if bad_derives:
                        joined = ", ".join(bad_derives)
                        errors.append(
                            f"{rel_posix}:{line_no}: shadowed-primitives-guard lint: "
                            f"`struct {name}` in lesson snippet must not derive unsafe traits "
                            f"({joined}); omit these derives or reuse canonical `secret_primitives` types"
                        )


def verify_shadowed_primitives_guard(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Flag shadowed definitions of canonical workspace primitives outside their owning crates
    and unsafe secret/digest derives in non-vulnerable Markdown lesson snippets."""
    for root_name in RUST_POLICY_WORKSPACE_ROOTS:
        root_dir = repo_root / root_name
        if not snapshot_is_dir(root_dir):
            continue
        for rs_file in snapshot_iter_rs_files(root_dir):
            rel_posix = snapshot_rel_posix(rs_file, repo_root)
            if _is_non_production_rs_path(rel_posix):
                continue
            raw = snapshot_read_text(rs_file)
            if not any(name in raw for name in CANONICAL_PRIMITIVE_OWNERS):
                continue
            sym_idx = get_rust_symbol_index(raw)
            if sym_idx.parse_ok:
                for st in sym_idx.structs:
                    if st.in_cfg_test or st.name not in CANONICAL_PRIMITIVE_OWNERS:
                        continue
                    if _is_allowed_owner(st.name, rel_posix):
                        continue
                    canonical_prefix, _, import_hint = CANONICAL_PRIMITIVE_OWNERS[st.name]
                    errors.append(
                        f"{rel_posix}:{st.start_line}: shadowed-primitives-guard lint: "
                        f"shadowed `struct {st.name}` is forbidden outside `{canonical_prefix}`; "
                        f"reuse `{import_hint}` instead"
                    )
            else:
                masked = lex_rust2024_via_audit(raw).masked_code
                for match in _SHADOWED_STRUCT_FALLBACK_RE.finditer(masked):
                    name = match.group(1)
                    if _is_allowed_owner(name, rel_posix):
                        continue
                    canonical_prefix, _, import_hint = CANONICAL_PRIMITIVE_OWNERS[name]
                    line_no = line_number_at(masked, match.start())
                    errors.append(
                        f"{rel_posix}:{line_no}: shadowed-primitives-guard lint: "
                        f"shadowed `struct {name}` is forbidden outside `{canonical_prefix}`; "
                        f"reuse `{import_hint}` instead"
                    )

    _verify_markdown_secret_struct_guard(repo_root, errors)
