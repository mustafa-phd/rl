"""Domain security guardrails (`ffi_audit` consumer and `CanonicalEd25519Key` lint)."""

from __future__ import annotations

import pathlib
from typing import List

from verifier.rust_audit import audit_ast_checks_via_audit
from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_iter_rs_entries,
    snapshot_iterdir,
    snapshot_read_text,
)

from .constant_time_helper import _strip_rust_file_exemptions


def verify_ffi_foreign_mod_guardrails(
    code: str,
    loc: str,
    errors: List[str],
    *,
    allow_bare_metal_linker_statics: bool = False,
) -> None:
    """Enforce Rust 2024 FFI `Item::ForeignMod` hygiene via `ex-guard-audit` (`ffi_audit`).

    Flags bare `extern { ... }` blocks missing `unsafe`, omitted explicit ABIs,
    variadic `extern` functions (`...`), and foreign `static mut` globals.
    """
    if "extern" not in code:
        return
    is_bare_metal = allow_bare_metal_linker_statics and ("no_main" in code or "no_std" in code)
    has_line_in_loc = ":" in loc
    for finding in audit_ast_checks_via_audit(code, ["ffi_audit"], skip_cfg_test=True):
        kind = str(finding.get("kind", ""))
        item_name = str(finding.get("item_name", ""))
        detail = str(finding.get("detail", ""))
        if not detail:
            continue
        if (
            is_bare_metal
            and kind == "ffi_extern_mut_static"
            and item_name.startswith(("_s", "_e"))
        ):
            continue
        if has_line_in_loc:
            errors.append(f"{loc}: {detail}")
        else:
            line_no = int(finding.get("line", 0) or 1)
            errors.append(f"{loc}:{line_no}: {detail}")


def verify_canonical_ed25519_key_guardrails(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure EdDSA verification functions across all `examples/*/src` crates accept
    `&CanonicalEd25519Key` rather than raw `&VerifyingKey` or `&[u8; 32]` via
    `ex-guard-audit` (`canonical_ed25519_key`)."""
    examples_dir = repo_root / "examples"
    if not snapshot_is_dir(examples_dir):
        return
    for crate_dir in sorted(p for p in snapshot_iterdir(examples_dir) if snapshot_is_dir(p)):
        src_dir = crate_dir / "src"
        if not snapshot_is_dir(src_dir):
            continue
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(src_dir, repo_root):
            rel_path = pathlib.PurePosixPath(_rel_rs_file)
            if any(part in (".git", "target") for part in rel_path.parts):
                continue
            if "tests" in rel_path.parts and "ui" in rel_path.parts:
                continue
            raw = snapshot_read_text(rs_file)
            low_raw = raw.lower()
            if "eddsa" not in low_raw and "ed25519" not in low_raw:
                continue
            filtered = _strip_rust_file_exemptions(raw, rule="canonical_ed25519_key")
            rel_posix = rel_path.as_posix()
            for finding in audit_ast_checks_via_audit(
                filtered,
                ["canonical_ed25519_key"],
                skip_cfg_test=True,
                repo_root=repo_root,
            ):
                detail = str(finding.get("detail", ""))
                if not detail:
                    continue
                line_no = int(finding.get("line", 0) or 1)
                errors.append(f"{rel_posix}:{line_no}: {detail}")
