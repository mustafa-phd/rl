"""Wave 8C security guardrails (`ffi_audit` consumer and `CanonicalEd25519Key` lint)."""

from __future__ import annotations

import pathlib
import re
from typing import List, Tuple

from verifier.core import _find_matching_paren_end
from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    lex_rust2024_via_audit,
    symbol_index_via_audit,
)
from verifier.snapshot import snapshot_iter_rs_files, snapshot_read_text


_CANONICAL_ED25519_TARGET_DIRS: Tuple[str, ...] = (
    "examples/token-primitives/src",
    "examples/level-05-web-db/src",
    "examples/level-09-crypto-pqc/src",
    "examples/level-09-fuzz/src",
)

_RAW_ED25519_VERIFYING_KEY_PARAM_RE = re.compile(
    r":\s*&?\s*(?:[A-Za-z_][A-Za-z0-9_]*::)*(?:VerifyingKey|Ed25519VerifyingKey)\b"
)

_RAW_ED25519_BYTES32_PARAM_RE = re.compile(r":\s*&?\s*\[\s*u8\s*;\s*32\s*\]")

_FN_DECL_NAME_RE = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\b")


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


def _extract_fn_params_slice(masked: str, start_off: int, fn_name: str) -> str:
    """Extract the parameter list text `(...)` for `fn <fn_name>` starting near `start_off`."""
    search_end = min(len(masked), start_off + 2048)
    for m in _FN_DECL_NAME_RE.finditer(masked, start_off, search_end):
        if m.group(1) != fn_name:
            continue
        pos = m.end()
        n = len(masked)
        angle = 0
        while pos < n:
            ch = masked[pos]
            if ch == "<":
                angle += 1
            elif ch == ">" and angle > 0:
                angle -= 1
            elif angle == 0:
                if ch == "(":
                    close_end = _find_matching_paren_end(masked, pos)
                    if close_end is not None:
                        return masked[pos + 1 : close_end - 1]
                    return ""
                if ch in "{;":
                    return ""
            pos += 1
    return ""


def verify_canonical_ed25519_key_guardrails(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure EdDSA verification functions in `token-primitives`, `level-05-web-db`,
    `level-09-crypto-pqc`, and `level-09-fuzz` accept `&CanonicalEd25519Key` rather than
    raw `&VerifyingKey` or `&[u8; 32]`."""
    for rel_src_dir in _CANONICAL_ED25519_TARGET_DIRS:
        src_dir = repo_root / rel_src_dir
        if not src_dir.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(src_dir):
            rel_path = rs_file.relative_to(repo_root)
            if any(part in (".git", "target") for part in rel_path.parts):
                continue
            raw = snapshot_read_text(rs_file)
            low_raw = raw.lower()
            if "eddsa" not in low_raw and "ed25519" not in low_raw:
                continue
            sym_idx = symbol_index_via_audit(raw)
            if not sym_idx.parse_ok or not sym_idx.functions:
                continue
            lex = lex_rust2024_via_audit(raw)
            line_ranges = lex.line_ranges
            num_lines = len(line_ranges)
            rel_posix = rel_path.as_posix()
            for fn_sym in sym_idx.functions:
                if fn_sym.in_cfg_test:
                    continue
                low_name = fn_sym.name.lower()
                is_eddsa_verify = (
                    ("eddsa" in low_name or "ed25519" in low_name) and "verify" in low_name
                )
                is_eddsa_fuzz = low_name.startswith("fuzz_eddsa")
                if not (is_eddsa_verify or is_eddsa_fuzz):
                    continue
                if fn_sym.start_line < 1 or fn_sym.start_line > num_lines:
                    continue
                start_off = line_ranges[fn_sym.start_line - 1][0]
                params_text = _extract_fn_params_slice(lex.masked_code, start_off, fn_sym.name)
                if not params_text:
                    continue
                if _RAW_ED25519_VERIFYING_KEY_PARAM_RE.search(params_text):
                    errors.append(
                        f"{rel_posix}:{fn_sym.start_line}: canonical-ed25519-key lint: "
                        f"`fn {fn_sym.name}` accepts raw `VerifyingKey` instead of "
                        "`&CanonicalEd25519Key`; enforce RFC 8032 canonical non-weak key validation "
                        "at the type boundary"
                    )
                elif _RAW_ED25519_BYTES32_PARAM_RE.search(params_text):
                    errors.append(
                        f"{rel_posix}:{fn_sym.start_line}: canonical-ed25519-key lint: "
                        f"`fn {fn_sym.name}` accepts raw `[u8; 32]` key bytes instead of "
                        "`&CanonicalEd25519Key`; parse via `CanonicalEd25519Key::try_from_bytes` first"
                    )
                elif is_eddsa_verify and "CanonicalEd25519Key" not in params_text:
                    errors.append(
                        f"{rel_posix}:{fn_sym.start_line}: canonical-ed25519-key lint: "
                        f"EdDSA verification function `fn {fn_sym.name}` must accept "
                        "`&CanonicalEd25519Key` in its signature"
                    )
