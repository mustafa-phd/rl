"""Submodule `shared_primitive_deduplication` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional
from verifier.core import (CodeBlock, FN_OPEN_RECORD_RE, UNWRAP_DEK_CALL_RE, skip_balanced_delims)
from verifier.core.path_helpers import is_test_only_rs_path
from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    extract_brace_body,
    lex_rust2024_via_audit,
    symbol_index_via_audit,
)
from verifier.snapshot import snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_iter_rs_files, snapshot_read_text, snapshot_rel_posix

from .constant_time_helper import _mask_cfg_test_using_audit, _strip_rust_file_exemptions
from .from_request_parts import (
    _CANONICAL_ENCODER_FILES, _CANONICAL_NO_PANIC_CRATE_SRC_DIRS, _TTL_STORE_DUP_HMAC_FNS,
)


_SSRF_CLASSIFIER_FN_NAMES = frozenset({
    "is_safe_ssrf_ip", "is_safe_ipv4", "is_safe_ipv6", "is_pub_v4",
    "is_pub_ip", "is_public_ipv4", "is_public_ipv6", "is_public_pin",
})
_TRAIT_ASSERT_HELPER_FNS = frozenset({
    "assert_copy", "assert_send", "assert_sync", "assert_unpin",
    "assert_send_sync", "assert_send_sync_static",
})
_MAX_GUARD_RUST_FN_LINES = 150
_GUARD_AUDIT_DUP_AST_HELPERS = frozenset({
    "unwrap_expr", "type_is_ident_resolved", "pat_single_ident", "collect_items",
})
_TOKEN_PRIM_PASSTHROUGH_RE = re.compile(r"^token_primitives::([a-z_][a-z0-9_]*)\s*\((.*)\)$", re.S)


def _check_token_primitives_passthrough_wrappers(
    masked_code: str,
    rel_posix: str,
    sym_idx: object,
    errors: List[str],
) -> None:
    """Reject single-call pass-through wrappers forwarding unchanged params to `token_primitives::*`."""
    if rel_posix.startswith("examples/token-primitives/") or "token_primitives::" not in masked_code:
        return
    lines = masked_code.splitlines()
    for fn in sym_idx.functions:
        if fn.in_cfg_test or fn.in_trait_impl or fn.owner is not None:
            continue
        fn_src = "\n".join(lines[fn.start_line - 1 : fn.end_line])
        m_fn = re.search(rf"\bfn\s+{re.escape(fn.name)}\b", fn_src)
        if not m_fn:
            continue
        p_open = fn_src.find("(", m_fn.end())
        p_close = skip_balanced_delims(fn_src, p_open, "(", ")") if p_open != -1 else None
        b_open = fn_src.find("{", p_close) if p_close is not None else -1
        body = extract_brace_body(fn_src, b_open, already_masked=True) if b_open != -1 else None
        if body is None:
            continue
        call_m = _TOKEN_PRIM_PASSTHROUGH_RE.match(body.strip())
        if not call_m:
            continue
        raw_params = [p.strip() for p in fn_src[p_open + 1 : p_close].split(",") if p.strip()]
        params = [re.sub(r"^mut\s+", "", p.split(":", 1)[0].strip()) for p in raw_params]
        args = [a.strip() for a in call_m.group(2).split(",") if a.strip()]
        if params == args:
            errors.append(
                f"{rel_posix}:{fn.start_line}: shared-primitive-dedup lint: "
                f"`fn {fn.name}` is an identical-signature pass-through wrapper around "
                f"`token_primitives::{call_m.group(1)}`; use a `pub use` re-export instead"
            )


def _is_guard_or_exercise_harness_path(rel_posix: str) -> bool:
    """Return True for `ex-ast-core`, `ex-guard-kit`, `ex-guard-audit`, or `exercises/*/tests/**`."""
    if not rel_posix.startswith("exercises/") or not rel_posix.endswith(".rs"):
        return False
    parts = rel_posix.split("/")
    if any(part in ("target", ".git") for part in parts):
        return False
    if rel_posix.startswith(("exercises/ex-ast-core/", "exercises/ex-guard-kit/", "exercises/ex-guard-audit/")):
        return True
    return len(parts) >= 4 and parts[2] == "tests"


def _check_rust_fn_length_budget(
    raw: str,
    rel_posix: str,
    errors: List[str],
    *,
    max_lines: int = _MAX_GUARD_RUST_FN_LINES,
    sym_idx: Optional[object] = None,
) -> None:
    """Reject oversized Rust functions in guard crates and duplicate AST helpers in `ex-guard-audit`."""
    if not _is_guard_or_exercise_harness_path(rel_posix):
        return
    idx = sym_idx if sym_idx is not None else symbol_index_via_audit(raw)
    check_dup = rel_posix.startswith("exercises/ex-guard-audit/src/")
    for fn in idx.functions:
        span_lines = fn.end_line - fn.start_line + 1
        if span_lines > max_lines:
            errors.append(
                f"{rel_posix}:{fn.start_line}: guard-fn-length-budget lint: "
                f"`fn {fn.name}` spans {span_lines} lines (max {max_lines}); "
                "split into focused helper functions"
            )
        if check_dup and not fn.in_cfg_test and fn.name in _GUARD_AUDIT_DUP_AST_HELPERS:
            errors.append(
                f"{rel_posix}:{fn.start_line}: shared-primitive-dedup lint: "
                f"`exercises/ex-guard-audit` must not duplicate AST helper `fn {fn.name}`; "
                "import from `ex_ast_core::shared` instead"
            )


def verify_shared_primitive_deduplication(
    filtered_raw: str,
    masked_code: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject local re-definitions of shared primitives across `examples/` and oversized guard functions:
    1. `examples/level-03-cli/src/main.rs` must delegate to `level_03_core_lib::filter_lines_bounded`.
    2. `examples/ttl-store/src/**` must delegate to `secret_primitives::hmac_framing`.
    3. Workspace files outside `examples/token-primitives/` must reuse `token_primitives::CanonicalEd25519Key`.
    4. Example files outside `examples/authority-primitives/` must delegate SSRF IP classification to
       `authority_primitives::is_safe_ssrf_ip`.
    5. Example files outside `examples/secret-primitives/` must not define local `fn ct_eq`;
       delegate to `secret_primitives::constant_time_eq`.
    6. Example files outside `examples/rl-test-utils/` must not define local trait assertion helpers
       (`assert_send`, `assert_sync`, `assert_unpin`, `assert_copy`, `assert_send_sync`,
       `assert_send_sync_static`); import them from `rl_test_utils`.
    7. `examples/level-01-basics/src/lib.rs` must delegate `simple_redact_kv` to `redact_primitives::redact_secrets`.
    8. Guard crates and exercise test harnesses must keep every Rust function `<= 150` lines.
    """
    sym_idx = symbol_index_via_audit(filtered_raw)
    prod_fns = [fn for fn in sym_idx.functions if not fn.in_cfg_test]
    if rel_posix == "examples/level-03-cli/src/main.rs":
        for fn in prod_fns:
            if fn.name == "filter_lines_bounded":
                errors.append(
                    f"{rel_posix}:{fn.start_line}: shared-primitive-dedup lint: "
                    "`examples/level-03-cli/src/main.rs` must not define a local "
                    "`fn filter_lines_bounded`; delegate to `level_03_core_lib::filter_lines_bounded`"
                )
    elif rel_posix.startswith("examples/ttl-store/src/"):
        for fn in prod_fns:
            if fn.name in _TTL_STORE_DUP_HMAC_FNS:
                errors.append(
                    f"{rel_posix}:{fn.start_line}: shared-primitive-dedup lint: "
                    f"`examples/ttl-store` must not duplicate `fn {fn.name}`; "
                    "delegate to `secret_primitives::hmac_framing` instead"
                )

    if not rel_posix.startswith("examples/token-primitives/"):
        for fn in prod_fns:
            if fn.name == "is_canonical_ed25519_y":
                errors.append(
                    f"{rel_posix}:{fn.start_line}: shared-primitive-dedup lint: "
                    "duplicated `fn is_canonical_ed25519_y` outside `examples/token-primitives/`; "
                    "reuse `token_primitives::CanonicalEd25519Key` instead"
                )

    if rel_posix.startswith("examples/"):
        if not rel_posix.startswith("examples/authority-primitives/"):
            flagged_ssrf = False
            for fn in sym_idx.functions:
                if fn.name in _SSRF_CLASSIFIER_FN_NAMES:
                    flagged_ssrf = True
                    errors.append(
                        f"{rel_posix}:{fn.start_line}: shared-primitive-dedup lint: "
                        f"duplicated SSRF IP classifier `fn {fn.name}` outside `examples/authority-primitives/`; "
                        "delegate to `authority_primitives::is_safe_ssrf_ip` instead"
                    )
            if (
                not flagged_ssrf
                and ".is_private()" in masked_code
                and ".is_loopback()" in masked_code
                and ".is_link_local()" in masked_code
            ):
                errors.append(
                    f"{rel_posix}:1: shared-primitive-dedup lint: "
                    "inline SSRF IP classification (`is_private`/`is_loopback`/`is_link_local`) "
                    "outside `examples/authority-primitives/`; delegate to "
                    "`authority_primitives::is_safe_ssrf_ip` instead"
                )

        if not rel_posix.startswith("examples/secret-primitives/"):
            for fn in sym_idx.functions:
                if fn.name == "ct_eq" and not fn.in_trait_impl and fn.owner is None:
                    errors.append(
                        f"{rel_posix}:{fn.start_line}: shared-primitive-dedup lint: "
                        "duplicated local `fn ct_eq` outside `examples/secret-primitives/`; "
                        "delegate to `secret_primitives::constant_time_eq` instead"
                    )

        if not rel_posix.startswith("examples/rl-test-utils/"):
            for fn in sym_idx.functions:
                if (
                    fn.name in _TRAIT_ASSERT_HELPER_FNS
                    and not fn.in_trait_impl
                    and fn.owner is None
                ):
                    errors.append(
                        f"{rel_posix}:{fn.start_line}: shared-primitive-dedup lint: "
                        f"duplicated trait assertion helper `fn {fn.name}` outside `examples/rl-test-utils/`; "
                        f"import `rl_test_utils::{fn.name}` instead"
                    )

        if not rel_posix.startswith("examples/redact-primitives/"):
            for fn in sym_idx.functions:
                if fn.in_trait_impl or fn.owner is not None:
                    continue
                if fn.name in ("escape_html", "escape_html_text"):
                    errors.append(
                        f"{rel_posix}:{fn.start_line}: shared-primitive-dedup lint: "
                        f"duplicated local `fn {fn.name}` outside `examples/redact-primitives/`; "
                        "re-export `redact_primitives::escape_html` instead"
                    )
                elif fn.name == "safe_utf8_prefix":
                    errors.append(
                        f"{rel_posix}:{fn.start_line}: shared-primitive-dedup lint: "
                        "duplicated local `fn safe_utf8_prefix` outside `examples/redact-primitives/`; "
                        "re-export `redact_primitives::safe_utf8_prefix` instead"
                    )

        _check_token_primitives_passthrough_wrappers(masked_code, rel_posix, sym_idx, errors)

        if rel_posix == "examples/level-01-basics/src/lib.rs":
            has_hand_rolled_redacted = any(
                "[REDACTED]" in line.split("//", 1)[0]
                for line in filtered_raw.splitlines()
            )
            if has_hand_rolled_redacted or "redact_secrets" not in masked_code:
                errors.append(
                    f"{rel_posix}:1: shared-primitive-dedup lint: "
                    "`examples/level-01-basics/src/lib.rs` must delegate `simple_redact_kv` "
                    "to `redact_primitives::redact_secrets` instead of hand-rolling `[REDACTED]`"
                )

    _check_rust_fn_length_budget(filtered_raw, rel_posix, errors, sym_idx=sym_idx)


_CONST_ITEM_DECL_RE = re.compile(
    r"^(?:pub(?:\s*\([^)]*\))?\s+)?const\s+[A-Z_][A-Z0-9_]*\s*:"
)


def _is_const_item_initializer(raw: str, line_no: int) -> bool:
    """Return True if `line_no` (1-indexed) lies inside a compile-time `const` item initializer."""
    lines = raw.splitlines()
    if line_no < 1 or line_no > len(lines):
        return False
    idx = line_no - 1
    stmt_parts: List[str] = []
    while idx >= 0:
        stripped = lines[idx].strip()
        if stripped.startswith("//") or stripped.startswith("#["):
            idx -= 1
            continue
        stmt_parts.append(stripped)
        if idx < line_no - 1 and (stripped.endswith(";") or stripped.endswith("{") or stripped.endswith("}")):
            stmt_parts.pop()
            break
        if _CONST_ITEM_DECL_RE.match(stripped):
            return True
        idx -= 1
    stmt = " ".join(reversed(stmt_parts))
    return bool(_CONST_ITEM_DECL_RE.match(stmt))


def verify_canonical_encoder_no_panics(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify L9/L11 canonical encoder and token-primitives production modules contain zero
    `.expect()`/`.unwrap()` panic paths outside `#[cfg(test)]` (and compile-time `const` items),
    failing closed if any tracked module or crate `src/` directory is missing."""
    examples_dir = repo_root / "examples"
    tracked_crate_roots = (
        examples_dir / "level-11-security",
        examples_dir / "level-09-crypto-pqc",
        examples_dir / "token-primitives",
    )
    if not snapshot_is_file(examples_dir / "Cargo.toml") and not any(
        snapshot_is_dir(p) for p in tracked_crate_roots
    ):
        return

    seen: set[str] = set()
    files_to_check: List[tuple[str, pathlib.Path]] = []

    for rel_posix in _CANONICAL_ENCODER_FILES:
        rs_file = repo_root / rel_posix
        if not snapshot_is_file(rs_file):
            errors.append(
                f"{rel_posix}: canonical-encoder-no-panic lint: tracked canonical module is missing"
            )
            continue
        seen.add(rel_posix)
        files_to_check.append((rel_posix, rs_file))

    for rel_dir in _CANONICAL_NO_PANIC_CRATE_SRC_DIRS:
        src_dir = repo_root / rel_dir
        if not snapshot_is_dir(src_dir):
            errors.append(
                f"{rel_dir}: canonical-encoder-no-panic lint: required crate source directory is missing"
            )
            continue
        rs_files = [p for p in snapshot_iter_rs_files(src_dir)]
        if not rs_files:
            errors.append(
                f"{rel_dir}: canonical-encoder-no-panic lint: required crate source directory "
                "contains no `.rs` files"
            )
            continue
        for rs_file in rs_files:
            rel_posix = snapshot_rel_posix(rs_file, repo_root)
            if rel_posix in seen or is_test_only_rs_path(rel_posix):
                continue
            seen.add(rel_posix)
            files_to_check.append((rel_posix, rs_file))

    for rel_posix, rs_file in files_to_check:
        raw = snapshot_read_text(rs_file)
        filtered = _strip_rust_file_exemptions(raw, rule="prod_panics")
        for finding in audit_ast_checks_via_audit(
            filtered, ["prod_panics"], skip_cfg_test=True
        ):
            kind = str(finding.get("kind", ""))
            if kind not in ("prod_expect", "prod_unwrap"):
                continue
            line_no = int(finding.get("line", 1))
            if _is_const_item_initializer(filtered, line_no):
                continue
            method = str(finding.get("item_name", "expect" if kind == "prod_expect" else "unwrap"))
            errors.append(
                f"{rel_posix}:{line_no}: canonical-encoder-no-panic lint: production canonical "
                f"encoder calls `.{method}(...)` outside `#[cfg(test)]`; propagate errors "
                "via `Result` instead of panicking"
            )


_DURABLE_DTO_NAME_RE = re.compile(
    r"(?:State|Record|Snapshot|Entry|Header|Config|Metadata|Dto|Schema|Message|Payload|Event|Frame|Manifest|Spec)$"
)


_DURABLE_OPT_IN_RE = re.compile(
    r"//\s*verify:\s*(?:durable-dto|in-memory-test-double)\b",
    re.IGNORECASE,
)


_DISK_PERSISTENCE_PRIMITIVE_RE = re.compile(
    r"\b(?:sync_all|sync_data|fsync|fdatasync|libsql|sqlx|redb|sled)\b"
)
_MOD_DECL_RE = re.compile(r"\bmod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
_USE_REL_MOD_RE = re.compile(r"\buse\s+(super|self)::([A-Za-z_][A-Za-z0-9_]*)")
_USE_REL_GROUP_RE = re.compile(r"\buse\s+(super|self)::\{([^}]*)\}")
_USE_CRATE_PATH_RE = re.compile(r"\buse\s+crate::([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)")


def _resolve_mod_file(base_dir: pathlib.Path, mod_name: str) -> Optional[pathlib.Path]:
    for cand in (base_dir / f"{mod_name}.rs", base_dir / mod_name / "mod.rs"):
        if snapshot_is_file(cand):
            return cand
    return None


def _collect_direct_module_helpers(
    rs_file: pathlib.Path, prod_masked: str, repo_root: pathlib.Path
) -> List[pathlib.Path]:
    """Return directly declared (`mod x;`) or imported (`use super/self/crate::...`) `.rs` helpers."""
    mod_dir = rs_file.parent if rs_file.name in ("lib.rs", "main.rs", "mod.rs") else (rs_file.parent / rs_file.stem)
    parent_dir = rs_file.parent.parent if rs_file.name == "mod.rs" else rs_file.parent
    helpers: List[pathlib.Path] = []
    seen: set[pathlib.Path] = {rs_file}

    def _add(cand: Optional[pathlib.Path]) -> None:
        if cand is not None and cand not in seen:
            seen.add(cand)
            helpers.append(cand)

    for m in _MOD_DECL_RE.finditer(prod_masked):
        _add(_resolve_mod_file(mod_dir, m.group(1)))
    for m in _USE_REL_MOD_RE.finditer(prod_masked):
        _add(_resolve_mod_file(parent_dir if m.group(1) == "super" else mod_dir, m.group(2)))
    for m in _USE_REL_GROUP_RE.finditer(prod_masked):
        base = parent_dir if m.group(1) == "super" else mod_dir
        for item in m.group(2).split(","):
            head = item.strip().split("::", 1)[0].split(" as ", 1)[0].strip()
            if head and head != "self":
                _add(_resolve_mod_file(base, head))
    cur = rs_file.parent
    crate_src: Optional[pathlib.Path] = None
    while cur != repo_root and cur.parent != cur:
        if snapshot_is_file(cur / "Cargo.toml"):
            crate_src = cur / "src" if snapshot_is_dir(cur / "src") else cur
            break
        cur = cur.parent
    if crate_src is not None:
        for m in _USE_CRATE_PATH_RE.finditer(prod_masked):
            segs = m.group(1).split("::")
            for end in range(len(segs), 0, -1):
                cand = _resolve_mod_file(crate_src.joinpath(*segs[: end - 1]), segs[end - 1])
                if cand is not None:
                    _add(cand)
                    break
    return helpers


def verify_durable_persistent_honesty(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify `struct Durable*` / `struct Persistent*` in `examples/` uses real disk durability primitives."""
    examples_dir = repo_root / "examples"
    if not snapshot_is_dir(examples_dir):
        return
    file_disk_cache: Dict[pathlib.Path, bool] = {}

    def _file_has_disk_persistence(target: pathlib.Path) -> bool:
        if target in file_disk_cache:
            return file_disk_cache[target]
        raw_t = snapshot_read_text(target)
        prod_t = _mask_cfg_test_using_audit(raw_t, lex_rust2024_via_audit(raw_t).masked_code)
        found = bool(_DISK_PERSISTENCE_PRIMITIVE_RE.search(prod_t))
        file_disk_cache[target] = found
        return found

    for _rel_rs_file, rs_file in snapshot_iter_rs_entries(examples_dir, repo_root):
        if not snapshot_is_file(rs_file):
            continue
        rel = pathlib.PurePosixPath(_rel_rs_file)
        if any(part in ("target", ".git", "tests") for part in rel.parts):
            continue
        raw = snapshot_read_text(rs_file)
        if _DURABLE_OPT_IN_RE.search(raw):
            continue
        durable_structs = [
            st for st in symbol_index_via_audit(raw).structs
            if not st.in_cfg_test and st.name.startswith(("Durable", "Persistent"))
        ]
        if not durable_structs:
            continue
        prod_masked = _mask_cfg_test_using_audit(raw, lex_rust2024_via_audit(raw).masked_code)
        has_disk = bool(_DISK_PERSISTENCE_PRIMITIVE_RE.search(prod_masked))
        file_disk_cache[rs_file] = has_disk
        if not has_disk:
            has_disk = any(
                _file_has_disk_persistence(h)
                for h in _collect_direct_module_helpers(rs_file, prod_masked, repo_root)
            )
        if has_disk:
            continue
        rel_posix = rel.as_posix()
        for st in durable_structs:
            if _DURABLE_DTO_NAME_RE.search(st.name):
                continue
            errors.append(
                f"{rel_posix}:{st.start_line}: durable-naming-honesty lint: `struct {st.name}` "
                "claims durability/persistence without real disk durability primitives "
                "(`sync_all`, `sync_data`, `fsync`, `fdatasync`, `libsql`, `sqlx`, `redb`, `sled`); "
                "implement real disk persistence, rename as an in-memory store, or annotate as a DTO "
                "(`// verify: durable-dto`)"
            )


_L09_VM_LESSON_REL = "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md"
_L09_AEAD_LESSON_REL = "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md"
_L09_VM_FN_RE = re.compile(r"\bfn\s+(?P<name>run_arith|host_emit|run_sandbox)\b")
_L09_VM_UNCHECKED_INDEX_RE = re.compile(r"\b(?P<buf>st|stack|slots|out|mem|code)\s*\[")
_L09_IMPL_AEAD_OPENER_RE = re.compile(r"\bimpl\b[^{;]*\bAeadOpener\b[^{;]*\{")
_L09_IMPL_SEALED_ENVELOPE_RE = re.compile(r"\bimpl\b[^{;]*\bSealedEnvelope\b[^{;]*\{")
_L09_FN_OPEN_IN_PLACE_RE = re.compile(r"\bfn\s+open_in_place\b")
_L09_INBOUND_NONCE_ZEROIZE_RE = re.compile(
    r"\b(?:Zeroizing|AesGcmInboundNonce|derive_inbound_nonce)\b"
)
_L09_ENVELOPE_AAD_LEN_CALL_RE = re.compile(r"\benvelope_aad_len\s*\(")


def _extract_named_fn_body(masked_code: str, fn_match: re.Match[str]) -> Optional[str]:
    """Extract the `{ ... }` body of a Rust function starting from its `fn <name>` match."""
    paren_open = masked_code.find("(", fn_match.end())
    if paren_open == -1:
        return None
    paren_close = skip_balanced_delims(masked_code, paren_open, "(", ")")
    if paren_close is None:
        return None
    brace_open = masked_code.find("{", paren_close)
    semi_pos = masked_code.find(";", paren_close)
    if brace_open == -1 or (semi_pos != -1 and semi_pos < brace_open):
        return None
    return extract_brace_body(masked_code, brace_open)


def verify_level09_security_parity(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Level 9 fail-closed VM indexing and AEAD hygiene invariants in positive lesson blocks.

    Skips intentional near-miss blocks (`compile_fail`, `runtime_fail`, or `// ❌`).
    """
    if (
        "// ❌" in block.body
        or "compile_fail" in block.info_tokens
        or "runtime_fail" in block.info_tokens
    ):
        return

    rel_posix = block.rel_posix or snapshot_rel_posix(block.file_path, repo_root)
    if rel_posix not in (_L09_VM_LESSON_REL, _L09_AEAD_LESSON_REL):
        return

    loc = f"{rel_posix}:{block.line_no}"
    masked = lex_rust2024_via_audit(block.body).masked_code

    if rel_posix == _L09_VM_LESSON_REL:
        for fn_match in _L09_VM_FN_RE.finditer(masked):
            fn_name = fn_match.group("name")
            fn_body = _extract_named_fn_body(masked, fn_match)
            if fn_body is None:
                continue
            bad_bufs = sorted(
                {m.group("buf") for m in _L09_VM_UNCHECKED_INDEX_RE.finditer(fn_body)}
            )
            if bad_bufs:
                buf_list = ", ".join(f"`{b}[...]`" for b in bad_bufs)
                errors.append(
                    f"{loc}: level09-vm-indexing-parity lint: fail-closed VM function "
                    f"`{fn_name}` uses unchecked direct indexing ({buf_list}); "
                    "use `.get(...)` / `.get_mut(...)` with explicit error variants instead"
                )
        return

    # Level 9.2 AEAD & SealedEnvelope hygiene parity checks.
    for impl_match in _L09_IMPL_AEAD_OPENER_RE.finditer(masked):
        impl_body = extract_brace_body(masked, impl_match.end() - 1)
        if impl_body is None:
            continue
        for fn_match in _L09_FN_OPEN_IN_PLACE_RE.finditer(impl_body):
            fn_body = _extract_named_fn_body(impl_body, fn_match)
            if fn_body is None:
                continue
            if not _L09_INBOUND_NONCE_ZEROIZE_RE.search(fn_body):
                errors.append(
                    f"{loc}: level09-aead-hygiene-parity lint: `AeadOpener::open_in_place` "
                    "must wrap the derived inbound nonce in `Zeroizing` (or `AesGcmInboundNonce`) "
                    "so the `static_iv` copy is zeroized on return"
                )

    for impl_match in _L09_IMPL_SEALED_ENVELOPE_RE.finditer(masked):
        impl_body = extract_brace_body(masked, impl_match.end() - 1)
        if impl_body is None:
            continue
        for fn_match in FN_OPEN_RECORD_RE.finditer(impl_body):
            fn_body = _extract_named_fn_body(impl_body, fn_match)
            if fn_body is None:
                continue
            aad_match = _L09_ENVELOPE_AAD_LEN_CALL_RE.search(fn_body)
            unwrap_match = UNWRAP_DEK_CALL_RE.search(fn_body)
            if aad_match is None:
                errors.append(
                    f"{loc}: level09-aead-hygiene-parity lint: `SealedEnvelope::open_record` "
                    "must validate `envelope_aad_len(...)` before calling KMS `unwrap_dek(...)`"
                )
            elif unwrap_match is not None and aad_match.start() > unwrap_match.start():
                errors.append(
                    f"{loc}: level09-aead-hygiene-parity lint: `SealedEnvelope::open_record` "
                    "calls `envelope_aad_len(...)` after `unwrap_dek(...)`; validate AAD length "
                    "before invoking KMS `unwrap_dek(...)`"
                )


_HARDCODED_2023_TIMESTAMP_RE = re.compile(r"\b1_?700_?000(?:_?\d{3})?\b")


_AUTH_TOKEN_CONTEXT_RE = re.compile(
    r"\b(?:auth|token|jwt|paseto|oauth|oidc|claims|exp|iat|nbf|now_unix|bearer|session)\b",
    re.I,
)


_UNIT_TEST_ATTR_RE = re.compile(r"#\[\s*(?:[A-Za-z_]\w*::)*test\b")


_DETERMINISTIC_CLOCK_ALLOW_RE = re.compile(r"//\s*deterministic-clock-test\b")
