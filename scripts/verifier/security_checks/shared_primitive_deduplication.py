"""Submodule `shared_primitive_deduplication` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional
from verifier.core import (
    CodeBlock, SECURITY_DRIFT_LINT_ALLOW_FILE_RE, _extract_brace_body,
    _mask_rust_strings_and_comments, _skip_balanced_delims,
)
from verifier.rust_audit import (
    audit_ast_checks_via_audit, lex_rust2024_via_audit, symbol_index_via_audit,
)
from verifier.snapshot import snapshot_iter_rs_files, snapshot_read_text, snapshot_rel_posix

from .constant_time_helper import _mask_cfg_test_using_audit, _strip_rust_file_exemptions
from .from_request_parts import _CANONICAL_ENCODER_FILES, _TTL_STORE_DUP_HMAC_FNS


def verify_shared_primitive_deduplication(
    filtered_raw: str,
    masked_code: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject local re-definitions of shared bounded-I/O, HMAC framing, and Ed25519 primitives:
    1. `examples/level-03-cli/src/main.rs` must delegate to `level_03_core_lib::filter_lines_bounded`
       rather than defining a local `fn filter_lines_bounded`.
    2. `examples/ttl-store/src/**` must delegate to `secret_primitives::hmac_framing`
       rather than duplicating `init_hmac_sha256`, `finalize_hmac_digest`,
       `compute_hs256_mac_length_prefixed`, or `compute_hs256_mac_framed`.
    3. Workspace files outside `examples/token-primitives/` must reuse
       `token_primitives::CanonicalEd25519Key` rather than duplicating `fn is_canonical_ed25519_y`.
    """
    del masked_code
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


def verify_canonical_encoder_no_panics(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify L9/L11 canonical encoder modules contain zero `.expect()`/`.unwrap()` panic paths
    outside `#[cfg(test)]`."""
    for rel_posix in _CANONICAL_ENCODER_FILES:
        rs_file = repo_root / rel_posix
        if not rs_file.is_file():
            continue
        raw = snapshot_read_text(rs_file)
        if SECURITY_DRIFT_LINT_ALLOW_FILE_RE.search(raw):
            continue
        filtered = _strip_rust_file_exemptions(raw)
        for finding in audit_ast_checks_via_audit(
            filtered, ["prod_panics"], skip_cfg_test=True
        ):
            kind = str(finding.get("kind", ""))
            if kind not in ("prod_expect", "prod_unwrap"):
                continue
            method = str(finding.get("item_name", "expect" if kind == "prod_expect" else "unwrap"))
            line_no = int(finding.get("line", 1))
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
    r"\b(?:"
    r"sync_all|sync_data|fsync|fdatasync|OpenOptions|"
    r"std::fs|tokio::fs|libsql|sqlx|redb|sled|"
    r"File::create|File::open|File::options|std::fs::File"
    r")\b"
)


def verify_durable_persistent_honesty(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify every `struct Durable*` / `struct Persistent*` in `examples/` uses real disk persistence.

    Exempts explicit serializable state/record DTOs (e.g. `PersistentState`, `DurableRecord`)
    and structs explicitly annotated with `// verify: durable-dto` or
    `// verify: in-memory-test-double` on the line above or in the file header.
    """
    examples_dir = repo_root / "examples"
    if not examples_dir.is_dir():
        return

    crate_disk_cache: Dict[pathlib.Path, bool] = {}

    def _crate_has_disk_persistence(rs_file: pathlib.Path) -> bool:
        cur = rs_file.parent
        crate_dir = rs_file.parent
        while cur != repo_root and cur.parent != cur:
            if (cur / "Cargo.toml").is_file():
                crate_dir = cur
                break
            cur = cur.parent
        cached = crate_disk_cache.get(crate_dir)
        if cached is not None:
            return cached
        src_dir = crate_dir / "src"
        search_root = src_dir if src_dir.is_dir() else crate_dir
        found = False
        for sibling in snapshot_iter_rs_files(search_root):
            if not sibling.is_file():
                continue
            sib_raw = snapshot_read_text(sibling)
            sib_masked = lex_rust2024_via_audit(sib_raw).masked_code
            sib_prod = _mask_cfg_test_using_audit(sib_raw, sib_masked)
            if _DISK_PERSISTENCE_PRIMITIVE_RE.search(sib_prod):
                found = True
                break
        crate_disk_cache[crate_dir] = found
        return found

    for rs_file in snapshot_iter_rs_files(examples_dir):
        if not rs_file.is_file():
            continue
        rel = rs_file.relative_to(repo_root)
        if any(part in ("target", ".git", "tests") for part in rel.parts):
            continue
        raw = snapshot_read_text(rs_file)
        if _DURABLE_OPT_IN_RE.search(raw):
            continue
        sym_idx = symbol_index_via_audit(raw)
        durable_structs = [
            st
            for st in sym_idx.structs
            if not st.in_cfg_test and st.name.startswith(("Durable", "Persistent"))
        ]
        if not durable_structs:
            continue
        masked = lex_rust2024_via_audit(raw).masked_code
        prod_masked = _mask_cfg_test_using_audit(raw, masked)
        has_disk = bool(_DISK_PERSISTENCE_PRIMITIVE_RE.search(prod_masked)) or _crate_has_disk_persistence(rs_file)
        if has_disk:
            continue
        rel_posix = rel.as_posix()
        for st in durable_structs:
            if _DURABLE_DTO_NAME_RE.search(st.name):
                continue
            errors.append(
                f"{rel_posix}:{st.start_line}: durable-naming-honesty lint: `struct {st.name}` "
                "claims durability/persistence without real disk persistence primitives "
                "(`sync_all`, `fsync`, `OpenOptions`, `std::fs`, `tokio::fs`, `libsql`, `sqlx`, `redb`); "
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


_L09_FN_OPEN_RECORD_RE = re.compile(r"\bfn\s+open_record\b")


_L09_INBOUND_NONCE_ZEROIZE_RE = re.compile(
    r"\b(?:Zeroizing|AesGcmInboundNonce|derive_inbound_nonce)\b"
)


_L09_ENVELOPE_AAD_LEN_CALL_RE = re.compile(r"\benvelope_aad_len\s*\(")


_L09_UNWRAP_DEK_CALL_RE = re.compile(r"\bunwrap_dek\s*\(")


def _extract_named_fn_body(masked_code: str, fn_match: re.Match[str]) -> Optional[str]:
    """Extract the `{ ... }` body of a Rust function starting from its `fn <name>` match."""
    paren_open = masked_code.find("(", fn_match.end())
    if paren_open == -1:
        return None
    paren_close = _skip_balanced_delims(masked_code, paren_open, "(", ")")
    if paren_close is None:
        return None
    brace_open = masked_code.find("{", paren_close)
    semi_pos = masked_code.find(";", paren_close)
    if brace_open == -1 or (semi_pos != -1 and semi_pos < brace_open):
        return None
    return _extract_brace_body(masked_code, brace_open)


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

    rel_posix = snapshot_rel_posix(block.file_path, repo_root)
    if rel_posix not in (_L09_VM_LESSON_REL, _L09_AEAD_LESSON_REL):
        return

    loc = f"{rel_posix}:{block.line_no}"
    masked = _mask_rust_strings_and_comments(block.body)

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
        impl_body = _extract_brace_body(masked, impl_match.end() - 1)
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
        impl_body = _extract_brace_body(masked, impl_match.end() - 1)
        if impl_body is None:
            continue
        for fn_match in _L09_FN_OPEN_RECORD_RE.finditer(impl_body):
            fn_body = _extract_named_fn_body(impl_body, fn_match)
            if fn_body is None:
                continue
            aad_match = _L09_ENVELOPE_AAD_LEN_CALL_RE.search(fn_body)
            unwrap_match = _L09_UNWRAP_DEK_CALL_RE.search(fn_body)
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
