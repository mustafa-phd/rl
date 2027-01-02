"""Submodule `shared_primitive_deduplication` for `verifier.security_checks`."""

from __future__ import annotations

import functools
import pathlib
from typing import Dict, List, Optional
from verifier.core import CodeBlock
from verifier.core.path_helpers import is_test_only_rs_path
from verifier.rust_audit import audit_ast_checks_via_audit, lex_rust2024_via_audit, symbol_index_via_audit
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries,
    snapshot_iter_rs_files, snapshot_read_text, snapshot_rel_posix,
)

from .constant_time_helper import _strip_rust_file_exemptions
from .from_request_parts import (
    _CANONICAL_ENCODER_FILES, _CANONICAL_NO_PANIC_CRATE_SRC_DIRS, _TTL_STORE_DUP_HMAC_FNS,
)
from .policy_runner import run_rust_policy_checks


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
_LEGACY_GUARD_AUDIT_DUP_AST_HELPERS = frozenset({
    "path_last", "is_single_ident", "has_derive", "attrs_has_derive",
    "meta_has_derive", "use_tree_mentions", "strip_wrappers", "strip_parens",
})
_ALLOWED_SECURITY_AUDIT_FILE_WALKS = frozenset({
    f"exercises/ex-guard-audit/src/security_audit/{name}"
    for name in (
        "clock_guards.rs", "level_hygiene.rs", "monotonic_l5.rs", "monotonic_replay.rs",
        "past_and_hygiene.rs", "primitive_facade.rs", "security_drift_global.rs",
    )
})
_DEFAULT_REPO_ROOT = pathlib.Path(__file__).parents[3]


@functools.lru_cache(maxsize=1)
def _ex_ast_core_shared_pub_fns() -> frozenset[str]:
    """Dynamically index all `pub fn` exports in `ex_ast_core::shared` plus legacy aliases."""
    names: set[str] = set(_GUARD_AUDIT_DUP_AST_HELPERS) | set(_LEGACY_GUARD_AUDIT_DUP_AST_HELPERS)
    shared_root = _DEFAULT_REPO_ROOT / "exercises" / "ex-ast-core" / "src"
    candidates: List[pathlib.Path] = []
    if snapshot_is_file(shared_root / "shared.rs"):
        candidates.append(shared_root / "shared.rs")
    if snapshot_is_dir(shared_root / "shared"):
        candidates.extend(sorted(snapshot_iter_rs_files(shared_root / "shared")))
    for rs_path in candidates:
        try:
            src = snapshot_read_text(rs_path)
        except OSError:
            continue
        for fn in symbol_index_via_audit(src).functions:
            if fn.visibility == "pub" and not fn.in_cfg_test and not fn.in_fn_body and fn.owner is None:
                names.add(fn.name)
    return frozenset(names)


def _constructs_security_audit_finding(body: str) -> bool:
    """Return True iff `body` contains a `SecurityAuditFinding {` struct literal."""
    tok, pos = "SecurityAuditFinding", 0
    while (pos := body.find(tok, pos)) != -1:
        end = pos + len(tok)
        if (pos == 0 or not (body[pos - 1].isalnum() or body[pos - 1] == "_")) and body[end:].lstrip().startswith("{"):
            return True
        pos = end
    return False


def _check_ex_guard_audit_dedup(
    masked_code: str, rel_posix: str, sym_idx: object, errors: List[str],
) -> None:
    """Enforce AST helper dedup, FindingSink usage, zero to_token_stream().to_string(), and walk_file allowlist."""
    if not rel_posix.startswith("exercises/ex-guard-audit/src/"):
        return
    dup_helpers = _ex_ast_core_shared_pub_fns()
    masked_lines = masked_code.splitlines()
    for fn in sym_idx.functions:
        if fn.in_cfg_test or fn.owner is not None or fn.in_trait_impl:
            continue
        if fn.name in dup_helpers:
            errors.append(
                f"{rel_posix}:{fn.start_line}: shared-primitive-dedup lint: "
                f"`exercises/ex-guard-audit` must not duplicate AST helper `fn {fn.name}`; "
                "import from `ex_ast_core::shared` instead"
            )
        elif fn.name in ("push", "record") or fn.name.startswith(("push_", "record_")):
            body_slice = "\n".join(masked_lines[max(0, fn.start_line - 1) : fn.end_line])
            if _constructs_security_audit_finding(body_slice):
                errors.append(
                    f"{rel_posix}:{fn.start_line}: shared-primitive-dedup lint: "
                    f"local finding-builder `fn {fn.name}` constructs `SecurityAuditFinding`; "
                    "use `FindingSink` instead"
                )
    if "to_token_stream" in masked_code:
        for line_no, line in enumerate(masked_lines, 1):
            if "to_token_stream" not in line:
                continue
            compact = "".join((line + (masked_lines[line_no] if line_no < len(masked_lines) else "")).split())
            if ".to_token_stream().to_string()" in compact or ("to_token_stream(" in compact and ").to_string()" in compact):
                errors.append(
                    f"{rel_posix}:{line_no}: shared-primitive-dedup lint: "
                    "`.to_token_stream().to_string()` is forbidden in `exercises/ex-guard-audit/src/`; "
                    "use zero-allocation `ex_ast_core::shared` structural predicates or `format_tokens_display`"
                )
    if (
        rel_posix.startswith("exercises/ex-guard-audit/src/security_audit/")
        and rel_posix not in _ALLOWED_SECURITY_AUDIT_FILE_WALKS
        and ("walk_file(" in masked_code or "walk_file_prunable(" in masked_code)
    ):
        for line_no, line in enumerate(masked_lines, 1):
            if "walk_file(" in line or "walk_file_prunable(" in line:
                errors.append(
                    f"{rel_posix}:{line_no}: shared-primitive-dedup lint: "
                    f"unapproved `walk_file*` call in migrated module `{rel_posix}`; "
                    "route through `AstPassRule` instead"
                )


def _check_token_primitives_passthrough_wrappers(
    filtered_raw: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject single-call pass-through wrappers forwarding unchanged params to `token_primitives::*`."""
    if rel_posix.startswith("examples/token-primitives/") or "token_primitives::" not in filtered_raw:
        return
    for finding in audit_ast_checks_via_audit(
        filtered_raw, ("parity_and_bounds",), skip_cfg_test=True
    ):
        if finding.get("kind") == "token_primitives_passthrough":
            line_no = int(finding.get("line", 1))
            fn_name = str(finding.get("item_name", ""))
            target = str(finding.get("detail", ""))
            errors.append(
                f"{rel_posix}:{line_no}: shared-primitive-dedup lint: "
                f"`fn {fn_name}` is an identical-signature pass-through wrapper around "
                f"`token_primitives::{target}`; use a `pub use` re-export instead"
            )


def _is_guard_or_exercise_harness_path(rel_posix: str) -> bool:
    """Return True for any workspace `.rs` file under `exercises/`, `examples/`, or `capstones/`."""
    parts = rel_posix.split("/")
    return (
        rel_posix.endswith(".rs")
        and bool(parts)
        and parts[0] in RUST_WORKSPACE_ROOTS
        and not any(part in ("target", ".git") for part in parts)
        and not ("tests" in parts and "ui" in parts)
    )


def _check_rust_fn_length_budget(
    raw: str,
    rel_posix: str,
    errors: List[str],
    *,
    max_lines: int = _MAX_GUARD_RUST_FN_LINES,
    sym_idx: Optional[object] = None,
    masked_code: Optional[str] = None,
) -> None:
    """Reject oversized Rust functions across workspace crates via `ex-guard-audit` and dedup violations in `ex-guard-audit`."""
    if not _is_guard_or_exercise_harness_path(rel_posix):
        return
    if max_lines == _MAX_GUARD_RUST_FN_LINES:
        run_rust_policy_checks(raw, ("fn_length_budget",), rel_posix, errors, skip_cfg_test=True, include_line=True)
    else:
        idx = sym_idx if sym_idx is not None else symbol_index_via_audit(raw)
        for fn in idx.functions:
            span_lines = fn.end_line - fn.start_line + 1
            if span_lines > max_lines:
                errors.append(
                    f"{rel_posix}:{fn.start_line}: guard-fn-length-budget lint: "
                    f"`fn {fn.name}` spans {span_lines} lines (max {max_lines}); split into focused helper functions"
                )
    if rel_posix.startswith("exercises/ex-guard-audit/src/"):
        idx = sym_idx if sym_idx is not None else symbol_index_via_audit(raw)
        effective_masked = masked_code if masked_code is not None else lex_rust2024_via_audit(raw).masked_code
        _check_ex_guard_audit_dedup(effective_masked, rel_posix, idx, errors)

verify_rust_fn_length_budget = _check_rust_fn_length_budget

def verify_shared_primitive_deduplication(
    filtered_raw: str,
    masked_code: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject local re-definitions of shared primitives across `examples/` and oversized guard functions."""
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

        _check_token_primitives_passthrough_wrappers(filtered_raw, rel_posix, errors)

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

    _check_rust_fn_length_budget(
        filtered_raw, rel_posix, errors, sym_idx=sym_idx, masked_code=masked_code
    )


def _is_const_item_initializer(raw: str, line_no: int, sym_idx: Optional[object] = None) -> bool:
    """Return True if `line_no` (1-indexed) lies inside a compile-time `const` item initializer."""
    idx = sym_idx if sym_idx is not None else symbol_index_via_audit(raw)
    return any(
        getattr(c, "kind", "const") == "const" and c.start_line <= line_no <= c.end_line
        for c in getattr(idx, "consts", ())
    )


def verify_canonical_encoder_no_panics(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify L9/L11 canonical encoder and token-primitives production modules contain zero
    `.expect()`/`.unwrap()` panic paths outside `#[cfg(test)]` (and compile-time `const` items)."""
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
        sym_idx = None
        for finding in audit_ast_checks_via_audit(
            filtered, ["prod_panics"], skip_cfg_test=True
        ):
            kind = str(finding.get("kind", ""))
            if kind not in ("prod_expect", "prod_unwrap"):
                continue
            line_no = int(finding.get("line", 1))
            if sym_idx is None:
                sym_idx = symbol_index_via_audit(filtered)
            if _is_const_item_initializer(filtered, line_no, sym_idx=sym_idx):
                continue
            method = str(finding.get("item_name", "expect" if kind == "prod_expect" else "unwrap"))
            errors.append(
                f"{rel_posix}:{line_no}: canonical-encoder-no-panic lint: production canonical "
                f"encoder calls `.{method}(...)` outside `#[cfg(test)]`; propagate errors "
                "via `Result` instead of panicking"
            )


_DURABLE_DTO_SUFFIXES = (
    "State", "Record", "Snapshot", "Entry", "Header", "Config", "Metadata",
    "Dto", "Schema", "Message", "Payload", "Event", "Frame", "Manifest", "Spec",
)


def _has_durable_opt_in_comment(raw: str) -> bool:
    if "verify:" not in raw.lower():
        return False
    for line in raw.splitlines():
        idx = line.find("//")
        if idx == -1:
            continue
        norm = " ".join(line[idx + 2 :].split()).lower()
        if (
            "verify: durable-dto" in norm
            or "verify:durable-dto" in norm
            or "verify: in-memory-test-double" in norm
            or "verify:in-memory-test-double" in norm
        ):
            return True
    return False


def _resolve_mod_file(base_dir: pathlib.Path, mod_name: str) -> Optional[pathlib.Path]:
    for cand in (base_dir / f"{mod_name}.rs", base_dir / mod_name / "mod.rs"):
        if snapshot_is_file(cand):
            return cand
    return None


def _collect_direct_module_helpers(
    rs_file: pathlib.Path, sym_idx: object, repo_root: pathlib.Path
) -> List[pathlib.Path]:
    """Return directly declared (`mod x;`) or imported (`use super/self/crate::...`) `.rs` helpers via AST."""
    mod_dir = rs_file.parent if rs_file.name in ("lib.rs", "main.rs", "mod.rs") else (rs_file.parent / rs_file.stem)
    parent_dir = rs_file.parent.parent if rs_file.name == "mod.rs" else rs_file.parent
    helpers: List[pathlib.Path] = []
    seen: set[pathlib.Path] = {rs_file}

    def _add(cand: Optional[pathlib.Path]) -> None:
        if cand is not None and cand not in seen:
            seen.add(cand)
            helpers.append(cand)

    for m in getattr(sym_idx, "mods", ()):
        if m.in_cfg_test or m.is_inline:
            continue
        if m.path_attr:
            cand = rs_file.parent / m.path_attr
            if snapshot_is_file(cand):
                _add(cand)
        else:
            _add(_resolve_mod_file(mod_dir, m.name))

    cur = rs_file.parent
    crate_src: Optional[pathlib.Path] = None
    while cur != repo_root and cur.parent != cur:
        if snapshot_is_file(cur / "Cargo.toml"):
            crate_src = cur / "src" if snapshot_is_dir(cur / "src") else cur
            break
        cur = cur.parent

    for u in getattr(sym_idx, "uses", ()):
        if u.in_cfg_test:
            continue
        path = u.tree.strip()
        segs = [s.strip() for s in path.split("::") if s.strip()]
        if len(segs) < 2:
            continue
        if segs[0] == "super":
            for name in segs[1].strip("{}").split(","):
                tok = name.strip().split(" as ")[0].strip()
                if tok:
                    _add(_resolve_mod_file(parent_dir, tok))
        elif segs[0] == "self":
            for name in segs[1].strip("{}").split(","):
                tok = name.strip().split(" as ")[0].strip()
                if tok:
                    _add(_resolve_mod_file(mod_dir, tok))
        elif segs[0] == "crate" and crate_src is not None:
            rest = [s.split(" as ")[0].strip() for s in segs[1:]]
            for end in range(len(rest), 0, -1):
                if "{" in rest[end - 1]:
                    continue
                cand = _resolve_mod_file(crate_src.joinpath(*rest[: end - 1]), rest[end - 1])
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
        found = any(
            f.get("kind") == "disk_persistence_primitive"
            for f in audit_ast_checks_via_audit(raw_t, ("parity_and_bounds",), skip_cfg_test=True)
        )
        file_disk_cache[target] = found
        return found

    for _rel_rs_file, rs_file in snapshot_iter_rs_entries(examples_dir, repo_root):
        if not snapshot_is_file(rs_file):
            continue
        rel = pathlib.PurePosixPath(_rel_rs_file)
        if any(part in ("target", ".git", "tests") for part in rel.parts):
            continue
        raw = snapshot_read_text(rs_file)
        if _has_durable_opt_in_comment(raw):
            continue
        sym_idx = symbol_index_via_audit(raw)
        durable_structs = [
            st for st in sym_idx.structs
            if not st.in_cfg_test and st.name.startswith(("Durable", "Persistent"))
        ]
        if not durable_structs:
            continue
        has_disk = _file_has_disk_persistence(rs_file)
        if not has_disk:
            has_disk = any(
                _file_has_disk_persistence(h)
                for h in _collect_direct_module_helpers(rs_file, sym_idx, repo_root)
            )
        if has_disk:
            continue
        rel_posix = rel.as_posix()
        for st in durable_structs:
            if st.name.endswith(_DURABLE_DTO_SUFFIXES):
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


def verify_level09_security_parity(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce Level 9 fail-closed VM indexing and AEAD hygiene invariants in positive lesson blocks."""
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
    findings = audit_ast_checks_via_audit(block.body, ("parity_and_bounds",), skip_cfg_test=False)

    if rel_posix == _L09_VM_LESSON_REL:
        for f in findings:
            if f.get("kind") == "l09_vm_unchecked_index":
                fn_name = str(f.get("item_name", ""))
                bufs = [b for b in str(f.get("detail", "")).split(",") if b]
                buf_list = ", ".join(f"`{b}[...]`" for b in bufs)
                errors.append(
                    f"{loc}: level09-vm-indexing-parity lint: fail-closed VM function "
                    f"`{fn_name}` uses unchecked direct indexing ({buf_list}); "
                    "use `.get(...)` / `.get_mut(...)` with explicit error variants instead"
                )
        return

    for f in findings:
        kind = str(f.get("kind", ""))
        if kind == "l09_aead_open_in_place_no_zeroize":
            errors.append(
                f"{loc}: level09-aead-hygiene-parity lint: `AeadOpener::open_in_place` "
                "must wrap the derived inbound nonce in `Zeroizing` (or `AesGcmInboundNonce`) "
                "so the `static_iv` copy is zeroized on return"
            )
        elif kind == "l09_sealed_envelope_aad_missing":
            errors.append(
                f"{loc}: level09-aead-hygiene-parity lint: `SealedEnvelope::open_record` "
                "must validate `envelope_aad_len(...)` before calling KMS `unwrap_dek(...)`"
            )
        elif kind == "l09_sealed_envelope_aad_after_unwrap":
            errors.append(
                f"{loc}: level09-aead-hygiene-parity lint: `SealedEnvelope::open_record` "
                "calls `envelope_aad_len(...)` after `unwrap_dek(...)`; validate AAD length "
                "before invoking KMS `unwrap_dek(...)`"
            )
