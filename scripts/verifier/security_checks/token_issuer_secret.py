"""Submodule `token_issuer_secret` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import List, Sequence, Set
from verifier.core import find_matching_paren_end, collect_markdown_files, extract_fenced_blocks
from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    classify_block,
    crate_id_for_rs_path,
    get_cfg_test_spans_via_audit,
    is_structural_only_rs_file,
    lex_rust2024_via_audit,
)
from verifier.snapshot import RUST_WORKSPACE_ROOTS, get_active_snapshot, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_iterdir, snapshot_read_text, snapshot_rel_posix

from .exercise_security_parity import _PUB_FN_START_RE
from .typestate_compliance import _collect_crate_typestate_siblings


def verify_token_issuer_secret_string_returns(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject public token, cookie, and CSRF issuer signatures in `examples/*/src/**/*.rs`
    that return raw `String` (including cross-module `pub type` aliases) instead of
    `SecretString` (or an explicit `SecretString` newtype)."""
    has_snap = get_active_snapshot(repo_root) is not None
    for ws_name in RUST_WORKSPACE_ROOTS:
        if ws_name == "exercises":
            continue
        ws_dir = repo_root / ws_name
        if not snapshot_is_dir(ws_dir):
            continue
        for crate_dir in sorted(p for p in snapshot_iterdir(ws_dir) if snapshot_is_dir(p)):
            src_dir = crate_dir / "src"
            if not snapshot_is_dir(src_dir):
                continue
            for _rel_rs_file, rs_file in snapshot_iter_rs_entries(src_dir, repo_root):
                rel_path = pathlib.PurePosixPath(_rel_rs_file)
                if any(part in (".git", "target") for part in rel_path.parts):
                    continue
                rel_posix = rel_path.as_posix()
                raw = snapshot_read_text(rs_file)
                if "pub" not in raw:
                    continue
                cid = crate_id_for_rs_path(rs_file, repo_root)
                siblings = (
                    _collect_crate_typestate_siblings(rs_file, cid, repo_root)
                    if (not has_snap and cid is not None)
                    else None
                )
                for finding in audit_ast_checks_via_audit(
                    raw,
                    ["token_issuer_secret"],
                    require_inline_mod=False,
                    skip_cfg_test=True,
                    repo_root=repo_root,
                    crate_id=cid,
                    crate_siblings=siblings,
                ):
                    detail = str(finding.get("detail", ""))
                    if detail:
                        line_no = int(finding.get("line", 1))
                        errors.append(f"{rel_posix}:{line_no}: {detail}")


_TTL_STORE_TRY_NEW_CALL_RE = re.compile(
    r"\b(KeyedTtlStore|KeyBlinder)(?:::<[^>]*>)?::try_new\s*\("
)


_TTL_STORE_PANIC_CHAIN_RE = re.compile(r"^\s*\.(expect|unwrap)\s*\(")


_TTL_STORE_CONSUMER_MARKER_RE = re.compile(
    r"\b(?:KeyedTtlStore|KeyBlinder)\b|ttl_store::keyed\b"
)


_MANUAL_EMPTY_ZEROIZE_ON_DROP_RE = re.compile(
    r"\bimpl\b[^{};]*\bZeroizeOnDrop\s+for\s+([A-Za-z_][A-Za-z0-9_]*)[^{};]*\{\s*\}"
)


_MANUAL_DROP_IMPL_RE = re.compile(
    r"\bimpl\b[^{};]*\bDrop\s+for\s+([A-Za-z_][A-Za-z0-9_]*)"
)


_HASHED_KEY_INTO_STRING_PARAM_RE = re.compile(
    r"\b(key|state|selector|cred_id|credential_id|challenge|jti|nonce|idempotency_key|"
    r"client_ip|account|token_id|raw_token)\s*:\s*impl\s+"
    r"(?:[A-Za-z0-9_]+::)*Into\s*<\s*(?:[A-Za-z0-9_]+::)*String\s*>"
)


_TTL_STORE_DEP_RE = re.compile(r"(?m)^\s*ttl-store(?:\s*=|\.)")


_HAND_ROLLED_EXPIRY_HEAP_RE = re.compile(
    r"\b(?:expiry_heap|expiry_queue)\s*:\s*(?:std::collections::)?BinaryHeap\b"
    r"|\bfn\s+compact_expiry_heap\s*\("
)


_BINARY_HEAP_RE = re.compile(r"\bBinaryHeap\b")


_EVICT_EXPIRED_FN_RE = re.compile(r"\bfn\s+evict_expired\s*\(")


_HAND_FORMATTED_CLEAR_COOKIE_RE = re.compile(
    r'"[^"\n]*(?:Path=/|HttpOnly|SameSite=)[^"\n]*Max-Age=0[^"\n]*"'
)


def _check_hand_formatted_clear_cookie(
    rel_posix: str,
    raw: str,
    comment_spans: Sequence[object],
    cfg_test_spans: List[tuple[int, int]],
    errors: List[str],
) -> None:
    if "Max-Age=0" not in raw:
        return
    for match in _HAND_FORMATTED_CLEAR_COOKIE_RE.finditer(raw):
        pos = match.start()
        if any(start <= pos < end for start, end in cfg_test_spans):
            continue
        if any(span.start <= pos < span.end for span in comment_spans):
            continue
        line_no = raw.count("\n", 0, pos) + 1
        errors.append(
            f"{rel_posix}:{line_no}: session-primitives-hygiene lint: "
            "hand-formatted `Set-Cookie` clearing string with `Max-Age=0`; "
            "delegate to `session_primitives::format_clear_cookie_header` instead"
        )


def _check_hand_rolled_expiry_heap(
    rel_posix: str,
    raw: str,
    masked: str,
    cfg_test_spans: List[tuple[int, int]],
    errors: List[str],
) -> None:
    def _in_cfg_test(pos: int) -> bool:
        return any(start <= pos < end for start, end in cfg_test_spans)

    flagged = False
    for match in _HAND_ROLLED_EXPIRY_HEAP_RE.finditer(masked):
        pos = match.start()
        if _in_cfg_test(pos):
            continue
        line_no = raw.count("\n", 0, pos) + 1
        errors.append(
            f"{rel_posix}:{line_no}: ttl-store-hygiene lint: "
            "crate depends on `ttl-store` but hand-rolls a `BinaryHeap` "
            "expiry queue/compaction loop; delegate to "
            "`ttl_store::BoundedTtlStore::prune_expired_with` instead"
        )
        flagged = True
    if flagged:
        return
    heap_match = next((m for m in _BINARY_HEAP_RE.finditer(masked) if not _in_cfg_test(m.start())), None)
    evict_match = next((m for m in _EVICT_EXPIRED_FN_RE.finditer(masked) if not _in_cfg_test(m.start())), None)
    if heap_match is not None and evict_match is not None:
        line_no = raw.count("\n", 0, evict_match.start()) + 1
        errors.append(
            f"{rel_posix}:{line_no}: ttl-store-hygiene lint: "
            "crate depends on `ttl-store` but pairs `BinaryHeap` with "
            "hand-rolled `evict_expired`; delegate to "
            "`ttl_store::BoundedTtlStore::prune_expired_with` instead"
        )


def _is_skipped_prod_ttl_file(
    rel_path: pathlib.PurePosixPath,
    scan_dir: pathlib.Path,
    crate_dir: pathlib.Path,
) -> bool:
    is_split_test = (
        rel_path.name == "tests.rs"
        or rel_path.stem.endswith("_tests")
        or rel_path.stem.startswith("tests_")
        or any(part.endswith("_tests") for part in rel_path.parts)
    )
    return is_split_test or scan_dir.name == "examples" or crate_dir.name.endswith("-fuzz")


def verify_ttl_store_consumer_hygiene(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce anti-regression invariants on `ttl-store` & `session-primitives` consumers."""
    for ws_name in RUST_WORKSPACE_ROOTS:
        if ws_name == "exercises":
            continue
        examples_dir = repo_root / ws_name
        if not snapshot_is_dir(examples_dir):
            continue
        for crate_dir in sorted(p for p in snapshot_iterdir(examples_dir) if snapshot_is_dir(p)):
            cargo_toml = crate_dir / "Cargo.toml"
            depends_on_ttl_store = (
                crate_dir.name != "ttl-store"
                and snapshot_is_file(cargo_toml)
                and bool(_TTL_STORE_DEP_RE.search(snapshot_read_text(cargo_toml)))
            )
            scan_dirs = [d for d in (crate_dir / "src", crate_dir / "examples") if snapshot_is_dir(d)]
            for scan_dir in scan_dirs:
                for _rel_rs_file, rs_file in snapshot_iter_rs_entries(scan_dir, repo_root):
                    rel_path = pathlib.PurePosixPath(_rel_rs_file)
                    if any(part in (".git", "target") for part in rel_path.parts):
                        continue
                    rel_posix = rel_path.as_posix()
                    raw = snapshot_read_text(rs_file)
                    lexed = lex_rust2024_via_audit(raw)
                    masked = lexed.masked_code
                    cfg_test_spans = list(get_cfg_test_spans_via_audit(raw))

                    def _in_cfg_test(pos: int) -> bool:
                        return any(start <= pos < end for start, end in cfg_test_spans)

                    if crate_dir.name != "session-primitives":
                        _check_hand_formatted_clear_cookie(
                            rel_posix, raw, lexed.comment_spans, cfg_test_spans, errors
                        )
                    if crate_dir.name == "ttl-store":
                        continue
                    if depends_on_ttl_store:
                        _check_hand_rolled_expiry_heap(
                            rel_posix, raw, masked, cfg_test_spans, errors
                        )

                    reported_ast_lines: Set[int] = set()
                    if not _is_skipped_prod_ttl_file(rel_path, scan_dir, crate_dir):
                        for finding in audit_ast_checks_via_audit(
                            raw, ["ttl_store_hygiene"], skip_cfg_test=True
                        ):
                            line_no = int(finding.get("line", 0) or 1)
                            detail = str(finding.get("detail", ""))
                            if detail:
                                reported_ast_lines.add(line_no)
                                errors.append(
                                    f"{rel_posix}:{line_no}: ttl-store-hygiene lint: {detail}"
                                )

                    # 1. Reject `.expect(...)` / `.unwrap()` on KeyedTtlStore::try_new / KeyBlinder::try_new
                    for match in _TTL_STORE_TRY_NEW_CALL_RE.finditer(masked):
                        pos = match.start()
                        if _in_cfg_test(pos):
                            continue
                        close_end = find_matching_paren_end(masked, match.end() - 1)
                        if close_end is None:
                            continue
                        chain = _TTL_STORE_PANIC_CHAIN_RE.match(masked[close_end:])
                        if chain:
                            line_no = raw.count("\n", 0, pos) + 1
                            if line_no in reported_ast_lines:
                                continue
                            errors.append(
                                f"{rel_posix}:{line_no}: ttl-store-hygiene lint: "
                                f"non-test code calls `.{chain.group(1)}(...)` on "
                                f"`{match.group(1)}::try_new(...)`; propagate `RngUnavailable` "
                                "via a fallible constructor instead"
                            )

                    if not _TTL_STORE_CONSUMER_MARKER_RE.search(masked):
                        continue

                    # 2. Reject empty manual `impl ZeroizeOnDrop for <Type> {}` without `impl Drop`
                    manual_drop_types = {
                        m.group(1)
                        for m in _MANUAL_DROP_IMPL_RE.finditer(masked)
                        if not _in_cfg_test(m.start())
                    }
                    for match in _MANUAL_EMPTY_ZEROIZE_ON_DROP_RE.finditer(masked):
                        pos = match.start()
                        if _in_cfg_test(pos):
                            continue
                        type_name = match.group(1)
                        if type_name not in manual_drop_types:
                            line_no = raw.count("\n", 0, pos) + 1
                            if line_no in reported_ast_lines:
                                continue
                            errors.append(
                                f"{rel_posix}:{line_no}: ttl-store-hygiene lint: "
                                f"empty manual `impl ZeroizeOnDrop for {type_name} {{}}` without "
                                f"`impl Drop for {type_name}`; use `#[derive(ZeroizeOnDrop)]` instead"
                            )

                    # 3. Reject `impl Into<String>` for hashed key parameters on public methods
                    for match in _PUB_FN_START_RE.finditer(masked):
                        pos = match.start()
                        if _in_cfg_test(pos):
                            continue
                        fn_name = match.group(1)
                        # Skip optional generic parameter list `<...>` before `(`
                        i = match.end()
                        n = len(masked)
                        while i < n and masked[i].isspace():
                            i += 1
                        if i < n and masked[i] == "<":
                            angle = 0
                            while i < n:
                                if masked[i] == "<":
                                    angle += 1
                                elif masked[i] == ">":
                                    angle -= 1
                                    if angle == 0:
                                        i += 1
                                        break
                                i += 1
                            while i < n and masked[i].isspace():
                                i += 1
                        if i >= n or masked[i] != "(":
                            continue
                        params_end = find_matching_paren_end(masked, i)
                        if params_end is None:
                            continue
                        params_text = masked[i + 1 : params_end - 1]
                        for param_match in _HASHED_KEY_INTO_STRING_PARAM_RE.finditer(params_text):
                            param_pos = i + 1 + param_match.start()
                            line_no = raw.count("\n", 0, param_pos) + 1
                            if line_no in reported_ast_lines:
                                continue
                            errors.append(
                                f"{rel_posix}:{line_no}: ttl-store-hygiene lint: "
                                f"public function `{fn_name}` takes hashed key parameter "
                                f"`{param_match.group(1)}: impl Into<String>`; accept `&str` "
                                "(or `impl AsRef<str>`) to avoid unnecessary key heap allocations"
                            )


def verify_invariant_secret_zeroize_guard(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce that invariant-bearing secret/nonce/verifier types under `examples/` and positive
    fenced Rust blocks across `level-*/*.md` lessons do not expose live-mutation `Zeroize`
    (`impl Zeroize` or `#[derive(Zeroize)]`), which would allow callers to zeroize a live value
    and violate construction invariants (such as nonce uniqueness, minimum secret length, CSPRNG
    blinder keys, or non-empty verifier/token material).
    Protected types must scrub memory via `Drop` and `ZeroizeOnDrop` instead.
    """
    scan_roots = [
        (repo_root / ws_name, ("src", "examples") if ws_name != "exercises" else ("src",))
        for ws_name in RUST_WORKSPACE_ROOTS
    ]
    for workspace_dir, subdirs in scan_roots:
        if not snapshot_is_dir(workspace_dir):
            continue
        for crate_dir in sorted(p for p in snapshot_iterdir(workspace_dir) if snapshot_is_dir(p)):
            scan_dirs = [d for d in (crate_dir / s for s in subdirs) if snapshot_is_dir(d)]
            for scan_dir in scan_dirs:
                for _rel_rs_file, rs_file in snapshot_iter_rs_entries(scan_dir, repo_root):
                    rel_path = pathlib.PurePosixPath(_rel_rs_file)
                    if any(part in (".git", "target") for part in rel_path.parts):
                        continue
                    rel_posix = rel_path.as_posix()
                    raw = snapshot_read_text(rs_file)
                    if "Zeroize" not in raw:
                        continue
                    cid = crate_id_for_rs_path(rs_file, repo_root)
                    if is_structural_only_rs_file(rel_posix, cid):
                        continue
                    siblings = (
                        _collect_crate_typestate_siblings(rs_file, cid, repo_root)
                        if (get_active_snapshot(repo_root) is None and cid is not None)
                        else None
                    )
                    for finding in audit_ast_checks_via_audit(
                        raw,
                        ["invariant_zeroize_guard"],
                        require_inline_mod=False,
                        skip_cfg_test=True,
                        repo_root=repo_root,
                        crate_id=cid,
                        crate_siblings=siblings,
                    ):
                        detail = str(finding.get("detail", ""))
                        if detail:
                            line_no = int(finding.get("line", 1))
                            errors.append(f"{rel_posix}:{line_no}: {detail}")

    _, lesson_files = collect_markdown_files(repo_root)
    for md_file in lesson_files:
        if not snapshot_is_file(md_file):
            continue
        rel_posix = (_s.rel_posix(md_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(md_file, repo_root))
        text = snapshot_read_text(md_file)
        for block in extract_fenced_blocks(md_file, text):
            tokens = block.info_tokens
            if not tokens or tokens[0] != "rust":
                continue
            if (
                ("// ❌" in block.body)
                or ("compile_fail" in tokens)
                or (classify_block(block)[0] == "compile_fail")
            ):
                continue
            if "Zeroize" not in block.body:
                continue
            for finding in audit_ast_checks_via_audit(
                block.body,
                ["invariant_zeroize_guard"],
                skip_cfg_test=False,
            ):
                detail = str(finding.get("detail", ""))
                if detail:
                    line_no = block.line_no + int(finding.get("line", 1))
                    errors.append(f"{rel_posix}:{line_no}: {detail}")


_UNQUOTED_JSON_REDACTED_RE = re.compile(r'(?:\\"|")\s*:\s*\[REDACTED\]')


_UNREDACTED_SENSITIVE_OBJ_DESCENT_RE = re.compile(
    r"bytes\s*\[\s*val_start\s*\]\s*==\s*b'\{'[\s\S]{0,120}?idx\s*=\s*val_start\s*\+\s*1\s*;"
)


_AUTH_SCHEME_QUOTE_REJECT_RE = re.compile(
    r"fn\s+match_auth_scheme\b[\s\S]{0,700}?matches!\s*\(\s*next_ch\s*,[^)]*(?:'\"'|'\\'')",
)


_DUPLICATED_REDACT_HELPER_RE = re.compile(r"\bfn\s+(?:is_sensitive_key|match_auth_scheme)\s*\(")
