"""Submodule `token_issuer_secret` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
from typing import List

from verifier.core import collect_markdown_files, extract_fenced_blocks
from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    classify_block,
    crate_id_for_rs_path,
    is_structural_only_rs_file,
)
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS,
    get_active_snapshot,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_entries,
    snapshot_iterdir,
    snapshot_read_text,
    snapshot_rel_posix,
)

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


def _cargo_toml_depends_on_ttl_store(cargo_text: str) -> bool:
    for line in cargo_text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("ttl-store"):
            rest = stripped[len("ttl-store") :].lstrip()
            if rest.startswith("=") or stripped.startswith("ttl-store."):
                return True
    return False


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
                and _cargo_toml_depends_on_ttl_store(snapshot_read_text(cargo_toml))
            )
            scan_dirs = [d for d in (crate_dir / "src", crate_dir / "examples") if snapshot_is_dir(d)]
            for scan_dir in scan_dirs:
                for _rel_rs_file, rs_file in snapshot_iter_rs_entries(scan_dir, repo_root):
                    rel_path = pathlib.PurePosixPath(_rel_rs_file)
                    if any(part in (".git", "target") for part in rel_path.parts):
                        continue
                    rel_posix = rel_path.as_posix()
                    raw = snapshot_read_text(rs_file)

                    check_clear_cookie = crate_dir.name != "session-primitives" and "Max-Age=0" in raw
                    check_heap = crate_dir.name != "ttl-store" and depends_on_ttl_store and (
                        "BinaryHeap" in raw or "compact_expiry_heap" in raw
                    )
                    is_ttl_prod = crate_dir.name != "ttl-store" and not _is_skipped_prod_ttl_file(
                        rel_path, scan_dir, crate_dir
                    )
                    findings: List[dict[str, object]] = []
                    if check_clear_cookie or check_heap:
                        findings.extend(
                            audit_ast_checks_via_audit(raw, ["ttl_and_cookie_extra"], skip_cfg_test=True)
                        )
                    if is_ttl_prod:
                        findings.extend(
                            audit_ast_checks_via_audit(raw, ["ttl_store_hygiene"], skip_cfg_test=True)
                        )
                    if not findings:
                        continue

                    for finding in findings:
                        audit_name = str(finding.get("audit", ""))
                        kind = str(finding.get("kind", ""))
                        line_no = int(finding.get("line", 0) or 1)
                        if audit_name == "ttl_store_hygiene":
                            detail = str(finding.get("detail", ""))
                            if detail:
                                errors.append(
                                    f"{rel_posix}:{line_no}: ttl-store-hygiene lint: {detail}"
                                )
                        elif kind == "hand_formatted_clear_cookie" and check_clear_cookie:
                            errors.append(
                                f"{rel_posix}:{line_no}: session-primitives-hygiene lint: "
                                "hand-formatted `Set-Cookie` clearing string with `Max-Age=0`; "
                                "delegate to `session_primitives::format_clear_cookie_header` instead"
                            )
                        elif kind == "hand_rolled_expiry_heap" and check_heap:
                            errors.append(
                                f"{rel_posix}:{line_no}: ttl-store-hygiene lint: "
                                "crate depends on `ttl-store` but hand-rolls a `BinaryHeap` "
                                "expiry queue/compaction loop; delegate to "
                                "`ttl_store::BoundedTtlStore::prune_expired_with` instead"
                            )
                        elif kind == "binary_heap_with_evict_expired" and check_heap:
                            errors.append(
                                f"{rel_posix}:{line_no}: ttl-store-hygiene lint: "
                                "crate depends on `ttl-store` but pairs `BinaryHeap` with "
                                "hand-rolled `evict_expired`; delegate to "
                                "`ttl_store::BoundedTtlStore::prune_expired_with` instead"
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
        rel_posix = (
            _s.rel_posix(md_file)
            if (_s := get_active_snapshot(repo_root)) is not None
            else snapshot_rel_posix(md_file, repo_root)
        )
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
