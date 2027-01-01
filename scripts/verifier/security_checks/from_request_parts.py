"""Submodule `from_request_parts` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
from typing import Dict, List, Optional, Set, Tuple
from verifier.core import collect_markdown_files
from verifier.rust_audit import (
    RustSymbolIndex,
    audit_ast_checks_via_audit,
    crate_id_for_rs_path,
    get_rust_symbol_index,
    is_structural_only_rs_file,
    symbol_index_via_audit,
)
from verifier.snapshot import (
    ParsedMarkdownDoc,
    RUST_WORKSPACE_ROOTS,
    get_parsed_markdown_doc,
    is_course_lesson_path,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_entries,
    snapshot_iterdir,
    snapshot_read_text,
    snapshot_rel_posix,
)

from .constant_time_helper import (
    _strip_rust_file_exemptions,
    is_vulnerable_demo_block,
)


def verify_from_request_parts_raw_header_guardrails(
    raw_text: str,
    masked_code: str,
    loc: str,
    errors: List[str],
    *,
    skip_cfg_test: bool = False,
) -> None:
    """Reject `impl FromRequestParts` blocks in `examples/` that trust raw `x-user-id` /
    `x-tenant-id` / `x-role` headers without calling `Actor::authenticate` / `AuthIssuer`
    verification."""
    if "FromRequestParts" not in masked_code:
        return
    for finding in audit_ast_checks_via_audit(
        raw_text, ["from_request_parts"], skip_cfg_test=skip_cfg_test
    ):
        line_no = finding.get("line", 1)
        detail = str(finding.get("detail", ""))
        if detail:
            errors.append(f"{loc}:{line_no}: {detail}")


_UTF8_NO_PANIC_CRATES: Tuple[str, ...] = (
    "ex-20-network-edge",
    "level-10-nostd",
    "level-11-security",
    "level-20-network-edge",
    "stack-buf-primitives",
)


def _exercise_module_forbids_unsafe(
    crate_dir: pathlib.Path,
    rs_file: pathlib.Path,
    file_sym_idx: RustSymbolIndex,
    lib_sym_cache: Dict[pathlib.Path, Optional[RustSymbolIndex]],
) -> bool:
    """Return True if an `exercises/` Rust file is protected by `forbid(unsafe_code)`."""
    if file_sym_idx.crate_attrs.forbid_unsafe_code:
        return True
    if crate_dir not in lib_sym_cache:
        lib_rs = crate_dir / "src" / "lib.rs"
        lib_sym_cache[crate_dir] = get_rust_symbol_index(lib_rs) if snapshot_is_file(lib_rs) else None
    lib_idx = lib_sym_cache[crate_dir]
    if lib_idx is None:
        return False
    if lib_idx.crate_attrs.forbid_unsafe_code:
        return True
    try:
        rel_src = pathlib.PurePosixPath(snapshot_rel_posix(rs_file, crate_dir / "src"))
    except ValueError:
        return False
    if not rel_src.parts:
        return False
    mod_stem = rel_src.parts[0].removesuffix(".rs")
    if mod_stem == "lib":
        return False
    return any(
        mod.name == mod_stem and mod.forbids_unsafe and not mod.is_inline and not mod.in_cfg_test
        for mod in lib_idx.mods
    )


def verify_stack_buf_and_zeroization_guardrails(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce stack-buffer and zeroization anti-regression invariants in `examples/` and `exercises/`."""
    lib_sym_cache: Dict[pathlib.Path, Optional[RustSymbolIndex]] = {}
    for workspace_name in RUST_WORKSPACE_ROOTS:
        workspace_dir = repo_root / workspace_name
        if not snapshot_is_dir(workspace_dir):
            continue

        for crate_dir in sorted(p for p in snapshot_iterdir(workspace_dir) if snapshot_is_dir(p)):
            scan_dirs = [d for d in (crate_dir / "src", crate_dir / "examples") if snapshot_is_dir(d)]
            for scan_dir in scan_dirs:
                for _rel_rs_file, rs_file in snapshot_iter_rs_entries(scan_dir, repo_root):
                    rel_path = pathlib.PurePosixPath(_rel_rs_file)
                    if any(part in (".git", "target", "tests") for part in rel_path.parts):
                        continue
                    rel_posix = rel_path.as_posix()
                    raw = snapshot_read_text(rs_file)
                    filtered = _strip_rust_file_exemptions(raw, rule="stack_buf_zeroize")
                    sym_idx = symbol_index_via_audit(filtered)

                    if crate_dir.name != "stack-buf-primitives":
                        for st in sym_idx.structs:
                            if st.name == "StackBuf" and not st.in_cfg_test:
                                errors.append(
                                    f"{rel_posix}:{st.start_line}: stack-buf-duplication lint: duplicate "
                                    "`struct StackBuf` definition outside `examples/stack-buf-primitives`; "
                                    "reuse `stack_buf_primitives::FixedBuf` instead"
                                )

                    is_test_module = (
                        rs_file.name == "tests.rs"
                        or rs_file.name.endswith("_tests.rs")
                        or rs_file.name.startswith("tests_")
                    )
                    check_utf8 = (
                        crate_dir.name in _UTF8_NO_PANIC_CRATES
                        and scan_dir.name == "src"
                        and not is_test_module
                        and "from_utf8" in filtered
                    )
                    if check_utf8:
                        for finding in audit_ast_checks_via_audit(
                            filtered, ("guard_hygiene_extra",), skip_cfg_test=True
                        ):
                            if finding.get("kind") == "from_utf8_panic_chain":
                                line_no = int(finding.get("line", 1))
                                method = str(finding.get("item_name", "unwrap"))
                                errors.append(
                                    f"{rel_posix}:{line_no}: nostd-utf8-panic lint: non-test code "
                                    f"calls `from_utf8(...).{method}(...)` in "
                                    f"`{workspace_name}/{crate_dir.name}/src/`; propagate UTF-8 errors via "
                                    "`Result` / `try_as_str` instead of panicking"
                                )

                    if workspace_name == "exercises" and _exercise_module_forbids_unsafe(
                        crate_dir, rs_file, sym_idx, lib_sym_cache
                    ):
                        continue

                    ast_zeroize_reported_lines: Set[int] = set()
                    crate_id = crate_id_for_rs_path(rs_file, repo_root)
                    if not is_structural_only_rs_file(rel_posix, crate_id):
                        for finding in audit_ast_checks_via_audit(
                            filtered,
                            ["stack_buf_zeroize"],
                            require_inline_mod=False,
                            check_sealed_unit_markers=True,
                            skip_cfg_test=True,
                            repo_root=repo_root,
                            crate_id=crate_id,
                        ):
                            item_name = str(finding.get("item_name", ""))
                            if not any(
                                kw in item_name.lower()
                                for kw in ("zeroize", "wipe", "scrub", "zero_out", "burn_secret")
                            ):
                                continue
                            line_no = int(finding.get("line", 0) or 1)
                            detail = str(finding.get("detail", ""))
                            if detail:
                                ast_zeroize_reported_lines.add(line_no)
                                errors.append(
                                    f"{rel_posix}:{line_no}: stack-buf-zeroize lint: "
                                    f"production zeroization function `fn {item_name}`: {detail}"
                                )

                    if "zeroize" in filtered.lower() and "fill" in filtered:
                        for finding in audit_ast_checks_via_audit(
                            filtered, ("guard_hygiene_extra",), skip_cfg_test=True
                        ):
                            if finding.get("kind") != "non_volatile_zero_fill":
                                continue
                            line_no = int(finding.get("line", 1))
                            fn_name = str(finding.get("item_name", ""))
                            if line_no in ast_zeroize_reported_lines:
                                continue
                            if any(
                                fn.name == fn_name and fn.start_line in ast_zeroize_reported_lines
                                for fn in sym_idx.functions
                            ):
                                continue
                            errors.append(
                                f"{rel_posix}:{line_no}: stack-buf-zeroize lint: production "
                                f"zeroization function `fn {fn_name}` uses non-volatile `.fill(0)` "
                                "(vulnerable to Dead Store Elimination); use `volatile_zeroize` / "
                                "`core::ptr::write_volatile` or `zeroize::Zeroize` instead"
                            )

    verify_positive_handler_raw_auth_header_guardrails(repo_root, errors)


_CANONICAL_ENCODER_FILES: Tuple[str, ...] = (
    "examples/level-11-security/src/policy/provenance/codec.rs",
    "examples/level-11-security/src/policy/provenance/mod.rs",
    "examples/level-11-security/src/policy/provenance/pae.rs",
    "examples/level-11-security/src/policy/provenance/types.rs",
    "examples/level-11-security/src/policy/provenance/verify.rs",
    "examples/level-09-crypto-pqc/src/framing.rs",
    "examples/quic-varint-primitives/src/lib.rs",
    "examples/level-09-crypto-pqc/src/tokens.rs",
    "examples/level-09-crypto-pqc/src/aead/envelope.rs",
    "examples/level-09-crypto-pqc/src/aead/session.rs",
    "examples/level-09-crypto-pqc/src/aead/session/opener.rs",
    "examples/level-09-crypto-pqc/src/binary_vm/bounds.rs",
    "examples/level-09-crypto-pqc/src/binary_vm/elf64.rs",
    "examples/level-09-crypto-pqc/src/binary_vm/vm.rs",
    "examples/level-09-crypto-pqc/src/pqc/kem_hybrid.rs",
    "examples/token-primitives/src/encoding.rs",
    "examples/token-primitives/src/hmac.rs",
    "examples/token-primitives/src/paseto/mod.rs",
    "examples/token-primitives/src/paseto/local.rs",
    "examples/token-primitives/src/paseto/public.rs",
    "examples/token-primitives/src/jwt/claims.rs",
    "examples/token-primitives/src/jwt/claims_ref.rs",
    "examples/token-primitives/src/jwt/eddsa.rs",
    "examples/token-primitives/src/jwt/header.rs",
    "examples/token-primitives/src/jwt/policy.rs",
    "examples/token-primitives/src/jwt/verify.rs",
)

_CANONICAL_NO_PANIC_CRATE_SRC_DIRS: Tuple[str, ...] = (
    "examples/level-09-crypto-pqc/src",
    "examples/level-20-network-edge/src",
    "examples/quic-varint-primitives/src",
    "examples/secret-primitives/src",
    "examples/token-primitives/src",
    "exercises/ex-20-network-edge/src",
)


def verify_level04_tokio_no_production_panics(
    filtered_raw: str,
    masked_code: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject production `.expect()` and `assert_eq!` panics in `examples/level-04-tokio/src/`
    outside `#[cfg(test)]` items via `ex-guard-audit`."""
    del masked_code
    base_name = rel_posix.rsplit("/", 1)[-1]
    if base_name == "tests.rs" or base_name.endswith("_tests.rs") or base_name.startswith("tests_"):
        return
    for finding in audit_ast_checks_via_audit(
        filtered_raw, ["prod_panics"], skip_cfg_test=True
    ):
        kind = str(finding.get("kind", ""))
        item_name = str(finding.get("item_name", ""))
        if kind == "prod_expect":
            token = ".expect(...)"
        elif kind == "prod_panic_macro" and item_name == "assert_eq!":
            token = "assert_eq!(...)"
        else:
            continue
        line_no = int(finding.get("line", 1))
        errors.append(
            f"{rel_posix}:{line_no}: level04-tokio-no-panic lint: production code in "
            f"`examples/level-04-tokio/src/` calls `{token}` outside `#[cfg(test)]`; "
            "return a typed `Result` error instead of panicking"
        )


_FUZZ_ORACLE_CRATE_PREFIXES: Tuple[str, ...] = (
    "examples/level-09-fuzz/src/",
    "examples/rl-snippet-harness/src/",
    "examples/rl-test-utils/src/",
)


def verify_examples_no_production_expect(
    filtered_raw: str,
    masked_code: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject production `.expect()` calls across all `examples/*/src/` crates
    outside `#[cfg(test)]` items via `ex-guard-audit`."""
    del masked_code
    if rel_posix.startswith(_FUZZ_ORACLE_CRATE_PREFIXES):
        return
    parts = rel_posix.split("/")
    if "tests" in parts:
        return
    base_name = parts[-1]
    if base_name == "tests.rs" or base_name.endswith("_tests.rs") or base_name.startswith("tests_"):
        return
    for finding in audit_ast_checks_via_audit(
        filtered_raw, ["prod_panics"], skip_cfg_test=True
    ):
        if str(finding.get("kind", "")) != "prod_expect":
            continue
        line_no = int(finding.get("line", 1))
        crate_prefix = "/".join(parts[:3]) if len(parts) >= 3 else rel_posix
        lint_label = (
            "level12-verification-no-expect lint"
            if rel_posix.startswith("examples/level-12-verification/src/")
            else "examples-no-prod-expect lint"
        )
        errors.append(
            f"{rel_posix}:{line_no}: {lint_label}: production code in "
            f"`{crate_prefix}/` calls `.expect(...)` outside `#[cfg(test)]`; "
            "return a typed `Result` error instead of panicking"
        )


_TTL_STORE_DUP_HMAC_FNS: frozenset[str] = frozenset(
    {
        "init_hmac_sha256",
        "finalize_hmac_digest",
        "compute_hs256_mac_length_prefixed",
        "compute_hs256_mac_framed",
    }
)

_RAW_AUTH_HEADER_SUBSTRINGS = ('"x-tenant-id"', '"x-user-id"', '"x-role"')


def _has_raw_auth_header_hint(text: str) -> bool:
    lower = text.lower()
    return any(tok in lower for tok in _RAW_AUTH_HEADER_SUBSTRINGS)


def _is_vulnerable_section_heading(heading: str) -> bool:
    norm = " ".join(heading.lower().split())
    return (
        "vulnerable server" in norm
        or "near-miss" in norm
        or "الخادم المصاب" in norm
        or "الخادم المُصاب" in norm
    )


def _nearest_heading_for_line(
    non_fenced_lines: Tuple[Tuple[int, str], ...],
    target_line: int,
) -> str:
    heading = ""
    for line_no, raw_line in non_fenced_lines:
        if line_no >= target_line:
            break
        stripped = raw_line.strip()
        if stripped.startswith("#"):
            heading = stripped
    return heading


def verify_markdown_positive_handler_raw_auth_headers(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Reject non-vulnerable Axum lesson handlers that trust raw `x-tenant-id`, `x-user-id`,
    or `x-role` headers without cryptographic verification."""
    if not _has_raw_auth_header_hint(text):
        return
    rel = pathlib.PurePosixPath(rel_posix or snapshot_rel_posix(file_path, repo_root))
    if not is_course_lesson_path(rel):
        return
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for block in parsed.rust_blocks:
        if is_vulnerable_demo_block(block):
            continue
        heading = _nearest_heading_for_line(parsed.non_fenced_lines, block.line_no)
        if _is_vulnerable_section_heading(heading):
            continue
        if not _has_raw_auth_header_hint(block.body):
            continue
        for finding in audit_ast_checks_via_audit(
            block.body, ("guard_hygiene_extra",), skip_cfg_test=False
        ):
            if finding.get("kind") == "positive_handler_raw_auth_header":
                header_name = str(finding.get("item_name", "x-user-id")).lower()
                errors.append(
                    f"{rel.as_posix()}:{block.line_no}: positive-handler-raw-auth-header lint: "
                    f"non-vulnerable Axum handler trusts raw `{header_name}` header without cryptographic "
                    "verification; authenticate identity via a signed token/session in `FromRequestParts`"
                )
                break


def verify_positive_handler_raw_auth_header_guardrails(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Scan all course lessons for positive Axum handlers trusting raw auth identity headers."""
    _, lesson_files = collect_markdown_files(repo_root)
    for md_file in lesson_files:
        text = snapshot_read_text(md_file)
        if not _has_raw_auth_header_hint(text):
            continue
        verify_markdown_positive_handler_raw_auth_headers(
            md_file,
            text,
            repo_root,
            errors,
            doc=get_parsed_markdown_doc(md_file, text),
        )
