"""Submodule `from_request_parts` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Set, Tuple
from verifier.core import collect_markdown_files, find_matching_paren_end, has_test_attribute
from verifier.rust_audit import (
    RustSymbolIndex,
    audit_ast_checks_via_audit,
    crate_id_for_rs_path,
    extract_fn_decl_and_body_spans,
    get_rust_symbol_index,
    is_structural_only_rs_file,
    lex_rust2024_via_audit,
    strip_line_comments,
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
    _mask_cfg_test_using_audit,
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
    verification. Negative tests outside `impl FromRequestParts` (e.g. asserting 401 on raw
    headers) remain permitted."""
    if "FromRequestParts" not in masked_code:
        return
    for finding in audit_ast_checks_via_audit(
        raw_text, ["from_request_parts"], skip_cfg_test=skip_cfg_test
    ):
        line_no = finding.get("line", 1)
        detail = str(finding.get("detail", ""))
        if detail:
            errors.append(f"{loc}:{line_no}: {detail}")


_NON_VOLATILE_ZERO_FILL_RE = re.compile(r"\.\s*fill\s*\(\s*0(?:_?u8)?\s*\)")


_FROM_UTF8_CALL_RE = re.compile(r"\bfrom_utf8(?:_mut)?\s*\(")


_PANIC_CHAIN_CALL_RE = re.compile(r"^\s*\.\s*(expect|unwrap)\s*\(")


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
    """Return True if an `exercises/` Rust file is protected by `forbid(unsafe_code)`
    either via `#![forbid(unsafe_code)]` in the file or crate root, or via
    `#[forbid(unsafe_code)]` attached to its `mod <stem>;` declaration in `src/lib.rs`."""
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
    """Enforce stack-buffer and zeroization anti-regression invariants in `examples/` and `exercises/`:
    1. Production `*zeroize*` functions (outside `#[cfg(test)]` / `tests/`) must not use
       non-volatile `.fill(0)` which LLVM can remove via Dead Store Elimination (DSE).
    2. Non-test code in `examples/level-10-nostd/src/**` and `examples/level-11-security/src/**`
       must not call `from_utf8(...).expect(...)` or `from_utf8(...).unwrap()`.
    3. Non-test code outside `stack-buf-primitives` must not define duplicate `struct StackBuf`;
       reuse `stack_buf_primitives::FixedBuf` instead.
    """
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
                    masked = lex_rust2024_via_audit(filtered).masked_code
                    prod_masked = _mask_cfg_test_using_audit(filtered, masked)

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
                    if (
                        crate_dir.name in _UTF8_NO_PANIC_CRATES
                        and scan_dir.name == "src"
                        and not is_test_module
                        and "from_utf8" in prod_masked
                    ):
                        for um in _FROM_UTF8_CALL_RE.finditer(prod_masked):
                            close_end = find_matching_paren_end(prod_masked, um.end() - 1)
                            if close_end is None:
                                continue
                            chain = _PANIC_CHAIN_CALL_RE.match(prod_masked[close_end:])
                            if chain:
                                line_no = filtered.count("\n", 0, um.start()) + 1
                                errors.append(
                                    f"{rel_posix}:{line_no}: nostd-utf8-panic lint: non-test code "
                                    f"calls `from_utf8(...).{chain.group(1)}(...)` in "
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

                    if "zeroize" in prod_masked.lower() and "fill" in prod_masked:
                        for fn_name, decl_start, body_start, body_end in extract_fn_decl_and_body_spans(
                            prod_masked, already_masked=True
                        ):
                            if "zeroize" not in fn_name.lower():
                                continue
                            if has_test_attribute(prod_masked, decl_start, ()):
                                continue
                            fn_body = prod_masked[body_start:body_end]
                            for fm in _NON_VOLATILE_ZERO_FILL_RE.finditer(fn_body):
                                abs_pos = body_start + fm.start()
                                line_no = filtered.count("\n", 0, abs_pos) + 1
                                fn_decl_line = filtered.count("\n", 0, decl_start) + 1
                                if line_no in ast_zeroize_reported_lines or fn_decl_line in ast_zeroize_reported_lines:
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
    outside `#[cfg(test)]` items via `ex-guard-audit` (excluding fuzz-oracle harnesses
    in `examples/level-09-fuzz/src/` and test modules)."""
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

_RAW_AUTH_HEADER_LIT_RE = re.compile(r'"(x-tenant-id|x-user-id|x-role)"', re.IGNORECASE)
_AXUM_HANDLER_CONTEXT_RE = re.compile(
    r"\b(?:axum::|HeaderMap|FromRequestParts|async\s+fn\s+[A-Za-z_]\w*)"
)
_CRYPTO_AUTH_VERIFY_RE = re.compile(
    r"\b(?:verify_slice|HmacSha256|Hmac<|authenticate(?:_at)?|AuthIssuer|verify_token|verify_mac)\b"
)
_VULNERABLE_SECTION_HEADING_RE = re.compile(
    r"(?:Vulnerable\s+Server|الخادم\s+المُ?صاب|Near-Miss)",
    re.IGNORECASE,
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
    if not _RAW_AUTH_HEADER_LIT_RE.search(text):
        return
    rel = pathlib.PurePosixPath(rel_posix or snapshot_rel_posix(file_path, repo_root))
    if not is_course_lesson_path(rel):
        return
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for block in parsed.rust_blocks:
        if is_vulnerable_demo_block(block):
            continue
        heading = _nearest_heading_for_line(parsed.non_fenced_lines, block.line_no)
        if _VULNERABLE_SECTION_HEADING_RE.search(heading):
            continue
        code = strip_line_comments(block.body)
        header_match = _RAW_AUTH_HEADER_LIT_RE.search(code)
        if header_match is None:
            continue
        if not _AXUM_HANDLER_CONTEXT_RE.search(code):
            continue
        if _CRYPTO_AUTH_VERIFY_RE.search(code):
            continue
        header_name = header_match.group(1).lower()
        errors.append(
            f"{rel.as_posix()}:{block.line_no}: positive-handler-raw-auth-header lint: "
            f"non-vulnerable Axum handler trusts raw `{header_name}` header without cryptographic "
            "verification; authenticate identity via a signed token/session in `FromRequestParts`"
        )


def verify_positive_handler_raw_auth_header_guardrails(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Scan all course lessons for positive Axum handlers trusting raw auth identity headers."""
    _, lesson_files = collect_markdown_files(repo_root)
    for md_file in lesson_files:
        text = snapshot_read_text(md_file)
        if not _RAW_AUTH_HEADER_LIT_RE.search(text):
            continue
        verify_markdown_positive_handler_raw_auth_headers(
            md_file,
            text,
            repo_root,
            errors,
            doc=get_parsed_markdown_doc(md_file, text),
        )
