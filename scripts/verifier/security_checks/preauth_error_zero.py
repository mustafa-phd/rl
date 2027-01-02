"""Submodule `preauth_error_zero` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
from typing import Dict, List, Optional, Tuple
from verifier.core import SECURITY_DRIFT_LINT_ALLOW_FILE_RE
from verifier.rust_audit import (
    audit_ast_checks_via_audit, crate_id_for_rs_path, is_structural_only_rs_file,
    lex_rust2024_via_audit, symbol_index_via_audit,
)
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_files,
    snapshot_read_text, snapshot_rel_posix,
)

from .typestate_compliance import (
    _compute_exempted_lines, _mask_lines_preserve_newlines, _verify_security_drift_code,
)
from .constant_time_helper import (
    verify_blocking_in_async_guardrails, verify_constant_time_helper_guardrails,
    verify_h2_downgrade_guardrails, verify_ssrf_numeric_ip_pinning_guardrails,
)
from .auth_extractor_encapsulation import (
    _POST_AUTH_STORAGE_ERROR_ENUMS, _PREAUTH_ERROR_ENUM_SUFFIXES,
    _PREAUTH_HEAP_PAYLOAD_TYPES, _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES,
    _SECURITY_POLICY_STRUCT_CRATE_PREFIXES, _SECURITY_POLICY_STRUCT_SUFFIXES,
    _STARTER_POLICY_STRUCT_ALLOWLIST,
    verify_app_state_and_order_by_guardrails, verify_auth_extractor_encapsulation_guardrails,
    verify_no_self_attesting_provenance_structs,
    verify_primitive_security_policy_enums_and_issuer_guardrails,
    verify_session_auth_security_drift_guardrails,
)
from .from_request_parts import (
    verify_examples_no_production_expect, verify_from_request_parts_raw_header_guardrails,
    verify_level04_tokio_no_production_panics,
)
from .plaintext_secret_guard import (
    verify_plaintext_secret_and_forgeable_fingerprint_guardrails,
)
from .level11_security_guards import (
    verify_ebpf_unchecked_data_add_ast,
    verify_extern_c_catch_unwind_ast,
    verify_level11_security_code_guardrails,
)
from .policy_runner import append_rust_parse_errors, run_rust_policy_checks
from .shared_primitive_deduplication import (
    _check_rust_fn_length_budget,
    verify_shared_primitive_deduplication,
)
from .ffi_and_ed25519_guards import verify_ffi_foreign_mod_guardrails


def verify_preauth_error_zero_alloc_guardrails(
    filtered_raw: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject heap-allocated payloads (`String`, `Box<str>`, `Cow`, `Vec<u8>`) in pre-auth/untrusted-input
    `*Error`, `*Rejection`, and `*Violation` enums and structs via `ex-guard-audit` AST."""
    if not rel_posix.startswith(_PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES):
        return
    if ("enum" not in filtered_raw and "struct" not in filtered_raw) or not any(
        tok in filtered_raw for tok in _PREAUTH_HEAP_PAYLOAD_TYPES
    ):
        return

    findings = audit_ast_checks_via_audit(
        filtered_raw, ("plaintext_and_ssrf",), skip_cfg_test=True
    )
    append_rust_parse_errors(
        findings, rel_posix, errors, prefix="preauth-error-zero-alloc lint (parse_error): "
    )
    for finding in findings:
        if finding.get("kind") != "preauth_error_heap_payload":
            continue
        item_name = str(finding.get("item_name", ""))
        if not item_name.endswith(_PREAUTH_ERROR_ENUM_SUFFIXES):
            continue
        if (rel_posix, item_name) in _POST_AUTH_STORAGE_ERROR_ENUMS:
            continue
        detail = str(finding.get("detail", ""))
        kind_word, _, payload_ty = detail.partition(":")
        line_no = int(finding.get("line", 1))
        if kind_word == "struct":
            errors.append(
                f"{rel_posix}:{line_no}: preauth-error-zero-alloc lint: pre-auth/untrusted-input "
                f"error struct `{item_name}` must not carry heap-allocated `{payload_ty}` payloads in "
                "fields; use fixed-capacity `stack_buf_primitives::InlineLabel` instead"
            )
        else:
            errors.append(
                f"{rel_posix}:{line_no}: preauth-error-zero-alloc lint: pre-auth/untrusted-input "
                f"error enum `{item_name}` must not carry heap-allocated `{payload_ty}` payloads in "
                "variants; use fixed-capacity `stack_buf_primitives::InlineLabel` instead"
            )


def verify_policy_struct_encapsulation_guardrails(
    filtered_raw: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject `pub` fields on security `*Policy`, `*Limits`, and `*Handle` structs across all
    `examples/*/src/` and `exercises/*/src/` crates, and enforce `ex-guard-audit`'s
    `primitive_policy_enums` AST rules."""
    if not rel_posix.startswith(_SECURITY_POLICY_STRUCT_CRATE_PREFIXES):
        return
    parts = pathlib.PurePosixPath(rel_posix).parts
    in_example_target = len(parts) >= 3 and parts[0] == "examples" and parts[2] in ("src", "examples")
    if (not in_example_target and "src" not in parts) or "tests" in parts or "drills" in parts:
        return
    fname = parts[-1]
    if fname == "tests.rs" or fname.endswith("_tests.rs") or fname.startswith("tests_"):
        return
    for finding in audit_ast_checks_via_audit(
        filtered_raw, ["primitive_policy_enums"], skip_cfg_test=True
    ):
        item_name = str(finding.get("item_name", ""))
        if item_name == "HttpsIssuer":
            continue
        detail = str(finding.get("detail", ""))
        line_no = int(finding.get("line", 0) or 1)
        if detail:
            errors.append(
                f"{rel_posix}:{line_no}: policy-struct-encapsulation lint: {detail}"
            )
    if "struct" not in filtered_raw or "pub" not in filtered_raw:
        return
    sym_idx = symbol_index_via_audit(filtered_raw)
    candidates = [
        st
        for st in sym_idx.structs
        if not st.in_cfg_test
        and not st.in_fn_body
        and st.name.endswith(_SECURITY_POLICY_STRUCT_SUFFIXES)
        and (rel_posix, st.name) not in _STARTER_POLICY_STRUCT_ALLOWLIST
    ]
    if not candidates:
        return
    for st in candidates:
        if any(f.visibility != "private" for f in st.fields):
            label = (
                "policy/limits/handle/config struct"
                if st.kind == "named"
                else "policy/limits/handle struct"
            )
            errors.append(
                f"{rel_posix}:{st.start_line}: policy-struct-encapsulation lint: security "
                f"{label} `{st.name}` exposes `pub` field(s); make fields "
                "private and validate bounds in a constructor"
            )


def _find_allow_file_directive_lines(text: str) -> List[int]:
    """Return 1-based line numbers of blanket `// security-drift-lint: allow-file` comments."""
    if "security-drift-lint" not in text or "allow-file" not in text:
        return []
    hits: List[int] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        idx = raw_line.find("//")
        if idx == -1:
            continue
        if SECURITY_DRIFT_LINT_ALLOW_FILE_RE.search(raw_line[idx:]):
            hits.append(line_no)
    return hits


def _check_rust2024_raw_borrow_guard(
    raw_borrow_ast: str,
    raw_borrow_code: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    if "addr_of" not in raw_borrow_code:
        return
    borrow_findings = audit_ast_checks_via_audit(
        raw_borrow_ast, ("plaintext_and_ssrf",), skip_cfg_test=False
    )
    append_rust_parse_errors(
        borrow_findings,
        rel_posix,
        errors,
        prefix="rust2024-raw-borrow lint (parse_error): ",
    )
    for finding in borrow_findings:
        if finding.get("kind") == "rust2024_legacy_addr_of":
            line_no = int(finding.get("line", 1))
            macro_name = str(finding.get("item_name", "addr_of!"))
            errors.append(
                f"{rel_posix}:{line_no}: rust2024-raw-borrow lint: legacy Rust 2021 macro "
                f"`{macro_name}` is forbidden in Rust 2024 code; use `&raw const` / `&raw mut` instead"
            )


def verify_rust_file_security_drift_guardrails(
    rs_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Run security-drift guardrails on `.rs` files under `examples/` and `exercises/`."""
    rel = pathlib.PurePosixPath(rel_posix or snapshot_rel_posix(rs_file, repo_root))
    rel_posix = rel.as_posix()
    cid = crate_id_for_rs_path(rs_file, repo_root)
    if "tests" in rel.parts and "ui" in rel.parts:
        return
    for line_no in _find_allow_file_directive_lines(text):
        errors.append(
            f"{rel_posix}:{line_no}: security-drift lint: blanket "
            "`// security-drift-lint: allow-file` exemption is forbidden; use a narrow "
            "line- or item-scoped `// security-drift-lint: allow(<rule>)` directive instead"
        )
    if is_structural_only_rs_file(rel_posix, cid):
        return
    base_lex = lex_rust2024_via_audit(text)
    base_exempt, base_code_exempt = _compute_exempted_lines(text, base_lex)
    filtered_raw = _mask_lines_preserve_newlines(text, base_exempt) if base_exempt else text
    base_ast_raw = text if not base_code_exempt else filtered_raw
    has_scoped = "security-drift-lint:" in filtered_raw
    code = (
        _mask_lines_preserve_newlines(base_lex.masked_code, base_exempt)
        if base_exempt
        else base_lex.masked_code
    )

    def _for_rule(rule_name: str) -> Tuple[str, str, str]:
        if not has_scoped:
            return filtered_raw, base_ast_raw, code
        r_exempt, r_code_exempt = _compute_exempted_lines(text, base_lex, rule=rule_name)
        if r_exempt == base_exempt:
            return filtered_raw, base_ast_raw, code
        r_raw = _mask_lines_preserve_newlines(text, r_exempt) if r_exempt else text
        r_ast = text if not r_code_exempt else r_raw
        r_code = _mask_lines_preserve_newlines(base_lex.masked_code, r_exempt)
        return r_raw, r_ast, r_code

    if rel.parts and rel.parts[0] in RUST_WORKSPACE_ROOTS:
        _, raw_borrow_ast, raw_borrow_code = _for_rule("rust2024_raw_borrow")
        _check_rust2024_raw_borrow_guard(raw_borrow_ast, raw_borrow_code, rel_posix, errors)
    drift_raw, drift_ast, drift_code = _for_rule("security_drift")
    _verify_security_drift_code(
        drift_raw, drift_code, rel_posix, errors,
        check_external_serde=False, ast_raw=drift_ast, crate_id=cid, skip_cfg_test=True,
    )
    if not rel_posix.startswith(
        ("exercises/ex-ast-core/", "exercises/ex-guard-kit/", "exercises/ex-guard-audit/")
    ):
        verify_constant_time_helper_guardrails(
            _for_rule("ct_helpers")[1], rel_posix, errors, skip_cfg_test=True
        )
    verify_auth_extractor_encapsulation_guardrails(
        _for_rule("auth_extractor")[1], rel_posix, errors, skip_cfg_test=True
    )
    verify_session_auth_security_drift_guardrails(
        _for_rule("session_auth")[1], rel_posix, errors, skip_cfg_test=True
    )
    _, app_state_ast, app_state_code = _for_rule("app_state")
    verify_app_state_and_order_by_guardrails(app_state_ast, app_state_code, rel_posix, errors)
    if rel.parts and rel.parts[0] in RUST_WORKSPACE_ROOTS and rel.parts[0] != "exercises":
        _, frp_ast, frp_code = _for_rule("from_request_parts")
        verify_from_request_parts_raw_header_guardrails(
            frp_ast, frp_code, rel_posix, errors, skip_cfg_test=True
        )
        verify_no_self_attesting_provenance_structs(
            _for_rule("provenance")[1], rel_posix, errors, skip_cfg_test=True
        )
        verify_blocking_in_async_guardrails(
            _for_rule("blocking_in_async")[1], rel_posix, errors, skip_cfg_test=True
        )
        prod_panics_ast = _for_rule("prod_panics")[1]
        if rel_posix.startswith("examples/level-04-tokio/src/"):
            verify_level04_tokio_no_production_panics(
                prod_panics_ast, code, rel_posix, errors
            )
        elif (len(rel.parts) >= 3 and rel.parts[2] == "src") or rel_posix.startswith(
            "examples/level-06-web-security/examples/"
        ):
            verify_examples_no_production_expect(
                prod_panics_ast, code, rel_posix, errors
            )
        if rel_posix in (
            "examples/level-06-web-security/src/policy.rs",
            "examples/level-06-web-security/src/policy/rebac.rs",
        ):
            _verify_rebac_check_access_visited_before_depth(base_ast_raw, rel_posix, errors)
        verify_shared_primitive_deduplication(
            base_ast_raw, code, rel_posix, errors
        )
    elif rel.parts and rel.parts[0] == "exercises":
        _check_rust_fn_length_budget(
            base_ast_raw, rel_posix, errors, masked_code=code
        )
    if rel.parts and rel.parts[0] in RUST_WORKSPACE_ROOTS:
        if "tests" not in rel.parts and "drills" not in rel.parts:
            verify_ffi_foreign_mod_guardrails(
                _for_rule("ffi_audit")[1], rel_posix, errors
            )
            verify_h2_downgrade_guardrails(
                _for_rule("h2_downgrade")[1], rel_posix, errors, skip_cfg_test=True
            )
            is_test_submod = (
                rs_file.name == "tests.rs"
                or rs_file.name.endswith("_tests.rs")
                or rs_file.name.startswith("tests_")
            )
            if not is_test_submod:
                if not rel_posix.startswith(
                    ("exercises/ex-ast-core/", "exercises/ex-guard-kit/", "exercises/ex-guard-audit/")
                ):
                    verify_ssrf_numeric_ip_pinning_guardrails(
                        _for_rule("ssrf")[1], rel_posix, errors, skip_cfg_test=True
                    )
                verify_plaintext_secret_and_forgeable_fingerprint_guardrails(
                    _for_rule("plaintext_secret")[1], rel_posix, errors, skip_cfg_test=True
                )
                verify_level11_security_code_guardrails(
                    _for_rule("level11_security")[1], rel_posix, errors, skip_cfg_test=True
                )
                verify_ebpf_unchecked_data_add_ast(
                    _for_rule("ebpf_unchecked_data_add")[1], rel_posix, errors, skip_cfg_test=True
                )
                if not rel_posix.startswith("exercises/"):
                    verify_extern_c_catch_unwind_ast(
                        _for_rule("extern_c_catch_unwind")[1], rel_posix, errors, skip_cfg_test=True
                    )
        verify_primitive_security_policy_enums_and_issuer_guardrails(
            base_ast_raw, rel_posix, errors
        )
        verify_preauth_error_zero_alloc_guardrails(
            _for_rule("preauth_error_zero_alloc")[1], rel_posix, errors
        )


def _verify_rebac_check_access_visited_before_depth(
    raw_code: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Require `RebacGraph::check_access` BFS loops to skip already-visited nodes before checking `max_depth`."""
    if "check_access" not in raw_code:
        return
    rebac_findings = audit_ast_checks_via_audit(
        raw_code, ("plaintext_and_ssrf",), skip_cfg_test=True
    )
    append_rust_parse_errors(
        rebac_findings,
        rel_posix,
        errors,
        prefix="security-drift lint (parse_error): ",
    )
    for finding in rebac_findings:
        if finding.get("kind") == "rebac_depth_before_visited":
            errors.append(
                f"{rel_posix}: security-drift lint: `RebacGraph::check_access` must check "
                "visited-node membership (`contains_key`/`contains`) before `depth >= max_depth` "
                "so cyclic edges do not fail closed with `MaxDepthExceeded`"
            )
            return


def verify_jwt_claims_guardrails(
    code: str,
    loc: str,
    errors: List[str],
    *,
    crate_id: Optional[str] = None,
    skip_cfg_test: bool = False,
) -> None:
    """Reject single-string `aud` and `usize` timestamps on JWT Claims structs."""
    run_rust_policy_checks(
        code,
        ("jwt",),
        loc,
        errors,
        crate_id=crate_id,
        skip_cfg_test=skip_cfg_test,
    )


def _read_rs_tree_text(src_dir: pathlib.Path) -> Optional[str]:
    """Read and concatenate all `*.rs` files recursively under `src_dir`, or return None if missing/empty."""
    if not snapshot_is_dir(src_dir):
        return None
    rs_files = [
        p
        for p in snapshot_iter_rs_files(src_dir)
        if snapshot_is_file(p) and not any(part in ("target", ".git") for part in p.parts)
    ]
    if not rs_files:
        return None
    return "\n".join(snapshot_read_text(p) for p in rs_files)


_EX10_HARDENED_XDP_PARITY_VECTORS: Tuple[str, ...] = (
    "ETH_P_QINQ1",
    "0x9100",
    "ETH_P_ARP",
    "0x8847",
    "0x8864",
    "TCP_MIN_HLEN",
    "UDP_MIN_HLEN",
    "ICMP_MIN_HLEN",
    "ARP_MIN_HLEN",
    "PathError::ControlChar",
)


_EX10_FN_CALL_VECTORS: frozenset[str] = frozenset({"try_as_str"})


_EX10_MMIO_REQUIRED_GUARD_CALLS: Tuple[str, ...] = (
    "verify_volatile_read_write_guard",
    "verify_volatile_wait_ready_guard",
)


def _has_rust_fn_call_site(masked_code: str, fn_name: str, *, allow_fn_decl: bool = False) -> bool:
    """Return True if `masked_code` invokes `fn_name(...)` outside a `fn <fn_name>(` declaration."""
    idx = 0
    n = len(masked_code)
    flen = len(fn_name)
    while idx < n:
        pos = masked_code.find(fn_name, idx)
        if pos == -1:
            return False
        before_ok = pos == 0 or not (masked_code[pos - 1].isalnum() or masked_code[pos - 1] == "_")
        after = pos + flen
        if before_ok:
            cursor = after
            while cursor < n and masked_code[cursor].isspace():
                cursor += 1
            if cursor < n and masked_code[cursor] == "(":
                if allow_fn_decl:
                    return True
                prev = pos - 1
                while prev >= 0 and masked_code[prev].isspace():
                    prev -= 1
                is_fn_decl = (
                    prev >= 1
                    and masked_code[prev - 1 : prev + 1] == "fn"
                    and (prev - 2 < 0 or not (masked_code[prev - 2].isalnum() or masked_code[prev - 2] == "_"))
                )
                if not is_fn_decl:
                    return True
        idx = after
    return False
