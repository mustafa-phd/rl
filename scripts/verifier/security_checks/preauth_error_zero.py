"""Submodule `preauth_error_zero` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Tuple
from verifier.core import (
    RUST2024_LEGACY_ADDR_OF_MACRO_RE, SECURITY_DRIFT_LINT_ALLOW_FILE_RE,
    extract_all_fn_bodies, mask_spans,
    RUST_IDENT_CAPTURE_RE,
)
from verifier.rust_audit import (
    audit_ast_checks_via_audit, crate_id_for_rs_path, is_structural_only_rs_file,
    lex_rust2024_via_audit, strip_cfg_test_via_audit, symbol_index_via_audit,
)
from verifier.snapshot import RUST_WORKSPACE_ROOTS, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_files, snapshot_read_text, snapshot_rel_posix

from .typestate_compliance import (
    _compute_exempted_lines, _mask_lines_preserve_newlines, _verify_security_drift_code,
)
from .constant_time_helper import (
    verify_blocking_in_async_guardrails, verify_constant_time_helper_guardrails,
    verify_h2_downgrade_guardrails, verify_ssrf_numeric_ip_pinning_guardrails,
)
from .auth_extractor_encapsulation import (
    _POST_AUTH_STORAGE_ERROR_ENUMS, _PREAUTH_ERROR_ENUM_SUFFIXES, _PREAUTH_GENERIC_HEAP_TYPES,
    _PREAUTH_HEAP_PAYLOAD_TYPES, _PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES,
    _SECURITY_POLICY_STRUCT_CRATE_PREFIXES, _SECURITY_POLICY_STRUCT_SUFFIXES,
    _STARTER_POLICY_STRUCT_ALLOWLIST, _STRUCT_PUB_FIELD_RE, _match_generic_arg,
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
from .shared_primitive_deduplication import verify_shared_primitive_deduplication
from .ffi_and_ed25519_guards import verify_ffi_foreign_mod_guardrails
from .policy_alias_helpers import collect_preauth_heap_aliases


def _heap_payload_label(ident: str, text: str, after_idx: int, aliases: Dict[str, str]) -> Optional[str]:
    canonical = ident if ident in _PREAUTH_HEAP_PAYLOAD_TYPES else aliases.get(ident)
    if canonical is None:
        return None
    if canonical == "Box":
        return "Box<str>" if _match_generic_arg(text, after_idx, "str") else "Box<...>"
    if canonical == "Vec":
        return "Vec<u8>" if _match_generic_arg(text, after_idx, "u8") else "Vec<...>"
    if canonical in _PREAUTH_GENERIC_HEAP_TYPES:
        return f"{canonical}<...>"
    return canonical


def _find_heap_payload_offset_in_enum(
    enum_code: str,
    aliases: Optional[Dict[str, str]] = None,
) -> Optional[Tuple[int, str]]:
    """Return `(offset, type_label)` of the first heap-allocated payload (`String`, `Box<str>`,
    `Cow`, `Vec<u8>`, or transitive `use`/`type` alias) inside an enum's variant payloads."""
    alias_map = aliases or {}
    n = len(enum_code)
    idx = 0
    angle_depth = 0
    paren_depth = 0
    bracket_depth = 0
    body_open = -1
    while idx < n:
        ch = enum_code[idx]
        if ch == "(":
            paren_depth += 1
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]" and bracket_depth > 0:
            bracket_depth -= 1
        elif ch == "<" and paren_depth == 0 and bracket_depth == 0:
            angle_depth += 1
        elif ch == ">" and paren_depth == 0 and bracket_depth == 0:
            if not (idx > 0 and enum_code[idx - 1] == "-") and angle_depth > 0:
                angle_depth -= 1
        elif ch == "{" and paren_depth == 0 and bracket_depth == 0 and angle_depth == 0:
            body_open = idx
            break
        idx += 1
    if body_open == -1:
        return None

    brace_depth = 1
    paren_depth = 0
    idx = body_open + 1
    while idx < n and brace_depth > 0:
        ch = enum_code[idx]
        if ch == "{":
            brace_depth += 1
            idx += 1
        elif ch == "}":
            brace_depth -= 1
            idx += 1
        elif ch == "(":
            paren_depth += 1
            idx += 1
        elif ch == ")":
            if paren_depth > 0:
                paren_depth -= 1
            idx += 1
        elif ch.isalpha() or ch == "_":
            ident_start = idx
            idx += 1
            while idx < n and (enum_code[idx].isalnum() or enum_code[idx] == "_"):
                idx += 1
            in_variant_payload = paren_depth >= 1 or brace_depth >= 2
            if in_variant_payload:
                ident = enum_code[ident_start:idx]
                look = idx
                while look < n and enum_code[look].isspace():
                    look += 1
                is_struct_field_name = (
                    brace_depth >= 2
                    and paren_depth == 0
                    and look < n
                    and enum_code[look] == ":"
                    and not (look + 1 < n and enum_code[look + 1] == ":")
                )
                if not is_struct_field_name:
                    label = _heap_payload_label(ident, enum_code, idx, alias_map)
                    if label is not None:
                        return (ident_start, label)
        else:
            idx += 1
    return None


_TUPLE_PUB_FIELD_RE = re.compile(r"\bpub(?:\s*\([^)]*\))?\s+(?!struct\b)")


def _find_heap_payload_type_in_type_str(
    type_str: str,
    aliases: Optional[Dict[str, str]] = None,
) -> Optional[str]:
    """Return heap payload type label if `type_str` contains a heap payload type or alias."""
    alias_map = aliases or {}
    for m in RUST_IDENT_CAPTURE_RE.finditer(type_str):
        label = _heap_payload_label(m.group(1), type_str, m.end(), alias_map)
        if label is not None:
            return label
    return None


def verify_preauth_error_zero_alloc_guardrails(
    filtered_raw: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject heap-allocated payloads (`String`, `Box<str>`, `Cow`, `Vec<u8>`) in pre-auth/untrusted-input
    `*Error`, `*Rejection`, and `*Violation` enums and structs.

    Uses `ex-guard-audit` (`symbol_index_via_audit` + `lex_rust2024_via_audit`) so
    `#[cfg(test)]` items, comments, string literals, and `#[error(...)]` attributes
    never produce false positives.
    """
    if not rel_posix.startswith(_PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES):
        return
    if ("enum" not in filtered_raw and "struct" not in filtered_raw) or not any(
        tok in filtered_raw for tok in _PREAUTH_HEAP_PAYLOAD_TYPES
    ):
        return

    sym_idx = symbol_index_via_audit(filtered_raw)
    candidate_enums = [
        en
        for en in sym_idx.enums
        if not en.in_cfg_test
        and not en.in_fn_body
        and en.name.endswith(_PREAUTH_ERROR_ENUM_SUFFIXES)
        and (rel_posix, en.name) not in _POST_AUTH_STORAGE_ERROR_ENUMS
    ]
    candidate_structs = [
        st
        for st in sym_idx.structs
        if not st.in_cfg_test
        and not st.in_fn_body
        and st.name.endswith(_PREAUTH_ERROR_ENUM_SUFFIXES)
        and (rel_posix, st.name) not in _POST_AUTH_STORAGE_ERROR_ENUMS
    ]
    if not candidate_enums and not candidate_structs:
        return

    lex = lex_rust2024_via_audit(filtered_raw)
    code_no_attrs = mask_spans(lex.masked_code, lex.attr_spans)
    non_test_code = strip_cfg_test_via_audit(filtered_raw)
    non_test_lex = lex_rust2024_via_audit(non_test_code)
    non_test_no_attrs = mask_spans(non_test_lex.masked_code, non_test_lex.attr_spans)
    heap_aliases = collect_preauth_heap_aliases(non_test_no_attrs, _PREAUTH_HEAP_PAYLOAD_TYPES)

    if candidate_enums:
        line_ranges = lex.line_ranges
        num_lines = len(line_ranges)

        for en in candidate_enums:
            if en.start_line < 1 or en.end_line > num_lines or en.start_line > en.end_line:
                continue
            enum_start_off = line_ranges[en.start_line - 1][0]
            enum_end_off = line_ranges[en.end_line - 1][1]
            enum_slice = code_no_attrs[enum_start_off:enum_end_off]
            hit = _find_heap_payload_offset_in_enum(enum_slice, heap_aliases)
            if hit is not None:
                rel_hit, payload_ty = hit
                line_no = filtered_raw.count("\n", 0, enum_start_off + rel_hit) + 1
                errors.append(
                    f"{rel_posix}:{line_no}: preauth-error-zero-alloc lint: pre-auth/untrusted-input "
                    f"error enum `{en.name}` must not carry heap-allocated `{payload_ty}` payloads in "
                    "variants; use fixed-capacity `stack_buf_primitives::InlineLabel` instead"
                )

    for st in candidate_structs:
        for field in st.fields:
            payload_ty = _find_heap_payload_type_in_type_str(field.ty, heap_aliases)
            if payload_ty is not None:
                errors.append(
                    f"{rel_posix}:{st.start_line}: preauth-error-zero-alloc lint: pre-auth/untrusted-input "
                    f"error struct `{st.name}` must not carry heap-allocated `{payload_ty}` payloads in "
                    "fields; use fixed-capacity `stack_buf_primitives::InlineLabel` instead"
                )
                break


def verify_policy_struct_encapsulation_guardrails(
    filtered_raw: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Reject `pub` fields on security `*Policy`, `*Limits`, and `*Handle` structs across all
    `examples/*/src/` and `exercises/*/src/` crates, and enforce `ex-guard-audit`'s
    `primitive_policy_enums` AST rules.

    Ignores `#[cfg(test)]` structs, test/drill files, non-policy data structs (e.g.
    `JwtTemporalClaims`, `GraphQlStats`), and narrowly allowlisted unsolved exercise starter stubs.
    """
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
        # `HttpsIssuer` in `authority-primitives` is a parsed public URL value object, not a signing issuer.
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
    lex = lex_rust2024_via_audit(filtered_raw)
    code_no_attrs = mask_spans(lex.masked_code, lex.attr_spans)
    line_ranges = lex.line_ranges
    num_lines = len(line_ranges)
    for st in candidates:
        if st.start_line < 1 or st.end_line > num_lines or st.start_line > st.end_line:
            continue
        st_start = line_ranges[st.start_line - 1][0]
        st_end = line_ranges[st.end_line - 1][1]
        st_slice = code_no_attrs[st_start:st_end]
        brace_idx = st_slice.find("{")
        if brace_idx != -1:
            body_slice = st_slice[brace_idx + 1 :]
            m = _STRUCT_PUB_FIELD_RE.search(body_slice)
            if m is not None or any(f.visibility != "private" for f in st.fields):
                line_no = (
                    filtered_raw.count("\n", 0, st_start + brace_idx + 1 + m.start()) + 1
                    if m is not None
                    else st.start_line
                )
                errors.append(
                    f"{rel_posix}:{line_no}: policy-struct-encapsulation lint: security "
                    f"policy/limits/handle/config struct `{st.name}` exposes `pub` field(s); make fields "
                    "private and validate bounds in a constructor"
                )
            continue
        if any(f.visibility != "private" for f in st.fields):
            paren_idx = st_slice.find("(")
            line_no = st.start_line
            if paren_idx != -1:
                m_tup = _TUPLE_PUB_FIELD_RE.search(st_slice[paren_idx + 1 :])
                if m_tup is not None:
                    line_no = filtered_raw.count("\n", 0, st_start + paren_idx + 1 + m_tup.start()) + 1
            errors.append(
                f"{rel_posix}:{line_no}: policy-struct-encapsulation lint: security "
                f"policy/limits/handle struct `{st.name}` exposes `pub` field(s); make fields "
                "private and validate bounds in a constructor"
            )


def verify_rust_file_security_drift_guardrails(
    rs_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Run security-drift guardrails on `.rs` files under `examples/` and `exercises/`.

    Preserves deliberate negative-test exemptions: `tests/ui/` trybuild compile-fail
    fixtures, `///`/`//!` `compile_fail` doctests, lines tagged with `// ❌`, and
    line/item-scoped `// security-drift-lint: allow(<rule>)` directives.
    Blanket `// security-drift-lint: allow-file` directives are forbidden and never
    skip lint checks.
    """
    rel = pathlib.PurePosixPath(rel_posix or snapshot_rel_posix(rs_file, repo_root))
    rel_posix = rel.as_posix()
    cid = crate_id_for_rs_path(rs_file, repo_root)
    if "tests" in rel.parts and "ui" in rel.parts:
        return
    for allow_file_match in SECURITY_DRIFT_LINT_ALLOW_FILE_RE.finditer(text):
        line_no = text.count("\n", 0, allow_file_match.start()) + 1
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
        _, _, raw_borrow_code = _for_rule("rust2024_raw_borrow")
        if "addr_of" in raw_borrow_code:
            for match in RUST2024_LEGACY_ADDR_OF_MACRO_RE.finditer(raw_borrow_code):
                line_no = raw_borrow_code.count("\n", 0, match.start()) + 1
                macro_name = re.sub(r"\s+", "", match.group(0))
                errors.append(
                    f"{rel_posix}:{line_no}: rust2024-raw-borrow lint: legacy Rust 2021 macro "
                    f"`{macro_name}` is forbidden in Rust 2024 code; use `&raw const` / `&raw mut` instead"
                )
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
            _verify_rebac_check_access_visited_before_depth(code, rel_posix, errors)
        verify_shared_primitive_deduplication(
            base_ast_raw, code, rel_posix, errors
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
            code, rel_posix, errors
        )
        verify_preauth_error_zero_alloc_guardrails(
            _for_rule("preauth_error_zero_alloc")[1], rel_posix, errors
        )


_REBAC_DEPTH_CHECK_RE = re.compile(
    r"\b(?:depth|obj_depth)\s*>=\s*(?:effective_max_depth|max_depth)\b"
)
_REBAC_LOOP_HEADER_RE = re.compile(r"\b(?:while|for|loop)\b")
_REBAC_VISITED_CHECK_RE = re.compile(
    r"\b(?:principal_depths|visited_objects|visited)\s*\.\s*(?:contains_key|contains|entry)\s*\("
)


def _verify_rebac_check_access_visited_before_depth(
    code: str,
    rel_posix: str,
    errors: List[str],
) -> None:
    """Require `RebacGraph::check_access` BFS loops to skip already-visited nodes before checking `max_depth`."""
    bodies = extract_all_fn_bodies(code, "check_access")
    if not bodies:
        return
    for body in bodies:
        for m in _REBAC_DEPTH_CHECK_RE.finditer(body):
            loop_matches = list(_REBAC_LOOP_HEADER_RE.finditer(body, 0, m.start()))
            if not loop_matches:
                continue
            segment = body[loop_matches[-1].start() : m.start()]
            if not _REBAC_VISITED_CHECK_RE.search(segment):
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
    """Reject single-string `aud` (`String`, `&str`, `&'a str`, or qualified `std::string::String`) and `usize` timestamps on JWT Claims structs."""
    for finding in audit_ast_checks_via_audit(
        code, ["jwt"], crate_id=crate_id, skip_cfg_test=skip_cfg_test
    ):
        detail = str(finding.get("detail", ""))
        if detail:
            errors.append(f"{loc}: {detail}")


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


def _has_rust_fn_call_site(masked_code: str, fn_name: str) -> bool:
    """Return True if `masked_code` invokes `fn_name(...)` outside a `fn <fn_name>(` declaration."""
    return bool(re.search(rf"(?<!\bfn\s)\b{re.escape(fn_name)}\s*\(", masked_code))
