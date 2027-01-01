"""Submodule `typestate_compliance` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
import re
import sys
import weakref
from typing import List, Optional, Sequence, Set, Tuple
from verifier.core import (
    CodeBlock,
    MOD_SEALED_OR_PRIVATE_RE,
    SECURITY_DRIFT_LINT_ALLOW_RE,
    TYPESTATE_LINT_ALLOW_FILE_RE,
    TYPESTATE_LINT_ALLOW_RE,
    split_top_level_commas,
)
from verifier.rust_audit import (
    RustLexResult, audit_ast_checks_via_audit, cache_line_masked_lex, compute_rust_exempted_lines,
    crate_id_for_rs_path, extract_brace_body, extract_fn_decl_and_body_spans,
    is_structural_only_rs_file, lex_rust2024_via_audit, symbol_index_via_audit,
)
from verifier.snapshot import get_active_snapshot, snapshot_is_dir, snapshot_iter_rs_entries, snapshot_read_text, snapshot_rel_posix, snapshot_resolve

from .typestate_sealed_rules import verify_sealed_typestate_extra_rules
from .typestate_security_drift import (
    _CT_EQ_HELPER_SUBSTRINGS,
    _CT_HELPER_SUBSTRINGS,
    _check_jwt_validation_scope,
    _extract_paren_args,
    _find_fn_params_open_paren,
    _verify_security_drift_code,
    _verify_webhook_nonce_mac_binding,
)


_SCRIPTS_DIR = snapshot_resolve(pathlib.Path(__file__)).parents[2]


if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))


def _verify_typestate_code(
    code: str, loc: str, errors: List[str], *, require_inline_mod: bool = True,
    check_sealed_unit_markers: bool = False, crate_id: Optional[str] = None,
    crate_siblings: Optional[Sequence[Tuple[str, str]]] = None, repo_root: Optional[pathlib.Path] = None,
    skip_cfg_test: bool = False,
) -> None:
    """Shared typestate hardening checks for lesson Rust blocks and workspace `.rs` files."""
    findings = audit_ast_checks_via_audit(
        code, ["typestate"], require_inline_mod=require_inline_mod,
        check_sealed_unit_markers=check_sealed_unit_markers, repo_root=repo_root,
        crate_id=crate_id, crate_siblings=crate_siblings, skip_cfg_test=skip_cfg_test,
    )
    for finding in findings:
        if detail := str(finding.get("detail", "")):
            errors.append(f"{loc}: {detail}")


_ANY_MOD_BLOCK_RE = re.compile(r"\bmod\s+[A-Za-z_]\w*\s*\{")
_GENERIC_BUILDER_STRUCT_RE = re.compile(r"\b(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+Builder\s*<([^>]+)>")
_PUBLIC_UNIT_UNSET_RE = re.compile(
    r"\bpub\s+struct\s+Unset\s*(?:;|\(\s*\)\s*;|\{\s*\}|\(\s*pub(?:\s*\([^)]*\))?\s*\(\s*\)\s*\)\s*;)"
)
_PUB_GENERIC_STRUCT_RE = re.compile(r"\bpub\s+struct\s+([A-Za-z_]\w*)\s*<")
_PRIVATE_BOUND_PATH_RE = re.compile(r"\b(?:sealed|private)::[A-Za-z_]\w*")
_DERIVE_DEFAULT_STRUCT_RE = re.compile(
    r"((?:#\[[^\]]*\]\s*)+)(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+([A-Za-z_]\w*)\s*<([^>]+)>", re.S
)
_DERIVE_ATTR_RE = re.compile(r"(?:#\s*\[\s*|,\s*)derive\s*\(([^)]*)\)", re.S)
_LEASED_JOB_STRUCT_RE = re.compile(
    r"((?:#\[[^\]]*\]\s*)*)\b(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+LeasedJob\b\s*\{", re.S
)
_LEASED_JOB_CLONE_IMPL_RE = re.compile(r"\bimpl\b[^{]*\bClone\s+for\s+LeasedJob\b")
_LEVEL20_CAPABILITY_STRUCT_RE = re.compile(
    r"((?:#\s*\[[^\]]*\]\s*)*)\b(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+(ZeroTrustAccessToken|S3PresignedEnvelope|Http2StreamGuard|Http2ResetGuard|DhcpLease|QueueLease|MultipartUploadGuard|QuicPathMigration)\b",
    re.S,
)
_LEVEL20_CAPABILITY_COPY_CLONE_IMPL_RE = re.compile(
    r"\bimpl\b[^{]*\b(Copy|Clone)\s+for\s+(ZeroTrustAccessToken|S3PresignedEnvelope|Http2StreamGuard|Http2ResetGuard|DhcpLease|QueueLease|MultipartUploadGuard|QuicPathMigration)\b"
)
_LEVEL20_AFFINE_TOKENS = (
    "ZeroTrustAccessToken",
    "S3PresignedEnvelope",
    "Http2StreamGuard",
    "Http2ResetGuard",
    "DhcpLease",
    "QueueLease",
    "MultipartUploadGuard",
    "QuicPathMigration",
)
_LEVEL20_PRIVATE_FIELD_TYPES = (
    "QueueLease",
    "MultipartUploadGuard",
    "Http2StreamGuard",
    "Http2ResetGuard",
    "ZeroTrustAccessToken",
    "S3PresignedEnvelope",
    "DhcpLease",
    "BackendNode",
)
_PEER_ADDR_ASSIGN_RE = re.compile(r"\bself\s*\.\s*peer_addr\s*=(?!=)")
_QUIC_PEER_ADDR_ALLOWED = frozenset({"new", "with_limits", "validate_retry_token"})


def _verify_transport_typestate_guardrails(
    code: str,
    loc: str,
    errors: List[str],
    *,
    exempt_lines: Optional[Set[int]] = None,
    repo_root: Optional[pathlib.Path] = None,
    skip_cfg_test: bool = False,
) -> None:
    """Reject public `QuicConnection` path-migration bypasses and runtime TCP state enums/structs."""
    if not any(tok in code for tok in ("QuicConnection", "TcpState", "TcpHandshake", "SynReceived")):
        return
    findings = audit_ast_checks_via_audit(
        code, ["transport_typestate"], skip_cfg_test=skip_cfg_test, repo_root=repo_root
    )
    if any(f.get("kind") == "parse_error" for f in findings):
        masked = lex_rust2024_via_audit(code).masked_code
        if "QuicConnection" in masked and _PEER_ADDR_ASSIGN_RE.search(masked):
            for fn_name, _d_start, body_start, body_end in extract_fn_decl_and_body_spans(
                masked, already_masked=True
            ):
                if fn_name in _QUIC_PEER_ADDR_ALLOWED:
                    continue
                if _PEER_ADDR_ASSIGN_RE.search(masked[body_start:body_end]):
                    errors.append(
                        f"{loc}: typestate lint: public `QuicConnection::{fn_name}` mutates "
                        "`self.peer_addr` without `QuicPathMigration<PathChallenged>`"
                    )
        return
    for finding in findings:
        line = int(finding.get("line", 0) or 0)
        if exempt_lines and line in exempt_lines:
            continue
        if detail := str(finding.get("detail", "")):
            prefix = f"{loc}:{line}" if line > 0 else loc
            errors.append(f"{prefix}: {detail}")


def _verify_affine_leased_job_guardrails(code: str, loc: str, errors: List[str]) -> None:
    """Enforce move-only affine `LeasedJob`: forbid `Clone` (derive/impl) and `pub` fields."""
    if "LeasedJob" not in code:
        return
    masked = lex_rust2024_via_audit(code).masked_code
    for sm in _LEASED_JOB_STRUCT_RE.finditer(masked):
        for dm in _DERIVE_ATTR_RE.finditer(sm.group(1)):
            traits = [t.strip().rsplit("::", 1)[-1] for t in split_top_level_commas(dm.group(1))]
            if "Clone" in traits:
                errors.append(
                    f"{loc}: typestate lint: affine `LeasedJob` must not derive `Clone`; "
                    "keep `LeasedJob` move-only so terminal lease transitions consume it once"
                )
                break
    if _LEASED_JOB_CLONE_IMPL_RE.search(masked):
        errors.append(
            f"{loc}: typestate lint: affine `LeasedJob` must not implement `Clone`; "
            "keep `LeasedJob` move-only so terminal lease transitions consume it once"
        )
    sym_idx = symbol_index_via_audit(code)
    if sym_idx.parse_ok:
        for st in sym_idx.structs:
            if st.in_cfg_test or st.name != "LeasedJob":
                continue
            if any(f.visibility != "private" for f in st.fields):
                errors.append(
                    f"{loc}: typestate lint: affine `LeasedJob` must keep all fields private "
                    "(expose read-only getters and crate-private `lease_token()`) to prevent forgery"
                )


def _verify_affine_level20_capability_guardrails(code: str, loc: str, errors: List[str]) -> None:
    """Enforce move-only affine Level 20 types (!Copy/!Clone) and private-field encapsulation."""
    has_affine = any(tok in code for tok in _LEVEL20_AFFINE_TOKENS)
    has_private_guarded = any(tok in code for tok in _LEVEL20_PRIVATE_FIELD_TYPES)
    if not has_affine and not has_private_guarded:
        return
    if has_affine:
        masked = lex_rust2024_via_audit(code).masked_code
        for sm in _LEVEL20_CAPABILITY_STRUCT_RE.finditer(masked):
            attrs_text, struct_name = sm.group(1), sm.group(2)
            seen_forbidden: Set[str] = set()
            for dm in _DERIVE_ATTR_RE.finditer(attrs_text):
                traits = [t.strip().rsplit("::", 1)[-1] for t in split_top_level_commas(dm.group(1))]
                for forbidden in ("Copy", "Clone"):
                    if forbidden in traits and forbidden not in seen_forbidden:
                        seen_forbidden.add(forbidden)
                        errors.append(
                            f"{loc}: typestate lint: affine `{struct_name}` must not derive `{forbidden}`; "
                            "keep verified capabilities move-only so single-use ownership is enforced at compile time"
                        )
        for im in _LEVEL20_CAPABILITY_COPY_CLONE_IMPL_RE.finditer(masked):
            trait_name, struct_name = im.group(1), im.group(2)
            errors.append(
                f"{loc}: typestate lint: affine `{struct_name}` must not implement `{trait_name}`; "
                "keep verified capabilities move-only so single-use ownership is enforced at compile time"
            )
    if has_private_guarded:
        sym_idx = symbol_index_via_audit(code)
        if sym_idx.parse_ok:
            for st in sym_idx.structs:
                if st.in_cfg_test or st.name not in _LEVEL20_PRIVATE_FIELD_TYPES:
                    continue
                if any(f.visibility != "private" for f in st.fields):
                    errors.append(
                        f"{loc}: typestate lint: `{st.name}` must keep all fields private "
                        "to protect security and state-machine invariants from external mutation"
                    )


def _extract_angle_group(code: str, open_idx: int) -> Optional[Tuple[str, int]]:
    if open_idx >= len(code) or code[open_idx] != "<":
        return None
    depth = 0
    for idx in range(open_idx, len(code)):
        ch = code[idx]
        if ch == "<":
            depth += 1
        elif ch == ">" and not (idx > 0 and code[idx - 1] == "-"):
            depth -= 1
            if depth == 0:
                return code[open_idx + 1 : idx], idx + 1
    return None


def _extract_struct_header_and_body(code: str, after_generics_idx: int) -> Tuple[str, str]:
    idx = after_generics_idx
    while idx < len(code) and code[idx] not in "{(;":
        idx += 1
    tail = code[after_generics_idx:idx]
    if idx >= len(code) or code[idx] == ";":
        return tail, ""
    if code[idx] == "{":
        return tail, extract_brace_body(code, idx) or ""
    return tail, (_extract_paren_args(code, idx) or "") if code[idx] == "(" else ""


def _verify_typestate_wave10c_rules(code: str, loc: str, errors: List[str]) -> None:
    """Enforce Wave 10C typestate guards: unsealed Builder, private_bounds, and derive(Default)."""
    masked = lex_rust2024_via_audit(code).masked_code
    has_sealed_mod = MOD_SEALED_OR_PRIVATE_RE.search(masked) is not None
    has_mod_boundary = _ANY_MOD_BLOCK_RE.search(masked) is not None
    for bm in _GENERIC_BUILDER_STRUCT_RE.finditer(masked):
        type_params = [
            p for raw in split_top_level_commas(bm.group(1))
            if (p := raw.strip()) and not p.startswith("'") and not p.startswith("const ")
        ]
        if not type_params:
            continue
        header_tail, _ = _extract_struct_header_and_body(masked, bm.end())
        if not has_mod_boundary:
            errors.append(
                f"{loc}: typestate builder 'Builder' must be encapsulated inside a `mod` boundary "
                "(or tag intentional demos with `// typestate-lint: allow`)"
            )
        if not has_sealed_mod:
            errors.append(
                f"{loc}: typestate builder 'Builder' must seal its state parameters via `mod sealed` "
                "and a public `sealed::Sealed` supertrait (or tag intentional demos with `// typestate-lint: allow`)"
            )
        else:
            unbounded = [
                p.split("=")[0].strip() for p in type_params
                if ":" not in p and not re.search(rf"\bwhere\b[^;{{(]*\b{re.escape(p.split('=')[0].strip())}\s*:", header_tail)
            ]
            if unbounded:
                errors.append(
                    f"{loc}: typestate builder 'Builder' has unbounded state parameter(s) "
                    f"({', '.join(unbounded)}); bind them to a `mod sealed` trait "
                    "(or tag intentional demos with `// typestate-lint: allow`)"
                )
        if _PUBLIC_UNIT_UNSET_RE.search(masked):
            errors.append(
                f"{loc}: typestate builder marker 'Unset' must use a private-field zero-byte tuple "
                "`pub struct Unset(());` instead of a publicly constructible marker"
            )
    for sm in _PUB_GENERIC_STRUCT_RE.finditer(masked):
        extracted = _extract_angle_group(masked, sm.end() - 1)
        if extracted is None:
            continue
        generics_inner, after_idx = extracted
        header_tail, _ = _extract_struct_header_and_body(masked, after_idx)
        pb = _PRIVATE_BOUND_PATH_RE.search(f"{generics_inner} {header_tail}")
        if pb is not None:
            errors.append(
                f"{loc}: `pub struct {sm.group(1)}` bounds a generic parameter directly on private "
                f"trait `{pb.group(0)}` (`private_bounds`); expose a public sealed supertrait "
                "`pub trait State: sealed::Sealed {}` instead"
            )
    for dm in _DERIVE_DEFAULT_STRUCT_RE.finditer(masked):
        attrs_text, struct_name, generics_inner = dm.group(1), dm.group(2), dm.group(3)
        if not any(re.search(r"\bDefault\b", am.group(1)) for am in _DERIVE_ATTR_RE.finditer(attrs_text)):
            continue
        type_params = [
            p for raw in split_top_level_commas(generics_inner)
            if (p := raw.strip()) and not p.startswith("'") and not p.startswith("const ")
        ]
        if not type_params:
            continue
        _, body = _extract_struct_header_and_body(masked, dm.end())
        if "PhantomData" in body or (has_sealed_mod and any(":" in p for p in type_params)):
            errors.append(
                f"{loc}: affine typestate handle '{struct_name}' must not derive `Default`; "
                "provide an explicit constructor (e.g., `new()`) on the initial state instead "
                "(or tag intentional demos with `// typestate-lint: allow`)"
            )
    verify_sealed_typestate_extra_rules(code, masked, loc, errors)


def verify_typestate_compliance(block: CodeBlock, repo_root: pathlib.Path, errors: List[str]) -> None:
    """Enforce typestate hardening rules on non-skipped lesson Rust blocks (banning blanket `allow-file`)."""
    loc = f"{block.rel_posix or snapshot_rel_posix(block.file_path, repo_root)}:{block.line_no}"
    if TYPESTATE_LINT_ALLOW_FILE_RE.search(block.body):
        errors.append(f"{loc}: typestate lint: blanket `// typestate-lint: allow-file` directive is forbidden; fix the typestate violation or use a narrow line-scoped `// typestate-lint: allow`")
    if TYPESTATE_LINT_ALLOW_RE.search(block.body) or "compile_fail" in {tok.lower() for tok in block.info_tokens}:
        return
    _verify_typestate_code(block.body, loc, errors, require_inline_mod=True, check_sealed_unit_markers=True)
    _verify_typestate_wave10c_rules(block.body, loc, errors)
    _verify_transport_typestate_guardrails(block.body, loc, errors, repo_root=repo_root)
    _verify_affine_level20_capability_guardrails(block.body, loc, errors)


_SNAPSHOT_CRATE_TYPESTATE_SOURCES_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[str, Tuple[Tuple[str, str], ...]]]" = (
    weakref.WeakKeyDictionary()
)


def _collect_crate_typestate_siblings(
    rs_file: pathlib.Path, crate_id: str, repo_root: pathlib.Path,
) -> List[Tuple[str, str]]:
    """Collect sibling `.rs` sources in the same crate for standalone/filtered typestate audits."""
    snap = get_active_snapshot(repo_root)
    if snap is not None:
        crate_cache = _SNAPSHOT_CRATE_TYPESTATE_SOURCES_CACHE.setdefault(snap, {})
        crate_entries = crate_cache.get(crate_id)
        if crate_entries is None:
            crate_src = snap.resolved_root / crate_id / "src"
            crate_entries = () if not snapshot_is_dir(crate_src) else tuple(
                (snap.rel_posix(sib) or sib.name, snapshot_read_text(sib))
                for sib in snap.rs_files_under(crate_src)
            )
            crate_cache[crate_id] = crate_entries
        if not crate_entries:
            return []
        target_rel = snap.rel_posix(rs_file)
        return [(rel_sib, text) for rel_sib, text in crate_entries if rel_sib != target_rel]

    crate_src = repo_root / crate_id / "src"
    if not snapshot_is_dir(crate_src):
        return []
    resolved_target = snapshot_resolve(rs_file)
    siblings: List[Tuple[str, str]] = []
    for _rel_sib, sib in snapshot_iter_rs_entries(crate_src, repo_root):
        if snapshot_resolve(sib) == resolved_target:
            continue
        try:
            rel_sib = _rel_sib
        except ValueError:
            rel_sib = sib.name
        siblings.append((rel_sib, snapshot_read_text(sib)))
    return siblings


def _compute_exempted_lines(
    text: str,
    lex: RustLexResult,
    *,
    allow_re: re.Pattern[str] = SECURITY_DRIFT_LINT_ALLOW_RE,
    rule: Optional[str] = None,
) -> Tuple[Set[int], bool]:
    """Return `(exempt_lines_1based, code_lines_exempted)` from raw `text` + cached `lex`."""
    return compute_rust_exempted_lines(text, lex, allow_re=allow_re, rule=rule)


def _mask_lines_preserve_newlines(text: str, exempt_lines: Set[int]) -> str:
    """Space-blank 1-based `exempt_lines` in `text`, preserving exact offsets and line numbers."""
    if not exempt_lines:
        return text
    lines = text.splitlines(keepends=True)
    for ln in exempt_lines:
        if 1 <= ln <= len(lines):
            line = lines[ln - 1]
            nl = 2 if line.endswith("\r\n") else (1 if line.endswith(("\n", "\r")) else 0)
            body_len = len(line) - nl
            lines[ln - 1] = (" " * body_len) + line[body_len:]
    masked = "".join(lines)
    cache_line_masked_lex(text, masked, tuple(exempt_lines))
    return masked


def verify_rust_file_typestate_compliance(
    rs_file: pathlib.Path, text: str, repo_root: pathlib.Path, errors: List[str],
    *, rel_posix: Optional[str] = None,
) -> None:
    """Enforce typestate hardening rules on workspace `.rs` files in `examples/` and `exercises/`."""
    rel_posix = rel_posix or snapshot_rel_posix(rs_file, repo_root)
    cid = crate_id_for_rs_path(rs_file, repo_root)
    if is_structural_only_rs_file(rel_posix, cid):
        return
    _verify_affine_leased_job_guardrails(text, rel_posix, errors)
    _verify_affine_level20_capability_guardrails(text, rel_posix, errors)
    for allow_m in TYPESTATE_LINT_ALLOW_FILE_RE.finditer(text):
        ln = text.count("\n", 0, allow_m.start()) + 1
        errors.append(f"{rel_posix}:{ln}: typestate lint: blanket `// typestate-lint: allow-file` directive is forbidden; use a narrow line-scoped `// typestate-lint: allow`")
    exempt_lines, code_lines_exempted = _compute_exempted_lines(text, lex_rust2024_via_audit(text), allow_re=TYPESTATE_LINT_ALLOW_RE)
    _verify_transport_typestate_guardrails(
        text, rel_posix, errors, exempt_lines=exempt_lines, repo_root=repo_root, skip_cfg_test=True
    )
    snap = get_active_snapshot(repo_root)
    siblings: Optional[List[Tuple[str, str]]] = _collect_crate_typestate_siblings(rs_file, cid, repo_root) if cid is not None and snap is None else None
    findings = audit_ast_checks_via_audit(text, ["typestate"], require_inline_mod=False, check_sealed_unit_markers=True, skip_cfg_test=True, repo_root=repo_root, crate_id=cid, crate_siblings=siblings)
    if not exempt_lines:
        for finding in findings:
            if detail := str(finding.get("detail", "")):
                errors.append(f"{rel_posix}: {detail}")
        return
    remaining = [f for f in findings if int(f.get("line", 0) or 0) not in exempt_lines]
    if not code_lines_exempted or not remaining:
        for finding in remaining:
            if detail := str(finding.get("detail", "")):
                errors.append(f"{rel_posix}: {detail}")
        return
    filtered_raw = _mask_lines_preserve_newlines(text, exempt_lines)
    if cid is not None and siblings is None:
        siblings = _collect_crate_typestate_siblings(rs_file, cid, repo_root)
    _verify_typestate_code(
        filtered_raw, rel_posix, errors, require_inline_mod=False, check_sealed_unit_markers=True,
        crate_id=cid, crate_siblings=siblings, repo_root=repo_root, skip_cfg_test=True,
    )


__all__ = [
    "_CT_EQ_HELPER_SUBSTRINGS",
    "_CT_HELPER_SUBSTRINGS",
    "_SCRIPTS_DIR",
    "_SNAPSHOT_CRATE_TYPESTATE_SOURCES_CACHE",
    "_check_jwt_validation_scope",
    "_collect_crate_typestate_siblings",
    "_compute_exempted_lines",
    "_extract_paren_args",
    "_find_fn_params_open_paren",
    "_mask_lines_preserve_newlines",
    "_verify_security_drift_code",
    "_verify_typestate_code",
    "_verify_webhook_nonce_mac_binding",
    "verify_rust_file_typestate_compliance",
    "verify_typestate_compliance",
]
