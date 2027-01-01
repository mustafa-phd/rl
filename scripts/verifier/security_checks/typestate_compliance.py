"""Submodule `typestate_compliance` for `verifier.security_checks` (AST-backed)."""

from __future__ import annotations

import pathlib
import sys
import weakref
from typing import Any, FrozenSet, List, Optional, Sequence, Set, Tuple
from verifier.core import (
    CodeBlock,
    SECURITY_DRIFT_LINT_ALLOW_RE,
    TYPESTATE_LINT_ALLOW_FILE_RE,
    TYPESTATE_LINT_ALLOW_RE,
)
from verifier.rust_audit import (
    RustLexResult, audit_ast_checks_via_audit, cache_line_masked_lex, compute_rust_exempted_lines,
    crate_id_for_rs_path, is_structural_only_rs_file, lex_rust2024_via_audit,
)
from verifier.snapshot import (
    get_active_snapshot, snapshot_is_dir, snapshot_iter_rs_entries,
    snapshot_read_text, snapshot_rel_posix, snapshot_resolve,
)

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


_LEASED_JOB_EXTRA_KINDS: FrozenSet[str] = frozenset(
    {
        "leased_job_clone_derive",
        "leased_job_clone_impl",
        "leased_job_pub_fields",
    }
)

_LEVEL20_AFFINE_EXTRA_KINDS: FrozenSet[str] = frozenset(
    {
        "level20_affine_copy_clone_derive",
        "level20_affine_copy_clone_impl",
        "level20_private_fields",
    }
)

_AFFINE_EXTRA_KINDS: FrozenSet[str] = _LEASED_JOB_EXTRA_KINDS | _LEVEL20_AFFINE_EXTRA_KINDS

_WAVE10C_AND_SEALED_KINDS: FrozenSet[str] = frozenset(
    {
        "wave10c_builder_no_mod",
        "wave10c_builder_no_sealed_mod",
        "wave10c_builder_unbounded",
        "wave10c_public_unit_unset",
        "wave10c_private_bounds",
        "wave10c_derive_default",
        "sealed_attested_tuple_pub",
        "sealed_can_rw_trait",
        "sealed_order_tuple",
        "sealed_order_brace",
    }
)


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
    for finding in findings:
        if finding.get("kind") == "parse_error":
            continue
        line = int(finding.get("line", 0) or 0)
        if exempt_lines and line in exempt_lines:
            continue
        if detail := str(finding.get("detail", "")):
            prefix = f"{loc}:{line}" if line > 0 else loc
            errors.append(f"{prefix}: {detail}")


def _verify_typestate_extra_kinds(
    code: str,
    loc: str,
    errors: List[str],
    allowed_kinds: FrozenSet[str],
    *,
    skip_cfg_test: bool = False,
    repo_root: Optional[pathlib.Path] = None,
) -> None:
    for finding in audit_ast_checks_via_audit(
        code, ["typestate_extra"], skip_cfg_test=skip_cfg_test, repo_root=repo_root
    ):
        if finding.get("kind") in allowed_kinds:
            if detail := str(finding.get("detail", "")):
                errors.append(f"{loc}: {detail}")


def verify_typestate_compliance(block: CodeBlock, repo_root: pathlib.Path, errors: List[str]) -> None:
    """Enforce typestate hardening rules on non-skipped lesson Rust blocks (banning blanket `allow-file`)."""
    loc = f"{block.rel_posix or snapshot_rel_posix(block.file_path, repo_root)}:{block.line_no}"
    if TYPESTATE_LINT_ALLOW_FILE_RE.search(block.body):
        errors.append(f"{loc}: typestate lint: blanket `// typestate-lint: allow-file` directive is forbidden; fix the typestate violation or use a narrow line-scoped `// typestate-lint: allow`")
    if TYPESTATE_LINT_ALLOW_RE.search(block.body) or "compile_fail" in {tok.lower() for tok in block.info_tokens}:
        return
    _verify_typestate_code(block.body, loc, errors, require_inline_mod=True, check_sealed_unit_markers=True)
    _verify_typestate_extra_kinds(
        block.body, loc, errors, _WAVE10C_AND_SEALED_KINDS | _LEVEL20_AFFINE_EXTRA_KINDS, repo_root=repo_root
    )
    _verify_transport_typestate_guardrails(block.body, loc, errors, repo_root=repo_root)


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
    allow_re: Any = SECURITY_DRIFT_LINT_ALLOW_RE,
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
    _verify_typestate_extra_kinds(
        text, rel_posix, errors, _AFFINE_EXTRA_KINDS, skip_cfg_test=True, repo_root=repo_root
    )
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
    "verify_sealed_typestate_extra_rules",
    "verify_typestate_compliance",
]
