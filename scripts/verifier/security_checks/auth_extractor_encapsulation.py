"""Submodule `auth_extractor_encapsulation` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
from typing import FrozenSet, Iterable, List, Optional, Set, Tuple
from verifier.core import LEVEL06_SHARED_CRATE_HINTS
from verifier.snapshot import (
    RUST_WORKSPACE_ROOTS,
    get_active_snapshot,
    snapshot_is_file,
    snapshot_read_text,
)
from verifier.rust_audit import (
    AstPrewarmContract,
    audit_ast_checks_via_audit,
    register_ast_prewarm_contract,
    symbol_index_via_audit,
)

from .constant_time_helper import _EXTRA_SECURITY_STRUCT_NAMES

register_ast_prewarm_contract(
    AstPrewarmContract(
        name="auth_boundary:primitive_policy_enums",
        checks=("auth_boundary",),
        skip_cfg_test=True,
        path_prefixes=(
            "examples/token-primitives/src/",
            "examples/authority-primitives/src/",
            "examples/graphql-guard-primitives/src/",
            "examples/level-06-web-security/src/",
            "exercises/ex-06-web-security/src/",
        ),
    )
)


def is_unvalidated_pending_order_input(code: str) -> bool:
    """Return True only when `PendingOrder` is an unvalidated input inside `mod order_flow`
    that validates via `pub fn pay(self, ...) -> Option<PaidOrder>` into sealed `PaidOrder`/`ShippedOrder`."""
    return (
        "pub mod order_flow" in code
        and "pub struct PendingOrder(" in code
        and "fn new(" not in code
        and "impl PendingOrder" in code
        and "pub fn pay(self," in code
        and "Option<PaidOrder>" in code
        and "self.1 > 0" in code
        and "pub struct PaidOrder(" in code
        and "pub struct ShippedOrder(" in code
    )


_AUTH_BOUNDARY_PROJECTION_KINDS: FrozenSet[str] = frozenset(
    {
        "can_edit_post_role_viewer",
        "raw_string_slug_dto",
        "policy_authority_copy_clone_derive",
        "policy_authority_copy_clone_impl",
        "evaluate_abac_missing_authority",
        "evaluate_abac_missing_ct_verify",
    }
)


def verify_auth_extractor_encapsulation_guardrails(
    code: str, loc: str, errors: List[str], *, skip_cfg_test: bool = False,
) -> None:
    """Reject `pub` fields on `FromRequestParts` extractors and all public security-prefixed structs
    (`Authenticated*`, `Verified*`, `Validated*`, `Authorized*`) plus security-critical domain structs."""
    already_reported: Set[str] = set()
    for finding in audit_ast_checks_via_audit(
        code, ["auth_extractor", "auth_boundary"], skip_cfg_test=skip_cfg_test
    ):
        audit_name = str(finding.get("audit", ""))
        kind = str(finding.get("kind", ""))
        detail = str(finding.get("detail", ""))
        item_name = str(finding.get("item_name", ""))
        if audit_name != "auth_boundary" and detail:
            errors.append(f"{loc}: {detail}")
            if item_name:
                already_reported.add(item_name)
        elif audit_name == "auth_boundary" and kind in _AUTH_BOUNDARY_PROJECTION_KINDS and detail:
            errors.append(f"{loc}: {detail}")

    sym_idx = symbol_index_via_audit(code)
    if sym_idx.parse_ok:
        for st in sym_idx.structs:
            if (
                st.in_cfg_test
                or st.name in already_reported
                or st.name not in _EXTRA_SECURITY_STRUCT_NAMES
            ):
                continue
            if st.name == "PendingOrder" and is_unvalidated_pending_order_input(code):
                continue
            if any(f.visibility != "private" for f in st.fields):
                errors.append(
                    f"{loc}: security-drift lint: public security struct `{st.name}` must not "
                    "expose `pub` fields; keep inner fields private to prevent external forgery"
                )


def verify_session_auth_security_drift_guardrails(
    code: str, loc: str, errors: List[str], *, skip_cfg_test: bool = False,
) -> None:
    """Detect raw-bool auth/MFA/password transitions, caller-supplied expected secrets, unauthenticated caller-supplied Role arguments
    on Session constructors, and ephemeral `RefCell<Vec<String>>` audit log fields inside Session."""
    already_reported_bool_fns: Set[str] = set()
    findings = audit_ast_checks_via_audit(
        code, ["session_auth", "auth_boundary"], skip_cfg_test=skip_cfg_test
    )
    for finding in findings:
        if finding.get("audit") != "auth_boundary":
            detail = str(finding.get("detail", ""))
            if detail:
                errors.append(f"{loc}: {detail}")
                if finding.get("kind") == "auth_raw_bool_transition":
                    already_reported_bool_fns.add(str(finding.get("item_name", "")))
    for finding in findings:
        if (
            finding.get("audit") == "auth_boundary"
            and finding.get("kind") == "extra_auth_raw_bool_param"
        ):
            item_name = str(finding.get("item_name", ""))
            detail = str(finding.get("detail", ""))
            if detail and item_name not in already_reported_bool_fns:
                already_reported_bool_fns.add(item_name)
                errors.append(f"{loc}: {detail}")


def verify_no_self_attesting_provenance_structs(
    code: str, loc: str, errors: List[str], *, skip_cfg_test: bool = False,
) -> None:
    """Reject `#[derive(..., Deserialize, ...)]` structs in `examples/` defining `trusted_builder`."""
    for finding in audit_ast_checks_via_audit(code, ["provenance"], skip_cfg_test=skip_cfg_test):
        detail = str(finding.get("detail", ""))
        if detail:
            errors.append(f"{loc}: {detail}")


def verify_app_state_and_order_by_guardrails(
    filtered_raw: str,
    masked_code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject `pub auth_key` fields on `AppState` structs and `format!(\"ORDER BY ...\")`
    allocations in security modules outside `#[cfg(test)]` via `ex-guard-audit` AST."""
    if "AppState" not in masked_code and "format!" not in masked_code and "ORDER" not in filtered_raw.upper():
        return
    for finding in audit_ast_checks_via_audit(
        filtered_raw, ["app_state_and_order_by"], skip_cfg_test=True
    ):
        kind = str(finding.get("kind", ""))
        detail = str(finding.get("detail", ""))
        if kind == "app_state_pub_fields":
            sym_idx = symbol_index_via_audit(filtered_raw)
            has_pub_auth_key = any(
                not st.in_cfg_test
                and st.name == "AppState"
                and any(f.name == "auth_key" and f.visibility != "private" for f in st.fields)
                for st in sym_idx.structs
            )
            if has_pub_auth_key:
                errors.append(
                    f"{loc}: security-drift lint: `struct AppState` must not expose `pub auth_key` "
                    "(or `pub(crate) auth_key`); keep `auth_key` private and expose signing/verification methods"
                )
            elif detail:
                errors.append(f"{loc}: security-drift lint: {detail}")
        elif "order_by" in kind:
            errors.append(
                f'{loc}: security-drift lint: dynamic `format!("ORDER BY ..."` allocation is forbidden; '
                f"use a static allowlist (`const fn -> &'static str`) instead ({detail})"
            )
        elif detail:
            errors.append(f"{loc}: security-drift lint: {detail}")


def _repair_masked_string_placeholders(code: str) -> Optional[str]:
    """Repair `=   ;` / `=   ,` placeholders left by `lex_rust2024_via_audit` string masking (zero-regex)."""
    out: List[str] = []
    i = 0
    n = len(code)
    changed = False
    while i < n:
        ch = code[i]
        out.append(ch)
        if ch == "=" and (i == 0 or code[i - 1] not in ("=", "!", "<", ">")) and (i + 1 < n and code[i + 1] not in ("=", ">")):
            j = i + 1
            spaces = 0
            while j < n and code[j] == " ":
                spaces += 1
                j += 1
            if spaces >= 2 and j < n and code[j] in (";", ","):
                out.append(' ""')
                changed = True
                i = j
                continue
        i += 1
    return "".join(out) if changed else None


def verify_primitive_security_policy_enums_and_issuer_guardrails(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject raw `bool` policy fields/params on the targeted primitive and Level 6 policy APIs and `.expect(` in `HttpsIssuer`."""
    is_token_src = loc.startswith("examples/token-primitives/src/")
    is_authority_src = loc.startswith("examples/authority-primitives/src/")
    is_graphql_src = loc.startswith("examples/graphql-guard-primitives/src/")
    is_level06_src = loc.startswith("examples/level-06-web-security/src/")
    is_ex06_src = loc.startswith("exercises/ex-06-web-security/src/")
    if not (
        is_token_src
        or is_authority_src
        or is_graphql_src
        or is_level06_src
        or is_ex06_src
    ):
        return

    allowed_kinds: Set[str] = set()
    if is_level06_src or is_ex06_src:
        allowed_kinds.add("cache_key_policy_raw_bool")
    if is_token_src:
        allowed_kinds.update({"jwt_header_policy_raw_bool", "token_split_raw_bool"})
    if is_authority_src:
        allowed_kinds.update({"cors_cred_raw_bool", "https_issuer_expect"})
    if is_graphql_src or is_ex06_src:
        allowed_kinds.update({"graphql_policy_raw_bool", "graphql_sanitize_raw_bool"})

    findings = audit_ast_checks_via_audit(code, ["auth_boundary"], skip_cfg_test=True)
    if any(f.get("kind") == "parse_error" for f in findings):
        snap = get_active_snapshot()
        raw_fallback: Optional[str] = None
        if snap is not None:
            candidate = snap.resolved_root / loc
            if snapshot_is_file(candidate):
                text = snapshot_read_text(candidate)
                if text != code:
                    raw_fallback = text
        if raw_fallback is not None:
            findings = audit_ast_checks_via_audit(raw_fallback, ["auth_boundary"], skip_cfg_test=True)
        else:
            repaired = _repair_masked_string_placeholders(code)
            if repaired is not None:
                findings = audit_ast_checks_via_audit(repaired, ["auth_boundary"], skip_cfg_test=True)
    for finding in findings:
        kind = finding.get("kind")
        if kind == "parse_error":
            detail = str(finding.get("detail", "")).strip() or "failed to parse Rust source"
            errors.append(f"{loc}: security-drift lint (parse_error): {detail}")
        elif kind in allowed_kinds:
            detail = str(finding.get("detail", ""))
            if detail:
                errors.append(f"{loc}: {detail}")


_PREAUTH_ZERO_ALLOC_ERROR_CRATE_PREFIXES: Tuple[str, ...] = (
    "examples/level-05-web-db/src/",
    "examples/level-06-web-security/src/",
    "examples/level-06-web-security/examples/",
    "examples/level-09-crypto-pqc/src/",
    "examples/level-20-network-edge/src/",
    *(f"examples/{crate}/src/" for crate in LEVEL06_SHARED_CRATE_HINTS),
    "exercises/ex-06-web-security/src/",
    "exercises/ex-09-constant-time/src/",
    "exercises/ex-20-network-edge/src/",
)


_POST_AUTH_STORAGE_ERROR_ENUMS: FrozenSet[Tuple[str, str]] = frozenset(
    {
        ("examples/level-05-web-db/src/kv_store.rs", "KvError"),
    }
)


_PREAUTH_ERROR_ENUM_SUFFIXES: Tuple[str, ...] = ("Error", "Err", "Rejection", "Violation")


_PREAUTH_HEAP_PAYLOAD_TYPES: FrozenSet[str] = frozenset(
    {
        "String",
        "Cow",
        "Box",
        "Vec",
        "VecDeque",
        "Arc",
        "Rc",
        "CString",
        "OsString",
        "PathBuf",
        "HashMap",
        "BTreeMap",
        "HashSet",
        "BTreeSet",
        "LinkedList",
    }
)


_SECURITY_POLICY_STRUCT_CRATE_PREFIXES: Tuple[str, ...] = tuple(
    f"{root}/" for root in RUST_WORKSPACE_ROOTS
)


_SECURITY_POLICY_STRUCT_SUFFIXES: Tuple[str, ...] = ("Policy", "Limits", "Handle", "Config")


# Audited narrow allowlist for non-security simulator and verifier config structs.
# Never skips an entire crate: any `*Policy`/`*Limits`/`*Handle`/`*Config` struct in
# `examples/` or `exercises/` still fails policy-struct-encapsulation verification.
_STARTER_POLICY_STRUCT_ALLOWLIST: FrozenSet[Tuple[str, str]] = frozenset(
    {
        ("examples/level-04-tokio/src/raft_dst/sim_kernel.rs", "FaultConfig"),
        ("examples/level-12-verification/src/service.rs", "ServiceConfig"),
    }
)


def verify_starter_policy_struct_allowlist_paths(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    allowlist: Optional[Iterable[Tuple[str, str]]] = None,
) -> None:
    """Fail closed if any path in `_STARTER_POLICY_STRUCT_ALLOWLIST` no longer exists on disk."""
    entries = _STARTER_POLICY_STRUCT_ALLOWLIST if allowlist is None else allowlist
    for rel_path, struct_name in sorted(entries):
        if not snapshot_is_file(repo_root / rel_path):
            errors.append(
                f"{rel_path}:1: policy-struct-encapsulation lint: stale "
                f"`_STARTER_POLICY_STRUCT_ALLOWLIST` entry for `{struct_name}` references "
                "nonexistent file; remove stale exemptions instead of leaving dead allowlist paths"
            )

