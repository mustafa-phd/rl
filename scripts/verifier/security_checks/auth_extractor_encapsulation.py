"""Submodule `auth_extractor_encapsulation` for `verifier.security_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import FrozenSet, Iterable, List, Optional, Set, Tuple
from verifier.core import LEVEL06_SHARED_CRATE_HINTS
from verifier.snapshot import RUST_WORKSPACE_ROOTS, snapshot_is_file
from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    extract_brace_body,
    extract_fn_decl_and_body_spans,
    lex_rust2024_via_audit,
    strip_cfg_test_via_audit,
    symbol_index_via_audit,
)

from .typestate_compliance import _extract_paren_args
from .constant_time_helper import (
    _EXTRA_AUTH_BOOL_BYPASS_FNS, _EXTRA_SECURITY_STRUCT_NAMES, _find_async_fn_body_open_brace,
    _mask_cfg_test_using_audit,
)
from .policy_alias_helpers import (
    contains_raw_bool_type,
    extract_struct_fields_body,
    find_manual_policy_authority_copy_clone_impls,
    has_non_recursive_evaluate_abac_delegation,
    strip_dead_false_branches,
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


_SLUG_DTO_STRUCT_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?struct\s+(CreateContentRequest|RenameSlugRequest)\b"
)
_RAW_STRING_SLUG_FIELD_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?(slug|new_slug)\s*:\s*(?:(?:std|alloc)::string::)?String\b"
)
_RAW_STRING_TUPLE_FIELD_RE = re.compile(r"\b(?:(?:std|alloc)::string::)?String\b")


def _verify_projection_and_slug_boundary_guardrails(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject `Role::Viewer` fallback arms in `CanEditPost` handlers and raw `String` slug DTOs."""
    needs_edit_check = "CanEditPost" in code and "Role::Viewer" in code
    needs_slug_check = "CreateContentRequest" in code or "RenameSlugRequest" in code
    if not (needs_edit_check or needs_slug_check):
        return
    masked = lex_rust2024_via_audit(code).masked_code
    if needs_edit_check:
        for fn_name, decl_start, body_start, body_end in extract_fn_decl_and_body_spans(
            masked, already_masked=True
        ):
            if "CanEditPost" in masked[decl_start:body_start] and "Role::Viewer" in masked[body_start:body_end]:
                errors.append(
                    f"{loc}: security-drift lint: handler `{fn_name}` extracts `CanEditPost` and must "
                    "match `actor.projection()` (`EditScope`) instead of handling unreachable `Role::Viewer`"
                )
    if needs_slug_check:
        for sm in _SLUG_DTO_STRUCT_RE.finditer(masked):
            struct_name = sm.group(1)
            extracted = extract_struct_fields_body(masked, sm.end())
            if extracted is None:
                continue
            body, is_tuple = extracted
            if is_tuple:
                if _RAW_STRING_TUPLE_FIELD_RE.search(body):
                    errors.append(
                        f"{loc}: security-drift lint: `{struct_name}.0` must use validated "
                        "`Slug` (deserialized at the HTTP JSON boundary) instead of raw `String`"
                    )
            else:
                for fm in _RAW_STRING_SLUG_FIELD_RE.finditer(body):
                    field_name = fm.group(1)
                    errors.append(
                        f"{loc}: security-drift lint: `{struct_name}.{field_name}` must use validated "
                        "`Slug` (deserialized at the HTTP JSON boundary) instead of raw `String`"
                    )


def verify_auth_extractor_encapsulation_guardrails(
    code: str, loc: str, errors: List[str], *, skip_cfg_test: bool = False,
) -> None:
    """Reject `pub` fields on `FromRequestParts` extractors and all public security-prefixed structs
    (`Authenticated*`, `Verified*`, `Validated*`, `Authorized*`) plus security-critical domain structs."""
    already_reported: Set[str] = set()
    for finding in audit_ast_checks_via_audit(code, ["auth_extractor"], skip_cfg_test=skip_cfg_test):
        detail = str(finding.get("detail", ""))
        item_name = str(finding.get("item_name", ""))
        if detail:
            errors.append(f"{loc}: {detail}")
            if item_name:
                already_reported.add(item_name)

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
    _verify_projection_and_slug_boundary_guardrails(code, loc, errors)
    _verify_policy_authority_capability_guardrails(code, loc, errors, sym_idx)


_CT_EQ_RE = re.compile(r"\.\s*ct_eq\s*\(|\bconstant_time_eq\b|\bverify_subject\b")


def _verify_policy_authority_capability_guardrails(
    code: str,
    loc: str,
    errors: List[str],
    sym_idx: object,
) -> None:
    """Reject `Copy`/`Clone` (derived or manual impl) on `PolicyAuthority` and authority-unverified `evaluate_abac`."""
    if "PolicyAuthority" not in code and "evaluate_abac" not in code:
        return
    if not getattr(sym_idx, "parse_ok", False):
        return
    for st in sym_idx.structs:
        if st.in_cfg_test or st.name != "PolicyAuthority":
            continue
        bad_derives = [d for d in st.derives if d in ("Copy", "Clone")]
        if bad_derives:
            errors.append(
                f"{loc}: security-drift lint: `struct PolicyAuthority` must not derive "
                f"`{', '.join(bad_derives)}`; authority capabilities must be non-copyable and non-cloneable"
            )
    if "PolicyAuthority" in code and "impl" in code:
        for trait_name in find_manual_policy_authority_copy_clone_impls(code):
            errors.append(
                f"{loc}: security-drift lint: `struct PolicyAuthority` must not implement "
                f"`{trait_name}`; authority capabilities must be non-copyable and non-cloneable"
            )
    abac_fns = [fn for fn in sym_idx.functions if not fn.in_cfg_test and fn.name == "evaluate_abac"]
    if not abac_fns:
        return
    lex = lex_rust2024_via_audit(code)
    masked, line_ranges = lex.masked_code, lex.line_ranges
    for fn in abac_fns:
        has_authority_binding = fn.owner in ("PolicyAuthority", "PolicyEvaluator") or any(
            "PolicyAuthority" in pt or "PolicyEvaluator" in pt for pt in fn.param_types
        )
        if not has_authority_binding:
            errors.append(
                f"{loc}: security-drift lint: `fn evaluate_abac` must require a trusted "
                "`PolicyAuthority` or `PolicyEvaluator` to prevent subject forgery"
            )
            continue
        if 1 <= fn.start_line <= fn.end_line <= len(line_ranges):
            fn_slice = masked[line_ranges[fn.start_line - 1][0] : line_ranges[fn.end_line - 1][1]]
            open_brace = _find_async_fn_body_open_brace(fn_slice, 0)
            body = (
                extract_brace_body(fn_slice, open_brace, already_masked=True)
                if open_brace is not None
                else ""
            ) or ""
            live_body = strip_dead_false_branches(body)
            delegates = fn.owner in ("PolicyAuthority", "PolicyEvaluator") and (
                has_non_recursive_evaluate_abac_delegation(live_body, fn.owner)
            )
            if not delegates and not (_CT_EQ_RE.search(live_body) and "UntrustedAuthority" in live_body):
                errors.append(
                    f"{loc}: security-drift lint: `fn evaluate_abac` must verify subject "
                    "authority tags in constant time (`ct_eq`) and fail closed with "
                    "`UntrustedAuthority`"
                )


def verify_session_auth_security_drift_guardrails(
    code: str, loc: str, errors: List[str], *, skip_cfg_test: bool = False,
) -> None:
    """Detect raw-bool auth/MFA/password transitions, caller-supplied expected secrets, unauthenticated caller-supplied Role arguments
    on Session constructors, and ephemeral `RefCell<Vec<String>>` audit log fields inside Session."""
    already_reported_bool_fns: Set[str] = set()
    for finding in audit_ast_checks_via_audit(code, ["session_auth"], skip_cfg_test=skip_cfg_test):
        detail = str(finding.get("detail", ""))
        if detail:
            errors.append(f"{loc}: {detail}")
            if finding.get("kind") == "auth_raw_bool_transition":
                already_reported_bool_fns.add(str(finding.get("item_name", "")))

    sym_idx = symbol_index_via_audit(code)
    if sym_idx.parse_ok:
        targets = [
            fn
            for fn in sym_idx.functions
            if not fn.in_cfg_test
            and fn.name not in already_reported_bool_fns
            and (
                fn.name in _EXTRA_AUTH_BOOL_BYPASS_FNS
                or fn.name.startswith("verify_password_")
            )
        ]
        if targets:
            lex = lex_rust2024_via_audit(code)
            masked = lex.masked_code
            line_ranges = lex.line_ranges
            for fn in targets:
                start_off = (
                    line_ranges[fn.start_line - 1][0]
                    if 1 <= fn.start_line <= len(line_ranges)
                    else 0
                )
                fn_match = re.search(rf"\bfn\s+{re.escape(fn.name)}\b", masked[start_off:])
                if fn_match is None:
                    continue
                open_paren = _find_masked_params_open_paren(
                    masked, start_off + fn_match.end()
                )
                if open_paren is None:
                    continue
                params = _extract_paren_args(masked, open_paren)
                if params is not None and _PRIMITIVE_RAW_BOOL_RE.search(params):
                    errors.append(
                        f"{loc}: security-drift lint: auth/MFA transition `{fn.name}` must not "
                        "accept raw `bool` parameter; require a sealed cryptographic verifier "
                        "or capability token instead"
                    )


def verify_no_self_attesting_provenance_structs(
    code: str, loc: str, errors: List[str], *, skip_cfg_test: bool = False,
) -> None:
    """Reject `#[derive(..., Deserialize, ...)]` structs in `examples/` defining `trusted_builder`.

    Embedding the expected trusted builder identity inside an attacker-deserializable
    provenance struct allows self-attesting forgery; trusted roots must live on a
    server-pinned, non-`Deserialize` policy type (e.g., `TrustedRootPolicy`).
    """
    for finding in audit_ast_checks_via_audit(code, ["provenance"], skip_cfg_test=skip_cfg_test):
        detail = str(finding.get("detail", ""))
        if detail:
            errors.append(f"{loc}: {detail}")


_APP_STATE_STRUCT_RE = re.compile(r"\bstruct\s+AppState\b")


_PUB_AUTH_KEY_FIELD_RE = re.compile(r"\bpub(?:\s*\([^)]*\))?\s+auth_key\s*:")


_FORMAT_ORDER_BY_RE = re.compile(
    r'\bformat!\s*\(\s*(?:r#*)?"\s*ORDER\s+BY\b',
    re.IGNORECASE,
)


def verify_app_state_and_order_by_guardrails(
    filtered_raw: str,
    masked_code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject `pub auth_key` fields on `AppState` structs and `format!(\"ORDER BY ...\")`
    allocations in security modules outside `#[cfg(test)]`."""
    if "AppState" not in masked_code and "format!" not in masked_code:
        return
    ast_reported_kinds: Set[str] = set()
    for finding in audit_ast_checks_via_audit(
        filtered_raw, ["app_state_and_order_by"], skip_cfg_test=True
    ):
        kind = str(finding.get("kind", ""))
        detail = str(finding.get("detail", ""))
        if detail:
            ast_reported_kinds.add(kind)
            errors.append(f"{loc}: security-drift lint: {detail}")

    masked_no_test = _mask_cfg_test_using_audit(filtered_raw, masked_code)

    if "app_state_pub_secret_field" not in ast_reported_kinds:
        for struct_match in _APP_STATE_STRUCT_RE.finditer(masked_no_test):
            open_brace = _find_async_fn_body_open_brace(masked_no_test, struct_match.end())
            if open_brace is None:
                continue
            body = extract_brace_body(masked_no_test, open_brace, already_masked=True)
            if body is None:
                continue
            if _PUB_AUTH_KEY_FIELD_RE.search(body):
                errors.append(
                    f"{loc}: security-drift lint: `struct AppState` exposes `pub auth_key` directly; "
                    "keep signing keys private on `AppState` and expose only non-secret read-only accessors"
                )

    is_security_module = (
        loc.startswith(
            (
                "examples/level-06-web-security/src/",
                "exercises/ex-06-web-security/src/",
            )
        )
        or "injection" in loc
        or "OrderByClause" in masked_no_test
    )
    if is_security_module and "format_order_by" not in ast_reported_kinds:
        for fmt_match in _FORMAT_ORDER_BY_RE.finditer(filtered_raw):
            start = fmt_match.start()
            if masked_no_test[start : start + 7] == "format!":
                errors.append(
                    f"{loc}: security-drift lint: avoid heap-allocating `format!(\"ORDER BY ...\")` "
                    "in security modules; return `&'static str` from a `const fn` allowlist match instead"
                )
                break


_BOOL_REF_PREFIX = r"&\s*(?:'(?:[A-Za-z_]\w*|_)\s+)?(?:mut\s+)?"
_QUAL_BOOL = r"(?:(?:core|std)::primitive::)?bool\b"
_PRIMITIVE_RAW_BOOL_RE = re.compile(
    rf":\s*(?:{_BOOL_REF_PREFIX})*(?:(?:(?:core|std)::option::)?Option\s*<\s*(?:{_BOOL_REF_PREFIX})*{_QUAL_BOOL}\s*>|{_QUAL_BOOL})"
)


_TOKEN_POLICY_STRUCT_RE = re.compile(r"\bstruct\s+JwtHeaderPolicy\b")


_TOKEN_SPLIT_FN_RE = re.compile(r"\bfn\s+split_jwt_parts\b")


_CORS_CRED_FN_RE = re.compile(
    r"\bfn\s+(validate_with_credentials|parse_with_credentials)\b"
)


_HTTPS_ISSUER_IMPL_RE = re.compile(
    r"\bimpl(?:\s*<[^>]*>)?\s+(?:[A-Za-z_]\w*::)*HttpsIssuer\b"
)


_EXPECT_CALL_RE = re.compile(r"\.\s*expect\s*\(")


_GRAPHQL_POLICY_STRUCT_RE = re.compile(r"\bstruct\s+GraphQlGuardPolicy\b")


_GRAPHQL_SANITIZE_FN_RE = re.compile(r"\bfn\s+sanitize_graphql_error\b")


def _find_masked_params_open_paren(masked: str, start_idx: int) -> Optional[int]:
    """Scan past optional `<...>` generics in masked Rust source and return the `(` index."""
    n = len(masked)
    pos = start_idx
    angle_depth = 0
    while pos < n:
        ch = masked[pos]
        if ch == "<":
            angle_depth += 1
        elif ch == ">" and angle_depth > 0:
            angle_depth -= 1
        elif angle_depth == 0:
            if ch == "(":
                return pos
            if ch in "{;":
                return None
        pos += 1
    return None


_CACHE_KEY_POLICY_STRUCT_RE = re.compile(r"\bstruct\s+CacheKeyPolicy\b")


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

    non_test = strip_cfg_test_via_audit(code)

    if is_level06_src or is_ex06_src:
        for m in _CACHE_KEY_POLICY_STRUCT_RE.finditer(non_test):
            extracted = extract_struct_fields_body(non_test, m.end())
            if extracted is not None and contains_raw_bool_type(extracted[0], is_tuple=extracted[1]):
                errors.append(
                    f"{loc}: security-drift lint: `struct CacheKeyPolicy` must not declare raw "
                    "`bool` policy fields; use explicit `ProxyTrust` enum instead"
                )

    if is_token_src:
        for m in _TOKEN_POLICY_STRUCT_RE.finditer(non_test):
            extracted = extract_struct_fields_body(non_test, m.end())
            if extracted is not None and contains_raw_bool_type(extracted[0], is_tuple=extracted[1]):
                errors.append(
                    f"{loc}: security-drift lint: `struct JwtHeaderPolicy` must not declare raw "
                    "`bool` policy fields; use explicit `KidValidationMode` enum instead"
                )
        for m in _TOKEN_SPLIT_FN_RE.finditer(non_test):
            open_paren = _find_masked_params_open_paren(non_test, m.end())
            if open_paren is None:
                continue
            params = _extract_paren_args(non_test, open_paren)
            if params is not None and _PRIMITIVE_RAW_BOOL_RE.search(params):
                errors.append(
                    f"{loc}: security-drift lint: `fn split_jwt_parts` must not accept raw `bool` "
                    "parameters; use explicit `SignatureRequirement` enum instead"
                )

    if is_authority_src:
        for m in _CORS_CRED_FN_RE.finditer(non_test):
            fn_name = m.group(1)
            open_paren = _find_masked_params_open_paren(non_test, m.end())
            if open_paren is None:
                continue
            params = _extract_paren_args(non_test, open_paren)
            if params is not None and _PRIMITIVE_RAW_BOOL_RE.search(params):
                errors.append(
                    f"{loc}: security-drift lint: `CorsAllowOrigin::{fn_name}` must not accept "
                    "raw `bool` parameters; use explicit `CorsCredentialsMode` enum instead"
                )
        for m in _HTTPS_ISSUER_IMPL_RE.finditer(non_test):
            open_brace = _find_async_fn_body_open_brace(non_test, m.end())
            if open_brace is None:
                continue
            body = extract_brace_body(non_test, open_brace)
            if body is not None and _EXPECT_CALL_RE.search(body):
                errors.append(
                    f"{loc}: security-drift lint: `impl HttpsIssuer` must not call `.expect(` "
                    "inside accessors; slice pre-validated cached offsets instead"
                )

    if is_graphql_src or is_ex06_src:
        for m in _GRAPHQL_POLICY_STRUCT_RE.finditer(non_test):
            extracted = extract_struct_fields_body(non_test, m.end())
            if extracted is not None and contains_raw_bool_type(extracted[0], is_tuple=extracted[1]):
                errors.append(
                    f"{loc}: security-drift lint: `struct GraphQlGuardPolicy` must not declare "
                    "raw `bool` policy fields; use explicit `IntrospectionPolicy` and "
                    "`FieldSuggestionPolicy` enums instead"
                )
        for m in _GRAPHQL_SANITIZE_FN_RE.finditer(non_test):
            open_paren = _find_masked_params_open_paren(non_test, m.end())
            if open_paren is None:
                continue
            params = _extract_paren_args(non_test, open_paren)
            if params is not None and _PRIMITIVE_RAW_BOOL_RE.search(params):
                errors.append(
                    f"{loc}: security-drift lint: `fn sanitize_graphql_error` must not accept raw "
                    "`bool` parameters; use explicit `FieldSuggestionPolicy` enum instead"
                )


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


_PREAUTH_GENERIC_HEAP_TYPES: FrozenSet[str] = frozenset(
    {
        "Box",
        "Vec",
        "VecDeque",
        "Arc",
        "Rc",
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


_STRUCT_PUB_FIELD_RE = re.compile(r"\bpub(?:\s*\([^)]*\))?\s+(?:r#)?[a-z_][a-z0-9_]*\s*:")


def _match_generic_arg(enum_code: str, start_idx: int, expected_arg: str) -> bool:
    """Return True if `enum_code[start_idx:]` begins with `< expected_arg >` (ignoring whitespace)."""
    rest = enum_code[start_idx:].lstrip()
    if not rest.startswith("<"):
        return False
    inner = rest[1:].lstrip()
    if not inner.startswith(expected_arg):
        return False
    after = inner[len(expected_arg) :]
    if after and (after[0].isalnum() or after[0] == "_"):
        return False
    return after.lstrip().startswith(">")
