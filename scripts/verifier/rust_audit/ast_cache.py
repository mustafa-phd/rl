"""Snapshot AST findings cache entry and crate-context check registry for `verifier.rust_audit`."""

from __future__ import annotations

import bisect
import dataclasses
import json
import pathlib
import subprocess
from typing import Dict, Iterable, List, MutableMapping, Optional, Sequence, Tuple

from .rust_comment_span import _REAL_SUBPROCESS_RUN, resolve_ex_guard_audit_bin

# Single shared registry of AST checks whose results depend on crate-level sibling context
# (matches `exercises/ex-guard-audit/src/bin/ex_guard_audit/batch.rs`).
_CRATE_CONTEXT_AST_CHECKS: frozenset[str] = frozenset(
    {
        "typestate",
        "token_issuer_secret",
        "invariant_zeroize_guard",
    }
)

# AST checks whose results depend on `skip_cfg_test` (matches `CFG_AWARE_SECURITY_AUDITS`
# + `invariant_zeroize_guard` in `exercises/ex-guard-audit/src/bin/ex_guard_audit/batch.rs`).
_SKIP_CFG_TEST_SENSITIVE_CHECKS: frozenset[str] = frozenset(
    {
        "blocking_in_async",
        "invariant_zeroize_guard",
        "level11_traceparent",
        "level11_empty_signer",
        "level11_vault_xor",
        "level11_slsa_gate",
        "safe_raw_ptr_write",
        "discarded_audit_log",
        "ebpf_unchecked_data_add",
        "extern_c_catch_unwind",
    }
)

_AUDIT_REGISTRY_CACHE: Dict[str, Dict[str, Dict[str, object]]] = {}


def dump_audit_registry(
    repo_root: Optional[pathlib.Path] = None,
) -> Dict[str, Dict[str, object]]:
    """Query `ex-guard-audit --dump-registry` once per repo root and return `{name: entry}`."""
    bin_path = resolve_ex_guard_audit_bin(repo_root)
    cache_key = str(bin_path)
    cached = _AUDIT_REGISTRY_CACHE.get(cache_key)
    if cached is not None:
        return cached
    try:
        proc = _REAL_SUBPROCESS_RUN(
            [str(bin_path), "--dump-registry"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return {}
    if proc.returncode != 0 or not proc.stdout.strip():
        return {}
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {}
    raw_audits = payload.get("audits") if isinstance(payload, dict) else None
    if not isinstance(raw_audits, list):
        return {}
    registry: Dict[str, Dict[str, object]] = {}
    for entry in raw_audits:
        if isinstance(entry, dict) and isinstance(entry.get("name"), str):
            registry[entry["name"]] = entry
    _AUDIT_REGISTRY_CACHE[cache_key] = registry
    return registry

_REQUIRE_INLINE_MOD_SENSITIVE_CHECKS: frozenset[str] = frozenset({"typestate"})
_SEALED_UNIT_MARKERS_SENSITIVE_CHECKS: frozenset[str] = frozenset({"typestate"})

_OPTION_SENSITIVE_AST_CHECKS: frozenset[str] = (
    _CRATE_CONTEXT_AST_CHECKS
    | _SKIP_CFG_TEST_SENSITIVE_CHECKS
    | _REQUIRE_INLINE_MOD_SENSITIVE_CHECKS
    | _SEALED_UNIT_MARKERS_SENSITIVE_CHECKS
)


def canonical_ast_cache_key_for_check(
    canon: str,
    check: str,
    require_inline_mod: bool,
    check_sealed_unit_markers: bool,
    skip_cfg_test: bool,
    crate_id: Optional[str],
) -> AstCacheKey:
    """Return the sound canonical cache key for `check` under the given options.

    Option-insensitive checks always normalize to `(canon, False, False, False, None)`.
    Option-sensitive checks retain only the option dimensions that affect them, preventing
    cross-option cache merging or poisoning.
    """
    return (
        canon,
        require_inline_mod if check in _REQUIRE_INLINE_MOD_SENSITIVE_CHECKS else False,
        check_sealed_unit_markers if check in _SEALED_UNIT_MARKERS_SENSITIVE_CHECKS else False,
        skip_cfg_test if check in _SKIP_CFG_TEST_SENSITIVE_CHECKS else False,
        crate_id if check in _CRATE_CONTEXT_AST_CHECKS else None,
    )


def store_ast_findings_by_check(
    cache: MutableMapping[AstCacheKey, _AstFindingsCacheEntry],
    canon: str,
    findings: Sequence[Dict[str, object]],
    executed_checks: Iterable[str],
    *,
    require_inline_mod: bool,
    check_sealed_unit_markers: bool,
    skip_cfg_test: bool,
    crate_id: Optional[str],
) -> None:
    """Store `findings` and `executed_checks` partitioned strictly by each check's canonical key."""
    checks_by_key: Dict[AstCacheKey, List[str]] = {}
    for chk in executed_checks:
        ckey = canonical_ast_cache_key_for_check(
            canon, chk, require_inline_mod, check_sealed_unit_markers, skip_cfg_test, crate_id
        )
        checks_by_key.setdefault(ckey, []).append(chk)
    for ckey, bucket_checks in checks_by_key.items():
        bucket_findings = _filter_cached_findings(findings, bucket_checks)
        _merge_ast_cache_entry(cache, ckey, bucket_findings, bucket_checks)

_LEGACY_SECURITY_CHECK_KINDS: Dict[str, Tuple[str, ...]] = {
    "ct_helpers": ("ct_eq_unhardened", "ct_select_unhardened"),
    "auth_extractor": ("auth_extractor_pub_field", "security_struct_pub_field"),
    "session_auth": (
        "auth_raw_bool_transition",
        "caller_expected_secret_param",
        "caller_scope_slice_param",
        "unauthenticated_session_role_ctor",
        "unauthenticated_actor_role_mint",
        "session_refcell_audit_log",
    ),
    "provenance": ("self_attesting_provenance_struct",),
    "from_request_parts": ("from_request_parts_raw_header",),
    "blocking_in_async": ("blocking_in_async",),
    "typestate_builder_option": ("typestate_builder_option",),
    "token_issuer_secret": ("token_issuer_secret",),
    "invariant_zeroize_guard": ("invariant_zeroize_impl", "invariant_zeroize_derive"),
}

AstCacheKey = Tuple[str, bool, bool, bool, Optional[str]]


@dataclasses.dataclass
class _AstFindingsCacheEntry:
    """Cached AST findings paired with the exact set of checks that produced them."""

    findings: List[Dict[str, object]]
    executed_checks: frozenset[str]


def _filter_cached_findings(
    cached: Sequence[Dict[str, object]],
    checks: Sequence[str],
) -> List[Dict[str, object]]:
    want_audits = set()
    want_kinds = set()
    for c in checks:
        want_audits.add(c)
        legacy_kinds = _LEGACY_SECURITY_CHECK_KINDS.get(c)
        if legacy_kinds is not None:
            want_kinds.update(legacy_kinds)
    return [
        f
        for f in cached
        if f.get("audit") in want_audits or f.get("kind") in want_kinds
    ]


def _merge_ast_cache_entry(
    cache: MutableMapping[AstCacheKey, _AstFindingsCacheEntry],
    key: AstCacheKey,
    new_findings: Sequence[Dict[str, object]],
    new_executed_checks: Iterable[str],
) -> _AstFindingsCacheEntry:
    """Merge `new_findings` and `new_executed_checks` into `cache[key]` without duplicating checks."""
    new_checks = frozenset(new_executed_checks)
    existing = cache.get(key)
    if existing is None:
        entry = _AstFindingsCacheEntry(
            findings=list(new_findings),
            executed_checks=new_checks,
        )
        cache[key] = entry
        return entry
    if not new_checks:
        return existing
    replace_audits = set(new_checks)
    replace_kinds = set()
    for chk in new_checks:
        legacy_kinds = _LEGACY_SECURITY_CHECK_KINDS.get(chk)
        if legacy_kinds is not None:
            replace_kinds.update(legacy_kinds)
    kept = [
        f
        for f in existing.findings
        if f.get("audit") not in replace_audits and f.get("kind") not in replace_kinds
    ]
    kept.extend(new_findings)
    entry = _AstFindingsCacheEntry(
        findings=kept,
        executed_checks=existing.executed_checks | new_checks,
    )
    cache[key] = entry
    return entry


def _build_offset_shifter(removed: Sequence[Tuple[int, int]], new_len: int):
    starts, ends, prefix = [], [], [0]
    for rs, re_ in removed:
        if re_ > rs:
            starts.append(rs)
            ends.append(re_)
            prefix.append(prefix[-1] + (re_ - rs))

    def _shift(offset: int) -> int:
        idx = bisect.bisect_left(starts, offset)
        delta = prefix[idx] - (ends[idx - 1] - offset if idx > 0 and offset < ends[idx - 1] else 0)
        return max(0, min(offset - delta, new_len))

    return _shift


def _shift_spans(raw_spans: object, removed: Sequence[Tuple[int, int]], new_len: int) -> List[List[int]]:
    if not isinstance(raw_spans, list):
        return []
    shift = _build_offset_shifter(removed, new_len)
    return [
        [ns, ne]
        for pair in raw_spans if isinstance(pair, list) and len(pair) >= 2
        for ns, ne in ((shift(int(pair[0])), shift(int(pair[1]))),) if ne > ns
    ]
