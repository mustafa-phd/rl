"""Snapshot AST findings cache entry and crate-context check registry for `verifier.rust_audit`."""

from __future__ import annotations

import bisect
import dataclasses
from typing import Dict, Iterable, List, MutableMapping, Optional, Sequence, Tuple

# Single shared registry of AST checks whose results depend on crate-level sibling context
# (matches `exercises/ex-guard-audit/src/bin/ex_guard_audit/batch.rs`).
_CRATE_CONTEXT_AST_CHECKS: frozenset[str] = frozenset(
    {
        "typestate",
        "token_issuer_secret",
        "invariant_zeroize_guard",
    }
)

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
