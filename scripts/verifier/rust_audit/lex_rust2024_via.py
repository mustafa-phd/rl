"""Submodule `lex_rust2024_via` for `verifier.rust_audit`."""

from __future__ import annotations

import sys

import functools
import pathlib
from typing import Dict, List, Optional, Sequence, Tuple, Union
from verifier.snapshot import get_active_snapshot

from .rust_comment_span import (
    RustCrateAttrs, RustLexResult, RustSymbolIndex, _EMPTY_SYMBOL_INDEX, compute_line_ranges,
)
from .close_snapshot_audit import run_ex_guard_audit_batch
from .crate_id_for import (
    _RS_ONLY_AST_CHECKS, _SNAPSHOT_AST_FINDINGS_CACHE, _SNAPSHOT_EXERCISE_CACHE,
    _SNAPSHOT_LEX_CACHE, _SNAPSHOT_SYMBOL_INDEX_CACHE, _SNIPPET_SECURITY_CHECKS,
    _adapt_lex_result, _canonical_cache_key, _decode_symbol_index, _ensure_snapshot_rs_batch,
    _lex_rust2024_standalone, _make_masked_self_lex,
)

_CACHED_AST_CHECKS = frozenset(_SNIPPET_SECURITY_CHECKS) | frozenset(_RS_ONLY_AST_CHECKS)


def lex_rust2024_via_audit(code: str) -> RustLexResult:
    """Lex Rust 2024 source using compiled `ex-guard-audit`, reusing `RepoSnapshot` batch cache."""
    if not code:
        return RustLexResult(
            source="",
            masked_code="",
            comment_spans=(),
            literal_spans=(),
            attr_spans=(),
            _line_ranges=((0, 0),),
        )
    # Fast path for already-masked code slices that contain no comments, quotes, or attributes.
    if (
        '"' not in code
        and "'" not in code
        and "//" not in code
        and "/*" not in code
        and "#[" not in code
        and "#![" not in code
    ):
        return RustLexResult(
            source=code,
            masked_code=code,
            comment_spans=(),
            literal_spans=(),
            attr_spans=(),
        )
    snap = get_active_snapshot()
    if snap is not None:
        lex_cache = _SNAPSHOT_LEX_CACHE.get(snap)
        if lex_cache is None:
            _ensure_snapshot_rs_batch(snap)
            lex_cache = _SNAPSHOT_LEX_CACHE[snap]
        canon = _canonical_cache_key(code)
        cached = lex_cache.get(canon)
        if cached is not None:
            return _adapt_lex_result(cached, code)
        res = _lex_rust2024_standalone(code)
        lex_cache[canon] = res
        lex_cache.setdefault(
            _canonical_cache_key(res.masked_code), _make_masked_self_lex(res)
        )
        return res
    return _lex_rust2024_standalone(code)


@functools.lru_cache(maxsize=2048)
def _inspect_exercise_standalone(code: str) -> Dict[str, object]:
    results = sys.modules["verifier.rust_audit"].run_ex_guard_audit_batch(
        [{"id": "insp:0", "source": code, "checks": ["exercise_inspect"]}]
    )
    item = results.get("insp:0", {})
    raw_insp = item.get("exercise_inspect")
    return raw_insp if isinstance(raw_insp, dict) else {}


def inspect_exercise_via_audit(code: str) -> Dict[str, object]:
    """Run `exercise_inspect` AST inspection via `ex-guard-audit` with snapshot & LRU caching."""
    if not code:
        return {}
    snap = get_active_snapshot()
    if snap is not None:
        insp_cache = _SNAPSHOT_EXERCISE_CACHE.get(snap)
        if insp_cache is None:
            _ensure_snapshot_rs_batch(snap)
            insp_cache = _SNAPSHOT_EXERCISE_CACHE[snap]
        canon = _canonical_cache_key(code)
        cached = insp_cache.get(canon)
        if cached is not None:
            return cached
        res = _inspect_exercise_standalone(code)
        insp_cache[canon] = res
        return res
    return _inspect_exercise_standalone(code)


@functools.lru_cache(maxsize=2048)
def _symbol_index_standalone(code: str) -> RustSymbolIndex:
    results = sys.modules["verifier.rust_audit"].run_ex_guard_audit_batch(
        [{"id": "sym:0", "source": code, "checks": ["symbol_index"]}]
    )
    item = results.get("sym:0", {})
    raw_sym = item.get("symbol_index")
    if isinstance(raw_sym, dict):
        return _decode_symbol_index(raw_sym)
    return _EMPTY_SYMBOL_INDEX


def symbol_index_via_audit(code: str) -> RustSymbolIndex:
    """Return the structured `syn` 2 AST `RustSymbolIndex` for `code`, reusing `RepoSnapshot` batch cache."""
    if not code or not code.strip():
        return _EMPTY_SYMBOL_INDEX
    snap = get_active_snapshot()
    if snap is not None:
        sym_cache = _SNAPSHOT_SYMBOL_INDEX_CACHE.get(snap)
        if sym_cache is None:
            _ensure_snapshot_rs_batch(snap)
            sym_cache = _SNAPSHOT_SYMBOL_INDEX_CACHE[snap]
        canon = _canonical_cache_key(code)
        cached = sym_cache.get(canon)
        if cached is not None:
            return cached
        res = _symbol_index_standalone(code)
        sym_cache[canon] = res
        return res
    return _symbol_index_standalone(code)


def get_rust_symbol_index(path_or_code: Union[pathlib.Path, str]) -> RustSymbolIndex:
    """Return the cached `RustSymbolIndex` for a Rust file path or source string."""
    if isinstance(path_or_code, pathlib.Path):
        snap = get_active_snapshot()
        text = snap.read_text(path_or_code) if snap is not None else path_or_code.read_text(encoding="utf-8")
        return symbol_index_via_audit(text)
    return symbol_index_via_audit(path_or_code)


def get_rust_crate_attrs(path_or_code: Union[pathlib.Path, str]) -> RustCrateAttrs:
    """Return crate-level inner attributes (`#![...]`) for a Rust file path or source string."""
    return get_rust_symbol_index(path_or_code).crate_attrs


@functools.lru_cache(maxsize=2048)
def _audit_ast_checks_standalone(
    code: str,
    checks_tuple: Tuple[str, ...],
    require_inline_mod: bool,
    check_sealed_unit_markers: bool,
    skip_cfg_test: bool,
    repo_root: Optional[pathlib.Path] = None,
    crate_id: Optional[str] = None,
    crate_siblings: Tuple[Tuple[str, str], ...] = (),
) -> Tuple[Dict[str, object], ...]:
    primary_req: Dict[str, object] = {
        "id": "ast:0",
        "source": code,
        "checks": list(checks_tuple),
        "options": {
            "require_inline_mod": require_inline_mod,
            "check_sealed_unit_markers": check_sealed_unit_markers,
            "skip_cfg_test": skip_cfg_test,
        },
    }
    if crate_id is not None:
        primary_req["crate_id"] = crate_id
    batch_reqs: List[Dict[str, object]] = [primary_req]
    if crate_id is not None and crate_siblings:
        for idx, (sib_id, sib_src) in enumerate(crate_siblings):
            batch_reqs.append(
                {
                    "id": f"sib:{idx}:{sib_id}",
                    "crate_id": crate_id,
                    "source": sib_src,
                    "checks": ["typestate_context"],
                }
            )
    results = sys.modules["verifier.rust_audit"].run_ex_guard_audit_batch(batch_reqs, repo_root=repo_root)
    item = results.get("ast:0", {})
    findings = item.get("findings", [])
    return tuple(f for f in findings if isinstance(f, dict))


def _filter_cached_findings(
    cached: Sequence[Dict[str, object]],
    checks: Sequence[str],
) -> List[Dict[str, object]]:
    want_audits = set()
    want_kinds = set()
    for c in checks:
        if c == "safety":
            want_audits.add("safety")
        elif c == "verifier":
            want_audits.add("verifier")
        elif c == "typestate":
            want_audits.add("typestate")
        elif c == "jwt":
            want_audits.add("jwt")
        elif c == "ct_helpers":
            want_kinds.update(("ct_eq_unhardened", "ct_select_unhardened"))
        elif c == "auth_extractor":
            want_kinds.update(("auth_extractor_pub_field", "security_struct_pub_field"))
        elif c == "session_auth":
            want_kinds.update(
                (
                    "auth_raw_bool_transition",
                    "caller_expected_secret_param",
                    "caller_scope_slice_param",
                    "unauthenticated_session_role_ctor",
                    "unauthenticated_actor_role_mint",
                    "session_refcell_audit_log",
                )
            )
        elif c == "provenance":
            want_kinds.add("self_attesting_provenance_struct")
        elif c == "from_request_parts":
            want_kinds.add("from_request_parts_raw_header")
        elif c == "blocking_in_async":
            want_kinds.add("blocking_in_async")
        elif c == "typestate_builder_option":
            want_kinds.add("typestate_builder_option")
        elif c == "token_issuer_secret":
            want_kinds.add("token_issuer_secret")
        elif c == "invariant_zeroize_guard":
            want_kinds.update(("invariant_zeroize_impl", "invariant_zeroize_derive"))
        elif c in (
            "mac_verifier_ct",
            "ffi_audit",
            "app_state_and_order_by",
            "primitive_policy_enums",
            "ttl_store_hygiene",
            "prod_panics",
            "stack_buf_zeroize",
            "canonical_ed25519_key",
            "level11_traceparent",
            "level11_empty_signer",
            "level11_vault_xor",
            "level11_slsa_gate",
            "newtype_privacy",
            "safe_raw_ptr_write",
            "discarded_audit_log",
            "api_guard_calls",
            "safe_unsafe_fn_trampoline",
            "contains_key_before_insert",
        ):
            want_audits.add(c)
    return [
        f
        for f in cached
        if f.get("audit") in want_audits or f.get("kind") in want_kinds
    ]


def audit_ast_checks_via_audit(
    code: str,
    checks: Sequence[str],
    *,
    require_inline_mod: bool = True,
    check_sealed_unit_markers: bool = True,
    skip_cfg_test: bool = False,
    repo_root: Optional[pathlib.Path] = None,
    crate_id: Optional[str] = None,
    crate_siblings: Optional[Sequence[Tuple[str, str]]] = None,
) -> List[Dict[str, object]]:
    """Run one or more AST security checks via `ex-guard-audit`, reusing snapshot cache when available."""
    if not code or not checks:
        return []
    canon = _canonical_cache_key(code)
    snap = get_active_snapshot(repo_root)
    if snap is not None and _CACHED_AST_CHECKS.issuperset(checks):
        sec_cache = _SNAPSHOT_AST_FINDINGS_CACHE.get(snap)
        if sec_cache is None or snap not in _SNAPSHOT_LEX_CACHE:
            _ensure_snapshot_rs_batch(snap)
            sec_cache = _SNAPSHOT_AST_FINDINGS_CACHE.get(snap)
        if sec_cache is not None:
            key = (canon, require_inline_mod, check_sealed_unit_markers, skip_cfg_test, crate_id)
            cached = sec_cache.get(key)
            if cached is None:
                uses_cfg_opt = (
                    "blocking_in_async" in checks
                    or "invariant_zeroize_guard" in checks
                    or "level11_traceparent" in checks
                    or "level11_empty_signer" in checks
                    or "level11_vault_xor" in checks
                    or "level11_slsa_gate" in checks
                    or "safe_raw_ptr_write" in checks
                    or "discarded_audit_log" in checks
                )
                insp_cache = _SNAPSHOT_EXERCISE_CACHE.get(snap, {})
                cached_insp = insp_cache.get(canon)
                has_no_cfg_test = (
                    "cfg" not in canon
                    or ("test" not in canon and "kani" not in canon)
                    or (isinstance(cached_insp, dict) and not cached_insp.get("cfg_test_spans"))
                )
                cfg_irrelevant = uses_cfg_opt and has_no_cfg_test
                uses_crate_ctx = "typestate" in checks or "token_issuer_secret" in checks
                if uses_crate_ctx:
                    if not uses_cfg_opt or cfg_irrelevant:
                        cached = sec_cache.get(
                            (canon, require_inline_mod, check_sealed_unit_markers, not skip_cfg_test, crate_id)
                        )
                    if cached is None and crate_id is not None and "typestate" not in checks:
                        cached = sec_cache.get((canon, False, True, True, crate_id))
                elif uses_cfg_opt and not cfg_irrelevant:
                    for rim in (False, True):
                        cached = sec_cache.get((canon, rim, True, skip_cfg_test, None))
                        if cached is not None:
                            break
                else:
                    for fallback_key in (
                        (canon, False, True, True, None),
                        (canon, True, True, False, None),
                    ):
                        cached = sec_cache.get(fallback_key)
                        if cached is not None:
                            break
            if cached is not None:
                return _filter_cached_findings(cached, checks)
            if (
                crate_id is None
                and not crate_siblings
                and set(checks).issubset(_SNIPPET_SECURITY_CHECKS)
            ):
                fetched = list(
                    _audit_ast_checks_standalone(
                        code,
                        _SNIPPET_SECURITY_CHECKS,
                        require_inline_mod,
                        check_sealed_unit_markers,
                        skip_cfg_test,
                        snap.resolved_root,
                        None,
                        (),
                    )
                )
                sec_cache[key] = fetched
                return _filter_cached_findings(fetched, checks)
    return list(
        _audit_ast_checks_standalone(
            code,
            tuple(checks),
            require_inline_mod,
            check_sealed_unit_markers,
            skip_cfg_test,
            repo_root,
            crate_id,
            tuple(crate_siblings) if crate_siblings else (),
        )
    )


def cache_line_masked_lex(orig_text: str, masked_text: str, exempt_lines: Sequence[int]) -> None:
    """Derive and cache a `RustLexResult` for space-blanked `exempt_lines` without extra IPC."""
    if not exempt_lines or orig_text == masked_text:
        return
    snap = get_active_snapshot()
    if snap is None:
        return
    lex_cache = _SNAPSHOT_LEX_CACHE.get(snap)
    if lex_cache is None:
        return
    orig_lex = lex_cache.get(_canonical_cache_key(orig_text))
    if orig_lex is None:
        return
    masked_canon = _canonical_cache_key(masked_text)
    if masked_canon in lex_cache:
        return
    exempt_set = set(exempt_lines)
    spans: List[Tuple[int, int]] = []
    pos = 0
    for idx, raw_ln in enumerate(orig_text.splitlines(keepends=True), 1):
        nl = 2 if raw_ln.endswith("\r\n") else (1 if raw_ln.endswith(("\n", "\r")) else 0)
        body_len = len(raw_ln) - nl
        if idx in exempt_set and body_len > 0:
            spans.append((pos, pos + body_len))
        pos += len(raw_ln)
    if not spans:
        return
    chars = list(orig_lex.masked_code)
    for start, end in spans:
        for i in range(start, min(end, len(chars))):
            if chars[i] not in ("\n", "\r"):
                chars[i] = " "
    new_masked = "".join(chars)
    derived = RustLexResult(
        source=masked_text,
        masked_code=new_masked,
        comment_spans=tuple(
            cs for cs in orig_lex.comment_spans if all(cs.end <= s or cs.start >= e for s, e in spans)
        ),
        literal_spans=tuple(
            ls for ls in orig_lex.literal_spans if all(ls[1] <= s or ls[0] >= e for s, e in spans)
        ),
        attr_spans=tuple(
            ats for ats in orig_lex.attr_spans if all(ats[1] <= s or ats[0] >= e for s, e in spans)
        ),
        _line_ranges=orig_lex._line_ranges,
    )
    lex_cache.setdefault(masked_canon, derived)
    lex_cache.setdefault(_canonical_cache_key(new_masked), _make_masked_self_lex(derived))


def get_cfg_test_spans_via_audit(code: str) -> Tuple[Tuple[int, int], ...]:
    """Return merged `(start_char, end_char)` spans of `#[cfg(test)]`/`#[cfg(kani)]` items from `ex-guard-audit`."""
    if not code or "cfg" not in code or ("test" not in code and "kani" not in code):
        return ()
    insp = inspect_exercise_via_audit(code)
    raw = insp.get("cfg_test_spans", [])
    if not isinstance(raw, list):
        return ()
    n = len(code)
    spans: List[Tuple[int, int]] = []
    for pair in raw:
        if isinstance(pair, list) and len(pair) >= 2:
            s = max(0, min(int(pair[0]), n))
            e = max(s, min(int(pair[1]), n))
            if e > s:
                spans.append((s, e))
    return tuple(spans)


def strip_cfg_test_via_audit(code: str) -> str:
    """Blank out all `#[cfg(test)]` item spans with spaces while preserving newlines."""
    spans = get_cfg_test_spans_via_audit(code)
    if not spans:
        return code
    chars = list(code)
    for start, end in spans:
        for idx in range(start, end):
            if chars[idx] not in ("\n", "\r"):
                chars[idx] = " "
    return "".join(chars)


def count_inline_cfg_test_lines_via_audit(code: str) -> int:
    """Return the number of distinct lines covered by inline `#[cfg(test)]` items via `ex-guard-audit`."""
    if not code or "cfg" not in code or "test" not in code:
        return 0
    insp = inspect_exercise_via_audit(code)
    val = insp.get("inline_cfg_test_lines", 0)
    return int(val) if isinstance(val, int) else 0
