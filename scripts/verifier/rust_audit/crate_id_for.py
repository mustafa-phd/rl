"""Submodule `crate_id_for` for `verifier.rust_audit`."""

from __future__ import annotations

import functools
import pathlib
import sys
import weakref
from typing import Dict, List, Mapping, Optional, Sequence, Tuple
from verifier.snapshot import RUST_POLICY_WORKSPACE_ROOTS, RepoSnapshot, get_active_snapshot, snapshot_is_dir, snapshot_is_file, snapshot_rel_posix, snapshot_resolve

from .rust_comment_span import (
    RustCommentSpan, RustLexResult, RustSymbolIndex, compute_line_ranges,
)
from .ast_cache import (
    _AstFindingsCacheEntry,
    canonical_ast_cache_key_for_check, store_ast_findings_by_check,
)
from .check_profiles import (
    mask_typestate_allow_lines, needs_safety_check,
    resolve_rs_batch_checks, resolve_snippet_batch_checks,
)
from .close_snapshot_audit import (
    _decode_item_symbols, _decode_lex_result, _decode_symbol_index,
    run_ex_guard_audit_batch,
)
from .lazy_variants import (
    _SNAPSHOT_RAW_RS_META,
    _canonical_cache_key,
    _make_masked_self_lex,
    _strip_doc_only_exemptions as _strip_doc_only_exemptions,
    materialize_lazy_variant,
    register_cfg_test_stripped_variant,
    register_comment_stripped_variant,
    register_doc_exemption_variant,
)


def _adapt_lex_result(cached: RustLexResult, code: str) -> RustLexResult:
    """Adapt a canonical-keyed `RustLexResult` to preserve `code`'s exact trailing newline suffix."""
    if cached.source == code:
        return cached
    canon_len = len(_canonical_cache_key(cached.source))
    trailing = code[canon_len:]
    base_masked = cached.masked_code[:canon_len]
    return RustLexResult(
        source=code,
        masked_code=base_masked + trailing,
        comment_spans=cached.comment_spans,
        literal_spans=cached.literal_spans,
        attr_spans=cached.attr_spans,
    )


_SNAPSHOT_CRATE_ID_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[pathlib.Path, Optional[str]]]" = (
    weakref.WeakKeyDictionary()
)


def crate_id_for_rs_path(
    rs_path: pathlib.Path,
    repo_root: pathlib.Path,
) -> Optional[str]:
    """Return the owning crate relative POSIX directory for a workspace `.rs` file, or None."""
    snap = get_active_snapshot(repo_root)
    if snap is not None:
        cache = _SNAPSHOT_CRATE_ID_CACHE.setdefault(snap, {})
        if rs_path in cache:
            return cache[rs_path]
        rel_posix = snap.rel_posix(rs_path)
        if rel_posix is None:
            cache[rs_path] = None
            return None
        parts = rel_posix.split("/")
        if len(parts) < 3 or parts[0] not in RUST_POLICY_WORKSPACE_ROOTS:
            cache[rs_path] = None
            return None
        for depth in range(len(parts) - 1, 1, -1):
            candidate = "/".join(parts[:depth])
            if f"{candidate}/Cargo.toml" in snap.text_by_rel:
                cache[rs_path] = candidate
                return candidate
        fallback = f"{parts[0]}/{parts[1]}"
        cache[rs_path] = fallback
        return fallback

    try:
        resolved_root = snapshot_resolve(repo_root)
        resolved_file = snapshot_resolve(rs_path)
        rel = pathlib.PurePosixPath(snapshot_rel_posix(resolved_file, resolved_root))
    except ValueError:
        return None
    if len(rel.parts) < 3 or rel.parts[0] not in RUST_POLICY_WORKSPACE_ROOTS:
        return None
    cur = resolved_file.parent
    while cur != resolved_root and cur.parent != cur:
        if snapshot_is_file(cur / "Cargo.toml"):
            rel_dir = pathlib.PurePosixPath(snapshot_rel_posix(cur, resolved_root))
            if len(rel_dir.parts) >= 2:
                return rel_dir.as_posix()
        cur = cur.parent
    return f"{rel.parts[0]}/{rel.parts[1]}"


# Per-RepoSnapshot caches populated in a single batch call for all workspace `.rs` files
# (plus optional prewarmed lesson Rust blocks).
_SNAPSHOT_LEX_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[str, RustLexResult]]" = (
    weakref.WeakKeyDictionary()
)


_SNAPSHOT_EXERCISE_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[str, Dict[str, object]]]" = (
    weakref.WeakKeyDictionary()
)


_SNAPSHOT_SYMBOL_INDEX_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[str, RustSymbolIndex]]" = (
    weakref.WeakKeyDictionary()
)


_SNAPSHOT_AST_FINDINGS_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[Tuple[str, bool, bool, bool, Optional[str]], _AstFindingsCacheEntry]]" = (
    weakref.WeakKeyDictionary()
)
_SNAPSHOT_RS_BATCH_DONE: "weakref.WeakSet[RepoSnapshot]" = weakref.WeakSet()


_SNIPPET_SECURITY_CHECKS: Tuple[str, ...] = (
    "safety", "verifier", "typestate", "typestate_extra", "security_drift",
    "jwt", "ct_helpers", "mac_verifier_ct", "ffi_audit",
    "auth_boundary", "auth_extractor", "session_auth", "provenance", "from_request_parts", "blocking_in_async",
    "typestate_builder_option", "token_issuer_secret", "invariant_zeroize_guard",
    "app_state_and_order_by", "primitive_policy_enums", "ttl_store_hygiene", "ttl_and_cookie_extra", "prod_panics",
    "stack_buf_zeroize", "level11_traceparent", "level11_empty_signer", "level11_vault_xor",
    "level11_slsa_gate", "level_hygiene", "canonical_ed25519_key", "newtype_privacy", "non_clone_secret",
    "csp_policy", "safe_raw_ptr_write", "discarded_audit_log", "anti_golfing",
    "ebpf_unchecked_data_add", "extern_c_catch_unwind", "transport_typestate",
    "fail_closed_clock", "guard_hygiene_extra", "hardcoded_past_and_router",
    "monotonic_replay", "parity_and_bounds", "plaintext_and_ssrf", "primitive_facade",
)


_RS_ONLY_AST_CHECKS: Tuple[str, ...] = (
    "api_guard_calls",
    "safe_unsafe_fn_trampoline",
    "contains_key_before_insert",
    "generic_zeroize_on_drop",
    "primitives_boilerplate",
    "unbounded_capacity",
)

_RS_BATCH_CHECKS: Tuple[str, ...] = (
    ("lex", "exercise_inspect", "symbol_index")
    + _SNIPPET_SECURITY_CHECKS
    + _RS_ONLY_AST_CHECKS
)
_AST_CHECK_SET: frozenset[str] = frozenset(_SNIPPET_SECURITY_CHECKS) | frozenset(_RS_ONLY_AST_CHECKS)


def _executed_ast_checks_for_request(checks: Sequence[str], source: str) -> frozenset[str]:
    """Return the AST security checks covered by `checks` (including soundly prefiltered checks)."""
    ast_checks = frozenset(c for c in checks if c in _AST_CHECK_SET)
    if not ast_checks:
        return ast_checks
    if "safety" not in ast_checks and not needs_safety_check(source):
        return ast_checks | {"safety"}
    return ast_checks


def _resolve_cached_lex(
    lex_cache: Dict[str, object],
    canon: str,
) -> Optional[RustLexResult]:
    """Decode a lazily cached lex payload on first read and memoize the `RustLexResult`."""
    entry = lex_cache.get(canon)
    if entry is None:
        return None
    if isinstance(entry, RustLexResult):
        return entry
    if isinstance(entry, tuple) and len(entry) == 2:
        orig_text, raw_lex = entry
        decoded = _decode_lex_result(orig_text, raw_lex)  # type: ignore[arg-type]
        lex_cache[canon] = decoded
        masked_canon = _canonical_cache_key(decoded.masked_code)
        lex_cache.setdefault(masked_canon, _make_masked_self_lex(decoded))
        return decoded
    if isinstance(entry, tuple) and len(entry) == 3 and entry[0] == "masked":
        _, orig_text, raw_lex = entry
        decoded = _decode_lex_result(orig_text, raw_lex)  # type: ignore[arg-type]
        orig_canon = _canonical_cache_key(orig_text)  # type: ignore[arg-type]
        lex_cache[orig_canon] = decoded
        self_lex = _make_masked_self_lex(decoded)
        lex_cache[canon] = self_lex
        return self_lex
    return None


def _materialize_snapshot_lazy_variant(snap: RepoSnapshot, canon: str) -> bool:
    """Materialize a lazily registered derived variant into `snap`'s caches on demand."""
    return materialize_lazy_variant(
        snap,
        canon,
        _SNAPSHOT_LEX_CACHE.setdefault(snap, {}),
        _SNAPSHOT_EXERCISE_CACHE.setdefault(snap, {}),
        _SNAPSHOT_SYMBOL_INDEX_CACHE.setdefault(snap, {}),
        _SNAPSHOT_AST_FINDINGS_CACHE.setdefault(snap, {}),
        lex_resolver=_resolve_cached_lex,
    )


def _should_prewarm_drill_literals(
    snap: RepoSnapshot,
    rel_posix: Optional[str],
    skip_compile: bool,
) -> bool:
    if not rel_posix:
        return False
    parts = rel_posix.split("/")
    if len(parts) < 4 or parts[0] != "exercises" or not parts[1].startswith("ex-"):
        return False
    if parts[2] not in ("src", "tests"):
        return False
    has_drills = snapshot_is_dir(snap.resolved_root / "exercises" / parts[1] / "drills")
    if skip_compile:
        return has_drills and parts[2] == "tests"
    return parts[2] == "tests" or has_drills


def _build_rs_batch_requests(
    snap: RepoSnapshot,
    crate_ids: Optional[Sequence[str]] = None,
    *,
    prewarm_drill_literals_skip_compile: Optional[bool] = None,
) -> Tuple[List[Dict[str, object]], Dict[Tuple[str, Optional[str]], Tuple[str, str]]]:
    requests: List[Dict[str, object]] = []
    seen_entries: Dict[Tuple[str, Optional[str]], Tuple[str, str]] = {}
    req_by_id: Dict[str, Dict[str, object]] = {}
    crate_filter = frozenset(crate_ids) if crate_ids is not None else None
    for rs_path in snap.rs_files:
        cid = crate_id_for_rs_path(rs_path, snap.resolved_root)
        if crate_filter is not None and cid not in crate_filter:
            continue
        text = snap.read_text(rs_path)
        canon = _canonical_cache_key(text)
        entry_key = (canon, cid)
        rel_posix = snap.rel_posix(rs_path)
        rs_checks = resolve_rs_batch_checks(rel_posix, cid, text, _RS_BATCH_CHECKS)
        want_drills = (
            prewarm_drill_literals_skip_compile is not None
            and _should_prewarm_drill_literals(snap, rel_posix, prewarm_drill_literals_skip_compile)
        )
        if entry_key in seen_entries:
            existing_req = req_by_id[seen_entries[entry_key][0]]
            existing_checks = existing_req["checks"]
            if isinstance(existing_checks, list):
                existing_set = set(existing_checks)
                for chk in rs_checks:
                    if chk not in existing_set:
                        existing_checks.append(chk)
                        existing_set.add(chk)
            if want_drills and isinstance(existing_req.get("options"), dict):
                existing_req["options"]["prewarm_drill_literals"] = True  # type: ignore[index]
        else:
            req_id = f"rs:{len(requests)}"
            seen_entries[entry_key] = (req_id, text)
            opts: Dict[str, object] = {
                "require_inline_mod": False, "check_sealed_unit_markers": True, "skip_cfg_test": True,
            }
            if want_drills:
                opts["prewarm_drill_literals"] = True
            req: Dict[str, object] = {"id": req_id, "source": text, "checks": list(rs_checks), "options": opts}
            if cid is not None:
                req["crate_id"] = cid
            requests.append(req)
            req_by_id[req_id] = req
        if "typestate" in rs_checks and (masked_text := mask_typestate_allow_lines(text)) is not None:
            masked_key = (_canonical_cache_key(masked_text), cid)
            if masked_key in seen_entries:
                m_existing = req_by_id[seen_entries[masked_key][0]]["checks"]
                if isinstance(m_existing, list) and "typestate" not in m_existing:
                    m_existing.append("typestate")
            else:
                m_req_id = f"rs:{len(requests)}"
                seen_entries[masked_key] = (m_req_id, masked_text)
                m_req: Dict[str, object] = {
                    "id": m_req_id, "source": masked_text, "checks": ["typestate"],
                    "options": {"require_inline_mod": False, "check_sealed_unit_markers": True, "skip_cfg_test": True},
                }
                if cid is not None:
                    m_req["crate_id"] = cid
                requests.append(m_req)
                req_by_id[m_req_id] = m_req
    return requests, seen_entries


def _store_rs_batch_results(
    snap: RepoSnapshot,
    results: Mapping[str, Dict[str, object]],
    seen_entries: Mapping[Tuple[str, Optional[str]], Tuple[str, str]],
    requests: Optional[Sequence[Mapping[str, object]]] = None,
    *,
    mark_full_done: bool = True,
) -> None:
    lex_by_text = _SNAPSHOT_LEX_CACHE.setdefault(snap, {})
    insp_by_text = _SNAPSHOT_EXERCISE_CACHE.setdefault(snap, {})
    sym_by_text = _SNAPSHOT_SYMBOL_INDEX_CACHE.setdefault(snap, {})
    sec_by_key = _SNAPSHOT_AST_FINDINGS_CACHE.setdefault(snap, {})
    raw_meta_by_canon = _SNAPSHOT_RAW_RS_META.setdefault(snap, {})
    checks_by_id: Dict[str, List[str]] = {
        str(r["id"]): list(r.get("checks", ()))  # type: ignore[arg-type]
        for r in (requests or ()) if isinstance(r.get("checks"), list)
    }
    check_skip_by_id: Dict[str, Dict[str, bool]] = {
        str(r["id"]): dict(ov)
        for r in (requests or ())
        if isinstance(r.get("options"), dict) and isinstance((ov := r["options"].get("check_skip_cfg_test")), dict)  # type: ignore[union-attr]
    }
    for (canon, cid), (req_id, orig_text) in seen_entries.items():
        item = results.get(req_id)
        if not item:
            continue
        raw_lex = item.get("lex")
        raw_masked_code: Optional[str] = None
        if isinstance(raw_lex, dict):
            lex_by_text.setdefault(canon, (orig_text, raw_lex))  # type: ignore[arg-type]
            mc = raw_lex.get("masked_code")
            if isinstance(mc, str):
                raw_masked_code = mc
                lex_by_text.setdefault(_canonical_cache_key(mc), ("masked", orig_text, raw_lex))  # type: ignore[arg-type]
        raw_insp = item.get("exercise_inspect")
        if isinstance(raw_insp, dict):
            insp_by_text.setdefault(canon, raw_insp)
            if raw_masked_code is not None:
                insp_by_text.setdefault(_canonical_cache_key(raw_masked_code), raw_insp)
            if isinstance(raw_cands := raw_insp.get("string_candidates"), list):
                for cand_idx, cand in enumerate(raw_cands):
                    drill_item = results.get(f"drill:{req_id}:{cand_idx}")
                    lit_val = cand.get("value") if isinstance(cand, dict) else None
                    if not drill_item or not isinstance(lit_val, str) or not lit_val:
                        continue
                    lit_canon = _canonical_cache_key(lit_val)
                    if isinstance(d_lex := drill_item.get("lex"), dict):
                        lex_by_text.setdefault(lit_canon, (lit_val, d_lex))  # type: ignore[arg-type]
                        if isinstance(d_mc := d_lex.get("masked_code"), str):
                            lex_by_text.setdefault(_canonical_cache_key(d_mc), ("masked", lit_val, d_lex))  # type: ignore[arg-type]
                    if isinstance(d_insp := drill_item.get("exercise_inspect"), dict):
                        insp_by_text.setdefault(lit_canon, d_insp)
                    if isinstance(d_sym := drill_item.get("symbol_index"), dict):
                        sym_by_text.setdefault(lit_canon, d_sym)  # type: ignore[arg-type]
        if isinstance(raw_sym := item.get("symbol_index"), dict):
            sym_by_text.setdefault(canon, raw_sym)  # type: ignore[arg-type]
        findings_list = [f for f in item.get("findings", []) if isinstance(f, dict)]
        req_checks = checks_by_id.get(req_id)
        exec_checks = _executed_ast_checks_for_request(req_checks, orig_text) if req_checks is not None else _AST_CHECK_SET
        overrides = check_skip_by_id.get(req_id)
        skip_true_checks = frozenset(c for c in exec_checks if overrides.get(c, True)) if overrides else exec_checks
        skip_false_checks = frozenset(c for c in exec_checks if not overrides.get(c, True)) if overrides else frozenset()
        if skip_true_checks:
            store_ast_findings_by_check(
                sec_by_key, canon, findings_list, skip_true_checks,
                require_inline_mod=False, check_sealed_unit_markers=True, skip_cfg_test=True, crate_id=cid,
            )
        if skip_false_checks:
            store_ast_findings_by_check(
                sec_by_key, canon, findings_list, skip_false_checks,
                require_inline_mod=False, check_sealed_unit_markers=True, skip_cfg_test=False, crate_id=cid,
            )
        raw_meta_by_canon.setdefault(canon, (cid, findings_list, skip_true_checks))
        if isinstance(raw_lex, dict) and ("compile_fail" in orig_text or "// ❌" in orig_text):
            decoded_lex = _resolve_cached_lex(lex_by_text, canon)  # type: ignore[arg-type]
            if decoded_lex is not None and (doc_entry := _strip_doc_only_exemptions(orig_text, decoded_lex)) is not None:
                doc_text, doc_lex, _ = doc_entry
                lex_by_text.setdefault(_canonical_cache_key(doc_text), doc_lex)
                lex_by_text.setdefault(_canonical_cache_key(doc_lex.masked_code), _make_masked_self_lex(doc_lex))
    if mark_full_done:
        _SNAPSHOT_RS_BATCH_DONE.add(snap)


def _ensure_snapshot_rs_batch(snap: RepoSnapshot) -> None:
    """Batch-lex, inspect, and AST-audit all `.rs` files in `snap` with ONE `ex-guard-audit` call."""
    if snap in _SNAPSHOT_RS_BATCH_DONE:
        return
    requests, seen_entries = _build_rs_batch_requests(snap)
    results = sys.modules["verifier.rust_audit"].run_ex_guard_audit_batch(requests, repo_root=snap.resolved_root) if requests else {}
    _store_rs_batch_results(snap, results, seen_entries, requests)


def predecode_snapshot_symbol_indexes(snap: RepoSnapshot) -> int:
    """Decode any lazily cached raw `dict` symbol indexes in `snap` into `RustSymbolIndex` objects."""
    sym_cache = _SNAPSHOT_SYMBOL_INDEX_CACHE.get(snap)
    if not sym_cache:
        return 0
    decoded_count = 0
    for canon, entry in list(sym_cache.items()):
        if isinstance(entry, dict):
            sym_cache[canon] = _decode_symbol_index(entry)
            decoded_count += 1
    return decoded_count


def get_cached_rust_ident_tokens(code: str, repo_root: Optional[pathlib.Path] = None) -> Optional[Tuple[str, ...]]:
    """Return prewarmed Rust identifier tokens for `code` if cached in the active snapshot."""
    snap = get_active_snapshot(repo_root)
    if snap is None:
        return None
    lex_cache = _SNAPSHOT_LEX_CACHE.get(snap)
    if not lex_cache:
        return None
    raw_entry = lex_cache.get(_canonical_cache_key(code))
    if isinstance(raw_entry, tuple) and len(raw_entry) >= 2 and isinstance(raw_entry[-1], dict):
        raw_idents = raw_entry[-1].get("ident_tokens")
        if isinstance(raw_idents, list):
            return tuple(raw_idents)
    return None


def _merge_extra_ast_requests(
    extra_ast_requests: Sequence[Tuple[str, Tuple[str, ...], bool, Optional[str]]],
    rs_requests: List[Dict[str, object]],
    rs_seen: Mapping[Tuple[str, Optional[str]], Tuple[str, str]],
    sec_cache: Mapping[Tuple[str, bool, bool, bool, Optional[str]], _AstFindingsCacheEntry],
) -> Tuple[List[Dict[str, object]], Dict[str, Tuple[str, Tuple[str, ...], bool, Optional[str]]]]:
    """Merge `extra_ast_requests` into primary `rs_requests` where sound, returning residual batch items."""
    if not extra_ast_requests:
        return [], {}
    rs_by_id = {str(r["id"]): r for r in rs_requests}
    rs_req_by_canon: Dict[str, List[Dict[str, object]]] = {}
    for (canon, _cid), (req_id, _orig) in rs_seen.items():
        req_obj = rs_by_id.get(req_id)
        if req_obj is not None and isinstance(req_obj.get("checks"), list) and "exercise_inspect" in req_obj["checks"]:
            rs_req_by_canon.setdefault(canon, []).append(req_obj)

    grouped: Dict[Tuple[str, bool, Optional[str]], Tuple[str, List[str]]] = {}
    for code, checks, skip_cfg_test, crate_id in extra_ast_requests:
        if not code or not checks:
            continue
        canon = _canonical_cache_key(code)
        candidates = rs_req_by_canon.get(canon)
        matched_rs = [r for r in candidates if crate_id is None or r.get("crate_id") == crate_id] if candidates else []
        if matched_rs:
            for rs_req in matched_rs:
                if isinstance(existing := rs_req["checks"], list):
                    existing_set = set(existing)
                    for chk in checks:
                        if chk not in existing_set:
                            existing.append(chk)
                            existing_set.add(chk)
                if not skip_cfg_test and isinstance(rs_req.get("options"), dict):
                    ov = rs_req["options"].setdefault("check_skip_cfg_test", {})  # type: ignore[union-attr]
                    if isinstance(ov, dict):
                        for chk in checks:
                            ov[chk] = False
            continue
        missing = [
            chk for chk in checks
            if (e := sec_cache.get(canonical_ast_cache_key_for_check(canon, chk, False, True, skip_cfg_test, crate_id))) is None
            or chk not in e.executed_checks
        ]
        if not missing:
            continue
        bucket = grouped.setdefault((canon, skip_cfg_test, crate_id), (code, []))[1]
        for chk in missing:
            if chk not in bucket:
                bucket.append(chk)

    extra_reqs: List[Dict[str, object]] = []
    extra_meta: Dict[str, Tuple[str, Tuple[str, ...], bool, Optional[str]]] = {}
    for (canon, skip_cfg_test, crate_id), (code, checks_list) in grouped.items():
        req_id = f"exast:{len(extra_reqs)}"
        extra_meta[req_id] = (canon, tuple(checks_list), skip_cfg_test, crate_id)
        req: Dict[str, object] = {
            "id": req_id, "source": code, "checks": checks_list,
            "options": {"require_inline_mod": False, "check_sealed_unit_markers": True, "skip_cfg_test": skip_cfg_test},
        }
        if crate_id is not None:
            req["crate_id"] = crate_id
        extra_reqs.append(req)
    return extra_reqs, extra_meta


def prewarm_snapshot_snippets(
    snap: RepoSnapshot,
    snippets: Sequence[str],
    *,
    include_security_checks: bool = True,
    include_rs_files: bool = True,
    structural_only_snippets: Sequence[str] = (),
    rs_crate_ids: Optional[Sequence[str]] = None,
    extra_ast_requests: Sequence[Tuple[str, Tuple[str, ...], bool, Optional[str]]] = (),
    prewarm_drill_literals_skip_compile: Optional[bool] = None,
) -> None:
    """Batch-audit and batch-lex workspace `.rs` files (optional) and Markdown Rust snippets."""
    need_rs = include_rs_files and snap not in _SNAPSHOT_RS_BATCH_DONE
    rs_requests, rs_seen = (
        _build_rs_batch_requests(
            snap,
            crate_ids=rs_crate_ids,
            prewarm_drill_literals_skip_compile=prewarm_drill_literals_skip_compile,
        )
        if need_rs
        else ([], {})
    )
    lex_cache = _SNAPSHOT_LEX_CACHE.setdefault(snap, {})
    insp_cache = _SNAPSHOT_EXERCISE_CACHE.setdefault(snap, {})
    sym_cache = _SNAPSHOT_SYMBOL_INDEX_CACHE.setdefault(snap, {})
    sec_cache = _SNAPSHOT_AST_FINDINGS_CACHE.setdefault(snap, {})
    extra_reqs, extra_meta = _merge_extra_ast_requests(
        extra_ast_requests, rs_requests, rs_seen, sec_cache
    )

    snip_requests: List[Dict[str, object]] = []
    seen: Dict[str, Tuple[str, str, frozenset[str], bool]] = {}
    for group_snips, group_sec in ((snippets, include_security_checks), (structural_only_snippets, False)):
        for snip in group_snips:
            if not snip:
                continue
            canon = _canonical_cache_key(snip)
            if not canon or canon in seen:
                continue
            snip_checks = resolve_snippet_batch_checks(snip, _SNIPPET_SECURITY_CHECKS, include_security_checks=group_sec)
            want_exec = _executed_ast_checks_for_request(snip_checks, snip)
            all_sec_cached = not group_sec or all(
                (e := sec_cache.get(canonical_ast_cache_key_for_check(canon, c, True, True, False, None)))
                is not None and c in e.executed_checks
                for c in want_exec
            )
            if canon in lex_cache and canon in insp_cache and canon in sym_cache and all_sec_cached:
                continue
            req_id = f"snip:{len(snip_requests)}"
            seen[canon] = (req_id, snip, want_exec, group_sec)
            snip_requests.append({
                "id": req_id, "source": snip, "checks": snip_checks,
                "options": {"require_inline_mod": True, "check_sealed_unit_markers": True, "skip_cfg_test": False},
            })
    combined = rs_requests + snip_requests + extra_reqs
    if not combined:
        if need_rs:
            _store_rs_batch_results(snap, {}, rs_seen, rs_requests, mark_full_done=(rs_crate_ids is None))
        return
    results = sys.modules["verifier.rust_audit"].run_ex_guard_audit_batch(combined, repo_root=snap.resolved_root)
    if need_rs:
        _store_rs_batch_results(snap, results, rs_seen, rs_requests, mark_full_done=(rs_crate_ids is None))
    for canon, (req_id, snip, want_exec, group_sec) in seen.items():
        item = results.get(req_id)
        if not item:
            continue
        raw_lex = item.get("lex")
        if isinstance(raw_lex, dict):
            lex_cache[canon] = (snip, raw_lex)  # type: ignore[assignment]
            mc = raw_lex.get("masked_code")
            if isinstance(mc, str):
                lex_cache.setdefault(_canonical_cache_key(mc), ("masked", snip, raw_lex))  # type: ignore[arg-type]
        raw_insp = item.get("exercise_inspect")
        if isinstance(raw_insp, dict):
            insp_cache[canon] = raw_insp
        raw_sym = item.get("symbol_index")
        if isinstance(raw_sym, dict):
            sym_cache[canon] = raw_sym  # type: ignore[assignment]
        if group_sec:
            dict_findings = [f for f in item.get("findings", []) if isinstance(f, dict)]
            store_ast_findings_by_check(
                sec_cache, canon, dict_findings, want_exec,
                require_inline_mod=True, check_sealed_unit_markers=True, skip_cfg_test=False, crate_id=None,
            )
            if not (isinstance(raw_insp, dict) and raw_insp.get("cfg_test_spans")):
                store_ast_findings_by_check(
                    sec_cache, canon, dict_findings, want_exec,
                    require_inline_mod=True, check_sealed_unit_markers=True, skip_cfg_test=True, crate_id=None,
                )
    for req_id, (canon, checks_tuple, skip_cfg_test, crate_id) in extra_meta.items():
        item = results.get(req_id)
        if item:
            store_ast_findings_by_check(
                sec_cache,
                canon,
                [f for f in item.get("findings", []) if isinstance(f, dict)],
                checks_tuple,
                require_inline_mod=False,
                check_sealed_unit_markers=True,
                skip_cfg_test=skip_cfg_test,
                crate_id=crate_id,
            )


@functools.lru_cache(maxsize=2048)
def _lex_rust2024_standalone(code: str) -> RustLexResult:
    results = sys.modules["verifier.rust_audit"].run_ex_guard_audit_batch(
        [{"id": "lex:0", "source": code, "checks": ["lex"]}]
    )
    raw_lex = results.get("lex:0", {}).get("lex")
    if isinstance(raw_lex, dict):
        return _decode_lex_result(code, raw_lex)
    return RustLexResult(source=code, masked_code=code, comment_spans=(), literal_spans=(), attr_spans=())
