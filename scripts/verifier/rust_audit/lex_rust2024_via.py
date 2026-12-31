"""Submodule `lex_rust2024_via` for `verifier.rust_audit`."""

from __future__ import annotations

import sys

import functools
import pathlib
from typing import Dict, List, Optional, Sequence, Tuple, Union
from verifier.snapshot import get_active_snapshot, snapshot_read_text

from .rust_comment_span import (
    RustCrateAttrs, RustLexResult, RustSymbolIndex, _EMPTY_SYMBOL_INDEX, compute_line_ranges,
)
from .ast_cache import (
    _AstFindingsCacheEntry,
    _LEGACY_SECURITY_CHECK_KINDS,
    _filter_cached_findings,
    canonical_ast_cache_key_for_check,
    store_ast_findings_by_check,
)
from .close_snapshot_audit import (
    _FALLBACK_WORKERS,
    _LIVE_WORKERS,
    _SNAPSHOT_WORKERS,
    run_ex_guard_audit_batch,
)
from .crate_id_for import (
    _RS_ONLY_AST_CHECKS, _SNAPSHOT_AST_FINDINGS_CACHE, _SNAPSHOT_EXERCISE_CACHE,
    _SNAPSHOT_LEX_CACHE, _SNAPSHOT_RS_BATCH_DONE, _SNAPSHOT_SYMBOL_INDEX_CACHE,
    _SNIPPET_SECURITY_CHECKS, _adapt_lex_result, _canonical_cache_key, _decode_symbol_index,
    _ensure_snapshot_rs_batch, _lex_rust2024_standalone, _make_masked_self_lex,
    _materialize_snapshot_lazy_variant, _resolve_cached_lex, crate_id_for_rs_path,
    register_cfg_test_stripped_variant,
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
        canon = _canonical_cache_key(code)
        lex_cache = _SNAPSHOT_LEX_CACHE.get(snap)
        if lex_cache is not None and (cached := _resolve_cached_lex(lex_cache, canon)) is not None:  # type: ignore[arg-type]
            return _adapt_lex_result(cached, code)
        if _materialize_snapshot_lazy_variant(snap, canon):
            lex_cache = _SNAPSHOT_LEX_CACHE.get(snap)
            if lex_cache is not None and (cached := _resolve_cached_lex(lex_cache, canon)) is not None:  # type: ignore[arg-type]
                return _adapt_lex_result(cached, code)
        if snap not in _SNAPSHOT_RS_BATCH_DONE:
            _ensure_snapshot_rs_batch(snap)
            lex_cache = _SNAPSHOT_LEX_CACHE[snap]
            if (cached := _resolve_cached_lex(lex_cache, canon)) is not None:  # type: ignore[arg-type]
                return _adapt_lex_result(cached, code)
        if lex_cache is None:
            lex_cache = _SNAPSHOT_LEX_CACHE.setdefault(snap, {})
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
        canon = _canonical_cache_key(code)
        insp_cache = _SNAPSHOT_EXERCISE_CACHE.get(snap)
        if insp_cache is not None and (cached := insp_cache.get(canon)) is not None:
            return cached
        if _materialize_snapshot_lazy_variant(snap, canon):
            insp_cache = _SNAPSHOT_EXERCISE_CACHE.get(snap)
            if insp_cache is not None and (cached := insp_cache.get(canon)) is not None:
                return cached
        if snap not in _SNAPSHOT_RS_BATCH_DONE:
            _ensure_snapshot_rs_batch(snap)
            insp_cache = _SNAPSHOT_EXERCISE_CACHE[snap]
            if (cached := insp_cache.get(canon)) is not None:
                return cached
        if insp_cache is None:
            insp_cache = _SNAPSHOT_EXERCISE_CACHE.setdefault(snap, {})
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
        canon = _canonical_cache_key(code)
        sym_cache = _SNAPSHOT_SYMBOL_INDEX_CACHE.get(snap)
        if sym_cache is not None and (cached := sym_cache.get(canon)) is not None:
            if isinstance(cached, dict):
                cached = _decode_symbol_index(cached)
                sym_cache[canon] = cached
            return cached
        if _materialize_snapshot_lazy_variant(snap, canon):
            sym_cache = _SNAPSHOT_SYMBOL_INDEX_CACHE.get(snap)
            if sym_cache is not None and (cached := sym_cache.get(canon)) is not None:
                if isinstance(cached, dict):
                    cached = _decode_symbol_index(cached)
                    sym_cache[canon] = cached
                return cached
        if snap not in _SNAPSHOT_RS_BATCH_DONE:
            _ensure_snapshot_rs_batch(snap)
            sym_cache = _SNAPSHOT_SYMBOL_INDEX_CACHE[snap]
            if (cached := sym_cache.get(canon)) is not None:
                if isinstance(cached, dict):
                    cached = _decode_symbol_index(cached)
                    sym_cache[canon] = cached
                return cached
        if sym_cache is None:
            sym_cache = _SNAPSHOT_SYMBOL_INDEX_CACHE.setdefault(snap, {})
        res = _symbol_index_standalone(code)
        sym_cache[canon] = res
        return res
    return _symbol_index_standalone(code)


def get_rust_symbol_index(path_or_code: Union[pathlib.Path, str]) -> RustSymbolIndex:
    """Return the cached `RustSymbolIndex` for a Rust file path or source string."""
    if isinstance(path_or_code, pathlib.Path):
        snap = get_active_snapshot()
        text = snap.read_text(path_or_code) if snap is not None else snapshot_read_text(path_or_code, encoding="utf-8")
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


def _source_is_cfg_test_free(
    snap: object,
    canon: str,
) -> bool:
    """Return True if cached inspection proves `canon` has no `#[cfg(test)]`/`#[test]` items."""
    insp_cache = _SNAPSHOT_EXERCISE_CACHE.get(snap)  # type: ignore[arg-type]
    if insp_cache is None:
        return False
    insp = insp_cache.get(canon)
    if not isinstance(insp, dict) or insp.get("cfg_test_spans"):
        return False
    return (
        "#[cfg(" not in canon
        and "#[test" not in canon
        and "::test]" not in canon
        and "cfg_attr(" not in canon
    )


def _lookup_snapshot_ast_cache_entry(
    sec_cache: Dict[Tuple[str, bool, bool, bool, Optional[str]], _AstFindingsCacheEntry],
    snap: object,
    canon: str,
    checks: Sequence[str],
    require_inline_mod: bool,
    check_sealed_unit_markers: bool,
    skip_cfg_test: bool,
    crate_id: Optional[str],
) -> Optional[_AstFindingsCacheEntry]:
    """Assemble cached findings strictly from each check's own canonical option key (no cross-option merging)."""
    found_checks: set[str] = set()
    found_findings: List[Dict[str, object]] = []
    checks_by_key: Dict[Tuple[str, bool, bool, bool, Optional[str]], List[str]] = {}
    for chk in checks:
        ckey = canonical_ast_cache_key_for_check(
            canon, chk, require_inline_mod, check_sealed_unit_markers, skip_cfg_test, crate_id
        )
        checks_by_key.setdefault(ckey, []).append(chk)
    cfg_test_free: Optional[bool] = None
    for ckey, bucket_checks in checks_by_key.items():
        entry = sec_cache.get(ckey)
        present: List[str] = []
        if entry is not None:
            present = [c for c in bucket_checks if c in entry.executed_checks]
            if present:
                found_checks.update(present)
                found_findings.extend(_filter_cached_findings(entry.findings, present))
        missing_in_bucket = [c for c in bucket_checks if c not in present]
        if missing_in_bucket:
            if cfg_test_free is None:
                cfg_test_free = _source_is_cfg_test_free(snap, canon)
            if cfg_test_free:
                alt_key = (ckey[0], ckey[1], ckey[2], not ckey[3], ckey[4])
                alt_entry = sec_cache.get(alt_key)
                if alt_entry is not None:
                    alt_present = [c for c in missing_in_bucket if c in alt_entry.executed_checks]
                    if alt_present:
                        found_checks.update(alt_present)
                        found_findings.extend(_filter_cached_findings(alt_entry.findings, alt_present))
    if not found_checks:
        return None
    return _AstFindingsCacheEntry(
        findings=found_findings,
        executed_checks=frozenset(found_checks),
    )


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
        if sec_cache is not None:
            cached_pre = _lookup_snapshot_ast_cache_entry(
                sec_cache, snap, canon, checks,
                require_inline_mod, check_sealed_unit_markers, skip_cfg_test, crate_id,
            )
            if cached_pre is not None and set(checks).issubset(cached_pre.executed_checks):
                return _filter_cached_findings(cached_pre.findings, checks)
        if _materialize_snapshot_lazy_variant(snap, canon):
            sec_cache = _SNAPSHOT_AST_FINDINGS_CACHE.get(snap)
            if sec_cache is not None:
                cached_lazy = _lookup_snapshot_ast_cache_entry(
                    sec_cache, snap, canon, checks,
                    require_inline_mod, check_sealed_unit_markers, skip_cfg_test, crate_id,
                )
                if cached_lazy is not None and set(checks).issubset(cached_lazy.executed_checks):
                    return _filter_cached_findings(cached_lazy.findings, checks)
        if snap not in _SNAPSHOT_RS_BATCH_DONE:
            _ensure_snapshot_rs_batch(snap)
            sec_cache = _SNAPSHOT_AST_FINDINGS_CACHE.get(snap)
        if sec_cache is not None:
            cached = _lookup_snapshot_ast_cache_entry(
                sec_cache, snap, canon, checks,
                require_inline_mod, check_sealed_unit_markers, skip_cfg_test, crate_id,
            )
            if cached is not None:
                if set(checks).issubset(cached.executed_checks):
                    return _filter_cached_findings(cached.findings, checks)
                missing = tuple(c for c in checks if c not in cached.executed_checks)
                metrics = snap.get_cache("_audit_metrics")
                metrics["standalone_ast_misses"] = int(metrics.get("standalone_ast_misses", 0)) + 1
                fetched_missing = list(
                    _audit_ast_checks_standalone(
                        code, missing, require_inline_mod, check_sealed_unit_markers,
                        skip_cfg_test, snap.resolved_root, crate_id,
                        tuple(crate_siblings) if crate_siblings else (),
                    )
                )
                if not crate_siblings:
                    store_ast_findings_by_check(
                        sec_cache, canon, fetched_missing, missing,
                        require_inline_mod=require_inline_mod,
                        check_sealed_unit_markers=check_sealed_unit_markers,
                        skip_cfg_test=skip_cfg_test,
                        crate_id=crate_id,
                    )
                return _filter_cached_findings(list(cached.findings) + fetched_missing, checks)
            if (
                crate_id is None
                and not crate_siblings
                and canon not in _SNAPSHOT_LEX_CACHE.get(snap, {})
                and set(checks).issubset(_SNIPPET_SECURITY_CHECKS)
            ):
                metrics = snap.get_cache("_audit_metrics")
                metrics["standalone_ast_misses"] = int(metrics.get("standalone_ast_misses", 0)) + 1
                fetched = list(
                    _audit_ast_checks_standalone(
                        code, _SNIPPET_SECURITY_CHECKS, require_inline_mod,
                        check_sealed_unit_markers, skip_cfg_test, snap.resolved_root, None, (),
                    )
                )
                store_ast_findings_by_check(
                    sec_cache, canon, fetched, _SNIPPET_SECURITY_CHECKS,
                    require_inline_mod=require_inline_mod,
                    check_sealed_unit_markers=check_sealed_unit_markers,
                    skip_cfg_test=skip_cfg_test,
                    crate_id=None,
                )
                return _filter_cached_findings(fetched, checks)
    if snap is not None:
        metrics = snap.get_cache("_audit_metrics")
        metrics["standalone_ast_misses"] = int(metrics.get("standalone_ast_misses", 0)) + 1
    fetched = list(
        _audit_ast_checks_standalone(
            code, tuple(checks), require_inline_mod, check_sealed_unit_markers,
            skip_cfg_test, repo_root, crate_id,
            tuple(crate_siblings) if crate_siblings else (),
        )
    )
    if snap is not None and not crate_siblings and _CACHED_AST_CHECKS.issuperset(checks):
        sec_cache = _SNAPSHOT_AST_FINDINGS_CACHE.setdefault(snap, {})
        store_ast_findings_by_check(
            sec_cache, canon, fetched, checks,
            require_inline_mod=require_inline_mod,
            check_sealed_unit_markers=check_sealed_unit_markers,
            skip_cfg_test=skip_cfg_test,
            crate_id=crate_id,
        )
    return fetched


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
    orig_lex = _resolve_cached_lex(lex_cache, _canonical_cache_key(orig_text))  # type: ignore[arg-type]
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
    stripped = "".join(chars)
    register_cfg_test_stripped_variant(code, stripped)
    return stripped


def count_inline_cfg_test_lines_via_audit(code: str) -> int:
    """Return the number of distinct lines covered by inline `#[cfg(test)]` items via `ex-guard-audit`."""
    if not code or "cfg" not in code or "test" not in code:
        return 0
    insp = inspect_exercise_via_audit(code)
    val = insp.get("inline_cfg_test_lines", 0)
    return int(val) if isinstance(val, int) else 0


def detach_inherited_audit_workers() -> None:
    """Fork-pool child initializer: detach inherited worker pipes without killing parent workers."""
    workers = list(_LIVE_WORKERS)
    _LIVE_WORKERS.clear()
    _SNAPSHOT_WORKERS.clear()
    _FALLBACK_WORKERS.clear()
    for worker in workers:
        proc, worker.proc = worker.proc, None
        if proc is not None:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass


def prewarm_extra_audit_inputs(
    snap: object,
    structural_snippets: Sequence[str],
    ast_requests: Sequence[Tuple[str, Tuple[str, ...], bool, Optional[str]]],
) -> None:
    """Batch-prewarm structural drill literals and extra AST check/option pairs in ONE IPC call."""
    lex_cache = _SNAPSHOT_LEX_CACHE.setdefault(snap, {})  # type: ignore[arg-type]
    insp_cache = _SNAPSHOT_EXERCISE_CACHE.setdefault(snap, {})  # type: ignore[arg-type]
    sym_cache = _SNAPSHOT_SYMBOL_INDEX_CACHE.setdefault(snap, {})  # type: ignore[arg-type]
    sec_cache = _SNAPSHOT_AST_FINDINGS_CACHE.setdefault(snap, {})  # type: ignore[arg-type]
    batch_reqs: List[Dict[str, object]] = []
    struct_meta: Dict[str, Tuple[str, str]] = {}
    seen_struct: set[str] = set()
    for snip in structural_snippets:
        canon = _canonical_cache_key(snip) if snip else ""
        if not canon or canon in seen_struct or (canon in lex_cache and canon in insp_cache and canon in sym_cache):
            continue
        seen_struct.add(canon)
        req_id = f"exstruct:{len(batch_reqs)}"
        struct_meta[req_id] = (canon, snip)
        batch_reqs.append({
            "id": req_id, "source": snip, "checks": ["lex", "exercise_inspect", "symbol_index"],
            "options": {"require_inline_mod": True, "check_sealed_unit_markers": True, "skip_cfg_test": False},
        })
    grouped_ast: Dict[Tuple[str, bool, Optional[str]], Tuple[str, List[str]]] = {}
    for code, checks, skip_cfg_test, crate_id in ast_requests:
        if not code or not checks:
            continue
        canon = _canonical_cache_key(code)
        cached = _lookup_snapshot_ast_cache_entry(sec_cache, snap, canon, checks, False, True, skip_cfg_test, crate_id)
        missing = [c for c in checks if cached is None or c not in cached.executed_checks]
        if not missing:
            continue
        bucket = grouped_ast.setdefault((canon, skip_cfg_test, crate_id), (code, []))[1]
        for chk in missing:
            if chk not in bucket:
                bucket.append(chk)
    ast_meta: Dict[str, Tuple[str, Tuple[str, ...], bool, Optional[str]]] = {}
    for (canon, skip_cfg_test, crate_id), (code, checks_list) in grouped_ast.items():
        req_id = f"exast:{len(batch_reqs)}"
        ast_meta[req_id] = (canon, tuple(checks_list), skip_cfg_test, crate_id)
        req: Dict[str, object] = {
            "id": req_id, "source": code, "checks": checks_list,
            "options": {"require_inline_mod": False, "check_sealed_unit_markers": True, "skip_cfg_test": skip_cfg_test},
        }
        if crate_id is not None:
            req["crate_id"] = crate_id
        batch_reqs.append(req)
    if not batch_reqs:
        return
    results = sys.modules["verifier.rust_audit"].run_ex_guard_audit_batch(
        batch_reqs, repo_root=getattr(snap, "resolved_root", None)
    )
    for req_id, (canon, snip) in struct_meta.items():
        item = results.get(req_id)
        if not item:
            continue
        if isinstance(raw_lex := item.get("lex"), dict):
            lex_cache[canon] = (snip, raw_lex)  # type: ignore[assignment]
            if isinstance(mc := raw_lex.get("masked_code"), str):
                lex_cache.setdefault(_canonical_cache_key(mc), ("masked", snip, raw_lex))  # type: ignore[arg-type]
        if isinstance(raw_insp := item.get("exercise_inspect"), dict):
            insp_cache[canon] = raw_insp
        if isinstance(raw_sym := item.get("symbol_index"), dict):
            sym_cache[canon] = raw_sym  # type: ignore[assignment]
    for req_id, (canon, checks_tuple, skip_cfg_test, crate_id) in ast_meta.items():
        item = results.get(req_id)
        if item:
            store_ast_findings_by_check(
                sec_cache, canon, [f for f in item.get("findings", []) if isinstance(f, dict)],
                checks_tuple, require_inline_mod=False, check_sealed_unit_markers=True,
                skip_cfg_test=skip_cfg_test, crate_id=crate_id,
            )
