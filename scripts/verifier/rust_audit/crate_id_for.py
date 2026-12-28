"""Submodule `crate_id_for` for `verifier.rust_audit`."""

from __future__ import annotations

import functools
import pathlib
import sys
import weakref
from typing import Dict, List, Mapping, Optional, Sequence, Tuple
from verifier.snapshot import RUST_WORKSPACE_ROOTS, RepoSnapshot, get_active_snapshot, snapshot_rel_posix

from .rust_comment_span import (
    RustCommentSpan, RustLexResult, RustSymbolIndex, compute_line_ranges,
)
from .ast_cache import (
    _AstFindingsCacheEntry, _build_offset_shifter,
    _shift_spans, canonical_ast_cache_key_for_check, store_ast_findings_by_check,
)
from .check_profiles import (
    mask_typestate_allow_lines, needs_safety_check, needs_slsa_gate_check,
    resolve_rs_batch_checks, resolve_snippet_batch_checks,
)
from .close_snapshot_audit import (
    _decode_item_symbols, _decode_lex_result, _decode_symbol_index,
    run_ex_guard_audit_batch,
)


def _canonical_cache_key(code: str) -> str:
    """Normalize trailing newlines so `block.body` and `block.body + '\\n'` share cache entries."""
    return code.rstrip("\r\n")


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
        if len(parts) < 3 or parts[0] not in RUST_WORKSPACE_ROOTS:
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
        resolved_root = repo_root.resolve()
        resolved_file = rs_path.resolve()
        rel = pathlib.PurePosixPath(snapshot_rel_posix(resolved_file, resolved_root))
    except ValueError:
        return None
    if len(rel.parts) < 3 or rel.parts[0] not in RUST_WORKSPACE_ROOTS:
        return None
    cur = resolved_file.parent
    while cur != resolved_root and cur.parent != cur:
        if (cur / "Cargo.toml").is_file():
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
    "safety", "verifier", "typestate", "jwt", "ct_helpers", "mac_verifier_ct", "ffi_audit",
    "auth_extractor", "session_auth", "provenance", "from_request_parts", "blocking_in_async",
    "typestate_builder_option", "token_issuer_secret", "invariant_zeroize_guard",
    "app_state_and_order_by", "primitive_policy_enums", "ttl_store_hygiene", "prod_panics",
    "stack_buf_zeroize", "level11_traceparent", "level11_empty_signer", "level11_vault_xor",
    "level11_slsa_gate", "canonical_ed25519_key", "newtype_privacy", "safe_raw_ptr_write",
    "discarded_audit_log", "anti_golfing",
)


_RS_ONLY_AST_CHECKS: Tuple[str, ...] = (
    "api_guard_calls",
    "safe_unsafe_fn_trampoline",
    "contains_key_before_insert",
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
    extra: set[str] = set()
    if "level11_slsa_gate" not in ast_checks and not needs_slsa_gate_check(source):
        extra.add("level11_slsa_gate")
    if "safety" not in ast_checks and not needs_safety_check(source):
        extra.add("safety")
    return ast_checks | extra if extra else ast_checks


def _make_masked_self_lex(lex_res: RustLexResult) -> RustLexResult:
    return RustLexResult(
        source=lex_res.masked_code,
        masked_code=lex_res.masked_code,
        comment_spans=(),
        literal_spans=(),
        attr_spans=lex_res.attr_spans,
        _line_ranges=lex_res._line_ranges,
    )


def _blank_spans_preserving_newlines(text: str, spans: Sequence[Tuple[int, int]]) -> str:
    chars = list(text)
    for start, end in spans:
        for idx in range(start, end):
            if chars[idx] not in ("\n", "\r"):
                chars[idx] = " "
    return "".join(chars)


def _populate_cfg_test_stripped_cache(
    orig_text: str,
    decoded_lex: Optional[RustLexResult],
    raw_insp: Dict[str, object],
    lex_by_text: Dict[str, RustLexResult],
    insp_by_text: Dict[str, Dict[str, object]],
) -> None:
    """Derive and cache `strip_cfg_test_via_audit` lex/inspect entries in memory with zero extra IPC.

    Does NOT mirror raw-text AST findings under the `#[cfg(test)]`-stripped key so raw and
    stripped AST cache entries remain strictly isolated by `skip_cfg_test`.
    """
    raw_spans = raw_insp.get("cfg_test_spans", [])
    if not isinstance(raw_spans, list) or not raw_spans:
        return
    n = len(orig_text)
    spans: List[Tuple[int, int]] = []
    for pair in raw_spans:
        if isinstance(pair, list) and len(pair) >= 2:
            s = max(0, min(int(pair[0]), n))
            e = max(s, min(int(pair[1]), n))
            if e > s:
                spans.append((s, e))
    if not spans:
        return
    stripped_text = _blank_spans_preserving_newlines(orig_text, spans)
    stripped_canon = _canonical_cache_key(stripped_text)
    if decoded_lex is not None:
        stripped_masked = _blank_spans_preserving_newlines(decoded_lex.masked_code, spans)
        stripped_lex = RustLexResult(
            source=stripped_text,
            masked_code=stripped_masked,
            comment_spans=tuple(
                cs for cs in decoded_lex.comment_spans
                if all(cs.end <= s or cs.start >= e for s, e in spans)
            ),
            literal_spans=tuple(
                ls for ls in decoded_lex.literal_spans
                if all(ls[1] <= s or ls[0] >= e for s, e in spans)
            ),
            attr_spans=tuple(
                ats for ats in decoded_lex.attr_spans
                if all(ats[1] <= s or ats[0] >= e for s, e in spans)
            ),
            _line_ranges=decoded_lex._line_ranges,
        )
        lex_by_text.setdefault(stripped_canon, stripped_lex)
        lex_by_text.setdefault(
            _canonical_cache_key(stripped_masked),
            _make_masked_self_lex(stripped_lex),
        )
    stripped_insp = dict(raw_insp)
    stripped_insp["cfg_test_spans"] = []
    stripped_insp["inline_cfg_test_lines"] = 0
    insp_by_text.setdefault(stripped_canon, stripped_insp)


def _strip_doc_only_exemptions(
    orig_text: str,
    decoded_lex: RustLexResult,
) -> Optional[Tuple[str, RustLexResult, List[Tuple[int, int]]]]:
    """Mirror `_strip_rust_file_exemptions` for doc/comment-only lines without extra IPC."""
    if "compile_fail" not in orig_text and "// ❌" not in orig_text:
        return None
    raw_lines = orig_text.splitlines()
    masked_lines = decoded_lex.masked_code.splitlines()
    doc_lines: set[int] = set()
    in_cf = False
    f_ch, f_len = "", 0
    for i, line in enumerate(raw_lines):
        stripped = line.lstrip()
        is_doc = stripped.startswith(("///", "//!"))
        doc_body = stripped[3:] if is_doc else ""
        if in_cf:
            if is_doc:
                doc_lines.add(i)
                b = doc_body.lstrip()
                if b.startswith(f_ch * f_len) and b[f_len:].strip() == "":
                    in_cf = False
                continue
            in_cf = False
        if is_doc:
            b = doc_body.lstrip()
            if b.startswith(("```", "~~~")):
                ch = b[0]
                n = len(b) - len(b.lstrip(ch))
                info = b[n:].lower()
                if n >= 3 and "compile_fail" in info:
                    in_cf, f_ch, f_len = True, ch, n
                    doc_lines.add(i)
                    continue
        m_line = masked_lines[i] if i < len(masked_lines) else line
        if "// ❌" in line and m_line.strip() == "":
            doc_lines.add(i)
    if not doc_lines:
        return None
    out_raw = ["" if i in doc_lines else line for i, line in enumerate(raw_lines)]
    out_masked = ["" if i in doc_lines else line for i, line in enumerate(masked_lines)]
    doc_text = "\n".join(out_raw)
    doc_masked = "\n".join(out_masked)
    removed_ranges: List[Tuple[int, int]] = []
    pos = 0
    for i, raw_with_end in enumerate(orig_text.splitlines(keepends=True)):
        has_cr = raw_with_end.endswith("\r\n")
        line_len = len(raw_with_end) - (2 if has_cr else (1 if raw_with_end.endswith(("\n", "\r")) else 0))
        if i in doc_lines and line_len > 0:
            removed_ranges.append((pos, pos + line_len))
        if has_cr:
            removed_ranges.append((pos + line_len, pos + line_len + 1))
        pos += len(raw_with_end)
    shift = _build_offset_shifter(removed_ranges, len(doc_text))
    shifted_comments = tuple(
        RustCommentSpan(ns, ne, cs.line_no, cs.col_start, cs.end_line_no, cs.col_end, doc_text[ns:ne], cs.is_block, cs.in_attr)
        for cs in decoded_lex.comment_spans
        for ns, ne in ((shift(cs.start), shift(cs.end)),) if ne > ns
    )
    shifted_literals = tuple((ns, ne) for s, e in decoded_lex.literal_spans for ns, ne in ((shift(s), shift(e)),) if ne > ns)
    shifted_attrs = tuple((ns, ne) for s, e in decoded_lex.attr_spans for ns, ne in ((shift(s), shift(e)),) if ne > ns)
    doc_lex = RustLexResult(doc_text, doc_masked, shifted_comments, shifted_literals, shifted_attrs)
    return doc_text, doc_lex, removed_ranges


def _populate_comment_stripped_lex_cache(
    orig_text: str,
    decoded_lex: RustLexResult,
    lex_by_text: Dict[str, RustLexResult],
) -> None:
    """Derive and cache `strip_line_comments(orig_text)` lex results in memory with zero extra IPC."""
    if not decoded_lex.comment_spans:
        return
    out: List[str] = []
    removed_ranges: List[Tuple[int, int]] = []
    pos = 0
    for cspan in decoded_lex.comment_spans:
        if cspan.start > pos:
            out.append(orig_text[pos : cspan.start])
        if cspan.is_block:
            nl_count = cspan.text.count("\n")
            repl = ("\n" * nl_count) if nl_count else " "
            out.append(repl)
            repl_len = len(repl)
        else:
            repl_len = 0
        if cspan.start + repl_len < cspan.end:
            removed_ranges.append((cspan.start + repl_len, cspan.end))
        pos = cspan.end
    if pos < len(orig_text):
        out.append(orig_text[pos:])
    stripped_text = "".join(out)
    stripped_canon = _canonical_cache_key(stripped_text)
    if stripped_canon in lex_by_text:
        return
    shift = _build_offset_shifter(removed_ranges, len(stripped_text))
    shifted_literals = tuple(
        (ns, ne)
        for s, e in decoded_lex.literal_spans
        for ns, ne in ((shift(s), shift(e)),)
        if ne > ns
    )
    shifted_attrs = tuple(
        (ns, ne)
        for s, e in decoded_lex.attr_spans
        for ns, ne in ((shift(s), shift(e)),)
        if ne > ns
    )
    stripped_masked = _blank_spans_preserving_newlines(stripped_text, shifted_literals)
    stripped_lex = RustLexResult(
        source=stripped_text,
        masked_code=stripped_masked,
        comment_spans=(),
        literal_spans=shifted_literals,
        attr_spans=shifted_attrs,
    )
    lex_by_text.setdefault(stripped_canon, stripped_lex)
    lex_by_text.setdefault(
        _canonical_cache_key(stripped_masked),
        _make_masked_self_lex(stripped_lex),
    )


def _build_rs_batch_requests(
    snap: RepoSnapshot,
    crate_ids: Optional[Sequence[str]] = None,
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
        rs_checks = resolve_rs_batch_checks(snap.rel_posix(rs_path), cid, text, _RS_BATCH_CHECKS)
        if entry_key in seen_entries:
            existing_req = req_by_id[seen_entries[entry_key][0]]
            existing_checks = existing_req["checks"]
            if isinstance(existing_checks, list):
                existing_set = set(existing_checks)
                for chk in rs_checks:
                    if chk not in existing_set:
                        existing_checks.append(chk)
                        existing_set.add(chk)
        else:
            req_id = f"rs:{len(requests)}"
            seen_entries[entry_key] = (req_id, text)
            req: Dict[str, object] = {
                "id": req_id, "source": text, "checks": list(rs_checks),
                "options": {"require_inline_mod": False, "check_sealed_unit_markers": True, "skip_cfg_test": True},
            }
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
    checks_by_id: Dict[str, List[str]] = {
        str(r["id"]): list(r.get("checks", ()))  # type: ignore[arg-type]
        for r in (requests or ()) if isinstance(r.get("checks"), list)
    }
    for (canon, cid), (req_id, orig_text) in seen_entries.items():
        item = results.get(req_id)
        if not item:
            continue
        raw_lex = item.get("lex")
        decoded_lex: Optional[RustLexResult] = None
        if isinstance(raw_lex, dict):
            decoded_lex = _decode_lex_result(orig_text, raw_lex)
            lex_by_text.setdefault(canon, decoded_lex)
            lex_by_text.setdefault(_canonical_cache_key(decoded_lex.masked_code), _make_masked_self_lex(decoded_lex))
            _populate_comment_stripped_lex_cache(orig_text, decoded_lex, lex_by_text)
        raw_insp = item.get("exercise_inspect")
        if isinstance(raw_insp, dict):
            insp_by_text.setdefault(canon, raw_insp)
            if decoded_lex is not None:
                insp_by_text.setdefault(_canonical_cache_key(decoded_lex.masked_code), raw_insp)
        raw_sym = item.get("symbol_index")
        if isinstance(raw_sym, dict):
            sym_by_text.setdefault(canon, _decode_symbol_index(raw_sym))
        raw_findings = item.get("findings", [])
        findings_list = [f for f in raw_findings if isinstance(f, dict)]
        req_checks = checks_by_id.get(req_id)
        exec_checks = (
            _executed_ast_checks_for_request(req_checks, orig_text)
            if req_checks is not None
            else _AST_CHECK_SET
        )
        store_ast_findings_by_check(
            sec_by_key, canon, findings_list, exec_checks,
            require_inline_mod=False, check_sealed_unit_markers=True, skip_cfg_test=True, crate_id=cid,
        )
        if isinstance(raw_insp, dict):
            _populate_cfg_test_stripped_cache(
                orig_text, decoded_lex, raw_insp, lex_by_text, insp_by_text,
            )
        if decoded_lex is not None:
            doc_entry = _strip_doc_only_exemptions(orig_text, decoded_lex)
            if doc_entry is not None:
                doc_text, doc_lex, removed = doc_entry
                doc_canon = _canonical_cache_key(doc_text)
                lex_by_text.setdefault(doc_canon, doc_lex)
                lex_by_text.setdefault(_canonical_cache_key(doc_lex.masked_code), _make_masked_self_lex(doc_lex))
                if canon in sym_by_text:
                    sym_by_text.setdefault(doc_canon, sym_by_text[canon])
                store_ast_findings_by_check(
                    sec_by_key, doc_canon, findings_list, exec_checks,
                    require_inline_mod=False, check_sealed_unit_markers=True, skip_cfg_test=True, crate_id=cid,
                )
                if isinstance(raw_insp, dict):
                    doc_insp = dict(raw_insp)
                    doc_insp["cfg_test_spans"] = _shift_spans(raw_insp.get("cfg_test_spans", []), removed, len(doc_text))
                    insp_by_text.setdefault(doc_canon, doc_insp)
                    insp_by_text.setdefault(_canonical_cache_key(doc_lex.masked_code), doc_insp)
                    _populate_cfg_test_stripped_cache(
                        doc_text, doc_lex, doc_insp, lex_by_text, insp_by_text,
                    )
    if mark_full_done:
        _SNAPSHOT_RS_BATCH_DONE.add(snap)


def _ensure_snapshot_rs_batch(snap: RepoSnapshot) -> None:
    """Batch-lex, inspect, and AST-audit all `.rs` files in `snap` with ONE `ex-guard-audit` call."""
    if snap in _SNAPSHOT_RS_BATCH_DONE:
        return
    requests, seen_entries = _build_rs_batch_requests(snap)
    results = (
        sys.modules["verifier.rust_audit"].run_ex_guard_audit_batch(
            requests, repo_root=snap.resolved_root
        )
        if requests
        else {}
    )
    _store_rs_batch_results(snap, results, seen_entries, requests)


def prewarm_snapshot_snippets(
    snap: RepoSnapshot,
    snippets: Sequence[str],
    *,
    include_security_checks: bool = True,
    include_rs_files: bool = True,
    structural_only_snippets: Sequence[str] = (),
    rs_crate_ids: Optional[Sequence[str]] = None,
) -> None:
    """Batch-audit and batch-lex workspace `.rs` files (optional) and Markdown Rust snippets."""
    need_rs = include_rs_files and snap not in _SNAPSHOT_RS_BATCH_DONE
    rs_requests, rs_seen = (
        _build_rs_batch_requests(snap, crate_ids=rs_crate_ids) if need_rs else ([], {})
    )
    lex_cache = _SNAPSHOT_LEX_CACHE.setdefault(snap, {})
    insp_cache = _SNAPSHOT_EXERCISE_CACHE.setdefault(snap, {})
    sym_cache = _SNAPSHOT_SYMBOL_INDEX_CACHE.setdefault(snap, {})
    sec_cache = _SNAPSHOT_AST_FINDINGS_CACHE.setdefault(snap, {})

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
    combined = rs_requests + snip_requests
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
            decoded_lex = _decode_lex_result(snip, raw_lex)
            lex_cache[canon] = decoded_lex
            lex_cache.setdefault(_canonical_cache_key(decoded_lex.masked_code), _make_masked_self_lex(decoded_lex))
            _populate_comment_stripped_lex_cache(snip, decoded_lex, lex_cache)
        raw_insp = item.get("exercise_inspect")
        if isinstance(raw_insp, dict):
            insp_cache[canon] = raw_insp
        raw_sym = item.get("symbol_index")
        if isinstance(raw_sym, dict):
            sym_cache[canon] = _decode_symbol_index(raw_sym)
        if group_sec:
            dict_findings = [f for f in item.get("findings", []) if isinstance(f, dict)]
            store_ast_findings_by_check(
                sec_cache, canon, dict_findings, want_exec,
                require_inline_mod=True, check_sealed_unit_markers=True, skip_cfg_test=False, crate_id=None,
            )
            if "cfg(" not in snip and not (isinstance(raw_insp, dict) and raw_insp.get("cfg_test_spans")):
                store_ast_findings_by_check(
                    sec_cache, canon, dict_findings, want_exec,
                    require_inline_mod=True, check_sealed_unit_markers=True, skip_cfg_test=True, crate_id=None,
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
