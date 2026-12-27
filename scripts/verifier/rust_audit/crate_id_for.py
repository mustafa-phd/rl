"""Submodule `crate_id_for` for `verifier.rust_audit`."""

from __future__ import annotations

import bisect
import functools
import pathlib
import sys
import weakref
from typing import Dict, List, Mapping, Optional, Sequence, Tuple
from verifier.snapshot import RepoSnapshot, get_active_snapshot

from .rust_comment_span import (
    RustCommentSpan, RustConstSymbol, RustLexResult, RustMacroSymbol, RustModSymbol,
    RustSymbolIndex, RustUseSymbol, compute_line_ranges,
)
from .close_snapshot_audit import (
    _decode_crate_attrs, _decode_fn_symbols, _decode_lex_result, _decode_struct_symbols,
    _decode_type_and_trait_symbols, _iter_dict_list, _opt_str, _str_tuple,
    run_ex_guard_audit_batch,
)


def _decode_item_symbols(
    raw: Mapping[str, object],
) -> Tuple[
    Tuple[RustConstSymbol, ...],
    Tuple[RustModSymbol, ...],
    Tuple[RustUseSymbol, ...],
    Tuple[RustMacroSymbol, ...],
]:
    consts = tuple(
        RustConstSymbol(
            name=str(e.get("name", "")),
            kind=str(e.get("kind", "const")),
            visibility=str(e.get("visibility", "private")),
            ty=str(e.get("ty", "")),
            expr=str(e.get("expr", "")),
            start_line=int(e.get("start_line", 1)),
            end_line=int(e.get("end_line", 1)),
            is_deprecated=bool(e.get("is_deprecated", False)),
            has_global_allocator=bool(e.get("has_global_allocator", False)),
            in_cfg_test=bool(e.get("in_cfg_test", False)),
            in_fn_body=bool(e.get("in_fn_body", False)),
            in_trait_or_trait_impl=bool(e.get("in_trait_or_trait_impl", False)),
        )
        for e in _iter_dict_list(raw, "consts")
    )
    mods = tuple(
        RustModSymbol(
            name=str(e.get("name", "")),
            visibility=str(e.get("visibility", "private")),
            start_line=int(e.get("start_line", 1)),
            end_line=int(e.get("end_line", 1)),
            is_inline=bool(e.get("is_inline", False)),
            forbids_unsafe=bool(e.get("forbids_unsafe", False)),
            path_attr=_opt_str(e.get("path_attr")),
            has_cfg_not_test=bool(e.get("has_cfg_not_test", False)),
            is_deprecated=bool(e.get("is_deprecated", False)),
            in_cfg_test=bool(e.get("in_cfg_test", False)),
            in_fn_body=bool(e.get("in_fn_body", False)),
        )
        for e in _iter_dict_list(raw, "mods")
    )
    uses = tuple(
        RustUseSymbol(
            visibility=str(e.get("visibility", "private")),
            start_line=int(e.get("start_line", 1)),
            end_line=int(e.get("end_line", 1)),
            tree=str(e.get("tree", "")),
            imported_names=_str_tuple(e.get("imported_names")),
            in_cfg_test=bool(e.get("in_cfg_test", False)),
            in_fn_body=bool(e.get("in_fn_body", False)),
        )
        for e in _iter_dict_list(raw, "uses")
    )
    macros = tuple(
        RustMacroSymbol(
            name=str(e.get("name", "")),
            start_line=int(e.get("start_line", 1)),
            end_line=int(e.get("end_line", 1)),
            is_exported=bool(e.get("is_exported", False)),
            is_deprecated=bool(e.get("is_deprecated", False)),
            in_cfg_test=bool(e.get("in_cfg_test", False)),
            in_fn_body=bool(e.get("in_fn_body", False)),
        )
        for e in _iter_dict_list(raw, "macros")
    )
    return consts, mods, uses, macros


def _decode_symbol_index(raw: Mapping[str, object]) -> RustSymbolIndex:
    enums, traits, impls, type_aliases = _decode_type_and_trait_symbols(raw)
    consts, mods, uses, macros = _decode_item_symbols(raw)
    return RustSymbolIndex(
        parse_ok=bool(raw.get("parse_ok", False)),
        crate_attrs=_decode_crate_attrs(raw.get("crate_attrs")),
        functions=_decode_fn_symbols(raw),
        structs=_decode_struct_symbols(raw),
        enums=enums,
        traits=traits,
        impls=impls,
        type_aliases=type_aliases,
        consts=consts,
        mods=mods,
        uses=uses,
        macros=macros,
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
        line_ranges=compute_line_ranges(code),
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
        rel_posix = snap._rel_posix(rs_path)
        if rel_posix is None:
            cache[rs_path] = None
            return None
        parts = rel_posix.split("/")
        if len(parts) < 3 or parts[0] not in ("examples", "exercises"):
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
        rel = resolved_file.relative_to(resolved_root)
    except ValueError:
        return None
    if len(rel.parts) < 3 or rel.parts[0] not in ("examples", "exercises"):
        return None
    cur = resolved_file.parent
    while cur != resolved_root and cur.parent != cur:
        if (cur / "Cargo.toml").is_file():
            rel_dir = cur.relative_to(resolved_root)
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


_SNAPSHOT_AST_FINDINGS_CACHE: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[Tuple[str, bool, bool, bool, Optional[str]], List[Dict[str, object]]]]" = (
    weakref.WeakKeyDictionary()
)


_SNIPPET_SECURITY_CHECKS: Tuple[str, ...] = (
    "safety", "verifier", "typestate", "jwt", "ct_helpers", "mac_verifier_ct", "ffi_audit",
    "auth_extractor", "session_auth", "provenance", "from_request_parts", "blocking_in_async",
    "typestate_builder_option", "token_issuer_secret", "invariant_zeroize_guard",
    "app_state_and_order_by", "primitive_policy_enums", "ttl_store_hygiene", "prod_panics",
    "stack_buf_zeroize", "level11_traceparent", "level11_empty_signer", "level11_vault_xor",
    "level11_slsa_gate", "canonical_ed25519_key",
)


_RS_BATCH_CHECKS: Tuple[str, ...] = ("lex", "exercise_inspect", "symbol_index") + _SNIPPET_SECURITY_CHECKS


def _make_masked_self_lex(lex_res: RustLexResult) -> RustLexResult:
    return RustLexResult(
        source=lex_res.masked_code,
        masked_code=lex_res.masked_code,
        comment_spans=(),
        literal_spans=(),
        attr_spans=lex_res.attr_spans,
        line_ranges=lex_res.line_ranges,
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
    findings_list: List[Dict[str, object]],
    cid: Optional[str],
    lex_by_text: Dict[str, RustLexResult],
    insp_by_text: Dict[str, Dict[str, object]],
    sec_by_key: Dict[Tuple[str, bool, bool, bool, Optional[str]], List[Dict[str, object]]],
) -> None:
    """Derive and cache `strip_cfg_test_via_audit` entries in memory with zero extra IPC."""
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
            line_ranges=decoded_lex.line_ranges,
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
    sec_by_key.setdefault((stripped_canon, False, True, True, cid), findings_list)
    sec_by_key.setdefault((stripped_canon, False, True, True, None), findings_list)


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
    doc_lex = RustLexResult(doc_text, doc_masked, shifted_comments, shifted_literals, shifted_attrs, compute_line_ranges(doc_text))
    return doc_text, doc_lex, removed_ranges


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


def _ensure_snapshot_rs_batch(snap: RepoSnapshot) -> None:
    """Batch-lex, inspect, and AST-audit all `.rs` files in `snap` with ONE `ex-guard-audit` call."""
    if snap in _SNAPSHOT_LEX_CACHE:
        return
    lex_by_text: Dict[str, RustLexResult] = {}
    insp_by_text: Dict[str, Dict[str, object]] = {}
    sym_by_text: Dict[str, RustSymbolIndex] = {}
    sec_by_key = _SNAPSHOT_AST_FINDINGS_CACHE.setdefault(snap, {})
    requests: List[Dict[str, object]] = []
    seen_entries: Dict[Tuple[str, Optional[str]], Tuple[str, str]] = {}
    rs_checks = list(_RS_BATCH_CHECKS)
    for rs_path in snap.rs_files:
        text = snap.read_text(rs_path)
        canon = _canonical_cache_key(text)
        cid = crate_id_for_rs_path(rs_path, snap.resolved_root)
        entry_key = (canon, cid)
        if entry_key in seen_entries:
            continue
        req_id = f"rs:{len(requests)}"
        seen_entries[entry_key] = (req_id, text)
        req: Dict[str, object] = {
            "id": req_id,
            "source": text,
            "checks": rs_checks,
            "options": {
                "require_inline_mod": False,
                "check_sealed_unit_markers": True,
                "skip_cfg_test": True,
            },
        }
        if cid is not None:
            req["crate_id"] = cid
        requests.append(req)
    if requests:
        results = sys.modules["verifier.rust_audit"].run_ex_guard_audit_batch(requests, repo_root=snap.resolved_root)
        for (canon, cid), (req_id, orig_text) in seen_entries.items():
            item = results.get(req_id)
            if not item:
                continue
            raw_lex = item.get("lex")
            decoded_lex: Optional[RustLexResult] = None
            if isinstance(raw_lex, dict):
                decoded_lex = _decode_lex_result(orig_text, raw_lex)
                lex_by_text.setdefault(canon, decoded_lex)
                lex_by_text.setdefault(
                    _canonical_cache_key(decoded_lex.masked_code),
                    _make_masked_self_lex(decoded_lex),
                )
            raw_insp = item.get("exercise_inspect")
            if isinstance(raw_insp, dict):
                insp_by_text.setdefault(canon, raw_insp)
            raw_sym = item.get("symbol_index")
            if isinstance(raw_sym, dict):
                sym_by_text.setdefault(canon, _decode_symbol_index(raw_sym))
            raw_findings = item.get("findings", [])
            findings_list = [f for f in raw_findings if isinstance(f, dict)]
            sec_by_key[(canon, False, True, True, cid)] = findings_list
            sec_by_key.setdefault((canon, False, True, True, None), findings_list)
            if isinstance(raw_insp, dict):
                _populate_cfg_test_stripped_cache(
                    orig_text,
                    decoded_lex,
                    raw_insp,
                    findings_list,
                    cid,
                    lex_by_text,
                    insp_by_text,
                    sec_by_key,
                )
            if decoded_lex is not None:
                doc_entry = _strip_doc_only_exemptions(orig_text, decoded_lex)
                if doc_entry is not None:
                    doc_text, doc_lex, removed = doc_entry
                    doc_canon = _canonical_cache_key(doc_text)
                    lex_by_text.setdefault(doc_canon, doc_lex)
                    lex_by_text.setdefault(
                        _canonical_cache_key(doc_lex.masked_code),
                        _make_masked_self_lex(doc_lex),
                    )
                    if canon in sym_by_text:
                        sym_by_text.setdefault(doc_canon, sym_by_text[canon])
                    sec_by_key.setdefault((doc_canon, False, True, True, cid), findings_list)
                    sec_by_key.setdefault((doc_canon, False, True, True, None), findings_list)
                    if isinstance(raw_insp, dict):
                        doc_insp = dict(raw_insp)
                        doc_insp["cfg_test_spans"] = _shift_spans(
                            raw_insp.get("cfg_test_spans", []), removed, len(doc_text)
                        )
                        insp_by_text.setdefault(doc_canon, doc_insp)
                        _populate_cfg_test_stripped_cache(
                            doc_text,
                            doc_lex,
                            doc_insp,
                            findings_list,
                            cid,
                            lex_by_text,
                            insp_by_text,
                            sec_by_key,
                        )
    _SNAPSHOT_LEX_CACHE[snap] = lex_by_text
    _SNAPSHOT_EXERCISE_CACHE[snap] = insp_by_text
    _SNAPSHOT_SYMBOL_INDEX_CACHE[snap] = sym_by_text


def prewarm_snapshot_snippets(
    snap: RepoSnapshot,
    snippets: Sequence[str],
    *,
    include_security_checks: bool = True,
) -> None:
    """Batch-audit and batch-lex a collection of Markdown Rust snippets in ONE `ex-guard-audit` call."""
    _ensure_snapshot_rs_batch(snap)
    lex_cache = _SNAPSHOT_LEX_CACHE[snap]
    insp_cache = _SNAPSHOT_EXERCISE_CACHE[snap]
    sym_cache = _SNAPSHOT_SYMBOL_INDEX_CACHE[snap]
    sec_cache = _SNAPSHOT_AST_FINDINGS_CACHE.setdefault(snap, {})

    checks = ["lex", "exercise_inspect", "symbol_index"]
    if include_security_checks:
        checks.extend(_SNIPPET_SECURITY_CHECKS)

    requests: List[Dict[str, object]] = []
    seen: Dict[str, Tuple[str, str]] = {}
    for snip in snippets:
        if not snip:
            continue
        canon = _canonical_cache_key(snip)
        if not canon or canon in seen:
            continue
        if (
            canon in lex_cache
            and canon in insp_cache
            and canon in sym_cache
            and (not include_security_checks or (canon, True, True, False, None) in sec_cache)
        ):
            continue
        req_id = f"snip:{len(requests)}"
        seen[canon] = (req_id, snip)
        requests.append(
            {
                "id": req_id,
                "source": snip,
                "checks": checks,
                "options": {
                    "require_inline_mod": True,
                    "check_sealed_unit_markers": True,
                    "skip_cfg_test": False,
                },
            }
        )
    if not requests:
        return
    results = sys.modules["verifier.rust_audit"].run_ex_guard_audit_batch(requests, repo_root=snap.resolved_root)
    for canon, (req_id, snip) in seen.items():
        item = results.get(req_id)
        if not item:
            continue
        raw_lex = item.get("lex")
        if isinstance(raw_lex, dict):
            decoded_lex = _decode_lex_result(snip, raw_lex)
            lex_cache[canon] = decoded_lex
            lex_cache.setdefault(
                _canonical_cache_key(decoded_lex.masked_code),
                _make_masked_self_lex(decoded_lex),
            )
        raw_insp = item.get("exercise_inspect")
        if isinstance(raw_insp, dict):
            insp_cache[canon] = raw_insp
        raw_sym = item.get("symbol_index")
        if isinstance(raw_sym, dict):
            sym_cache[canon] = _decode_symbol_index(raw_sym)
        if include_security_checks:
            raw_findings = item.get("findings", [])
            sec_cache[(canon, True, True, False, None)] = [
                f for f in raw_findings if isinstance(f, dict)
            ]


@functools.lru_cache(maxsize=2048)
def _lex_rust2024_standalone(code: str) -> RustLexResult:
    results = sys.modules["verifier.rust_audit"].run_ex_guard_audit_batch(
        [{"id": "lex:0", "source": code, "checks": ["lex"]}]
    )
    item = results.get("lex:0", {})
    raw_lex = item.get("lex")
    if isinstance(raw_lex, dict):
        return _decode_lex_result(code, raw_lex)
    return RustLexResult(
        source=code,
        masked_code=code,
        comment_spans=(),
        literal_spans=(),
        attr_spans=(),
        line_ranges=compute_line_ranges(code),
    )
