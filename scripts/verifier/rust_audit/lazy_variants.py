"""Lazy on-demand derived text variants (comment-stripped, cfg_test-stripped, doc-exempt) for `verifier.rust_audit`."""

from __future__ import annotations

import weakref
from typing import Dict, List, Optional, Sequence, Tuple

from verifier.snapshot import RepoSnapshot, get_active_snapshot

from .ast_cache import (
    _AstFindingsCacheEntry,
    _build_offset_shifter,
    _shift_spans,
    store_ast_findings_by_check,
)
from .rust_comment_span import RustCommentSpan, RustLexResult, RustSymbolIndex

_SNAPSHOT_LAZY_VARIANTS: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[str, Tuple[object, ...]]]" = (
    weakref.WeakKeyDictionary()
)
_SNAPSHOT_RAW_RS_META: "weakref.WeakKeyDictionary[RepoSnapshot, Dict[str, Tuple[Optional[str], List[Dict[str, object]], frozenset[str]]]]" = (
    weakref.WeakKeyDictionary()
)


def _canonical_cache_key(code: str) -> str:
    """Normalize trailing newlines so `block.body` and `block.body + '\\n'` share cache entries."""
    return code.rstrip("\r\n")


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
    """Derive and cache `strip_cfg_test_via_audit` lex/inspect entries in memory with zero extra IPC."""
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
        (ns, ne) for s, e in decoded_lex.literal_spans for ns, ne in ((shift(s), shift(e)),) if ne > ns
    )
    shifted_attrs = tuple(
        (ns, ne) for s, e in decoded_lex.attr_spans for ns, ne in ((shift(s), shift(e)),) if ne > ns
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


def register_comment_stripped_variant(orig_text: str, decoded_lex: RustLexResult, stripped_text: str) -> None:
    """Register a lazy comment-stripped lex cache entry in O(1) for the active snapshot."""
    snap = get_active_snapshot()
    if snap is None or not decoded_lex.comment_spans:
        return
    stripped_canon = _canonical_cache_key(stripped_text)
    _SNAPSHOT_LAZY_VARIANTS.setdefault(snap, {}).setdefault(
        stripped_canon, ("comment", orig_text, decoded_lex)
    )


def register_cfg_test_stripped_variant(orig_text: str, stripped_text: str) -> None:
    """Register a lazy `#[cfg(test)]`-stripped cache entry in O(1) for the active snapshot."""
    snap = get_active_snapshot()
    if snap is None:
        return
    stripped_canon = _canonical_cache_key(stripped_text)
    _SNAPSHOT_LAZY_VARIANTS.setdefault(snap, {}).setdefault(
        stripped_canon, ("cfg_test", orig_text)
    )


def register_doc_exemption_variant(orig_text: str, doc_text: str) -> None:
    """Register a lazy doc-only-exemption-stripped cache entry in O(1) for the active snapshot."""
    snap = get_active_snapshot()
    if snap is None:
        return
    doc_canon = _canonical_cache_key(doc_text)
    _SNAPSHOT_LAZY_VARIANTS.setdefault(snap, {}).setdefault(
        doc_canon, ("doc_exempt", orig_text)
    )


def materialize_lazy_variant(
    snap: RepoSnapshot,
    canon: str,
    lex_by_text: Dict[str, RustLexResult],
    insp_by_text: Dict[str, Dict[str, object]],
    sym_by_text: Dict[str, RustSymbolIndex],
    sec_by_key: Dict[Tuple[str, bool, bool, bool, Optional[str]], _AstFindingsCacheEntry],
) -> bool:
    """Materialize and memoize a lazily registered derived text variant on first cache query."""
    lazy_map = _SNAPSHOT_LAZY_VARIANTS.get(snap)
    if not lazy_map:
        return False
    recipe = lazy_map.pop(canon, None)
    if recipe is None:
        return False
    kind = recipe[0]
    if kind == "comment":
        orig_text, decoded_lex = recipe[1], recipe[2]
        _populate_comment_stripped_lex_cache(orig_text, decoded_lex, lex_by_text)  # type: ignore[arg-type]
        return canon in lex_by_text
    if kind == "cfg_test":
        orig_text = recipe[1]
        orig_canon = _canonical_cache_key(orig_text)  # type: ignore[arg-type]
        if orig_canon not in lex_by_text and orig_canon in lazy_map:
            materialize_lazy_variant(snap, orig_canon, lex_by_text, insp_by_text, sym_by_text, sec_by_key)
        raw_insp = insp_by_text.get(orig_canon)
        if raw_insp is None:
            return False
        _populate_cfg_test_stripped_cache(
            orig_text, lex_by_text.get(orig_canon), raw_insp, lex_by_text, insp_by_text,  # type: ignore[arg-type]
        )
        return canon in lex_by_text or canon in insp_by_text
    if kind == "doc_exempt":
        orig_text = recipe[1]
        orig_canon = _canonical_cache_key(orig_text)  # type: ignore[arg-type]
        decoded_lex = lex_by_text.get(orig_canon)
        if decoded_lex is None:
            return False
        doc_entry = _strip_doc_only_exemptions(orig_text, decoded_lex)  # type: ignore[arg-type]
        if doc_entry is None:
            return False
        doc_text, doc_lex, removed = doc_entry
        doc_canon = _canonical_cache_key(doc_text)
        lex_by_text.setdefault(doc_canon, doc_lex)
        lex_by_text.setdefault(_canonical_cache_key(doc_lex.masked_code), _make_masked_self_lex(doc_lex))
        if orig_canon in sym_by_text:
            sym_by_text.setdefault(doc_canon, sym_by_text[orig_canon])
        raw_meta = _SNAPSHOT_RAW_RS_META.get(snap, {}).get(orig_canon)
        if raw_meta is not None:
            cid, findings_list, exec_checks = raw_meta
            store_ast_findings_by_check(
                sec_by_key, doc_canon, findings_list, exec_checks,
                require_inline_mod=False, check_sealed_unit_markers=True, skip_cfg_test=True, crate_id=cid,
            )
        raw_insp = insp_by_text.get(orig_canon)
        if isinstance(raw_insp, dict):
            doc_insp = dict(raw_insp)
            doc_insp["cfg_test_spans"] = _shift_spans(raw_insp.get("cfg_test_spans", []), removed, len(doc_text))
            insp_by_text.setdefault(doc_canon, doc_insp)
            insp_by_text.setdefault(_canonical_cache_key(doc_lex.masked_code), doc_insp)
        return doc_canon == canon
    return False
