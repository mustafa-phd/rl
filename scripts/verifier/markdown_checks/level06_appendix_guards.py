"""Appendix anti-regression security guards for Level 6 lessons 01, 01b, 01c, 02, 06, and 07."""

from __future__ import annotations

import re
from typing import List, Sequence

from verifier.core import CodeBlock, extract_all_fn_bodies, find_struct_pub_fields, mask_spans
from verifier.rust_audit import lex_rust2024_via_audit

from .helpers.level06_appendix_helpers import has_raw_otp_eq as _has_raw_otp_eq_impl
from .helpers.level06_appendix_helpers import reachable_fn_body_spans

_LOGIN_FN_RE = re.compile(r"\bfn\s+login\s*(?:<[^>]*>)?\s*\(")
_STEP_UP_FN_RE = re.compile(r"\bfn\s+step_up\s*(?:<[^>]*>)?\s*\(")
_BOOL_PARAM_RE = re.compile(r":[^,)]*\bbool\b")
_RAW_FROZEN_BOOL_RE = re.compile(r"\bfrozen\s*:\s*bool\b")
_RAW_ACTOR_ADMIN_BOOL_RE = re.compile(
    r"\bstruct\s+Actor\s*(?:<[^>]*>)?(?:\s+where\b[^{;]*)?\s*\{[^}]*\badmin\s*:\s*bool\b"
)
_L06_07_PROOF_STRUCTS = ("NonRootContainer", "TenantProof", "SupplyChainProof", "HardenedRelease")
_L06_07_PROOF_STRUCT_SET = frozenset(_L06_07_PROOF_STRUCTS)
_VERIFY_FN_RE = re.compile(r"\bfn\s+verify\s*(?:<[^>]*>)?\s*\(")
_JPEG_SOF_CALL_RE = re.compile(r"\b(?:parse_jpeg_sof|scan_jpeg_sof|jpeg_sof_dims)\s*\(")
_JPEG_SOF_FN_SHADOW_RE = re.compile(r"\bfn\s+(?:parse_jpeg_sof|scan_jpeg_sof|jpeg_sof_dims)\b")
_JPEG_SOF_CLOSURE_SHADOW_RE = re.compile(
    r"\blet\s+(?:mut\s+)?(?:parse_jpeg_sof|scan_jpeg_sof|jpeg_sof_dims)\s*=\s*\|"
)
_PNG_4BYTE_PREFIX_RE = re.compile(
    r'b"\\x89PNG"(?!.*\\r\\n\\x1a\\n)|&\s*[A-Za-z_][A-Za-z0-9_]*\s*\[\s*\.\.\s*4\s*\]\s*==\s*b"\\x89PNG"'
)
_OTP_CONV = r"(?:\s*\.\s*(?:as_bytes|as_str)\s*\(\s*\))?"
_OTP_TARGET = r"(?:self\.(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+)|expected_otp)"
_RAW_OTP_EQ_RE = re.compile(
    rf"&?\bself\.(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+)(?:\[\.\.\])?{_OTP_CONV}\s*(?:==|!=)\s*(?:&?\*?[A-Za-z_][A-Za-z0-9_]*{_OTP_CONV})(?!\s*\.\s*len\s*\()"
    rf"|&?\*?[A-Za-z_][A-Za-z0-9_]*{_OTP_CONV}\s*(?:==|!=)\s*&?\bself\.(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+)(?:\[\.\.\])?{_OTP_CONV}(?!\s*\.\s*len\s*\()"
    rf"|&?\bexpected_otp(?:\[\.\.\])?{_OTP_CONV}\s*(?:==|!=)\s*&?\*?[A-Za-z_][A-Za-z0-9_]*{_OTP_CONV}"
    rf"|&?\*?[A-Za-z_][A-Za-z0-9_]*{_OTP_CONV}\s*(?:==|!=)\s*&?\bexpected_otp(?:\[\.\.\])?{_OTP_CONV}"
    rf"|\b{_OTP_TARGET}(?:\[\.\.\])?{_OTP_CONV}\s*\.\s*(?:eq|ne)\s*\("
    rf"|\.\s*(?:eq|ne)\s*\(\s*&?\s*{_OTP_TARGET}\b"
    rf"|\b(?:(?:core|std)::cmp::)?PartialEq::(?:eq|ne)\s*\([^;)]*\b{_OTP_TARGET}\b"
)
_RAW_OTP_ALLOWED_RHS = frozenset({"true", "false", "None", "0", "Self"})
_UNAUTH_ACTOR_TID_CTOR_RE = re.compile(
    r"\bpub(?:\s*\([^)]*\))?\s+fn\s+actor\s*(?:<[^>]*>)?\s*\([^)]*\btid\s*:\s*u64\b"
)
_VALIDATE_UPLOAD_DELEGATE_RE = re.compile(r"\bvalidate_image_upload(?:_with_limits)?\s*\(")
_CLASSIFY_TSV_CELL_FN_RE = re.compile(r"\bfn\s+classify_tsv_cell\s*(?:<[^(){};]*>)?\s*\(")
_INDIRECT_DISCARD_STMT_RE = re.compile(
    r"\blet\s+(?:mut\s+)?_[A-Za-z0-9_]*\s*(?::[^=;{}]*)?=\s*[^;{}]*;|\bdrop\s*\([^;{}]*\)\s*;"
    r"|\b[A-Za-z_][A-Za-z0-9_]*\s*\.\s*(?:ok|err|is_ok|is_err|is_some|is_none)\s*\(\s*\)\s*;"
)
_LET_BINDING_STMT_RE = re.compile(r"\blet\s+(?:mut\s+)?([^=;{}]+)=\s*[^;{}]*;")
_WRAPPER_PREFIX_RE = re.compile(
    r"(?:(?:[A-Za-z_][A-Za-z0-9_]*::)*(?:Some|Ok|Err|Box::new)\s*\(|&(?:\s*mut)?|\*|(?:[A-Za-z_][A-Za-z0-9_]*::)+)\s*$"
)


def _mask_comment_spans(code: str, comment_spans: Sequence[object]) -> str:
    return mask_spans(code, ((s.start, s.end) for s in comment_spans))  # type: ignore[attr-defined]


def _slice_enclosing_block_tail(masked: str, start: int) -> str:
    depth, pos, n = 0, start, len(masked)
    while pos < n:
        ch = masked[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            if depth == 0:
                return masked[start:pos]
            depth -= 1
        pos += 1
    return masked[start:]


def _unwrap_call_prefix(prefix: str) -> str:
    cur = prefix.rstrip()
    while True:
        nxt = _WRAPPER_PREFIX_RE.sub("", cur).rstrip()
        if nxt == cur and cur.endswith("(") and not re.search(r"\bdrop\s*\($", cur):
            before = cur[:-1].rstrip()
            if not before or before[-1] in "=(,;,{&|" or re.search(r"\breturn$", before):
                nxt = before
        if nxt == cur:
            return cur
        cur = nxt


def _tail_uses_any_binding(tail: str, live_bindings: List[str]) -> bool:
    cleaned = _INDIRECT_DISCARD_STMT_RE.sub(" ", tail)
    while True:
        removed = False
        for m in _LET_BINDING_STMT_RE.finditer(cleaned):
            pat_vars = [i for i in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", m.group(1).split(":", 1)[0]) if i not in ("Some", "Ok", "Err", "mut", "ref")]
            if pat_vars and not any(re.search(rf"\b{re.escape(v)}\b", cleaned[m.end():]) for v in pat_vars):
                cleaned = cleaned[:m.start()] + " " + cleaned[m.end():]
                removed = True
                break
        if not removed:
            break
    return any(re.search(rf"\b{re.escape(b)}\b", cleaned) for b in live_bindings)


def _call_result_is_discarded(masked: str, match: re.Match[str]) -> bool:
    """Return True if the call at `match` is discarded directly or indirectly via `_`/`drop`/unused binding."""
    stmt_start = max(masked.rfind(";", 0, match.start()), masked.rfind("{", 0, match.start()), masked.rfind("}", 0, match.start()))
    prefix = masked[stmt_start + 1 : match.start()]
    if re.search(r"\bfn\s+$", prefix):
        return True
    unwrapped = _unwrap_call_prefix(prefix)
    if re.search(r"\bdrop\s*\($", unwrapped):
        return True
    bindings: List[str] = []
    m_let = re.search(r"\blet\s+(?:mut\s+)?([^=;{}]+)=$", unwrapped)
    if m_let:
        pat = m_let.group(1).split(":", 1)[0]
        bindings = [i for i in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", pat) if i not in ("Some", "Ok", "Err", "mut", "ref")]
        if bindings and all(i.startswith("_") for i in bindings):
            return True
    depth, pos = 1, match.end()
    while pos < len(masked) and depth > 0:
        depth += 1 if masked[pos] == "(" else (-1 if masked[pos] == ")" else 0)
        pos += 1
    tail_after = re.sub(r"^(?:\s|\)|\?|\.\s*(?:ok|err|is_ok|is_err|is_some|is_none)\s*\(\s*\))+", "", masked[pos:])
    if tail_after.startswith(";") and not re.search(r"(?:\blet\s+|=$|\breturn$|\b(?:if|while|match)\b|\|\||&&|[(,])", unwrapped):
        return True
    live_bindings = [b for b in bindings if not b.startswith("_")]
    if live_bindings:
        semi = masked.find(";", pos)
        if semi != -1 and not _tail_uses_any_binding(_slice_enclosing_block_tail(masked, semi + 1), live_bindings):
            return True
    return False


def validate_upload_uses_sof_result(code: str) -> bool:
    """Return True if a SOF parser call inside `validate_upload` is used rather than discarded or shadowed."""
    masked = lex_rust2024_via_audit(code).masked_code
    bodies = extract_all_fn_bodies(masked, "validate_upload")
    if not bodies or _JPEG_SOF_CLOSURE_SHADOW_RE.search(masked) or any(_JPEG_SOF_FN_SHADOW_RE.search(b) for b in bodies):
        return False
    if "level_06_web_security::injection" in masked and any(
        not _call_result_is_discarded(b, m) for b in bodies for m in _VALIDATE_UPLOAD_DELEGATE_RE.finditer(b)
    ):
        return True
    return any(not _call_result_is_discarded(b, m) for b in bodies for m in _JPEG_SOF_CALL_RE.finditer(b))


def verify_l06_04_upload_anti_regressions(
    rel_posix: str, line_no: int, code: str, errors: List[str], *, masked_code: str | None = None,
) -> None:
    """Reject local `jpeg_sof_dims` closure/fn shadowing and 4-byte PNG prefix checks in Lesson 6.4."""
    masked = masked_code if masked_code is not None else lex_rust2024_via_audit(code).masked_code
    if _JPEG_SOF_CLOSURE_SHADOW_RE.search(masked) or any(_JPEG_SOF_FN_SHADOW_RE.search(b) for b in extract_all_fn_bodies(masked, "validate_upload")):
        errors.append(f"{rel_posix}:{line_no}: level06-snippet-security lint: `validate_upload` must not shadow `jpeg_sof_dims`/`parse_jpeg_sof`/`scan_jpeg_sof` with a local closure or nested function")
    if _PNG_4BYTE_PREFIX_RE.search(code):
        errors.append(f"{rel_posix}:{line_no}: level06-snippet-security lint: PNG upload validation must check the full 8-byte signature (`\\x89PNG\\r\\n\\x1a\\n`), not only a 4-byte `b\"\\x89PNG\"` prefix")


_COOKIE_OCTET_GUARD_RE = re.compile(r"0x21\s*\|\s*0x23\.\.=0x2[Bb]\s*\|\s*0x2[Dd]\.\.=0x39\s*\|\s*0x3[Cc]\.\.=0x5[Bb]\s*\|\s*0x5[Dd]\.\.=0x7[Ee]")
_COOKIE_OCTET_BROAD_RANGE_RE = re.compile(r"0x21\s*\.\.=\s*0x7[Ee]")
_TSV_FULL_SCAN_RE = re.compile(r"\.chars\(\)\.find\s*\(")
_RFC6265_FORBIDDEN_OCTET_BYTES = frozenset({ord(":"), ord('"'), ord(","), ord(";"), ord("\\")})
_CLOSURE_PARAM_PREFIX_RE = re.compile(r"^\s*\|[^|;(){}]+\|")
_NEG_BYTE_STR_CONTAINS_RE = re.compile(r'!\s*b"((?:\\.|[^"\\])*)"\s*\.\s*contains\s*\(\s*&?\s*\*?[A-Za-z_][A-Za-z0-9_]*\s*\)')
_NEG_RAW_BYTE_STR_CONTAINS_RE = re.compile(r'!\s*br(#*)"(.*?)"\1\s*\.\s*contains\s*\(\s*&?\s*\*?[A-Za-z_][A-Za-z0-9_]*\s*\)', re.DOTALL)
_BYTE_LIT_PATTERN = r"b'(?:\\x[0-9A-Fa-f]{2}|\\.|[^'\\])'|0[xX][0-9A-Fa-f]+(?:_?u8)?|\b[0-9]+(?:_?u8)?\b"
_BYTE_LIT_RE = re.compile(_BYTE_LIT_PATTERN)
_NE_BYTE_LEFT_RE = re.compile(rf"\*?[A-Za-z_][A-Za-z0-9_]*\s*!=\s*({_BYTE_LIT_PATTERN})")
_NE_BYTE_RIGHT_RE = re.compile(rf"({_BYTE_LIT_PATTERN})\s*!=\s*\*?[A-Za-z_][A-Za-z0-9_]*")
_NEG_MATCHES_BYTE_RE = re.compile(r"!\s*matches!\s*\(\s*\*?[A-Za-z_][A-Za-z0-9_]*\s*,\s*([^)]+)\)")
_NEG_SLICE_CONTAINS_RE = re.compile(r"!\s*&?\s*\[([^\]]+)\]\s*\.\s*contains\s*\(\s*&?\s*\*?[A-Za-z_][A-Za-z0-9_]*\s*\)")


def _skip_rust_literal_or_comment(code: str, pos: int) -> int:
    """Advance past a Rust string/byte/char literal or block comment starting at `pos`."""
    n = len(code)
    if code.startswith("/*", pos):
        end = code.find("*/", pos + 2)
        return n if end == -1 else end + 2
    # Raw string or raw byte string: r#"..."# / br#"..."#
    raw_start = pos + 2 if code.startswith("br", pos) else (pos + 1 if code.startswith("r", pos) else -1)
    if raw_start != -1 and (pos == 0 or not (code[pos - 1].isalnum() or code[pos - 1] == "_")):
        j = raw_start
        while j < n and code[j] == "#":
            j += 1
        if j < n and code[j] == '"':
            closing = '"' + "#" * (j - raw_start)
            end = code.find(closing, j + 1)
            return n if end == -1 else end + len(closing)
    # Byte string b"..." or normal string "..."
    if code.startswith('b"', pos) or code[pos] == '"':
        j = pos + (2 if code.startswith('b"', pos) else 1)
        while j < n:
            if code[j] == "\\":
                j += 2
            elif code[j] == '"':
                return j + 1
            else:
                j += 1
        return n
    # Byte char literal b'...'
    if code.startswith("b'", pos):
        j = pos + 2
        if j < n and code[j] == "\\":
            j += 2
        while j < n and code[j] != "'":
            j += 1
        return j + 1 if j < n else n
    # Rust char literal '...' (must leave lifetime tokens like 'a or 'static untouched)
    if code[pos] == "'" and pos + 1 < n:
        if code[pos + 1] == "\\":
            j = pos + 2
            if j < n and code[j] == "u" and j + 1 < n and code[j + 1] == "{":
                close_brace = code.find("}", j + 2)
                if close_brace != -1 and close_brace + 1 < n and code[close_brace + 1] == "'":
                    return close_brace + 2
            elif j < n and code[j] == "x":
                if j + 3 < n and code[j + 3] == "'":
                    return j + 4
            elif j + 1 < n and code[j + 1] == "'":
                return j + 2
        elif pos + 2 < n and code[pos + 1] not in ("'", "\n", "\r") and code[pos + 2] == "'":
            return pos + 3
    return pos


def _extract_cookie_octet_predicate(code: str, range_start: int, range_end: int) -> str:
    """Return only the byte-validation predicate expression enclosing `code[range_start:range_end]`."""
    n, stmt_start, stmt_end, brace_depth = len(code), 0, len(code), 0
    paren_stack: list[int] = []
    enclosing_parens: list[tuple[int, int]] = []
    target_brace_depth: int | None = None
    i = 0
    while i < n:
        nxt = _skip_rust_literal_or_comment(code, i)
        if nxt != i:
            i = nxt
            continue
        ch = code[i]
        if i <= range_start and ch in ";{}":
            stmt_start = i + 1
            if ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
        elif i >= range_end:
            if target_brace_depth is None:
                target_brace_depth = brace_depth
            if ch == "{" :
                brace_depth += 1
            elif ch == "}":
                if brace_depth == target_brace_depth:
                    stmt_end = min(stmt_end, i)
                    break
                brace_depth = max(0, brace_depth - 1)
            elif ch == ";" and brace_depth == target_brace_depth:
                stmt_end = min(stmt_end, i)
                break
        if ch == "(":
            paren_stack.append(i)
        elif ch == ")" and paren_stack:
            open_pos = paren_stack.pop()
            if open_pos < range_start and i >= range_end:
                enclosing_parens.append((open_pos, i))
        i += 1

    for open_pos, close_pos in enclosing_parens:
        if open_pos < stmt_start or close_pos > stmt_end:
            continue
        inner = code[open_pos + 1 : close_pos]
        m_closure = _CLOSURE_PARAM_PREFIX_RE.match(inner)
        if m_closure:
            return inner[m_closure.end() :]

    return code[stmt_start:stmt_end]


def _decode_rust_byte_string(raw: str) -> set[int]:
    """Decode Rust byte-string literal escapes (`\\\"`, `\\\\`, `\\xHH`, etc.) into byte values."""
    out: set[int] = set()
    i = 0
    n = len(raw)
    escapes = {'"': ord('"'), "\\": ord("\\"), "'": ord("'"), "n": 10, "r": 13, "t": 9, "0": 0}
    while i < n:
        if raw[i] == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt == "x" and i + 3 < n:
                try:
                    out.add(int(raw[i + 2 : i + 4], 16))
                    i += 4
                    continue
                except ValueError:
                    pass
            if nxt in escapes:
                out.add(escapes[nxt])
                i += 2
                continue
        out.add(ord(raw[i]))
        i += 1
    return out


def _parse_rust_byte_literal(tok: str) -> int | None:
    """Parse a Rust byte char literal (`b':'`, `b'\\\\'`, `b'\\x3a'`) or integer literal into 0..=255."""
    s = tok.strip()
    if s.startswith("b'") and s.endswith("'") and len(s) >= 4:
        decoded = _decode_rust_byte_string(s[2:-1])
        return next(iter(decoded)) if len(decoded) == 1 else None
    cleaned = re.sub(r"_?u8$", "", s)
    try:
        val = int(cleaned, 16) if cleaned.lower().startswith("0x") else int(cleaned, 10)
    except ValueError:
        return None
    return val if 0 <= val <= 0xFF else None


def _fn_has_bool_param(code: str, fn_re: re.Pattern[str]) -> bool:
    """Return True if any function matching `fn_re` declares a `: bool` parameter inside balanced `(...)`."""
    n = len(code)
    for m in fn_re.finditer(code):
        depth, pos = 1, m.end()
        while pos < n and depth > 0:
            nxt = _skip_rust_literal_or_comment(code, pos)
            if nxt != pos:
                pos = nxt
                continue
            depth += (1 if code[pos] == "(" else (-1 if code[pos] == ")" else 0))
            pos += 1
        if _BOOL_PARAM_RE.search(code[m.end() : max(m.end(), pos - 1)]):
            return True
    return False


def _has_logical_or_disjunction(expr: str) -> bool:
    """Return True if `expr` contains `||` or bitwise `|` disjunction outside literals/comments, `!(...)`, and `matches!(...)`."""
    n, i, neg_depth, matches_depth = len(expr), 0, 0, 0
    neg_stack: List[bool] = []
    matches_stack: List[bool] = []
    while i < n:
        nxt = _skip_rust_literal_or_comment(expr, i)
        if nxt != i:
            i = nxt
            continue
        ch = expr[i]
        if ch == "(":
            before = expr[:i].rstrip()
            is_neg = before.endswith("!")
            is_matches = before.endswith("matches!")
            neg_stack.append(is_neg)
            matches_stack.append(is_matches)
            neg_depth += int(is_neg)
            matches_depth += int(is_matches)
        elif ch == ")" and neg_stack:
            neg_depth = max(0, neg_depth - int(neg_stack.pop()))
            matches_depth = max(0, matches_depth - int(matches_stack.pop()))
        elif expr.startswith("||", i) and neg_depth == 0:
            return True
        elif ch == "|" and neg_depth == 0 and matches_depth == 0:
            if not (i + 1 < n and expr[i + 1] == "|") and not (i > 0 and expr[i - 1] == "|"):
                return True
        i += 1
    return False


def _predicate_excludes_forbidden_cookie_octets(predicate: str) -> bool:
    """Return True if `predicate` explicitly excludes all 5 forbidden RFC 6265 cookie octets."""
    if "//" in predicate or "/*" in predicate:
        predicate = _mask_comment_spans(predicate, lex_rust2024_via_audit(predicate).comment_spans)
    if _has_logical_or_disjunction(predicate):
        return False
    excluded: set[int] = set()
    for m in _NEG_BYTE_STR_CONTAINS_RE.finditer(predicate):
        excluded.update(_decode_rust_byte_string(m.group(1)))
    for m in _NEG_RAW_BYTE_STR_CONTAINS_RE.finditer(predicate):
        excluded.update(ord(c) for c in m.group(2))
    for pattern in (_NE_BYTE_LEFT_RE, _NE_BYTE_RIGHT_RE):
        for m in pattern.finditer(predicate):
            val = _parse_rust_byte_literal(m.group(1))
            if val is not None:
                excluded.add(val)
    for pattern in (_NEG_MATCHES_BYTE_RE, _NEG_SLICE_CONTAINS_RE):
        for m in pattern.finditer(predicate):
            for lit in _BYTE_LIT_RE.finditer(m.group(1)):
                val = _parse_rust_byte_literal(lit.group(0))
                if val is not None:
                    excluded.add(val)
    return _RFC6265_FORBIDDEN_OCTET_BYTES.issubset(excluded)


def verify_l06_01c_cookie_octet(
    rel_posix: str, rust_blocks: Sequence[CodeBlock], has_headings: bool, errors: List[str],
) -> None:
    """Enforce RFC 6265 `cookie-octet` allowlist (excluding `:`) in Lesson 6.1c `rot`/`rotate_or_revoke`."""
    found_rot = False
    for block in rust_blocks:
        lex = lex_rust2024_via_audit(block.body)
        rot_m = re.search(r"\bfn\s+(rot|rotate_or_revoke)\b", lex.masked_code)
        if not rot_m:
            continue
        found_rot = True
        if not _has_strict_cookie_octet_guard(lex.masked_code, _mask_comment_spans(block.body, lex.comment_spans)):
            errors.append(
                f"{rel_posix}:{block.line_no}: level06-snippet-security lint: "
                f"`{rot_m.group(1)}` must validate RFC 6265 `cookie-octet` bytes (`0x21..=0x7E`, "
                "excluding `:`, `\"`, `,`, `;`, `\\`)"
            )
    if has_headings and not found_rot:
        errors.append(f"{rel_posix}:1: level06-snippet-security lint: missing hardened `fn rotate_or_revoke(`/`fn rot(` snippet")


def verify_l06_02_tsv_breakout(
    rel_posix: str, rust_blocks: Sequence[CodeBlock], has_headings: bool, errors: List[str],
) -> None:
    """Enforce full-string mid-cell `\\t`/`\\r`/`\\n` breakout scan in Lesson 6.2 `classify_tsv_cell`."""
    found_tsv = False
    for block in rust_blocks:
        code = lex_rust2024_via_audit(block.body).masked_code
        if not _CLASSIFY_TSV_CELL_FN_RE.search(code):
            continue
        found_tsv = True
        if not _TSV_FULL_SCAN_RE.search(code):
            errors.append(f"{rel_posix}:{block.line_no}: level06-snippet-security lint: `classify_tsv_cell` must scan the entire cell via `.chars().find(...)` for mid-cell `\\t`/`\\r`/`\\n` breakout")
    if has_headings and not found_tsv:
        errors.append(f"{rel_posix}:1: level06-snippet-security lint: missing hardened `classify_tsv_cell` snippet")


def _is_dead_closure_match(masked: str, match_start: int, match_end: int) -> bool:
    stmt_start = max(masked.rfind(";", 0, match_start), masked.rfind("{", 0, match_start), masked.rfind("}", 0, match_start))
    prefix = masked[stmt_start + 1 : match_start]
    if re.search(r"\bdrop\s*\(\s*(?:\(\s*)*\|[^|;{}]*\|", prefix):
        return True
    m_let = re.search(r"\blet\s+(?:mut\s+)?([^=;{}]+)=\s*(?:\(\s*)*\|[^|;{}]*\|", prefix)
    if m_let:
        live = [i for i in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", m_let.group(1).split(":", 1)[0]) if i not in ("mut", "ref") and not i.startswith("_")]
        if not live:
            return True
        semi = masked.find(";", match_end)
        return semi != -1 and not _tail_uses_any_binding(_slice_enclosing_block_tail(masked, semi + 1), live)
    if re.match(r"^\s*(?:\(\s*)*\|[^|;{}]*\|", prefix):
        semi = masked.find(";", match_end)
        return semi != -1 and not re.search(r"\)\s*\(", masked[match_end:semi])
    return False


def _has_strict_cookie_octet_guard(code: str, raw_code: str | None = None) -> bool:
    """Return True if `code` enforces RFC 6265 cookie-octet allowlist (excluding `:`, `"`, `,`, `;`, `\\`)."""
    if raw_code is None:
        lex = lex_rust2024_via_audit(code)
        masked, raw = lex.masked_code, _mask_comment_spans(code, lex.comment_spans)
    else:
        masked, raw = code, raw_code
    reachable_spans = reachable_fn_body_spans(masked, frozenset({"rot", "rotate_or_revoke"}))
    in_scope = lambda pos: reachable_spans is None or any(s <= pos < e for s, e in reachable_spans)
    guard_matches = [m for m in _COOKIE_OCTET_GUARD_RE.finditer(masked) if in_scope(m.start())]
    if guard_matches:
        return all(
            not _is_dead_closure_match(masked, m.start(), m.end())
            and not _has_logical_or_disjunction(_COOKIE_OCTET_GUARD_RE.sub("true", _extract_cookie_octet_predicate(raw, m.start(), m.end())))
            for m in guard_matches
        )
    broad_matches = [m for m in _COOKIE_OCTET_BROAD_RANGE_RE.finditer(masked) if in_scope(m.start())]
    if not broad_matches:
        return False
    return all(
        not _is_dead_closure_match(masked, m.start(), m.end())
        and _predicate_excludes_forbidden_cookie_octets(_extract_cookie_octet_predicate(raw, m.start(), m.end()))
        for m in broad_matches
    )


def _has_raw_otp_eq(code: str) -> bool:
    return _has_raw_otp_eq_impl(code, _RAW_OTP_EQ_RE)


def verify_l06_01_auth_machine(
    rel_posix: str, rust_blocks: Sequence[CodeBlock], has_headings: bool, errors: List[str],
) -> None:
    """Reject `bool`-gated `login`/`step_up` and require sealed verifiers in Lesson 6.1."""
    found_auth_machine = False
    for block in rust_blocks:
        code = lex_rust2024_via_audit(block.body).masked_code
        if _has_raw_otp_eq(code):
            errors.append(f"{rel_posix}:{block.line_no}: level06-snippet-security lint: Lesson 6.1 OTP verification must use constant-time comparison, not raw `==`/`!=`")
        if _fn_has_bool_param(code, _LOGIN_FN_RE) or _fn_has_bool_param(code, _STEP_UP_FN_RE):
            errors.append(f"{rel_posix}:{block.line_no}: level06-snippet-security lint: Lesson 6.1 `login`/`step_up` must not accept raw `bool` gates; use sealed `PrimaryVerifier`/`StepUpVerifier` or `level_06_web_security::auth`")
        if "mod auth_machine" in code or (_LOGIN_FN_RE.search(code) and _STEP_UP_FN_RE.search(code)):
            found_auth_machine = True
            if not (("PrimaryVerifier" in code and "StepUpVerifier" in code) or "level_06_web_security::auth" in code):
                errors.append(f"{rel_posix}:{block.line_no}: level06-snippet-security lint: `auth_machine` must enforce `PrimaryVerifier` and `StepUpVerifier` or delegate to `level_06_web_security::auth`")
    if has_headings and not found_auth_machine:
        errors.append(f"{rel_posix}:1: level06-snippet-security lint: missing hardened `auth_machine` snippet")


def verify_l06_01b_passkey_status(
    rel_posix: str, rust_blocks: Sequence[CodeBlock], has_headings: bool, errors: List[str],
) -> None:
    """Reject raw `frozen: bool` and require typed `PasskeyStatus` in Lesson 6.1b."""
    found_counter = False
    for block in rust_blocks:
        code = lex_rust2024_via_audit(block.body).masked_code
        if _RAW_FROZEN_BOOL_RE.search(code):
            errors.append(f"{rel_posix}:{block.line_no}: level06-snippet-security lint: Lesson 6.1b must use typed `PasskeyStatus` instead of raw `frozen: bool`")
        if "CounterGuard" in code and find_struct_pub_fields(code, {"CounterGuard"}):
            errors.append(f"{rel_posix}:{block.line_no}: level06-snippet-security lint: Lesson 6.1b `CounterGuard` must keep its fields private; do not expose `pub` fields")
        if "fn check_counter(" in code:
            found_counter = True
            if "PasskeyStatus" not in code:
                errors.append(f"{rel_posix}:{block.line_no}: level06-snippet-security lint: `check_counter` must transition typed `PasskeyStatus` (`Active`/`Frozen`)")
    if has_headings and not found_counter:
        errors.append(f"{rel_posix}:1: level06-snippet-security lint: missing hardened `check_counter` snippet")


def verify_l06_01c_rotate_ok_part(
    rel_posix: str, rust_blocks: Sequence[CodeBlock], has_headings: bool, errors: List[str],
) -> None:
    """Require `rotate_or_revoke` to validate RFC 6265 cookie-octets via `ok_part` and hash validators, or delegate to `RememberMeStore`."""
    found_rotate = False
    for block in rust_blocks:
        lex = lex_rust2024_via_audit(block.body)
        code = lex.masked_code
        has_rotate_fn = bool(re.search(r"\bfn\s+rotate_or_revoke\b", code))
        if not has_rotate_fn and "level_06_web_security::modern_auth" in code and "RememberMeStore" in code:
            found_rotate = True
            continue
        if not has_rotate_fn:
            continue
        found_rotate = True
        if ("ok_part(" not in code and "is_valid_cookie_part(" not in code) or not _has_strict_cookie_octet_guard(code, _mask_comment_spans(block.body, lex.comment_spans)):
            errors.append(f"{rel_posix}:{block.line_no}: level06-snippet-security lint: `rotate_or_revoke` must validate inputs with RFC 6265 `is_valid_cookie_part`/`ok_part` cookie-octet allowlist (excluding `:`, `\"`, `,`, `;`, `\\`)")
        if "digest(" not in code:
            errors.append(f"{rel_posix}:{block.line_no}: level06-snippet-security lint: `rotate_or_revoke` must compare and rotate hashed validators via `digest(...)`")
    if has_headings and not found_rotate:
        errors.append(f"{rel_posix}:1: level06-snippet-security lint: missing hardened `rotate_or_revoke` or `RememberMeStore` snippet")


def verify_l06_02_actor_no_raw_admin(
    rel_posix: str, rust_blocks: Sequence[CodeBlock], has_headings: bool, errors: List[str],
) -> None:
    """Reject forgeable `Actor { admin: bool }` and require `is_admin()`/`Role::Admin` in Lesson 6.2."""
    found_fetch = False
    for block in rust_blocks:
        code = lex_rust2024_via_audit(block.body).masked_code
        if _UNAUTH_ACTOR_TID_CTOR_RE.search(code):
            errors.append(f"{rel_posix}:{block.line_no}: level06-snippet-security lint: Lesson 6.2 must not expose unauthenticated `pub fn actor(tid: u64)`; mint `Actor` only through a sealed verifier")
        if _RAW_ACTOR_ADMIN_BOOL_RE.search(code):
            errors.append(f"{rel_posix}:{block.line_no}: level06-snippet-security lint: Lesson 6.2 `Actor` must not expose a raw `admin: bool` field; use `Role::Admin` and `is_admin()`")
        if re.search(r"\bfn\s+fetch_invoice\s*(?:<[^>]*>)?\s*\(", code):
            found_fetch = True
            if "is_admin()" not in code and "Role::Admin" not in code:
                errors.append(f"{rel_posix}:{block.line_no}: level06-snippet-security lint: `fetch_invoice` must check `is_admin()` or `Role::Admin` instead of raw `admin: bool`")
    if has_headings and not found_fetch:
        errors.append(f"{rel_posix}:1: level06-snippet-security lint: missing hardened `fetch_invoice` snippet")


def verify_l06_06_classify_route_decode(
    rel_posix: str, rust_blocks: Sequence[CodeBlock], has_headings: bool, errors: List[str],
) -> None:
    """Require `classify_route` in Lesson 6.6 to strip `?`/`#` before `decode_ascii_path` and use `RouteClass::InternalOnly`."""
    found_classify = False
    for block in rust_blocks:
        lex = lex_rust2024_via_audit(block.body)
        code = lex.masked_code
        if "fn classify_route(" not in code:
            continue
        found_classify = True
        nocmt = _mask_comment_spans(block.body, lex.comment_spans)
        body = (extract_all_fn_bodies(nocmt, "classify_route") or [nocmt])[0]
        dec_pos = body.find("decode_ascii_path(")
        if dec_pos < 0:
            errors.append(f"{rel_posix}:{block.line_no}: level06-snippet-security lint: `classify_route` must call `decode_ascii_path(...)` so `/%6detrics` never resolves to `Public`")
        elif not (m := re.search(r"\.split(?:_once)?\(\s*\[\s*(?:'\?'\s*,\s*'#'|'#'\s*,\s*'\?')\s*\]\s*\)", body)) or m.start() > dec_pos:
            errors.append(f"{rel_posix}:{block.line_no}: level06-snippet-security lint: `classify_route` must strip `?` and `#` before calling `decode_ascii_path(...)`")
        if "RouteClass::InternalOnly" not in code:
            errors.append(f"{rel_posix}:{block.line_no}: level06-snippet-security lint: `classify_route` must use `RouteClass::InternalOnly` to match `protocol::route`")
    if has_headings and not found_classify:
        errors.append(f"{rel_posix}:1: level06-snippet-security lint: missing hardened `classify_route` snippet")


def verify_l06_07_owasp_proofs(
    rel_posix: str, rust_blocks: Sequence[CodeBlock], has_headings: bool, errors: List[str],
) -> None:
    """Enforce private fields and typed `RootFsPolicy` on Lesson 6.7 OWASP domain proof structs."""
    found_structs = {name: False for name in _L06_07_PROOF_STRUCTS}
    found_rootfs_policy = False
    for block in rust_blocks:
        code = lex_rust2024_via_audit(block.body).masked_code
        if re.search(r"\bstruct\s+", code) and any(s in code for s in _L06_07_PROOF_STRUCTS):
            for sname, _kind, _body in find_struct_pub_fields(code, set(_L06_07_PROOF_STRUCT_SET)):
                errors.append(f"{rel_posix}:{block.line_no}: level06-snippet-security lint: Lesson 6.7 `{sname}` must keep fields private; do not expose `pub` fields")
        for name in _L06_07_PROOF_STRUCTS:
            found_structs[name] = found_structs[name] or bool(re.search(rf"\bstruct\s+{name}\b", code))
        found_rootfs_policy = found_rootfs_policy or "enum RootFsPolicy" in code or "RootFsPolicy::" in code
        if "impl NonRootContainer" in code and re.search(r"\bfn\s+verify\b", code) and (_fn_has_bool_param(code, _VERIFY_FN_RE) or "RootFsPolicy" not in code):
            errors.append(f"{rel_posix}:{block.line_no}: level06-snippet-security lint: `NonRootContainer::verify` must accept typed `RootFsPolicy` instead of raw `bool`")
    if has_headings:
        errors.extend(f"{rel_posix}:1: level06-snippet-security lint: missing hardened `{n}` snippet" for n, ok in found_structs.items() if not ok)
        if not found_rootfs_policy:
            errors.append(f"{rel_posix}:1: level06-snippet-security lint: missing typed `RootFsPolicy` snippet")
