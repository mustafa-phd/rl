"""Submodule `rust_block_length` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional, Set, Tuple
from verifier.core import (
    CodeBlock, DEFAULT_MAX_CONSECUTIVE_RUST_LINES, DEFAULT_MAX_RUST_BLOCK_LINES,
    DEFAULT_MAX_RUST_LINE_CHARS,
    DEFAULT_MIN_INTERLEAVED_PROSE_LINES, HTML_DETAILS_SUMMARY_RE, MARKDOWN_HEADING_RE,
    MARKDOWN_HR_RE, MARKDOWN_TABLE_SEP_RE, REBUILT_STRICT_RUST_LINE_LEVELS,
    STRICT_MAX_RUST_LINE_CHARS, strip_leading_rust_attrs,
)
from verifier.core.rust_text_helpers import find_matching_delim
from verifier.rust_audit import audit_ast_checks_via_audit, lex_rust2024_via_audit, symbol_index_via_audit
from verifier.snapshot import get_parsed_markdown_view_for_text, snapshot_rel_posix

from .rust_line_delims import (
    COHESION_MAX_MONOLITH_LINES,
    SINGLE_LINE_RETURN_GUARD_RE,
    _SINGLE_LINE_MACRO_RULES_PREFIX_RE,
    _detect_chained_assert_conditions,
    _detect_single_line_if_statement,
    _find_macro_matcher_spans,
    _find_top_level_brace_span,
    _verify_rust_block_cohesion_impl,
)


def verify_rust_block_length(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
    max_lines: int = DEFAULT_MAX_RUST_BLOCK_LINES,
) -> None:
    """Enforce an optional line cap on fenced Rust blocks in lessons when `max_lines > 0`."""
    if max_lines <= 0:
        return
    rel = pathlib.PurePosixPath(snapshot_rel_posix(block.file_path, repo_root))
    line_count = len(block.body.splitlines())
    if line_count > max_lines:
        errors.append(
            f"{rel}:{block.line_no}: rust code block has {line_count} lines "
            f"(exceeds len guardrail limit of {max_lines} lines); split into smaller "
            "progressive chunks interleaved with explanations"
        )


_SINGLE_LINE_IMPL_PREFIX_RE = re.compile(r"^(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?impl\b")
_SINGLE_LINE_TRAIT_PREFIX_RE = re.compile(r"^(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?trait\b")
_SINGLE_LINE_STRUCT_PREFIX_RE = re.compile(r"^(?:pub(?:\([^)]*\))?\s+)?struct\s+[A-Za-z_]\w*")
_SINGLE_LINE_ENUM_PREFIX_RE = re.compile(r"^(?:pub(?:\([^)]*\))?\s+)?enum\s+[A-Za-z_]\w*")
_SINGLE_LINE_FN_PREFIX_RE = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?(?:default\s+)?(?:const\s+)?(?:async\s+)?"
    r"(?:unsafe\s+)?(?:extern(?:\s+\"[^\"]*\")?\s+)?fn\s+[A-Za-z_]\w*"
)
_MACRO_GOLF_ITEM_RE = re.compile(r"\b(?:fn|struct|enum|impl|trait|let|return)\b")


# Deprecated compatibility export retained for legacy test imports.
LEVEL_09_NO_SINGLE_LINE_GUARD_FILES = frozenset({
    "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md",
    "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md",
    "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md",
    "level-09-networking-crypto-and-pqc/03-quantum-threats-and-post-quantum-crypto.md",
    "level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md",
    "level-09-networking-crypto-and-pqc/05-hardened-binary-parsers-and-bytecode-vms.md",
})


_MULTI_IMPL_DECL_RE = re.compile(r"(?:^|[};\]])\s*(?:unsafe\s+)?impl\b")
_MULTI_PUB_FIELD_RE = re.compile(
    r"\bpub(?:\s*\([^)]*\))?\s+"
    r"(?!const\b|static\b|fn\b|struct\b|enum\b|trait\b|type\b|mod\b|use\b|unsafe\b|async\b|extern\b)"
    r"[a-z_][a-z0-9_]*\s*:(?!:)"
)
_HTML_COMMENT_INLINE_RE = re.compile(r"<!--.*?-->")


def _strip_trailing_rust_line_comment(line: str) -> str:
    """Strip a trailing `// ...` comment outside double-quoted string literals."""
    in_str, escaped, i, n = False, False, 0, len(line)
    while i < n:
        ch = line[i]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch == "/" and i + 1 < n and line[i + 1] == "/":
            return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _count_top_level_struct_fields(inner: str) -> int:
    """Count top-level comma-separated fields inside a braced `struct` body."""
    stripped = inner.strip()
    if not stripped:
        return 0
    depths = [0, 0, 0, 0]
    fields = 1
    for i, ch in enumerate(stripped):
        if ch in "([<{":
            depths["([<{".index(ch)] += 1
        elif ch in ")]>}":
            if ch == ">" and i > 0 and stripped[i - 1] in ("-", "="):
                continue
            k = ")]>}".index(ch)
            depths[k] = max(0, depths[k] - 1)
        elif ch == "," and depths == [0, 0, 0, 0] and stripped[i + 1 :].strip():
            fields += 1
    return fields


def _has_multi_statement_semicolon(masked_line: str) -> bool:
    """Return True if a `;` outside `()`/`[]` is followed by another statement on the same line."""
    if ";" not in masked_line:
        return False
    depths = [0, 0]
    for i, ch in enumerate(masked_line):
        if ch in "([":
            depths["([".index(ch)] += 1
        elif ch in ")]":
            k = ")]".index(ch)
            depths[k] = max(0, depths[k] - 1)
        elif ch == ";" and depths == [0, 0]:
            rest = masked_line[i + 1 :].lstrip()
            if rest and not rest.startswith("}"):
                return True
    return False


_TUPLE_INDEX_FOLLOW_RE = re.compile(r"^\s*\.\s*\d+\b")
_TUPLE_EXPR_KW = frozenset({"return", "let", "else", "match", "if", "in", "break", "yield", "while"})
_UNSPACED_EQ_RE = re.compile(r"(?<![=<])==(?![=>])")


def _detect_unspaced_eq_operator(s: str) -> Optional[str]:
    """Reject unspaced `==` comparisons (e.g. `a==b`) on a lex-masked Rust line."""
    matcher_spans = _find_macro_matcher_spans(s)
    for m in _UNSPACED_EQ_RE.finditer(s):
        if any(start <= m.start() and m.end() <= end for start, end in matcher_spans):
            continue
        left_ok = m.start() == 0 or s[m.start() - 1].isspace()
        right_ok = m.end() == len(s) or s[m.end()].isspace()
        if not (left_ok and right_ok):
            return "unspaced `==` comparison operator is disallowed; add spaces around `==` for readable formatting"
    return None


_ATTR_PREFIX_RE = re.compile(r"#!?\s*\[[^\]]*$")
_TRAILING_IDENT_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)$")


def _is_tuple_open_paren(masked_line: str, open_idx: int) -> bool:
    """Return True if `(` at `open_idx` starts a tuple expression rather than a call or attr."""
    before = masked_line[:open_idx].rstrip()
    if not before:
        return True
    if _ATTR_PREFIX_RE.search(before) or before[-1] == "!":
        return False
    if before[-1].isalnum() or before[-1] == "_":
        m = _TRAILING_IDENT_RE.search(before)
        return bool(m and m.group(1) in _TUPLE_EXPR_KW)
    return True


def _detect_tuple_expression_golfing(s: str) -> Optional[str]:
    """Detect tuple-expression golfing: `(e1, e2, ...).N` or assignments in tuple elements."""
    if "(" not in s or "," not in s:
        return None
    stack: List[int] = []
    spans: List[Tuple[int, int]] = []
    for idx, ch in enumerate(s):
        if ch == "(":
            stack.append(idx)
        elif ch == ")" and stack:
            spans.append((stack.pop(), idx))
    for start, end in spans:
        if not _is_tuple_open_paren(s, start):
            continue
        inner = s[start + 1 : end]
        depths = [0, 0, 0, 0]
        has_comma = has_assign = False
        for i, ch in enumerate(inner):
            if ch in "([{<":
                depths["([{<".index(ch)] += 1
            elif ch in ")]>}":
                if ch == ">" and i > 0 and inner[i - 1] in ("-", "="):
                    continue
                k = ")]>}".index(ch)
                depths[k] = max(0, depths[k] - 1)
            elif depths == [0, 0, 0, 0]:
                if ch == "," and inner[i + 1 :].strip():
                    has_comma = True
                elif ch == "=":
                    prev = inner[i - 1] if i > 0 else ""
                    nxt = inner[i + 1] if i + 1 < len(inner) else ""
                    is_cmp = prev in ("<", ">") and (i < 2 or inner[i - 2] != prev)
                    is_let = bool(re.search(r"\b(?:if|while)\s+let\b[^,;]*$", inner[:i]))
                    if nxt not in ("=", ">") and prev not in ("=", "!", ".") and not is_cmp and not is_let:
                        has_assign = True
        if not has_comma:
            continue
        if _TUPLE_INDEX_FOLLOW_RE.match(s[end + 1 :]):
            return (
                "tuple-expression indexing `(expr, expr, ...).N` is disallowed; "
                "write each statement on its own line or split into sequential blocks"
            )
        if has_assign:
            return (
                "assignment inside a tuple expression is disallowed; "
                "place each side effect on its own line or split into sequential blocks"
            )
    return None


def _is_golfed_single_line_macro(s: str, after_name_pos: int) -> bool:
    """Return True if a single-line `macro_rules!` definition packs multiple arms/items/statements."""
    pos = after_name_pos
    while pos < len(s) and s[pos].isspace():
        pos += 1
    if pos >= len(s) or s[pos] not in "{([":
        return False
    open_ch = s[pos]
    close_ch = {"{": "}", "(": ")", "[": "]"}[open_ch]
    end = find_matching_delim(s, pos, open_ch, close_ch)
    if end <= pos:
        return False
    inner = s[pos + 1 : end].strip()
    if not inner:
        return False
    if inner.count("=>") >= 2 or _MACRO_GOLF_ITEM_RE.search(inner) or len(s) > 72:
        return True
    arrow_idx = inner.find("=>")
    if arrow_idx >= 0:
        rhs = inner[arrow_idx + 2 :].strip().rstrip(";").strip()
        if len(rhs) >= 2 and rhs[0] in "{([" and rhs[-1] == {"{": "}", "(": ")", "[": "]"}[rhs[0]]:
            if ";" in rhs[1:-1]:
                return True
    return False


def _detect_anti_golfing_line_violation(masked_line: str) -> Optional[str]:
    """Detect unconditional anti-golfing violations on a single lex-masked Rust line."""
    s = strip_leading_rust_attrs(masked_line.strip())
    if not s:
        return None
    m_mac = _SINGLE_LINE_MACRO_RULES_PREFIX_RE.match(s)
    if m_mac and _is_golfed_single_line_macro(s, m_mac.end()):
        return "single-line `macro_rules!` definition is disallowed; format across multiple readable lines"
    m_impl = _SINGLE_LINE_IMPL_PREFIX_RE.match(s)
    if m_impl:
        span = _find_top_level_brace_span(s, m_impl.end())
        if span is not None and s[span[0] + 1 : span[1]].strip():
            return "single-line `impl` block with non-empty body is disallowed; format across multiple readable lines"
    m_trait = _SINGLE_LINE_TRAIT_PREFIX_RE.match(s)
    if m_trait:
        span = _find_top_level_brace_span(s, m_trait.end())
        if span is not None and s[span[0] + 1 : span[1]].strip():
            return "single-line `trait` block with non-empty body is disallowed; format across multiple readable lines"
    m_struct = _SINGLE_LINE_STRUCT_PREFIX_RE.match(s)
    if m_struct:
        pos = m_struct.end()
        while pos < len(s) and s[pos].isspace():
            pos += 1
        if pos < len(s) and s[pos] not in (";", "("):
            span = _find_top_level_brace_span(s, pos)
            if span is not None and _count_top_level_struct_fields(s[span[0] + 1 : span[1]]) >= 2:
                return "single-line multi-field `struct` definition is disallowed; format each field on its own line"
    m_enum = _SINGLE_LINE_ENUM_PREFIX_RE.match(s)
    if m_enum:
        span = _find_top_level_brace_span(s, m_enum.end())
        if span is not None and _count_top_level_struct_fields(s[span[0] + 1 : span[1]]) >= 2:
            return "single-line multi-variant `enum` definition is disallowed; format each variant on its own line"
    m_fn = _SINGLE_LINE_FN_PREFIX_RE.match(s)
    if m_fn:
        pos = m_fn.end()
        while pos < len(s) and s[pos].isspace():
            pos += 1
        if pos < len(s) and s[pos] == "<":
            ang_end = find_matching_delim(s, pos, "<", ">")
            if ang_end > pos:
                pos = ang_end + 1
        while pos < len(s) and s[pos].isspace():
            pos += 1
        if pos < len(s) and s[pos] == "(":
            param_end = find_matching_delim(s, pos, "(", ")")
            if param_end > pos and _find_top_level_brace_span(s, param_end + 1) is not None:
                return "single-line `fn` definition with body is disallowed; format across multiple readable lines"
    if _has_multi_statement_semicolon(s):
        return "multi-statement semicolon line is disallowed; place each statement on its own line"
    eq_msg = _detect_unspaced_eq_operator(s)
    if eq_msg is not None:
        return eq_msg
    return _detect_tuple_expression_golfing(s)


def _check_ast_single_line_items(
    block: CodeBlock,
    rel: pathlib.Path,
    masked_lines: List[str],
    flagged_offsets: Set[int],
    errors: List[str],
) -> None:
    """Cross-check parsed `syn` 2 AST items for any single-line golfed definitions."""
    sym = symbol_index_via_audit(block.body)
    if not sym.parse_ok:
        return
    for fn_sym in sym.functions:
        if fn_sym.has_body and fn_sym.start_line == fn_sym.end_line:
            if fn_sym.start_line not in flagged_offsets:
                flagged_offsets.add(fn_sym.start_line)
                errors.append(
                    f"{rel}:{block.line_no + fn_sym.start_line}: jammed-rust-line lint: "
                    "single-line `fn` definition with body is disallowed; "
                    "format across multiple readable lines"
                )
    for st_sym in sym.structs:
        if (
            st_sym.kind == "named" and len(st_sym.fields) >= 2
            and st_sym.start_line == st_sym.end_line and st_sym.start_line not in flagged_offsets
        ):
            flagged_offsets.add(st_sym.start_line)
            errors.append(
                f"{rel}:{block.line_no + st_sym.start_line}: jammed-rust-line lint: "
                "single-line multi-field `struct` definition is disallowed; format each field on its own line"
            )
        elif st_sym.kind == "tuple" and st_sym.start_line not in flagged_offsets:
            norm_tys = [re.sub(r"\s+", "", f.ty) for f in st_sym.fields]
            has_adj_same = any(norm_tys[i] == norm_tys[i + 1] for i in range(len(norm_tys) - 1))
            if len(st_sym.fields) >= 3 or has_adj_same:
                flagged_offsets.add(st_sym.start_line)
                errors.append(
                    f"{rel}:{block.line_no + st_sym.start_line}: jammed-rust-line lint: "
                    f"positional tuple `struct {st_sym.name}` with {len(st_sym.fields)} fields "
                    "(>= 3 fields or adjacent fields of the same type) is disallowed; "
                    "use named fields and split the snippet into sequential blocks"
                )
    for en_sym in sym.enums:
        if len(en_sym.variants) >= 2 and en_sym.start_line == en_sym.end_line and en_sym.start_line not in flagged_offsets:
            flagged_offsets.add(en_sym.start_line)
            errors.append(
                f"{rel}:{block.line_no + en_sym.start_line}: jammed-rust-line lint: "
                "single-line multi-variant `enum` definition is disallowed; format each variant on its own line"
            )
    for kw, syms in (("impl", sym.impls), ("trait", sym.traits)):
        for item in syms:
            if item.start_line == item.end_line and item.start_line not in flagged_offsets:
                idx = item.start_line - 1
                mline = masked_lines[idx] if 0 <= idx < len(masked_lines) else ""
                kw_pos = mline.find(kw)
                span = _find_top_level_brace_span(mline, kw_pos + len(kw)) if kw_pos >= 0 else None
                if span is not None and mline[span[0] + 1 : span[1]].strip():
                    flagged_offsets.add(item.start_line)
                    errors.append(
                        f"{rel}:{block.line_no + item.start_line}: jammed-rust-line lint: "
                        f"single-line `{kw}` block with non-empty body is disallowed; format across multiple readable lines"
                    )
    for mac_sym in sym.macros:
        if mac_sym.start_line == mac_sym.end_line and mac_sym.start_line not in flagged_offsets:
            idx = mac_sym.start_line - 1
            mline = strip_leading_rust_attrs((masked_lines[idx] if 0 <= idx < len(masked_lines) else "").strip())
            m_mac = _SINGLE_LINE_MACRO_RULES_PREFIX_RE.match(mline)
            if m_mac and _is_golfed_single_line_macro(mline, m_mac.end()):
                flagged_offsets.add(mac_sym.start_line)
                errors.append(
                    f"{rel}:{block.line_no + mac_sym.start_line}: jammed-rust-line lint: "
                    "single-line `macro_rules!` definition is disallowed; format across multiple readable lines"
                )
    for finding in audit_ast_checks_via_audit(block.body, ["anti_golfing"]):
        offset = int(finding.get("line", 1))
        if offset in flagged_offsets:
            continue
        detail = str(finding.get("detail", "")).strip()
        if detail:
            flagged_offsets.add(offset)
            errors.append(f"{rel}:{block.line_no + offset}: jammed-rust-line lint: {detail}")


def verify_rust_block_line_length(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_RUST_LINE_CHARS,
) -> None:
    """Enforce jammed-line, multi-declaration, and unconditional AST/token anti-golfing rules."""
    rel = pathlib.PurePosixPath(block.rel_posix or snapshot_rel_posix(block.file_path, repo_root))
    if max_chars <= 0:
        errors.append(f"{rel}:{block.line_no}: jammed-rust-line lint: invalid max_chars={max_chars}; using {DEFAULT_MAX_RUST_LINE_CHARS}")
        max_chars = DEFAULT_MAX_RUST_LINE_CHARS
    is_strict_line_level = bool(rel.parts and rel.parts[0] in REBUILT_STRICT_RUST_LINE_LEVELS)
    strict_max_chars = min(max_chars, STRICT_MAX_RUST_LINE_CHARS) if is_strict_line_level else 0
    raw_lines = block.body.splitlines()
    masked_lines = lex_rust2024_via_audit(block.body).masked_code.splitlines()
    flagged_offsets: Set[int] = set()
    for offset, raw_line in enumerate(raw_lines, start=1):
        code = _strip_trailing_rust_line_comment(raw_line)
        line_no = block.line_no + offset
        full_line_len = len(raw_line.rstrip())
        if strict_max_chars > 0 and full_line_len > strict_max_chars:
            errors.append(
                f"{rel}:{line_no}: jammed-rust-line lint: Rust line has {full_line_len} chars "
                f"(exceeds strict rebuilt-level guardrail limit of {strict_max_chars} chars); wrap code and comments to <= 100 chars"
            )
            flagged_offsets.add(offset)
            continue
        if len(code) > max_chars:
            errors.append(
                f"{rel}:{line_no}: jammed-rust-line lint: Rust code line has {len(code)} chars "
                f"(exceeds guardrail limit of {max_chars} chars); wrap across readable lines"
            )
            flagged_offsets.add(offset)
            continue
        masked_line = masked_lines[offset - 1] if offset - 1 < len(masked_lines) else ""
        impl_decls = _MULTI_IMPL_DECL_RE.findall(masked_line)
        if len(impl_decls) >= 2:
            errors.append(
                f"{rel}:{line_no}: jammed-rust-line lint: Rust code line packs {len(impl_decls)} `impl` declarations onto one line; "
                "place each `impl` on its own readable line"
            )
            flagged_offsets.add(offset)
            continue
        pub_fields = _MULTI_PUB_FIELD_RE.findall(masked_line)
        if len(pub_fields) >= 2:
            errors.append(
                f"{rel}:{line_no}: jammed-rust-line lint: Rust code line packs {len(pub_fields)} `pub` struct fields onto one line; "
                "place each field on its own readable line"
            )
            flagged_offsets.add(offset)
            continue
        anti_golf_msg = _detect_anti_golfing_line_violation(masked_line)
        if anti_golf_msg is not None:
            errors.append(f"{rel}:{line_no}: jammed-rust-line lint: {anti_golf_msg}")
            flagged_offsets.add(offset)
            continue
        assert_msg = _detect_chained_assert_conditions(masked_line)
        if assert_msg is not None:
            errors.append(f"{rel}:{line_no}: jammed-rust-line lint: {assert_msg}")
            flagged_offsets.add(offset)
            continue
        if_stmt_msg = _detect_single_line_if_statement(masked_line.strip())
        if if_stmt_msg is not None:
            errors.append(f"{rel}:{line_no}: jammed-rust-line lint: {if_stmt_msg}")
            flagged_offsets.add(offset)
    _check_ast_single_line_items(block, rel, masked_lines, flagged_offsets, errors)


def verify_lesson_rust_line_lengths(
    file_path: pathlib.Path,
    rust_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_RUST_LINE_CHARS,
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Run jammed-line and unconditional anti-golfing checks across a lesson's Rust blocks."""
    if max_chars <= 0:
        rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
        errors.append(f"{rel}:1: jammed-rust-line lint: invalid max_chars={max_chars}; using {DEFAULT_MAX_RUST_LINE_CHARS}")
        max_chars = DEFAULT_MAX_RUST_LINE_CHARS
    for block in rust_blocks:
        verify_rust_block_line_length(block, repo_root, errors, max_chars=max_chars)


def _count_substantive_prose_lines(
    lines: List[str],
    prev_end_line: int,
    next_start_line: int,
    non_fenced_line_nos: Optional[frozenset[int]] = None,
) -> int:
    """Count substantive non-empty prose lines strictly between two fenced blocks.

    Ignores blank lines, bare Markdown headings, horizontal rules, HTML
    <details>/<summary> wrappers, Markdown table delimiter rows, and lines
    inside non-Rust fenced code blocks.
    """
    if next_start_line <= prev_end_line + 1:
        return 0
    slice_lines = lines[prev_end_line : next_start_line - 1]
    if non_fenced_line_nos is not None:
        iter_lines = tuple(
            (ln, raw)
            for ln, raw in enumerate(slice_lines, prev_end_line + 1)
            if ln in non_fenced_line_nos
        )
    else:
        slice_text = "\n".join(slice_lines)
        iter_lines = (
            get_parsed_markdown_view_for_text(slice_text).non_fenced_lines
            if ("```" in slice_text or "~~~" in slice_text)
            else tuple(enumerate(slice_lines, 1))
        )
    count = 0
    for _, raw_line in iter_lines:
        stripped = raw_line.strip()
        if (
            not stripped or MARKDOWN_HEADING_RE.match(stripped) or MARKDOWN_HR_RE.match(stripped)
            or MARKDOWN_TABLE_SEP_RE.match(stripped) or HTML_DETAILS_SUMMARY_RE.match(stripped)
        ):
            continue
        count += 1
    return count


def verify_consecutive_rust_block_walls(
    file_path: pathlib.Path,
    text: str,
    rust_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
    max_lines: int = DEFAULT_MAX_CONSECUTIVE_RUST_LINES,
    min_prose_lines: int = DEFAULT_MIN_INTERLEAVED_PROSE_LINES,
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Reject back-to-back fenced Rust blocks that form a stacked code wall.

    Adjacent Rust blocks separated by fewer than `min_prose_lines` substantive
    prose lines are grouped into a run. Any multi-block run whose combined body
    lines exceed `max_lines` fails verification.
    """
    if max_lines <= 0 or len(rust_blocks) < 2:
        return

    lines = text.splitlines()
    non_fenced_line_nos = frozenset(
        ln for ln, _ in get_parsed_markdown_view_for_text(text).non_fenced_lines
    )
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))

    def _block_end(block: CodeBlock) -> int:
        return block.end_line if block.end_line > 0 else block.line_no + len(block.body.splitlines()) + 1

    def _flush_run(run: List[CodeBlock]) -> None:
        if len(run) < 2:
            return
        total_lines = sum(len(b.body.splitlines()) for b in run)
        if total_lines > max_lines:
            errors.append(
                f"{rel}:{run[0].line_no}-{_block_end(run[-1])}: consecutive rust code blocks "
                f"({len(run)} blocks, {total_lines} lines) exceed len guardrail limit of {max_lines} "
                f"lines with fewer than {min_prose_lines} substantive prose lines between blocks; "
                "extract scaffolding to a companion crate or interleave mental-model checkpoints"
            )

    current_run: List[CodeBlock] = [rust_blocks[0]]
    for block in rust_blocks[1:]:
        if (
            _count_substantive_prose_lines(
                lines, _block_end(current_run[-1]), block.line_no, non_fenced_line_nos
            )
            < min_prose_lines
        ):
            current_run.append(block)
        else:
            _flush_run(current_run)
            current_run = [block]
    _flush_run(current_run)


def _count_adjacent_block_separator_lines(
    lines: List[str], prev_end_line: int, next_start_line: int
) -> int:
    """Count substantive prose or Markdown heading lines strictly between two fenced blocks."""
    if next_start_line <= prev_end_line + 1:
        return 0
    return sum(
        1 for raw_line in lines[prev_end_line : next_start_line - 1]
        if (s := raw_line.strip())
        and not MARKDOWN_HR_RE.match(s)
        and not MARKDOWN_TABLE_SEP_RE.match(s)
        and not HTML_DETAILS_SUMMARY_RE.match(s)
    )


def verify_rust_block_cohesion(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Flag main-body Rust fences > 60 lines that combine multiple top-level types, impls, and fns."""
    _verify_rust_block_cohesion_impl(file_path, text, repo_root, errors, rel_posix=rel_posix)
