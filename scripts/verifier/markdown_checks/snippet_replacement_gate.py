"""Declarative manifest parser, replacement gate, `strip_tokio_main`, and `build.rs` length gate."""

from __future__ import annotations

import dataclasses
import re
from typing import List, Optional, Sequence, Tuple

from verifier.core import skip_balanced_delims
from verifier.rust_audit import lex_rust2024_via_audit
from verifier.snapshot import load_toml_text

MAX_BUILD_RS_FN_LINES = 150

_SNIPPET_HEADER_RE = re.compile(r"^\s*\[\[snippet\]\]\s*(?:#.*)?$", re.M)
_FN_DECL_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_STRIP_TOKIO_MAIN_RE = re.compile(r"\.with_strip_tokio_main\s*\(\s*\)")
_WITH_REPLACEMENTS_RE = re.compile(r"\.with_replacements\s*\(\s*&?\s*\[")
_PUB_VIS_RE = re.compile(r"\bpub(?:\s*\(\s*crate\s*\))?\s+")
_FORBIDDEN_ATTR_STRIP_RE = re.compile(
    r"#!\s*\[\s*(?:forbid\s*\(\s*unsafe_code\s*\)|no_std|cfg_attr\s*\([^]]*\bno_std\b[^]]*\))\s*\]"
    r"|#\s*\[\s*unsafe\s*\(\s*no_mangle\s*\)\s*\]"
)
_ALLOWED_STRIPPED_LINE_RE = re.compile(
    r"^(?:#\[(?:test|tokio::main)\]|#\[cfg\(feature\s*=\s*\"alloc\"\)\]|extern\s+crate\s+alloc;)$"
)
_FN_ENTRYPOINT_FROM_RE = re.compile(
    r"^(?P<test>#\[test\]\s+)?(?P<async>async\s+)?fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*"
    r"\((?P<params>[^)]*)\)(?:\s*->\s*(?P<ret>[^{]+?))?\s*(?P<brace>\{)?$"
)
_FN_ENTRYPOINT_TO_RE = re.compile(
    r"^pub(?:\s*\(\s*crate\s*\))?\s+(?P<async>async\s+)?fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*"
    r"\((?P<params>[^)]*)\)(?:\s*->\s*(?P<ret>[^{]+?))?\s*(?P<brace>\{)?$"
)
from verifier.core.shared_patterns import DEAD_FALSE_BRANCH_RE as _DEAD_FALSE_WRAPPER_RE
_PRINTLN_CAPTURE_RE = re.compile(
    r"\b(?:format!\s*\(|String::from\s*\(|record_[A-Za-z0-9_]*line\s*\(|println!\s*\()"
)
_FORBIDDEN_PRINTLN_REPL_RE = re.compile(
    r"\b(?:unsafe|panic!|todo!|unimplemented!|unreachable!|return|std::process|exit)\b"
)
_ASSIGN_OP_RE = re.compile(r"(?<![=!<>])=(?![=>])")
_LET_CAPTURE_STMT_RE = re.compile(r"^let\s+([A-Za-z][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*(.+)$", re.S)
_RECORD_LINE_STMT_RE = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*::)*record_[A-Za-z0-9_]*line\s*\(.+\)$", re.S)
_PRINTLN_STMT_RE = re.compile(r"^println!\s*\(.+\)$", re.S)
_IF_OR_WHILE_RE = re.compile(r"\b(?:if|while)\b")
_LET_CLOSURE_RE = re.compile(
    r"\blet\s+(?:mut\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*(?:async\s+)?(?:move\s+)?\|[^|]*\|"
)
_BARE_CLOSURE_RE = re.compile(r"(?:^|[;\n])\s*(?:async\s+)?(?:move\s+)?\|[^|]*\|\s*\{")
_CONST_INT_RE = re.compile(r"^[+-]?\d[\d_]*$")
_IMPORT_RE = re.compile(r"(?:\buse\s+[A-Za-z0-9_:{}*,\s]+|::\s*\{)")
_FORBIDDEN_ADAPTER_CTRL_RE = re.compile(
    r"#\s*\[\s*cfg\b|\b(?:return|break|continue|fn)\b|\bif\s+let\b"
)
_CALL_LIKE_EXPR_RE = re.compile(r"[A-Za-z0-9_!]\s*\(")
_RETURN_ADAPTER_PREFIXES = ("println!(", "assert!(", "assert_eq!(", "assert_ne!(", "dealloc(")


@dataclasses.dataclass(frozen=True)
class ParsedSnippetSpec:
    name: str
    lesson_arg: str
    needles: Tuple[str, ...]
    first_match: bool
    raw_only: bool
    strip_tokio_main: bool = False
    auto_pub_crate: bool = False
    replacements: Tuple[Tuple[str, str], ...] = ()
    line_no: int = 1


def parse_snippets_toml(toml_text: str) -> Tuple[str, List[ParsedSnippetSpec]]:
    """Parse a declarative `snippets.toml` manifest into `(lessons_dir, specs)`."""
    data = load_toml_text(toml_text)
    lessons_dir = str(data.get("lessons_dir", ""))
    header_lines = [
        toml_text[: m.start()].count("\n") + 1
        for m in _SNIPPET_HEADER_RE.finditer(toml_text)
    ]
    specs: List[ParsedSnippetSpec] = []
    for idx, entry in enumerate(data.get("snippet", [])):
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("module", ""))
        wrapper = str(entry.get("wrapper", "module"))
        repls = tuple(
            (str(pair[0]), str(pair[1]))
            for pair in entry.get("replacements", [])
            if isinstance(pair, list) and len(pair) == 2
        )
        specs.append(
            ParsedSnippetSpec(
                name=name,
                lesson_arg=str(entry.get("lesson", "")),
                needles=tuple(str(n) for n in entry.get("needles", [])),
                first_match=bool(entry.get("first_match", False)),
                raw_only=(wrapper == "raw_only") or name.endswith("_raw"),
                strip_tokio_main=bool(entry.get("strip_tokio_main", False)),
                auto_pub_crate=bool(entry.get("auto_pub_crate", False)),
                replacements=repls,
                line_no=header_lines[idx] if idx < len(header_lines) else 1,
            )
        )
    return lessons_dir, specs


def find_overlong_build_rs_functions(
    build_rs_text: str,
    max_lines: int = MAX_BUILD_RS_FN_LINES,
) -> List[Tuple[str, int, int]]:
    """Return `(fn_name, start_line, line_count)` for any function in `build.rs` exceeding `max_lines`."""
    masked = lex_rust2024_via_audit(build_rs_text).masked_code
    n, overlong = len(masked), []
    for match in _FN_DECL_RE.finditer(masked):
        pos = match.end()
        while pos < n and masked[pos] not in "{;":
            pos += 1
        if pos >= n or masked[pos] != "{":
            continue
        depth, end_pos = 0, pos
        while end_pos < n:
            depth += 1 if masked[end_pos] == "{" else (-1 if masked[end_pos] == "}" else 0)
            if depth == 0:
                break
            end_pos += 1
        start_line = masked[: match.start()].count("\n") + 1
        line_count = masked[: end_pos + 1].count("\n") + 1 - start_line + 1
        if line_count > max_lines:
            overlong.append((match.group(1), start_line, line_count))
    return overlong


def parse_rust_string_literal(src: str, pos: int) -> Tuple[Optional[str], int]:
    """Parse a standard or raw Rust string literal starting at `pos`."""
    n = len(src)
    while pos < n and src[pos].isspace():
        pos += 1
    if pos >= n:
        return None, pos
    if src[pos] == '"':
        pos, out = pos + 1, []
        escapes = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "'": "'", "0": "\0"}
        while pos < n:
            ch = src[pos]
            if ch == "\\" and pos + 1 < n:
                out.append(escapes.get(src[pos + 1], src[pos + 1]))
                pos += 2
                continue
            if ch == '"':
                return "".join(out), pos + 1
            out.append(ch)
            pos += 1
        return None, pos
    if src[pos] == "r":
        j, hashes = pos + 1, 0
        while j < n and src[j] == "#":
            hashes, j = hashes + 1, j + 1
        if j < n and src[j] == '"':
            closing = '"' + ("#" * hashes)
            end = src.find(closing, j + 1)
            if end != -1:
                return src[j + 1 : end], end + len(closing)
    return None, pos


def scan_spec_chain_end(src: str, pos: int) -> int:
    """Advance past chained builder methods on `SnippetSpec::new(...)` to the delimiting `,`, `;`, or `]`."""
    n, depth_p, depth_b = len(src), 0, 0
    while pos < n:
        ch = src[pos]
        if ch == '"' or (ch == "r" and pos + 1 < n and src[pos + 1] in ('"', "#")):
            lit, next_pos = parse_rust_string_literal(src, pos)
            if lit is not None:
                pos = next_pos
                continue
        if ch == "(":
            depth_p += 1
        elif ch == ")":
            if depth_p == 0:
                break
            depth_p -= 1
        elif ch == "[":
            depth_b += 1
        elif ch == "]":
            if depth_b == 0:
                break
            depth_b -= 1
        elif ch in ",;" and depth_p == 0 and depth_b == 0:
            break
        pos += 1
    return pos


def _extract_replacement_pairs(build_text: str) -> List[Tuple[int, str, str]]:
    """Extract `(line_no, from_str, to_str)` pairs from all `.with_replacements(&[...])` calls."""
    pairs: List[Tuple[int, str, str]] = []
    n = len(build_text)
    for match in _WITH_REPLACEMENTS_RE.finditer(build_text):
        pos = match.end()
        while pos < n:
            while pos < n and build_text[pos] in " \t\r\n,":
                pos += 1
            if pos >= n or build_text[pos] == "]":
                break
            if build_text[pos] != "(":
                pos += 1
                continue
            line_no = build_text[:pos].count("\n") + 1
            pos += 1
            from_lit, pos = parse_rust_string_literal(build_text, pos)
            while pos < n and build_text[pos] in " \t\r\n,":
                pos += 1
            to_lit, pos = parse_rust_string_literal(build_text, pos)
            while pos < n and build_text[pos] != ")":
                pos += 1
            pos = min(pos + 1, n)
            if from_lit is not None and to_lit is not None:
                pairs.append((line_no, from_lit, to_lit))
    return pairs


def _is_pure_visibility_upgrade(from_str: str, to_str: str) -> bool:
    if len(to_str) < len(from_str):
        return False
    return _PUB_VIS_RE.sub("", to_str) == _PUB_VIS_RE.sub("", from_str)


def _is_allowed_attr_strip(from_str: str, to_str: str) -> bool:
    if to_str.strip() != "":
        return False
    lines = [ln.strip() for ln in from_str.splitlines() if ln.strip()]
    return bool(lines) and all(_ALLOWED_STRIPPED_LINE_RE.match(ln) for ln in lines)


def _norm_sig_part(text: Optional[str]) -> str:
    return re.sub(r"\s+", " ", (text or "").strip())


def _is_allowed_entrypoint_rename(from_str: str, to_str: str) -> bool:
    mf = _FN_ENTRYPOINT_FROM_RE.match(from_str.strip())
    mt = _FN_ENTRYPOINT_TO_RE.match(to_str.strip())
    if mf is None or mt is None:
        return False
    if bool(mf.group("async")) != bool(mt.group("async")):
        return False
    if _norm_sig_part(mf.group("params")) != _norm_sig_part(mt.group("params")):
        return False
    if bool(mf.group("brace")) != bool(mt.group("brace")):
        return False
    from_ret = _norm_sig_part(mf.group("ret"))
    to_ret = _norm_sig_part(mt.group("ret"))
    # Allow adding a return type to a unit entrypoint (for test harness return adapters),
    # but reject mutating or dropping an existing return type.
    if from_ret and from_ret != to_ret:
        return False
    # Reject visibility-only renames (same name, no `#[test]` strip, no return-type adapter).
    if mf.group("name") == mt.group("name") and not mf.group("test") and from_ret == to_ret:
        return False
    return True


_CMP_OPS = {"==": lambda a, b: a == b, "!=": lambda a, b: a != b, "<=": lambda a, b: a <= b, ">=": lambda a, b: a >= b, "<": lambda a, b: a < b, ">": lambda a, b: a > b}


def _scan_rust_lex(src: str, *, strip_comments: bool = False, mask_strings: bool = False) -> str:
    """Scan Rust source, optionally blanking comments (`//`, nested `/* */`) and/or string interiors."""
    out: List[str] = []
    i, n = 0, len(src)
    while i < n:
        ch = src[i]
        if ch == '"' or (ch == "r" and i + 1 < n and src[i + 1] in ('"', "#")):
            lit, nxt = parse_rust_string_literal(src, i)
            if lit is not None:
                out.append(('"' + " " * max(0, nxt - i - 2) + '"') if mask_strings else src[i:nxt])
                i = nxt
                continue
        if strip_comments and src[i : i + 2] == "//":
            j = src.find("\n", i + 2)
            j = n if j == -1 else j
            out.append(" " * (j - i))
            i = j
            continue
        if strip_comments and src[i : i + 2] == "/*":
            depth, j = 1, i + 2
            while j < n and depth > 0:
                if src[j : j + 2] == "/*":
                    depth, j = depth + 1, j + 2
                elif src[j : j + 2] == "*/":
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            out.append("".join("\n" if c == "\n" else " " for c in src[i:j]))
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")") and _find_matching_paren_end(s, 0) == len(s) - 1:
        s = s[1:-1].strip()
    return s


def _split_top_level_op(expr: str, op: str) -> Optional[Tuple[str, str]]:
    depth, i, n, k = 0, 0, len(expr), len(op)
    while i <= n - k:
        ch = expr[i]
        depth += 1 if ch in "([{" else (-1 if ch in ")]}" and depth > 0 else 0)
        if depth == 0 and expr[i : i + k] == op:
            if op in ("<", ">") and i + 1 < n and expr[i + 1] == "=":
                i += 2
                continue
            return expr[:i].strip(), expr[i + k :].strip()
        i += 1
    return None


def _eval_const_bool_cond(cond: str) -> Optional[bool]:
    s = _strip_outer_parens(cond)
    if s in ("true", "false"):
        return s == "true"
    for op in ("||", "&&"):
        parts = _split_top_level_op(s, op)
        if parts is not None:
            lhs, rhs = _eval_const_bool_cond(parts[0]), _eval_const_bool_cond(parts[1])
            if op == "||":
                return True if (lhs is True or rhs is True) else (False if lhs is False and rhs is False else None)
            return False if (lhs is False or rhs is False) else (True if lhs is True and rhs is True else None)
    if s.startswith("!") and not s.startswith("!="):
        inner = _eval_const_bool_cond(s[1:])
        return None if inner is None else (not inner)
    for op, fn in _CMP_OPS.items():
        parts = _split_top_level_op(s, op)
        if parts is not None:
            l_str, r_str = _strip_outer_parens(parts[0]), _strip_outer_parens(parts[1])
            if _CONST_INT_RE.match(l_str) and _CONST_INT_RE.match(r_str):
                return fn(int(l_str.replace("_", "")), int(r_str.replace("_", "")))
            lb, rb = _eval_const_bool_cond(l_str), _eval_const_bool_cond(r_str)
            return fn(lb, rb) if (lb is not None and rb is not None) else None
    return None


def _strip_dead_false_wrappers(src: str) -> str:
    cur = src
    while True:
        m0 = _DEAD_FALSE_WRAPPER_RE.search(cur)
        if m0 is not None and (end0 := skip_balanced_delims(cur, m0.end() - 1, "{", "}")) is not None:
            cur = cur[: m0.start()] + (" " * (end0 - m0.start())) + cur[end0:]
            continue
        masked = _scan_rust_lex(cur, mask_strings=True)
        for m in _IF_OR_WHILE_RE.finditer(masked):
            bp = masked.find("{", m.end())
            if bp == -1:
                continue
            cond = cur[m.end() : bp].strip()
            if cond.startswith(("let ", "let\t", "let\n")) or _eval_const_bool_cond(cond) is not False:
                continue
            if (end_after := skip_balanced_delims(cur, bp, "{", "}")) is not None:
                cur = cur[: m.start()] + (" " * (end_after - m.start())) + cur[end_after:]
                break
        else:
            return cur


def _split_top_level_semicolons(src: str) -> Tuple[List[str], str]:
    stmts: List[str] = []
    start, depth, i, n = 0, 0, 0, len(src)
    while i < n:
        ch = src[i]
        if ch == '"' or (ch == "r" and i + 1 < n and src[i + 1] in ('"', "#")):
            lit, nxt = parse_rust_string_literal(src, i)
            if lit is not None:
                i = nxt
                continue
        depth += 1 if ch in "([{" else (-1 if ch in ")]}" and depth > 0 else 0)
        if ch == ";" and depth == 0:
            stmts.append(src[start:i].strip())
            start = i + 1
        i += 1
    return stmts, src[start:].strip()


def _strip_uncalled_closures(src: str) -> str:
    cur = src
    while True:
        masked = _scan_rust_lex(cur, mask_strings=True)
        replaced = False
        for m in _LET_CLOSURE_RE.finditer(masked):
            name = m.group("name")
            body_start = m.end() + (len(cur[m.end() :]) - len(cur[m.end() :].lstrip()))
            if body_start < len(cur) and cur[body_start] == "{":
                end_after = skip_balanced_delims(cur, body_start, "{", "}")
                if end_after is None:
                    continue
                tw = end_after + (len(cur[end_after:]) - len(cur[end_after:].lstrip()))
                end_after = tw + 1 if tw < len(cur) and cur[tw] == ";" else end_after
            else:
                stmts, _ = _split_top_level_semicolons(cur[body_start:])
                end_after = body_start + len(stmts[0]) + 1 if stmts else len(cur)
            if name.startswith("_") or re.search(rf"\b{re.escape(name)}\s*\(", masked[end_after:]) is None:
                cur = cur[: m.start()] + (" " * (end_after - m.start())) + cur[end_after:]
                replaced = True
                break
        if replaced:
            continue
        for m in _BARE_CLOSURE_RE.finditer(masked):
            end_after = skip_balanced_delims(cur, m.end() - 1, "{", "}")
            if end_after is None:
                continue
            j = end_after + (len(cur[end_after:]) - len(cur[end_after:].lstrip()))
            if j < len(cur) and cur[j] == "(":
                continue
            end_pos = j + 1 if j < len(cur) and cur[j] == ";" else end_after
            s0 = m.start() + (1 if cur[m.start()] in ";\n" else 0)
            cur = cur[:s0] + (" " * (end_pos - s0)) + cur[end_pos:]
            replaced = True
            break
        if not replaced:
            return cur


def _sanitize_live_rust_adapter(src: str) -> str:
    return _strip_uncalled_closures(_strip_dead_false_wrappers(_scan_rust_lex(src, strip_comments=True)))


def _is_allowed_println_stmt(raw_stmt: str) -> bool:
    if not raw_stmt:
        return False
    masked = _scan_rust_lex(raw_stmt, mask_strings=True)
    if "{" in masked or "}" in masked:
        return False
    ml = _LET_CAPTURE_STMT_RE.match(raw_stmt)
    if ml is not None:
        return _ASSIGN_OP_RE.search(_scan_rust_lex(ml.group(2), mask_strings=True)) is None
    return bool(
        (_RECORD_LINE_STMT_RE.match(raw_stmt) or _PRINTLN_STMT_RE.match(raw_stmt))
        and _ASSIGN_OP_RE.search(masked) is None
    )


def _is_safe_value_expr(expr: str) -> bool:
    masked = _scan_rust_lex(expr, mask_strings=True)
    if "{" in masked or "}" in masked or _ASSIGN_OP_RE.search(masked) is not None:
        return False
    if _PRINTLN_CAPTURE_RE.match(expr):
        return True
    return _CALL_LIKE_EXPR_RE.search(masked) is None


def _is_allowed_println_replacement(stripped_to: str, core_stmt: str) -> bool:
    """Validate that a `println!(...);` replacement is a capture/return adapter rather than arbitrary code."""
    live_to = _sanitize_live_rust_adapter(stripped_to).strip()
    if not live_to or live_to in _NOOP_ADAPTER_TARGETS or _FORBIDDEN_PRINTLN_REPL_RE.search(live_to):
        return False
    stmts, tail = _split_top_level_semicolons(live_to)
    core_no_semi = core_stmt[:-1].strip()
    if core_no_semi in stmts:
        idx = stmts.index(core_no_semi)
        if any(_FORBIDDEN_ADAPTER_CTRL_RE.search(_scan_rust_lex(st, mask_strings=True)) for st in stmts[:idx]):
            return False
        return bool(tail) and tail not in _NOOP_ADAPTER_TARGETS and _is_safe_value_expr(tail)
    masked_to = _scan_rust_lex(live_to, mask_strings=True)
    if "{" in masked_to or "}" in masked_to:
        return False
    if not stmts:
        return _is_safe_value_expr(live_to)
    if not _PRINTLN_CAPTURE_RE.search(live_to) or not all(_is_allowed_println_stmt(st) for st in stmts):
        return False
    return not tail or _is_safe_value_expr(tail)


_NOOP_ADAPTER_TARGETS = frozenset({"()", "();", "{}", "{ }", "{()}", "{ () }", ";"})
_PRESERVE_VERBATIM_PREFIXES = ("assert!(", "assert_eq!(", "assert_ne!(", "dealloc(")


def _find_matching_paren_end(src: str, open_idx: int) -> Optional[int]:
    """Return index of the matching `)` for `src[open_idx] == '('`, skipping string literals."""
    n = len(src)
    if open_idx < 0 or open_idx >= n or src[open_idx] != "(":
        return None
    depth, pos = 0, open_idx
    while pos < n:
        ch = src[pos]
        if ch == '"' or (ch == "r" and pos + 1 < n and src[pos + 1] in ('"', "#")):
            lit, next_pos = parse_rust_string_literal(src, pos)
            if lit is not None:
                pos = next_pos
                continue
        depth += 1 if ch == "(" else (-1 if ch == ")" else 0)
        if depth == 0 and ch == ")":
            return pos
        pos += 1
    return None


def _is_allowed_return_adapter(from_str: str, to_str: str) -> bool:
    stripped_from, stripped_to = from_str.strip(), to_str.strip()
    if not stripped_to or stripped_to in _NOOP_ADAPTER_TARGETS:
        return False
    matched_prefix = next((p for p in _RETURN_ADAPTER_PREFIXES if stripped_from.startswith(p)), None)
    if matched_prefix is None:
        return False
    close_paren = _find_matching_paren_end(stripped_from, len(matched_prefix) - 1)
    if close_paren is None:
        return False
    tail = stripped_from[close_paren + 1 :].strip()
    dealloc_closes_block = matched_prefix == "dealloc(" and tail.startswith(";") and tail[1:].strip() == "}"
    if matched_prefix == "dealloc(":
        if tail != ";" and not dealloc_closes_block:
            return False
    elif tail != ";":
        return False
    core_stmt = stripped_from[: close_paren + 1] + ";"
    if matched_prefix == "println!(":
        return _is_allowed_println_replacement(stripped_to, core_stmt)
    if matched_prefix in _PRESERVE_VERBATIM_PREFIXES:
        live_to = _sanitize_live_rust_adapter(stripped_to).strip()
        if dealloc_closes_block and live_to.endswith("}"):
            live_to = live_to[:-1].strip()
        masked_live = _scan_rust_lex(live_to, mask_strings=True)
        if _FORBIDDEN_ADAPTER_CTRL_RE.search(masked_live):
            return False
        stmts, tail_expr = _split_top_level_semicolons(live_to)
        core_no_semi = core_stmt[:-1].strip()
        if core_no_semi not in stmts:
            return False
        return bool(tail_expr) and tail_expr not in _NOOP_ADAPTER_TARGETS
    return True


def classify_replacement_violation(from_str: str, to_str: str) -> Optional[str]:
    """Return a violation reason if `(from_str, to_str)` is forbidden, else `None`."""
    if _FORBIDDEN_ATTR_STRIP_RE.search(from_str) and not _FORBIDDEN_ATTR_STRIP_RE.search(to_str):
        return "stripping safety/`no_std`/`no_mangle` attribute (harness hoists and verifies these natively)"
    if _is_pure_visibility_upgrade(from_str, to_str):
        return "manual `pub(crate)` visibility-only replacement (use `auto_pub_crate = true` instead)"
    if _is_allowed_attr_strip(from_str, to_str) or _is_allowed_entrypoint_rename(from_str, to_str) or _is_allowed_return_adapter(from_str, to_str):
        return None
    return "import deletion or mutation" if _IMPORT_RE.search(from_str) else "semantic expression or code mutation"


def verify_build_rs_function_lengths(crate_rel: str, build_rs_raw: str, errors: List[str]) -> None:
    """Reject any function exceeding `MAX_BUILD_RS_FN_LINES` in `examples/*/build.rs`."""
    if not build_rs_raw:
        return
    for fn_name, start_line, line_count in find_overlong_build_rs_functions(build_rs_raw, max_lines=MAX_BUILD_RS_FN_LINES):
        errors.append(
            f"{crate_rel}/build.rs:{start_line}: snippet-harness-coverage lint: function "
            f"`{fn_name}` spans {line_count} lines (limit {MAX_BUILD_RS_FN_LINES}); "
            "move snippet specs into declarative `snippets.toml`"
        )


_ALLOWED_REPL_HINT = (
    "(only crate/test attribute stripping, non-destructive entrypoint renames, "
    "and return-value adapters are allowed; use `auto_pub_crate = true` for visibility)"
)


def verify_manifest_replacements(
    crate_rel: str, test_rel: str, manifest_specs: Sequence[ParsedSnippetSpec], errors: List[str],
) -> None:
    """Reject forbidden replacements and `strip_tokio_main = true` in `snippets.toml`."""
    if strip_specs := [sp for sp in manifest_specs if sp.strip_tokio_main]:
        errors.append(
            f"{test_rel}:1: snippet-harness-coverage lint: `strip_tokio_main = true` drops "
            f"reader-visible `async fn main()` wiring in `{crate_rel}` ({len(strip_specs)} occurrence(s)); "
            "strip only `#[tokio::main]` or rename `async fn main()` so full wiring compiles in-process"
        )
    for sp in manifest_specs:
        for from_str, to_str in sp.replacements:
            if (violation := classify_replacement_violation(from_str, to_str)) is not None:
                errors.append(
                    f"{crate_rel}/snippets.toml:{sp.line_no}: snippet-harness-coverage lint: "
                    f"forbidden replacement in `{sp.name}` ({violation}): `{from_str!r}` -> `{to_str!r}` {_ALLOWED_REPL_HINT}"
                )


def verify_snippet_replacements(crate_rel: str, test_rel: str, build_masked: str, errors: List[str]) -> None:
    """Reject forbidden `.with_replacements()` rewrites and `.with_strip_tokio_main()` wiring drops."""
    if strip_hits := list(_STRIP_TOKIO_MAIN_RE.finditer(build_masked)):
        errors.append(
            f"{test_rel}:1: snippet-harness-coverage lint: `.with_strip_tokio_main()` drops "
            f"reader-visible `async fn main()` wiring in `{crate_rel}` ({len(strip_hits)} occurrence(s)); "
            "strip only `#[tokio::main]` or rename `async fn main()` so full wiring compiles in-process"
        )
    for line_no, from_str, to_str in _extract_replacement_pairs(build_masked):
        if (violation := classify_replacement_violation(from_str, to_str)) is not None:
            errors.append(
                f"{crate_rel}/build.rs:{line_no}: snippet-harness-coverage lint: forbidden "
                f"`.with_replacements()` {violation}: `{from_str!r}` -> `{to_str!r}` {_ALLOWED_REPL_HINT}"
            )
