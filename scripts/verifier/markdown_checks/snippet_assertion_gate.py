"""AST-aware non-trivial behavioral assertion gate for `rl-snippet-harness` tests."""

from __future__ import annotations

import dataclasses
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

from verifier.core import skip_balanced_delims
from verifier.core.shared_patterns import RUST_IDENT_WORD_RE as _IDENT_RE
from verifier.rust_audit import (
    extract_fn_decl_and_body_spans,
    lex_rust2024_via_audit,
    symbol_index_via_audit,
)

from .helpers.snippet_literal_expr import is_pure_literal_expr as _is_pure_literal_expr

_ASSERT_MACRO_RE = re.compile(r"\b(assert|assert_eq|assert_ne)\s*!\s*([(\[{])")
_MATCHES_MACRO_RE = re.compile(r"\bmatches\s*!\s*([(\[{])")
_LET_HEAD_RE = re.compile(r"\blet\s+(?:mut\s+)?([^=;{}]+?)(?::\s*([^=;{}]+))?=")
_NESTED_FN_RE = re.compile(r"\b(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_FOR_LOOP_RE = re.compile(r"\bfor\s+([A-Za-z0-9_,()\s]+?)\s+in\s+([^{]+)\{")
_ASSIGN_TARGET_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:\+|-|\*|/|%|&|\||\^)?=")
_MUT_ARG_RE = re.compile(r"&\s*mut\s+([A-Za-z_][A-Za-z0-9_]*)")
_STMT_SPLIT_RE = re.compile(r"[;{}]")
_USE_IMPORT_RE = re.compile(
    r"\buse\s+(?:(?:crate|self|super)\s*::\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*::\s*([^;]+);"
)
_MOD_QUALIFIED_PREFIX_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*::")
_ANY_BARE_RUN_STMT_RE = re.compile(
    r"(?:^|[;{}\n])\s*(?:(?:crate|self|super)\s*::\s*)?"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*::\s*run\s*\(\s*\)\s*(?:\.\s*await\s*)?;"
)
_RAW_BINDING_INCLUDE_RE = re.compile(
    r"\b(?:const|static|let(?:\s+mut)?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=;]+)?=\s*"
    r"include(?:_str)?\s*!\s*\([^;]*?([A-Za-z0-9_]+)\.rs\""
)
_INLINE_INCLUDE_RAW_RE = re.compile(r"\binclude(?:_str)?\s*!\s*\([^;]*?([A-Za-z0-9_]+)\.rs\"")
_ASSERT_HELPER_CALL_RE = re.compile(r"\b(assert_[a-z0-9_]+)\s*\(")
_KNOWN_ASSERT_HELPERS = frozenset({"assert_std_snippet_compile_fails"})
_DELIM_CLOSE = {"(": ")", "[": "]", "{": "}"}
_RUST_KEYWORDS = frozenset({
    "as", "async", "await", "break", "const", "continue", "crate", "else", "enum", "extern",
    "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut",
    "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true", "type",
    "unsafe", "use", "where", "while", "Some", "None", "Ok", "Err", "matches", "assert",
    "assert_eq", "assert_ne", "vec", "format", "println",
})


@dataclasses.dataclass(frozen=True)
class _ParsedAssertion:
    macro_name: str
    checked_args_raw: Tuple[str, ...]
    checked_args_masked: Tuple[str, ...]
    is_tautology: bool
    tautology_reason: str


def _normalize_ws(expr: str) -> str:
    return " ".join(expr.split())


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while len(s) >= 2 and s[0] == "(" and s[-1] == ")":
        depth = 0
        wraps = True
        for i, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i != len(s) - 1:
                    wraps = False
                    break
        if wraps and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _split_top_level_commas(raw: str, masked: str) -> List[Tuple[str, str]]:
    """Split `(raw, masked)` at top-level commas respecting balanced delimiters."""
    parts: List[Tuple[str, str]] = []
    start = dp = db = dc = 0
    for idx, ch in enumerate(masked):
        if ch == "(": dp += 1
        elif ch == ")" and dp > 0: dp -= 1
        elif ch == "[": db += 1
        elif ch == "]" and db > 0: db -= 1
        elif ch == "{": dc += 1
        elif ch == "}" and dc > 0: dc -= 1
        elif ch == "," and dp == 0 and db == 0 and dc == 0:
            parts.append((raw[start:idx].strip(), masked[start:idx].strip()))
            start = idx + 1
    tail_r, tail_m = raw[start:].strip(), masked[start:].strip()
    if tail_r or tail_m:
        parts.append((tail_r, tail_m))
    return parts


def _split_top_level_binop(raw: str, masked: str, op: str) -> Optional[Tuple[str, str, str, str]]:
    """Split a binary op `lhs <op> rhs` at top-level delimiter depth, returning `(raw_l, raw_r, masked_l, masked_r)`."""
    dp = db = dc = i = 0
    op_len, n = len(op), len(masked)
    while i <= n - op_len:
        ch = masked[i]
        if ch == "(": dp += 1
        elif ch == ")" and dp > 0: dp -= 1
        elif ch == "[": db += 1
        elif ch == "]" and db > 0: db -= 1
        elif ch == "{": dc += 1
        elif ch == "}" and dc > 0: dc -= 1
        elif dp == 0 and db == 0 and dc == 0 and masked[i : i + op_len] == op:
            prev_ch = masked[i - 1] if i > 0 else " "
            next_ch = masked[i + op_len] if i + op_len < n else " "
            if op == "==" and (prev_ch in "=!<>:" or next_ch in "=>"):
                i += 1
                continue
            if op in ("<", ">") and (prev_ch in "=<->:" or next_ch in "=<>"):
                i += 1
                continue
            return raw[:i].strip(), raw[i + op_len :].strip(), masked[:i].strip(), masked[i + op_len :].strip()
        i += 1
    return None


def _check_bool_expr_tautology(raw_expr: str, masked_expr: str) -> Tuple[bool, str]:
    """Check whether a boolean expression in `assert!(...)` is a tautology."""
    raw_expr = _strip_outer_parens(_normalize_ws(raw_expr))
    masked_expr = _strip_outer_parens(_normalize_ws(masked_expr))
    if raw_expr in ("true", "!false"):
        return True, f"trivial tautology `assert!({raw_expr})`"
    if _is_pure_literal_expr(raw_expr):
        return True, f"constant-only assertion `assert!({raw_expr})`"
    or_split = _split_top_level_binop(raw_expr, masked_expr, "||")
    if or_split is not None:
        lhs_r, rhs_r, lhs_m, rhs_m = or_split
        l_taut, _ = _check_bool_expr_tautology(lhs_r, lhs_m)
        r_taut, _ = _check_bool_expr_tautology(rhs_r, rhs_m)
        if l_taut or r_taut:
            return True, f"disjunctive tautology `assert!({raw_expr})`"
        return False, ""
    and_split = _split_top_level_binop(raw_expr, masked_expr, "&&")
    if and_split is not None:
        lhs_r, rhs_r, lhs_m, rhs_m = and_split
        l_taut, _ = _check_bool_expr_tautology(lhs_r, lhs_m)
        r_taut, _ = _check_bool_expr_tautology(rhs_r, rhs_m)
        if l_taut and r_taut:
            return True, f"conjunctive tautology `assert!({raw_expr})`"
        return False, ""
    for op in ("==", "!=", "<=", ">=", "<", ">"):
        split = _split_top_level_binop(raw_expr, masked_expr, op)
        if split is not None:
            lhs, rhs = _strip_outer_parens(split[0]), _strip_outer_parens(split[1])
            if op in ("==", "<=", ">=") and lhs == rhs:
                return True, f"reflexive tautology `assert!({lhs} {op} {rhs})`"
            if _is_pure_literal_expr(lhs) and _is_pure_literal_expr(rhs):
                return True, f"constant-only comparison `assert!({lhs} {op} {rhs})`"
    m_match = _MATCHES_MACRO_RE.match(masked_expr)
    if m_match:
        open_idx = m_match.end() - 1
        open_ch = m_match.group(1)
        end_after = skip_balanced_delims(masked_expr, open_idx, open_ch, _DELIM_CLOSE[open_ch])
        if end_after is not None:
            inner_r = raw_expr[open_idx + 1 : end_after - 1]
            inner_m = masked_expr[open_idx + 1 : end_after - 1]
            m_parts = _split_top_level_commas(inner_r, inner_m)
            if len(m_parts) >= 2:
                scrutinee, pattern = m_parts[0][0], m_parts[1][0]
                if _strip_outer_parens(pattern) == "_":
                    return True, f"wildcard tautology `assert!(matches!({scrutinee}, _))`"
                if _is_pure_literal_expr(scrutinee):
                    return True, f"constant-only `matches!` on `{scrutinee}`"
    return False, ""


def _check_tautology(
    macro_name: str,
    checked_raw: Tuple[str, ...],
    checked_masked: Tuple[str, ...],
) -> Tuple[bool, str]:
    """Return `(is_tautology, reason)` for a parsed assertion macro invocation."""
    if not checked_raw:
        return True, f"empty `{macro_name}!` invocation"
    if macro_name == "assert":
        return _check_bool_expr_tautology(checked_raw[0], checked_masked[0])

    if len(checked_raw) < 2:
        return True, f"incomplete `{macro_name}!` invocation"
    lhs = _strip_outer_parens(_normalize_ws(checked_raw[0]))
    rhs = _strip_outer_parens(_normalize_ws(checked_raw[1]))
    if macro_name == "assert_eq" and lhs == rhs:
        return True, f"reflexive tautology `assert_eq!({lhs}, {rhs})`"
    if _is_pure_literal_expr(lhs) and _is_pure_literal_expr(rhs):
        return True, f"constant-only `{macro_name}!({lhs}, {rhs})`"
    return False, ""


def _blank_comment_spans(raw_text: str, comment_spans: Sequence[object]) -> str:
    """Replace comment spans with spaces (preserving newlines and 1-to-1 character offsets)."""
    if not comment_spans:
        return raw_text
    chars = list(raw_text)
    n = len(chars)
    for cspan in comment_spans:
        for idx in range(int(getattr(cspan, "start", 0)), min(int(getattr(cspan, "end", 0)), n)):
            if chars[idx] not in ("\n", "\r"):
                chars[idx] = " "
    return "".join(chars)


def _extract_assertions(
    raw_body: str,
    masked_body: str,
    *,
    comments_stripped: bool = False,
) -> List[_ParsedAssertion]:
    """Parse all `assert!`/`assert_eq!`/`assert_ne!` invocations inside a function body."""
    raw_clean = (
        raw_body
        if comments_stripped
        else _blank_comment_spans(raw_body, lex_rust2024_via_audit(raw_body).comment_spans)
    )
    results: List[_ParsedAssertion] = []
    pos = 0
    n = len(masked_body)
    while pos < n:
        m = _ASSERT_MACRO_RE.search(masked_body, pos)
        if m is None:
            break
        macro_name = m.group(1)
        open_ch = m.group(2)
        open_idx = m.end() - 1
        end_after = skip_balanced_delims(masked_body, open_idx, open_ch, _DELIM_CLOSE[open_ch])
        if end_after is None:
            pos = m.end()
            continue
        inner_raw = raw_clean[open_idx + 1 : end_after - 1]
        inner_masked = masked_body[open_idx + 1 : end_after - 1]
        parts = _split_top_level_commas(inner_raw, inner_masked)
        needed = 1 if macro_name == "assert" else 2
        checked_raw = tuple(p[0] for p in parts[:needed])
        checked_masked = tuple(p[1] for p in parts[:needed])
        is_taut, reason = _check_tautology(macro_name, checked_raw, checked_masked)
        results.append(_ParsedAssertion(macro_name, checked_raw, checked_masked, is_taut, reason))
        pos = end_after
    return results


def _collect_imported_symbols_for_mod(masked_src: str) -> Dict[str, Set[str]]:
    """Map snippet module name -> set of symbols imported from it via `use`."""
    mapping: Dict[str, Set[str]] = {}
    for m in _USE_IMPORT_RE.finditer(masked_src):
        mod_name = m.group(1)
        tail = m.group(2).strip()
        bucket = mapping.setdefault(mod_name, set())
        if tail == "*":
            bucket.add("*")
            continue
        for item in re.split(r"[{},]", tail):
            item = item.strip()
            if not item or item == "self":
                continue
            if " as " in item:
                alias = item.split(" as ", 1)[1].strip()
                if alias and alias != "_":
                    bucket.add(alias)
            else:
                leaf = item.split("::")[-1].strip()
                if leaf and leaf != "*":
                    bucket.add(leaf)
    return mapping


def _has_mod_qualified(text: str, mod_name: str) -> bool:
    if mod_name not in text or "::" not in text:
        return False
    return any(m.group(1) == mod_name for m in _MOD_QUALIFIED_PREFIX_RE.finditer(text))


_RUN_CALL_EXPR_RE = re.compile(
    r"(?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)+run\s*\(\s*\)(?:\s*\.\s*await)?"
)
_LET_RUN_BIND_RE = re.compile(
    r"\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=;]+)?=\s*"
    r"(?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)+run\s*\(\s*\)(?:\s*\.\s*await)?\s*;"
)


def _find_run_unit_vars(masked_body: str) -> Set[str]:
    return set(_LET_RUN_BIND_RE.findall(masked_body))


def _vacuous_run_unit_reason(a: _ParsedAssertion, run_unit_vars: Set[str]) -> Optional[str]:
    if a.macro_name != "assert_eq" or len(a.checked_args_raw) < 2:
        return None
    lhs = _strip_outer_parens(_normalize_ws(a.checked_args_raw[0]))
    rhs = _strip_outer_parens(_normalize_ws(a.checked_args_raw[1]))
    if lhs in ("", "()"):
        other = rhs
    elif rhs in ("", "()"):
        other = lhs
    else:
        return None
    if _RUN_CALL_EXPR_RE.fullmatch(other) or other in run_unit_vars:
        return f"vacuous `::run()` unit comparison `assert_eq!({lhs or '()'}, {rhs or '()'})`"
    return None


def _strip_bare_run_stmts(masked_body: str, mod_name: str) -> str:
    if "run" not in masked_body or mod_name not in masked_body:
        return masked_body
    return _ANY_BARE_RUN_STMT_RE.sub(
        lambda m: ";" if m.group(1) == mod_name else m.group(0),
        masked_body,
    )


def _scan_to_top_level_semi(masked: str, start: int) -> int:
    dp = db = dc = 0
    for idx in range(start, len(masked)):
        ch = masked[idx]
        if ch == "(": dp += 1
        elif ch == ")" and dp > 0: dp -= 1
        elif ch == "[": db += 1
        elif ch == "]" and db > 0: db -= 1
        elif ch == "{": dc += 1
        elif ch == "}" and dc > 0: dc -= 1
        elif ch == ";" and dp == 0 and db == 0 and dc == 0:
            return idx
    return len(masked)


def _propagate_tainted(
    without_bare_run: str,
    mod_name: str,
    tainted: Set[str],
) -> None:
    bindings: List[Tuple[Set[str], bool, Set[str]]] = []
    for lm in _LET_HEAD_RE.finditer(without_bare_run):
        lhs_idents = {t for t in _IDENT_RE.findall(lm.group(1)) if t != "_" and t not in _RUST_KEYWORDS}
        if lhs_idents:
            semi_idx = _scan_to_top_level_semi(without_bare_run, lm.end())
            rhs = f"{lm.group(2) or ''} {without_bare_run[lm.end() : semi_idx]}"
            bindings.append((lhs_idents, _has_mod_qualified(rhs, mod_name), set(_IDENT_RE.findall(rhs))))
    for fm in _FOR_LOOP_RE.finditer(without_bare_run):
        end_after = skip_balanced_delims(without_bare_run, fm.end() - 1, "{", "}")
        if end_after is not None:
            loop_body = without_bare_run[fm.end() : end_after - 1]
            targets = {t for t in _IDENT_RE.findall(fm.group(1)) if t != "_" and t not in _RUST_KEYWORDS} | {
                t for t in _ASSIGN_TARGET_RE.findall(loop_body) if t not in _RUST_KEYWORDS
            }
            if targets:
                rhs = f"{fm.group(2)} {loop_body}"
                bindings.append((targets, _has_mod_qualified(rhs, mod_name), set(_IDENT_RE.findall(rhs))))
    mut_calls = [
        (mt, _has_mod_qualified(stmt, mod_name), set(_IDENT_RE.findall(stmt)))
        for stmt in _STMT_SPLIT_RE.split(without_bare_run)
        if (mt := set(_MUT_ARG_RE.findall(stmt)))
    ]
    changed = True
    while changed:
        changed = False
        for lhs_idents, has_mod, rhs_idents in (*bindings, *mut_calls):
            if has_mod or (tainted & rhs_idents):
                before = len(tainted)
                tainted.update(lhs_idents)
                changed = changed or len(tainted) > before


def _verified_assert_helper_names(fn_bodies: Dict[str, Tuple[str, str]]) -> Set[str]:
    """Return known plus local `assert_*` helpers that transitively perform a real assertion."""
    verified: Set[str] = set(_KNOWN_ASSERT_HELPERS)
    local_helpers = [name for name in fn_bodies if name.startswith("assert_")]
    if not local_helpers:
        return verified
    direct: Set[str] = set()
    callees: Dict[str, Set[str]] = {}
    for fn_name, (raw_body, masked_body) in fn_bodies.items():
        assertions = _extract_assertions(raw_body, masked_body, comments_stripped=True)
        run_vars = _find_run_unit_vars(masked_body)
        if any(not a.is_tautology and _vacuous_run_unit_reason(a, run_vars) is None for a in assertions):
            direct.add(fn_name)
        callees[fn_name] = set(_IDENT_RE.findall(masked_body))
    changed = True
    while changed:
        changed = False
        for fn_name in fn_bodies:
            if fn_name not in direct and (callees[fn_name] & (direct | _KNOWN_ASSERT_HELPERS)):
                direct.add(fn_name)
                changed = True
    verified.update(name for name in local_helpers if name in direct)
    return verified


def _assert_helper_args_idents(
    masked_body: str,
    raw_body: str = "",
    verified_helpers: Sequence[str] | Set[str] = _KNOWN_ASSERT_HELPERS,
) -> Tuple[Set[str], List[str]]:
    idents: Set[str] = set()
    raw_args: List[str] = []
    for m in _ASSERT_HELPER_CALL_RE.finditer(masked_body):
        if m.group(1) not in verified_helpers:
            continue
        end_after = skip_balanced_delims(masked_body, m.end() - 1, "(", ")")
        if end_after is not None:
            idents.update(_IDENT_RE.findall(masked_body[m.end() : end_after - 1]))
            if raw_body:
                raw_args.append(raw_body[m.end() : end_after - 1])
    return idents, raw_args


def _raw_spec_asserted_in_body(
    spec_name: str,
    raw_body: str,
    masked_body: str,
    non_trivial: Sequence[_ParsedAssertion],
    file_raw_bindings: Dict[str, Set[str]],
    verified_helpers: Sequence[str] | Set[str] = _KNOWN_ASSERT_HELPERS,
) -> bool:
    helper_idents, helper_raw_args = _assert_helper_args_idents(masked_body, raw_body, verified_helpers)
    if not non_trivial and not helper_idents and not helper_raw_args:
        return False
    checked_raw = [arg for a in non_trivial for arg in a.checked_args_raw] + helper_raw_args
    if any(m.group(1) == spec_name for c in checked_raw for m in _INLINE_INCLUDE_RAW_RE.finditer(c)):
        return True
    bound = {b for b in file_raw_bindings.get(spec_name, ()) if b != "_"}
    for m in _RAW_BINDING_INCLUDE_RE.finditer(raw_body):
        if m.group(2) == spec_name and m.group(1) != "_":
            bound.add(m.group(1))
    if not bound:
        return False
    tainted = set(bound)
    _propagate_tainted(masked_body, "", tainted)
    if tainted & helper_idents:
        return True
    return any(tainted & set(_IDENT_RE.findall(arg)) for a in non_trivial for arg in a.checked_args_masked)


def _body_asserts_snippet(
    mod_name: str,
    masked_body: str,
    non_trivial_assertions: Sequence[_ParsedAssertion],
    file_imports: Dict[str, Set[str]],
    local_imports: Dict[str, Set[str]],
    *,
    body_idents: Optional[Set[str]] = None,
    mod_qualified_prefixes: Optional[Set[str]] = None,
) -> Tuple[bool, bool]:
    """Return `(is_invoked, has_tied_assertion)` for `mod_name` in one function body."""
    imported_syms = file_imports.get(mod_name, set()) | local_imports.get(mod_name, set())
    idents = body_idents if body_idents is not None else set(_IDENT_RE.findall(masked_body))
    explicit_syms = imported_syms - {"*"}
    has_imported_use = bool(explicit_syms & idents)
    has_mod_qualified = (
        mod_name in mod_qualified_prefixes
        if mod_qualified_prefixes is not None
        else _has_mod_qualified(masked_body, mod_name)
    )
    is_invoked = has_mod_qualified or has_imported_use
    if not is_invoked or not non_trivial_assertions:
        return is_invoked, False

    without_bare_run = _strip_bare_run_stmts(masked_body, mod_name)
    if not (_has_mod_qualified(without_bare_run, mod_name) or has_imported_use):
        return True, False

    for assertion in non_trivial_assertions:
        for arg_masked in assertion.checked_args_masked:
            if _has_mod_qualified(arg_masked, mod_name) or (
                explicit_syms and (explicit_syms & set(_IDENT_RE.findall(arg_masked)))
            ):
                return True, True

    tainted: Set[str] = set(explicit_syms)
    for nfn in _NESTED_FN_RE.finditer(without_bare_run):
        brace_idx = without_bare_run.find("{", nfn.end())
        if brace_idx != -1:
            end_after = skip_balanced_delims(without_bare_run, brace_idx, "{", "}")
            if end_after is not None and _has_mod_qualified(without_bare_run[nfn.start() : end_after], mod_name):
                tainted.add(nfn.group(1))
    _propagate_tainted(without_bare_run, mod_name, tainted)
    for assertion in non_trivial_assertions:
        for arg_masked in assertion.checked_args_masked:
            if tainted & set(_IDENT_RE.findall(arg_masked)):
                return True, True
    return True, False


def verify_snippet_assertions(
    crate_rel: str,
    test_rel: str,
    test_files_raw: Sequence[str],
    declared_non_raw_specs: Sequence[str],
    declared_raw_specs: Sequence[str],
    errors: List[str],
) -> None:
    """Verify every extracted `SnippetSpec` has a non-trivial behavioral assertion in a test fn."""
    if not declared_non_raw_specs and not declared_raw_specs:
        return

    invoked_in_test: Set[str] = set()
    asserted_in_test: Set[str] = set()
    verified_raw_specs: Set[str] = set()
    tautology_hits: List[str] = []
    declared_non_raw_set = set(declared_non_raw_specs)
    declared_raw_set = set(declared_raw_specs)

    for raw_text in test_files_raw:
        sym_idx = symbol_index_via_audit(raw_text)
        lex = lex_rust2024_via_audit(raw_text)
        masked_text = lex.masked_code
        raw_no_comments = _blank_comment_spans(raw_text, lex.comment_spans)
        file_imports = _collect_imported_symbols_for_mod(masked_text)
        file_raw_bindings: Dict[str, Set[str]] = {}
        for rm in _RAW_BINDING_INCLUDE_RE.finditer(raw_no_comments):
            if rm.group(2) in declared_raw_set:
                file_raw_bindings.setdefault(rm.group(2), set()).add(rm.group(1))
        test_fn_names = {f.name for f in sym_idx.functions if f.is_test}
        spans = extract_fn_decl_and_body_spans(masked_text, already_masked=True)
        fn_bodies: Dict[str, Tuple[str, str]] = {
            fn_name: (raw_no_comments[body_s:body_e], masked_text[body_s:body_e])
            for fn_name, _decl_s, body_s, body_e in spans
        }
        verified_helpers = _verified_assert_helper_names(fn_bodies)
        reachable_fns: Set[str] = set(test_fn_names)
        queue = list(test_fn_names)
        while queue:
            pair = fn_bodies.get(queue.pop())
            if pair is None:
                continue
            called = set(_IDENT_RE.findall(pair[1]))
            for candidate in fn_bodies:
                if candidate not in reachable_fns and candidate in called:
                    reachable_fns.add(candidate)
                    queue.append(candidate)

        for fn_name in sorted(reachable_fns):
            pair = fn_bodies.get(fn_name)
            if pair is None:
                continue
            raw_body, masked_body = pair
            assertions = _extract_assertions(raw_body, masked_body, comments_stripped=True)
            run_unit_vars = _find_run_unit_vars(masked_body)
            non_trivial: List[_ParsedAssertion] = []
            for a in assertions:
                if a.is_tautology:
                    tautology_hits.append(f"`{fn_name}`: {a.tautology_reason}")
                elif (run_reason := _vacuous_run_unit_reason(a, run_unit_vars)) is not None:
                    tautology_hits.append(f"`{fn_name}`: {run_reason}")
                else:
                    non_trivial.append(a)
            for raw_name in declared_raw_set - verified_raw_specs:
                if _raw_spec_asserted_in_body(
                    raw_name, raw_body, masked_body, non_trivial, file_raw_bindings, verified_helpers
                ):
                    verified_raw_specs.add(raw_name)
            if not declared_non_raw_set:
                continue
            local_imports = _collect_imported_symbols_for_mod(masked_body)
            body_idents = set(_IDENT_RE.findall(masked_body))
            mod_qualified_prefixes = set(_MOD_QUALIFIED_PREFIX_RE.findall(masked_body))
            candidate_specs = mod_qualified_prefixes & declared_non_raw_set
            for imports_map in (file_imports, local_imports):
                for mod_name, syms in imports_map.items():
                    if mod_name in declared_non_raw_set and ((syms - {"*"}) & body_idents):
                        candidate_specs.add(mod_name)
            for spec_name in candidate_specs:
                invoked, asserted = _body_asserts_snippet(
                    spec_name, masked_body, non_trivial, file_imports, local_imports,
                    body_idents=body_idents, mod_qualified_prefixes=mod_qualified_prefixes,
                )
                if invoked:
                    invoked_in_test.add(spec_name)
                if asserted:
                    asserted_in_test.add(spec_name)

    missing_raw = [name for name in declared_raw_specs if name not in verified_raw_specs]
    if missing_raw:
        errors.append(f"{test_rel}:1: snippet-harness-coverage lint: extracted raw snippet(s) from `{crate_rel}/build.rs` are not included/tested with a reachable assertion in `{test_rel}`: {', '.join(missing_raw)}")
    if tautology_hits:
        errors.append(f"{test_rel}:1: snippet-harness-coverage lint: tautological assertion(s) rejected in snippet harness: {'; '.join(sorted(set(tautology_hits)))}")
    uninvoked = [s for s in declared_non_raw_specs if s not in invoked_in_test]
    if uninvoked:
        errors.append(f"{test_rel}:1: snippet-harness-coverage lint: extracted snippet(s) from `{crate_rel}/build.rs` are not included/tested in `{test_rel}`: {', '.join(uninvoked)}")
    unasserted = [s for s in declared_non_raw_specs if s in invoked_in_test and s not in asserted_in_test]
    if unasserted:
        errors.append(f"{test_rel}:1: snippet-harness-coverage lint: extracted snippet(s) in `{test_rel}` lack a non-trivial behavioral assertion tied to the snippet (bare `::run()` smoke calls are forbidden): {', '.join(unasserted)}")
