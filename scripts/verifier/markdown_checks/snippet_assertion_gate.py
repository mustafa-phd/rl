"""AST-aware non-trivial behavioral assertion gate for `rl-snippet-harness` tests."""

from __future__ import annotations

import dataclasses
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

from verifier.core import ASSERT_MACRO_RE, skip_balanced_delims, split_top_level_commas_paired
from verifier.core.rust_text_helpers import scan_to_top_level_semi
from verifier.core.shared_patterns import RUST_IDENT_WORD_RE as _IDENT_RE
from verifier.rust_audit import extract_fn_decl_and_body_spans, lex_rust2024_via_audit, symbol_index_via_audit
from .helpers.snippet_literal_expr import is_pure_literal_expr as _is_pure_literal_expr
from .helpers.snippet_reachability import (
    blank_unreachable_body_spans as _blank_unreachable_body_spans,
    check_bool_expr_tautology as _check_bool_expr_tautology,
    compute_fn_mod_paths as _compute_fn_mod_paths,
    normalize_ws as _normalize_ws, strip_outer_parens as _strip_outer_parens,
)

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
_LOCAL_CLOSURE_LET_RE = re.compile(
    r"\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=;]+)?=\s*(?:async\s+)?(?:move\s+)?\|"
)
_STD_PATH_PREFIXES = frozenset({
    "std", "core", "alloc", "Self", "self", "super", "crate", "Option", "Result", "Vec", "String",
    "Box", "Arc", "Rc", "Cell", "RefCell", "Duration", "Instant", "ErrorKind", "Ordering", "IpAddr",
    "Ipv4Addr", "Ipv6Addr", "SocketAddr", "TcpListener", "TcpStream", "UdpSocket", "Path", "PathBuf",
    "HashMap", "HashSet", "BTreeMap", "BTreeSet", "VecDeque", "Cow", "Pin", "PhantomData", "u8",
    "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize", "f32", "f64",
    "bool", "char", "str",
})
_KNOWN_ASSERT_HELPERS = frozenset({"assert_std_snippet_compile_fails"})
_DELIM_CLOSE = {"(": ")", "[": "]", "{": "}"}
_RUST_KEYWORDS = frozenset({
    "as", "async", "await", "break", "const", "continue", "crate", "else", "enum", "extern", "false",
    "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref",
    "return", "self", "Self", "static", "struct", "super", "trait", "true", "type", "unsafe", "use",
    "where", "while", "Some", "None", "Ok", "Err", "matches", "assert", "assert_eq", "assert_ne",
    "vec", "format", "println",
})


@dataclasses.dataclass(frozen=True)
class _ParsedAssertion:
    macro_name: str
    checked_args_raw: Tuple[str, ...]
    checked_args_masked: Tuple[str, ...]
    is_tautology: bool
    tautology_reason: str


_FnKey = Tuple[str, str, int, int]


def _check_tautology(
    macro_name: str, checked_raw: Tuple[str, ...], checked_masked: Tuple[str, ...],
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
    raw_body: str, masked_body: str, *, comments_stripped: bool = False,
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
        m = ASSERT_MACRO_RE.search(masked_body, pos)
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
        parts = split_top_level_commas_paired(inner_raw, inner_masked)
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


_MATCHES_MACRO_RE = re.compile(r"^matches\s*!\s*([(\[{])")


def _vacuous_run_unit_reason(a: _ParsedAssertion, run_unit_vars: Set[str]) -> Optional[str]:
    is_run = lambda expr: bool(_RUN_CALL_EXPR_RE.fullmatch(expr) or expr in run_unit_vars)
    if a.macro_name == "assert_eq" and len(a.checked_args_raw) >= 2:
        lhs = _strip_outer_parens(_normalize_ws(a.checked_args_raw[0]))
        rhs = _strip_outer_parens(_normalize_ws(a.checked_args_raw[1]))
        other = rhs if lhs in ("", "()") else (lhs if rhs in ("", "()") else None)
        if other is not None and is_run(other):
            return f"vacuous `::run()` unit comparison `assert_eq!({lhs or '()'}, {rhs or '()'})`"
        return None
    if a.macro_name != "assert" or not a.checked_args_raw:
        return None
    expr = _strip_outer_parens(_normalize_ws(a.checked_args_raw[0]))
    if "==" in expr and expr.count("==") == 1:
        lhs, rhs = (_strip_outer_parens(p.strip()) for p in expr.split("==", 1))
        other = rhs if lhs in ("", "()") else (lhs if rhs in ("", "()") else None)
        if other is not None and is_run(other):
            return f"vacuous `::run()` unit comparison `assert!({expr})`"
    if (m := _MATCHES_MACRO_RE.match(expr)) is not None:
        end_after = skip_balanced_delims(expr, m.end() - 1, m.group(1), _DELIM_CLOSE[m.group(1)])
        if end_after == len(expr):
            inner = expr[m.end() : end_after - 1]
            parts = [p[0] for p in split_top_level_commas_paired(inner, inner)]
            if len(parts) >= 2 and is_run(_strip_outer_parens(parts[0])) and _strip_outer_parens(parts[1]) in ("", "()", "_"):
                return f"vacuous `::run()` unit match `assert!({expr})`"
    return None


def _strip_bare_run_stmts(masked_body: str, mod_name: str) -> str:
    if "run" not in masked_body or mod_name not in masked_body:
        return masked_body
    return _ANY_BARE_RUN_STMT_RE.sub(
        lambda m: ";" if m.group(1) == mod_name else m.group(0),
        masked_body,
    )


def _propagate_tainted(
    without_bare_run: str,
    mod_name: str,
    tainted: Set[str],
) -> None:
    bindings: List[Tuple[Set[str], bool, Set[str]]] = []
    for lm in _LET_HEAD_RE.finditer(without_bare_run):
        lhs_idents = {t for t in _IDENT_RE.findall(lm.group(1)) if t != "_" and t not in _RUST_KEYWORDS}
        if lhs_idents:
            semi_idx = scan_to_top_level_semi(without_bare_run, lm.end())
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


def _verified_assert_helper_names(fn_bodies: Dict[_FnKey, Tuple[str, str]]) -> Set[str]:
    """Return known plus local `assert_*` helpers that transitively perform a real assertion."""
    verified: Set[str] = set(_KNOWN_ASSERT_HELPERS)
    local_helpers = [key for key in fn_bodies if key[1].startswith("assert_")]
    if not local_helpers:
        return verified
    direct: Set[_FnKey] = set()
    callees: Dict[_FnKey, Set[str]] = {}
    for key, (raw_body, masked_body) in fn_bodies.items():
        assertions = _extract_assertions(raw_body, masked_body, comments_stripped=True)
        run_vars = _find_run_unit_vars(masked_body)
        if any(not a.is_tautology and _vacuous_run_unit_reason(a, run_vars) is None for a in assertions):
            direct.add(key)
        callees[key] = set(_IDENT_RE.findall(masked_body))
    changed = True
    while changed:
        changed = False
        direct_names = {k[1] for k in direct} | _KNOWN_ASSERT_HELPERS
        for key in fn_bodies:
            if key not in direct and (callees[key] & direct_names):
                direct.add(key)
                changed = True
    verified.update(key[1] for key in local_helpers if key in direct)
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


def _has_non_std_qualified_path(text: str) -> bool:
    if "::" not in text:
        return False
    return any(
        m.group(1) not in _STD_PATH_PREFIXES and not text[m.end() :].lstrip().startswith("<")
        for m in _MOD_QUALIFIED_PREFIX_RE.finditer(text)
    )


def _non_std_imported_syms(imports_map: Dict[str, Set[str]]) -> Set[str]:
    syms: Set[str] = set()
    for mod_name, names in imports_map.items():
        if mod_name not in _STD_PATH_PREFIXES:
            syms.update(names - {"*"})
    return syms


def _find_local_closure_only_assertions(
    masked_body: str, non_trivial: Sequence[_ParsedAssertion], non_std_imports: Set[str], real_local_fns: Set[str],
) -> List[str]:
    """Detect assertions that only evaluate pure local closures/nested fns without calling real code."""
    if not non_trivial:
        return []
    helpers: Dict[str, Tuple[bool, Set[str]]] = {}
    helper_kind: Dict[str, str] = {}
    outer_body = masked_body
    for fn_name, decl_s, body_s, body_e in reversed(extract_fn_decl_and_body_spans(masked_body, already_masked=True)):
        if fn_name != "_" and fn_name not in _RUST_KEYWORDS:
            fn_body = masked_body[body_s:body_e]
            helpers[fn_name] = (_has_non_std_qualified_path(fn_body), set(_IDENT_RE.findall(fn_body)))
            helper_kind[fn_name] = "helper"
        outer_body = outer_body[:decl_s] + re.sub(r"[^\n]", " ", outer_body[decl_s:body_e]) + outer_body[body_e:]
    for cm in _LOCAL_CLOSURE_LET_RE.finditer(outer_body):
        cname = cm.group(1)
        if cname != "_" and cname not in _RUST_KEYWORDS:
            rhs = outer_body[cm.end() - 1 : scan_to_top_level_semi(outer_body, cm.end())]
            helpers[cname] = (_has_non_std_qualified_path(rhs), set(_IDENT_RE.findall(rhs)))
            helper_kind[cname] = "closure"
    if not helpers:
        return []

    real_tainted: Set[str] = set(non_std_imports) | set(real_local_fns)
    let_bindings: List[Tuple[Set[str], bool, Set[str]]] = []
    for lm in _LET_HEAD_RE.finditer(outer_body):
        lhs = {t for t in _IDENT_RE.findall(lm.group(1)) if t != "_" and t not in _RUST_KEYWORDS}
        if not lhs or lhs.issubset(helpers):
            continue
        rhs = f"{lm.group(2) or ''} {outer_body[lm.end() : scan_to_top_level_semi(outer_body, lm.end())]}"
        let_bindings.append((lhs, _has_non_std_qualified_path(rhs), set(_IDENT_RE.findall(rhs))))
    real_bindings = [*let_bindings, *(({h}, ext, idents) for h, (ext, idents) in helpers.items())]
    changed = True
    while changed:
        changed = False
        for lhs, has_ext, rhs_idents in real_bindings:
            if has_ext or (real_tainted & rhs_idents):
                before = len(real_tainted)
                real_tainted.update(lhs)
                changed = changed or len(real_tainted) > before

    pure_helpers = sorted(h for h in helpers if h not in real_tainted)
    if not pure_helpers:
        return []
    pure_derived: Dict[str, str] = {}
    changed = True
    while changed:
        changed = False
        for lhs, has_ext, rhs_idents in let_bindings:
            if has_ext or (real_tainted & rhs_idents):
                continue
            origin = next((h for h in pure_helpers if h in rhs_idents), next((pure_derived[v] for v in rhs_idents if v in pure_derived), None))
            if origin is None:
                continue
            for ident in lhs:
                if ident not in real_tainted and ident not in pure_derived:
                    pure_derived[ident] = origin
                    changed = True

    hits: List[str] = []
    for assertion in non_trivial:
        args = assertion.checked_args_masked
        called_pure = [h for h in pure_helpers if any(re.search(rf"\b{re.escape(h)}\s*(?:::<[^>]*>)?\s*\(", a) for a in args)]
        derived_hits = [pure_derived[i] for a in args for i in _IDENT_RE.findall(a) if i in pure_derived]
        if not called_pure and not derived_hits:
            continue
        if not any(_has_non_std_qualified_path(a) or (real_tainted & set(_IDENT_RE.findall(a))) for a in args):
            hname = called_pure[0] if called_pure else derived_hits[0]
            hits.append(f"test-local {helper_kind.get(hname, 'closure')} `{hname}` asserted without calling an extracted snippet or companion crate")
    return hits


def verify_snippet_assertions(
    crate_rel: str, test_rel: str, test_files_raw: Sequence[str],
    declared_non_raw_specs: Sequence[str], declared_raw_specs: Sequence[str], errors: List[str],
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
        test_fn_syms = [f for f in sym_idx.functions if f.is_test]
        raw_spans = extract_fn_decl_and_body_spans(masked_text, already_masked=True)
        mod_spans = _compute_fn_mod_paths(masked_text, raw_spans)
        name_counts: Dict[str, int] = {}
        for _, fn_name, _, _, _ in mod_spans:
            name_counts[fn_name] = name_counts.get(fn_name, 0) + 1
        fn_bodies: Dict[_FnKey, Tuple[str, str]] = {}
        test_fn_keys: Set[_FnKey] = set()
        for mod_path, fn_name, decl_s, body_s, body_e in mod_spans:
            key: _FnKey = (mod_path, fn_name, body_s, body_e)
            raw_b, masked_b = _blank_unreachable_body_spans(
                raw_no_comments[body_s:body_e], masked_text[body_s:body_e]
            )
            fn_bodies[key] = (raw_b, masked_b)
            decl_line = raw_text.count("\n", 0, decl_s) + 1
            if any(
                f.name == fn_name
                and (
                    (f.start_line <= 1 and f.end_line <= 1 and name_counts.get(fn_name, 0) == 1)
                    or (f.start_line <= decl_line <= f.end_line)
                )
                for f in test_fn_syms
            ):
                test_fn_keys.add(key)
        verified_helpers = _verified_assert_helper_names(fn_bodies)
        file_non_std_imports = _non_std_imported_syms(file_imports)
        real_local_fns = {
            k[1]
            for k, (_, mb) in fn_bodies.items()
            if k not in test_fn_keys
            and (_has_non_std_qualified_path(mb) or (file_non_std_imports & set(_IDENT_RE.findall(mb))))
        }
        reachable_fns: Set[_FnKey] = set(test_fn_keys)
        queue = list(test_fn_keys)
        while queue:
            pair = fn_bodies.get(queue.pop())
            if pair is None:
                continue
            called = set(_IDENT_RE.findall(pair[1]))
            for candidate in fn_bodies:
                if candidate not in reachable_fns and candidate[1] in called:
                    reachable_fns.add(candidate)
                    queue.append(candidate)

        for fn_key in sorted(reachable_fns):
            pair = fn_bodies.get(fn_key)
            if pair is None:
                continue
            mod_path, fn_name, _body_s, _body_e = fn_key
            display_name = f"{mod_path}::{fn_name}" if mod_path else fn_name
            raw_body, masked_body = pair
            assertions = _extract_assertions(raw_body, masked_body, comments_stripped=True)
            run_unit_vars = _find_run_unit_vars(masked_body)
            non_trivial: List[_ParsedAssertion] = []
            for a in assertions:
                if a.is_tautology:
                    tautology_hits.append(f"`{display_name}`: {a.tautology_reason}")
                elif (run_reason := _vacuous_run_unit_reason(a, run_unit_vars)) is not None:
                    tautology_hits.append(f"`{display_name}`: {run_reason}")
                else:
                    non_trivial.append(a)
            for raw_name in declared_raw_set - verified_raw_specs:
                if _raw_spec_asserted_in_body(
                    raw_name, raw_body, masked_body, non_trivial, file_raw_bindings, verified_helpers
                ):
                    verified_raw_specs.add(raw_name)
            local_imports = _collect_imported_symbols_for_mod(masked_body)
            non_std_imports = file_non_std_imports | _non_std_imported_syms(local_imports)
            if "rl-snippet-externs" not in raw_text[_body_s:_body_e]:
                for closure_reason in _find_local_closure_only_assertions(masked_body, non_trivial, non_std_imports, real_local_fns):
                    tautology_hits.append(f"`{display_name}`: {closure_reason}")
            if not declared_non_raw_set:
                continue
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
