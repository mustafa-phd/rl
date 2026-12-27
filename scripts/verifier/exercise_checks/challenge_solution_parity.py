"""AST-backed challenge solution signature parity and walkthrough consistency checks."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

from verifier.cargo_checks import _NON_CRATE_RUST_SYMBOLS
from verifier.core import (
    ANTI_SPOILER_LEVEL_DIR_RE,
    WALKTHROUGH_MARKER_RE,
    _is_fence_close,
    _parse_fence_open,
    classify_block,
    extract_fenced_blocks,
)
from verifier.rust_audit import lex_rust2024_via_audit, symbol_index_via_audit
from verifier.snapshot import snapshot_read_text

from .extract_challenge_requested import (
    _extract_lesson_challenge_spans,
    _normalize_rust_type_str,
    extract_challenge_requested_signatures,
)
from .lesson_exercise_anti import (
    _CHALLENGE_BACKTICK_RE,
    _CHALLENGE_BARE_PREFIX_RE,
    _CHALLENGE_DETAILS_OPEN_RE,
    _CHALLENGE_FN_PREFIX_RE,
    _CHALLENGE_HELPER_BEFORE_RE,
    _CHALLENGE_IMPL_HEADER_RE,
    _CHALLENGE_QUALIFIED_PREFIX_RE,
    _CHALLENGE_SELF_PARAM_RE,
    _CHALLENGE_TRAIT_CTX_BEFORE_RE,
    _CHALLENGE_TRAIT_INLINE_RE,
    _CHALLENGE_TYPED_PARAM_RE,
    _CHALLENGE_TYPE_CTX_AFTER_RE,
    _CHALLENGE_TYPE_CTX_BEFORE_RE,
    _CHALLENGE_TYPE_IDENT_RE,
    _split_balanced_parens,
    extract_lesson_challenge_prompt,
)


_DETAILS_CLOSE_RE = re.compile(r"</details\s*>", re.I)
_APPENDIX_HEADING_RE = re.compile(r"^##\s+ملحق\b")
_APPENDIX_REF_RE = re.compile(r"(?:الملحق|\bappendix\b)", re.I)
_NEXT_H2_RE = re.compile(r"^##\s+")
_WALKTHROUGH_HEADING_RE = re.compile(
    rf"^(?:{WALKTHROUGH_MARKER_RE.pattern}|##\s+خطأ شائع\b)"
)
_SECTION_BOUNDARY_RE = re.compile(r"^(?:##\s+|###\s+|---\s*$)")
_COPY_CLAIM_RE = re.compile(
    r"(?:يطبّق|تطبّق|يحقق|تحقق|تشتق|يشتق|أخطاء\s+`Copy`|نوع\s+`Copy`|implements\s+`Copy`|derives\s+`Copy`)",
    re.I,
)
_COPY_NEGATION_RE = re.compile(
    r"(?:لا\s+(?:يطبّق|تطبّق|يحقق|تحقق|تشتق|يشتق)|بدون\s+`?Copy`?|دون\s+`?Copy`?|غير\s+`?Copy`?|\bnot\s+`?Copy`?|\bwithout\s+`?Copy`?)",
    re.I,
)
_MULTIWORD_PASCAL_RE = re.compile(r"^[A-Z][a-z]+[A-Z][A-Za-z0-9]*$")
_RUST_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_STD_PATH_PREFIX_RE = re.compile(r"\b(?:std|core|alloc)::(?:[a-z_][a-z0-9_]*::)+")
_MOD_PATH_PREFIX_RE = re.compile(r"\b(?:[a-z_][a-z0-9_]*::)+(?=[A-Z])")
_LIFETIME_REF_RE = re.compile(r"&'[a-z_][a-z0-9_]*\s+")
_LIFETIME_GENERIC_RE = re.compile(r"<'[a-z_][a-z0-9_]*(?:,\s*)?")


def _split_top_level_args(inner: str) -> List[str]:
    parts, cur, d_a, d_p, d_b = [], [], 0, 0, 0
    for ch in inner:
        if ch == "<": d_a += 1
        elif ch == ">" and d_a > 0: d_a -= 1
        elif ch == "(": d_p += 1
        elif ch == ")" and d_p > 0: d_p -= 1
        elif ch == "[": d_b += 1
        elif ch == "]" and d_b > 0: d_b -= 1
        elif ch == "," and d_a == 0 and d_p == 0 and d_b == 0:
            if (p := "".join(cur).strip()): parts.append(p)
            cur = []
            continue
        cur.append(ch)
    if (p := "".join(cur).strip()): parts.append(p)
    return parts


def _split_generic_type(ty: str) -> Optional[Tuple[str, List[str]]]:
    lt = ty.find("<")
    if lt == -1 or not ty.endswith(">"):
        return None
    depth = 0
    for idx in range(lt, len(ty)):
        depth += (1 if ty[idx] == "<" else -1 if ty[idx] == ">" else 0)
        if depth == 0 and idx != len(ty) - 1:
            return None
    return (ty[:lt].strip(), _split_top_level_args(ty[lt + 1 : -1])) if depth == 0 else None


def _canonicalize_return_type(
    ty: Optional[str],
    owner_type: Optional[str] = None,
) -> str:
    """Normalize a Rust return type string for static AST parity comparison."""
    if ty is None:
        return "()"
    norm = _normalize_rust_type_str(ty)
    norm = _STD_PATH_PREFIX_RE.sub("", norm)
    if owner_type:
        norm = re.sub(rf"\b{re.escape(owner_type)}(?:<[^<>]*>)?", "Self", norm)
    return norm


def _canonicalize_param_type(ty: str, owner_type: Optional[str] = None) -> str:
    norm = _canonicalize_return_type(ty, owner_type=owner_type)
    norm = _MOD_PATH_PREFIX_RE.sub("", norm)
    norm = _LIFETIME_REF_RE.sub("&", norm)
    norm = _LIFETIME_GENERIC_RE.sub("<", norm).replace("<>", "")
    return norm


def _types_match_with_wildcards(exp_norm: str, act_norm: str) -> bool:
    if exp_norm == "_" or exp_norm == act_norm:
        return True
    exp_gen = _split_generic_type(exp_norm)
    act_gen = _split_generic_type(act_norm)
    if exp_gen is not None and act_gen is not None:
        exp_base, exp_args = exp_gen
        act_base, act_args = act_gen
        if exp_base == act_base and len(exp_args) == len(act_args):
            return all(_types_match_with_wildcards(ea, aa) for ea, aa in zip(exp_args, act_args))
    return False


def _return_types_compatible(
    expected: str,
    actual: Optional[str],
    owner_type: Optional[str] = None,
) -> bool:
    """Return True if `actual` return type matches `expected` under AST normalization."""
    exp_norm = _canonicalize_return_type(expected, owner_type=owner_type)
    act_norm = _canonicalize_return_type(actual, owner_type=owner_type)
    return _types_match_with_wildcards(exp_norm, act_norm)


def _parse_prompt_param_types(params: str) -> Optional[Tuple[str, ...]]:
    cleaned = params.strip()
    if not cleaned or "..." in cleaned:
        return None
    out: List[str] = []
    for item in _split_top_level_args(cleaned):
        if _CHALLENGE_SELF_PARAM_RE.match(item):
            continue
        if ":" not in item:
            return None
        ty = item.split(":", 1)[1].strip()
        if not ty:
            return None
        out.append(_normalize_rust_type_str(ty))
    return tuple(out) if out else None


def _extract_challenge_requested_params(
    prompt: str,
) -> Tuple[Dict[str, Tuple[str, ...]], Dict[Tuple[str, str], Tuple[str, ...]], Dict[Tuple[str, str], Tuple[str, ...]]]:
    free_p: Dict[str, Tuple[str, ...]] = {}
    impl_p: Dict[Tuple[str, str], Tuple[str, ...]] = {}
    trait_p: Dict[Tuple[str, str], Tuple[str, ...]] = {}
    ctx: Optional[Tuple[str, ...]] = None

    def _rec(name: str, params: str, rest: str) -> None:
        pts = None if name == "main" else _parse_prompt_param_types(params)
        if pts is None:
            return
        if bool(_CHALLENGE_SELF_PARAM_RE.match(params)) or (bool(re.search(r"\bSelf\b", rest)) and ctx is not None):
            if ctx is not None:
                if ctx[0] in ("trait", "impl_trait"): trait_p.setdefault((ctx[1], name), pts)
                if ctx[0] == "type": impl_p.setdefault((ctx[1], name), pts)
                elif ctx[0] == "impl_trait": impl_p.setdefault((ctx[2], name), pts)
        else:
            free_p.setdefault(name, pts)

    for m in _CHALLENGE_BACKTICK_RE.finditer(prompt):
        span = m.group(1).strip()
        before, after = prompt[max(0, m.start() - 60) : m.start()].rstrip(), prompt[m.end() : min(len(prompt), m.end() + 30)].lstrip()
        if (m_trait := _CHALLENGE_TRAIT_INLINE_RE.match(span)) is not None:
            ctx = ("trait", m_trait.group(1))
            for m_fn in re.finditer(r"\bfn\s+([a-z_][a-z0-9_]*)\s*(?:<[^>]*>)?\s*\(", m_trait.group(2)):
                sp = _split_balanced_parens(m_trait.group(2), m_fn.end() - 1)
                if sp and m_fn.group(1) != "main" and (pts := _parse_prompt_param_types(sp[0])) is not None:
                    trait_p.setdefault((m_trait.group(1), m_fn.group(1)), pts)
        elif (m_impl := _CHALLENGE_IMPL_HEADER_RE.match(span)) is not None:
            ctx = ("impl_trait", m_impl.group(1), m_impl.group(2)) if m_impl.group(1) else ("type", m_impl.group(2))
        elif (m_type := _CHALLENGE_TYPE_IDENT_RE.match(span)) is not None and "::" not in span and "(" not in span.split("{", 1)[0]:
            tname = m_type.group(1) or m_type.group(2)
            if _CHALLENGE_TRAIT_CTX_BEFORE_RE.search(before): ctx = ("trait", tname)
            elif _CHALLENGE_TYPE_CTX_BEFORE_RE.search(before) or _CHALLENGE_TYPE_CTX_AFTER_RE.match(after): ctx = ("type", tname)
        elif (m_fn := _CHALLENGE_FN_PREFIX_RE.match(span)) is not None:
            if (sp := _split_balanced_parens(span, m_fn.end() - 1)) is not None: _rec(m_fn.group(1), sp[0], sp[1])
        elif (m_qual := _CHALLENGE_QUALIFIED_PREFIX_RE.match(span)) is not None and not _CHALLENGE_HELPER_BEFORE_RE.search(before):
            if (sp := _split_balanced_parens(span, m_qual.end() - 1)) is not None and m_qual.group(2) != "main":
                if (pts := _parse_prompt_param_types(sp[0])) is not None:
                    impl_p.setdefault((m_qual.group(1), m_qual.group(2)), pts)
        elif (m_bare := _CHALLENGE_BARE_PREFIX_RE.match(span)) is not None and not _CHALLENGE_HELPER_BEFORE_RE.search(before):
            sp = _split_balanced_parens(span, m_bare.end() - 1)
            if sp is not None and (_CHALLENGE_SELF_PARAM_RE.match(sp[0]) or _CHALLENGE_TYPED_PARAM_RE.search(sp[0])):
                _rec(m_bare.group(1), sp[0], sp[1])
    return free_p, impl_p, trait_p


def _params_compatible(
    expected: Tuple[str, ...],
    actual: Tuple[str, ...],
    owner_type: Optional[str] = None,
) -> bool:
    act_non_self = tuple(p for p in actual if not _CHALLENGE_SELF_PARAM_RE.match(p.strip()))
    if len(expected) != len(act_non_self):
        return False
    return all(
        _types_match_with_wildcards(
            _canonicalize_param_type(e, owner_type=owner_type),
            _canonicalize_param_type(a, owner_type=owner_type),
        )
        for e, a in zip(expected, act_non_self)
    )


def _check_sig_parity(
    rel_md: str,
    challenge_line_no: int,
    label: str,
    exp_ret: Optional[str],
    exp_params: Optional[Tuple[str, ...]],
    actual_sigs: Sequence[Tuple[Tuple[str, ...], Optional[str]]],
    errors: List[str],
    owner_type: Optional[str] = None,
) -> None:
    if exp_ret is not None and not any(
        _return_types_compatible(exp_ret, act_ret, owner_type=owner_type) for _, act_ret in actual_sigs
    ):
        got = ", ".join(r or "()" for _, r in actual_sigs)
        errors.append(
            f"{rel_md}:{challenge_line_no}: challenge-solution-parity lint: "
            f"`{label}` return type mismatch in `<details>` solution (expected `-> {exp_ret}`, found `{got}`)"
        )
    if exp_params is not None and not any(
        _params_compatible(exp_params, act_p, owner_type=owner_type) for act_p, _ in actual_sigs
    ):
        got_p = ", ".join(f"({', '.join(p)})" for p, _ in actual_sigs)
        errors.append(
            f"{rel_md}:{challenge_line_no}: challenge-solution-parity lint: "
            f"`{label}` parameter signature mismatch in `<details>` solution "
            f"(expected `({', '.join(exp_params)})`, found `{got_p}`)"
        )


def _extract_details_spans_in_range(
    text: str,
    start_line: int,
    end_line: int,
) -> Tuple[List[Tuple[int, int]], str]:
    """Return `[(details_start, details_end_inclusive)]` and combined `<details>` prose
    inside `[start_line, end_line)`."""
    lines = text.splitlines()
    spans: List[Tuple[int, int]] = []
    prose_chunks: List[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    det_start: Optional[int] = None

    for idx in range(start_line, min(end_line, len(lines) + 1)):
        line = lines[idx - 1]
        if not in_fence:
            opened = _parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                continue
        else:
            if _is_fence_close(line, fence_char, fence_len):
                in_fence = False
            continue

        if det_start is None:
            if _CHALLENGE_DETAILS_OPEN_RE.search(line):
                det_start = idx
                prose_chunks.append(line)
                if _DETAILS_CLOSE_RE.search(line):
                    spans.append((det_start, idx))
                    det_start = None
        else:
            prose_chunks.append(line)
            if _DETAILS_CLOSE_RE.search(line):
                spans.append((det_start, idx))
                det_start = None

    if det_start is not None:
        spans.append((det_start, min(end_line - 1, len(lines))))
    return spans, "\n".join(prose_chunks)


def _extract_appendix_spans(text: str) -> List[Tuple[int, int]]:
    """Return `[start_line, end_line_exclusive)` spans for `## ملحق` sections."""
    lines = text.splitlines()
    spans: List[Tuple[int, int]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    cur_start: Optional[int] = None

    for idx, line in enumerate(lines, 1):
        if not in_fence:
            opened = _parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                continue
        else:
            if _is_fence_close(line, fence_char, fence_len):
                in_fence = False
            continue

        if cur_start is None:
            if _APPENDIX_HEADING_RE.match(line):
                cur_start = idx
        elif _NEXT_H2_RE.match(line):
            spans.append((cur_start, idx))
            cur_start = idx if _APPENDIX_HEADING_RE.match(line) else None

    if cur_start is not None:
        spans.append((cur_start, len(lines) + 1))
    return spans


_SigList = List[Tuple[Tuple[str, ...], Optional[str]]]


def _collect_solution_ast_signatures(
    blocks: Sequence[object],
) -> Tuple[Dict[str, _SigList], Dict[Tuple[str, str], _SigList], Dict[Tuple[str, str], _SigList]]:
    """Index free functions, impl methods, and trait methods (with param/return types) from blocks."""
    free_defs: Dict[str, _SigList] = {}
    impl_defs: Dict[Tuple[str, str], _SigList] = {}
    trait_defs: Dict[Tuple[str, str], _SigList] = {}

    for block in blocks:
        sym_idx = symbol_index_via_audit(block.body)
        if not sym_idx.parse_ok:
            continue
        for fn in sym_idx.functions:
            sig = (tuple(fn.param_types), fn.return_type)
            if fn.kind == "free":
                free_defs.setdefault(fn.name, []).append(sig)
            elif fn.kind == "impl" and fn.owner:
                impl_defs.setdefault((fn.owner, fn.name), []).append(sig)
                if fn.in_trait_impl:
                    for imp in sym_idx.impls:
                        if imp.trait_name and imp.self_ty == fn.owner and imp.start_line <= fn.start_line <= imp.end_line:
                            trait_defs.setdefault((imp.trait_name, fn.name), []).append(sig)
            elif fn.kind == "trait" and fn.owner:
                trait_defs.setdefault((fn.owner, fn.name), []).append(sig)

    return free_defs, impl_defs, trait_defs


def verify_lesson_challenge_solution_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify via `ex-guard-audit` AST that every lesson's `<details>` challenge solution
    (including appendix-delegated solutions in `## ملحق`) defines all requested free functions,
    `impl` methods, `trait` methods, and explicit return types from its `## تحدي` prompt."""
    for entry in sorted(repo_root.iterdir()):
        if not entry.is_dir() or ANTI_SPOILER_LEVEL_DIR_RE.match(entry.name) is None:
            continue
        for md_file in sorted(entry.glob("*.md")):
            if not md_file.is_file() or md_file.name == "README.md":
                continue
            text = snapshot_read_text(md_file)
            challenge_line_no, prompt = extract_lesson_challenge_prompt(text)
            if challenge_line_no is None or not prompt.strip():
                continue
            req_free, req_impl, req_trait = extract_challenge_requested_signatures(prompt)
            if not req_free and not req_impl and not req_trait:
                continue

            challenge_spans = _extract_lesson_challenge_spans(text)
            if not challenge_spans:
                continue
            c_start, c_end = challenge_spans[0]
            details_spans, details_prose = _extract_details_spans_in_range(text, c_start, c_end)
            if not details_spans:
                continue

            delegates_to_appendix = bool(_APPENDIX_REF_RE.search(details_prose))
            appendix_spans = _extract_appendix_spans(text) if delegates_to_appendix else []

            solution_blocks = []
            for block in extract_fenced_blocks(md_file, text):
                tokens = block.info_tokens
                if not tokens or tokens[0] != "rust":
                    continue
                expectation, _ = classify_block(block)
                if expectation in ("compile_fail", "runtime_fail"):
                    continue
                in_details = any(s <= block.line_no <= e for s, e in details_spans)
                in_appendix = any(s <= block.line_no < e for s, e in appendix_spans)
                if in_details or in_appendix:
                    solution_blocks.append(block)

            if not solution_blocks:
                continue

            free_defs, impl_defs, trait_defs = _collect_solution_ast_signatures(solution_blocks)
            req_free_p, req_impl_p, req_trait_p = _extract_challenge_requested_params(prompt)
            rel_md = md_file.relative_to(repo_root).as_posix()

            for fn_name, exp_ret in sorted(req_free.items()):
                actual_sigs = free_defs.get(fn_name) or [
                    sig for (_, m_name), sigs in impl_defs.items() if m_name == fn_name for sig in sigs
                ]
                if not actual_sigs:
                    errors.append(
                        f"{rel_md}:{challenge_line_no}: challenge-solution-parity lint: "
                        f"`<details>` solution is missing requested free function `fn {fn_name}`"
                    )
                    continue
                _check_sig_parity(
                    rel_md, challenge_line_no, f"fn {fn_name}", exp_ret, req_free_p.get(fn_name), actual_sigs, errors
                )

            for (type_name, method_name), exp_ret in sorted(req_impl.items()):
                actual_sigs = impl_defs.get((type_name, method_name))
                if not actual_sigs:
                    errors.append(
                        f"{rel_md}:{challenge_line_no}: challenge-solution-parity lint: "
                        f"`<details>` solution is missing requested impl method `{type_name}::{method_name}`"
                    )
                    continue
                _check_sig_parity(
                    rel_md, challenge_line_no, f"{type_name}::{method_name}", exp_ret,
                    req_impl_p.get((type_name, method_name)), actual_sigs, errors, owner_type=type_name,
                )

            for (trait_name, method_name), exp_ret in sorted(req_trait.items()):
                actual_sigs = trait_defs.get((trait_name, method_name))
                if not actual_sigs:
                    errors.append(
                        f"{rel_md}:{challenge_line_no}: challenge-solution-parity lint: "
                        f"`<details>` solution is missing requested trait method `trait {trait_name}::{method_name}`"
                    )
                    continue
                _check_sig_parity(
                    rel_md, challenge_line_no, f"trait {trait_name}::{method_name}", exp_ret,
                    req_trait_p.get((trait_name, method_name)), actual_sigs, errors,
                )


def _collect_walkthrough_lines(text: str) -> Tuple[Set[int], Dict[int, str]]:
    """Return `(walkthrough_line_nos, all_non_fence_lines)` for walkthrough and `## خطأ شائع` sections."""
    lines = text.splitlines()
    walkthrough_lines: Set[int] = set()
    non_fence_lines: Dict[int, str] = {}
    in_fence = False
    fence_char = ""
    fence_len = 0
    in_walkthrough = False

    for idx, line in enumerate(lines, 1):
        if not in_fence:
            opened = _parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                in_walkthrough = False
                continue
        else:
            if _is_fence_close(line, fence_char, fence_len):
                in_fence = False
            continue

        non_fence_lines[idx] = line
        stripped = line.strip()
        if _WALKTHROUGH_HEADING_RE.match(stripped):
            in_walkthrough = True
            walkthrough_lines.add(idx)
            continue
        if in_walkthrough:
            if _SECTION_BOUNDARY_RE.match(stripped) or _CHALLENGE_DETAILS_OPEN_RE.search(stripped):
                in_walkthrough = False
            else:
                walkthrough_lines.add(idx)

    return walkthrough_lines, non_fence_lines


def verify_lesson_walkthrough_consistency(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Use `ex-guard-audit` `RustStructSymbol.derives` and `RustImplSymbol` to reject:
    1. False `Copy` prose claims on local structs lacking `#[derive(Copy)]` or `impl Copy`.
    2. Undefined local multi-word PascalCase type names appearing only in walkthrough or
       `## خطأ شائع` sections and absent from all lesson code blocks and surrounding prose."""
    for entry in sorted(repo_root.iterdir()):
        if not entry.is_dir() or ANTI_SPOILER_LEVEL_DIR_RE.match(entry.name) is None:
            continue
        for md_file in sorted(entry.glob("*.md")):
            if not md_file.is_file() or md_file.name == "README.md":
                continue
            text = snapshot_read_text(md_file)
            rel_md = md_file.relative_to(repo_root).as_posix()
            blocks = extract_fenced_blocks(md_file, text)

            struct_has_copy: Dict[str, bool] = {}
            lesson_code_idents: Set[str] = set()

            for block in blocks:
                tokens = block.info_tokens
                if not tokens or tokens[0] != "rust":
                    continue
                lex = lex_rust2024_via_audit(block.body)
                lesson_code_idents.update(_RUST_IDENT_RE.findall(lex.masked_code))
                expectation, _ = classify_block(block)
                if expectation in ("compile_fail", "runtime_fail"):
                    continue
                sym_idx = symbol_index_via_audit(block.body)
                if not sym_idx.parse_ok:
                    continue
                copy_impl_targets = {
                    imp.self_ty for imp in sym_idx.impls if imp.trait_name == "Copy"
                }
                for st in sym_idx.structs:
                    has_copy = ("Copy" in st.derives) or (st.name in copy_impl_targets)
                    struct_has_copy[st.name] = struct_has_copy.get(st.name, False) or has_copy

            walkthrough_lines, non_fence_lines = _collect_walkthrough_lines(text)
            if not walkthrough_lines:
                continue

            other_prose_idents: Set[str] = set()
            for ln, line in non_fence_lines.items():
                if ln not in walkthrough_lines:
                    other_prose_idents.update(_RUST_IDENT_RE.findall(line))

            for ln in sorted(walkthrough_lines):
                line = non_fence_lines.get(ln, "")
                if not line.strip():
                    continue
                backtick_spans = _CHALLENGE_BACKTICK_RE.findall(line)
                if not backtick_spans:
                    continue

                # 1. Check false `Copy` claims on locally defined structs.
                if "`Copy`" in line and _COPY_CLAIM_RE.search(line) and not _COPY_NEGATION_RE.search(line):
                    for span in backtick_spans:
                        ident = span.strip()
                        if ident in struct_has_copy and not struct_has_copy[ident]:
                            errors.append(
                                f"{rel_md}:{ln}: walkthrough-consistency lint: prose claims "
                                f"`{ident}` implements `Copy`, but `struct {ident}` has no "
                                f"`#[derive(Copy)]` or `impl Copy` in lesson Rust blocks"
                            )

                # 2. Check undefined local multi-word PascalCase type names in walkthrough / common mistakes.
                if (
                    struct_has_copy
                    and not line.lstrip().startswith(">")
                    and "examples/" not in line
                    and "exercises/" not in line
                ):
                    seen_undef: Set[str] = set()
                    for span in backtick_spans:
                        ident = span.strip()
                        if (
                            ident in seen_undef
                            or not _MULTIWORD_PASCAL_RE.match(ident)
                            or ident in lesson_code_idents
                            or ident in other_prose_idents
                            or ident in _NON_CRATE_RUST_SYMBOLS
                        ):
                            continue
                        # Flag if it shares a suffix (e.g. `Label`, `Handle`, `Guard`, `Store`)
                        # with a local struct defined in this lesson (classic rename/drift typo).
                        local_suffixes = {
                            m.group(0) for s_name in struct_has_copy
                            for m in [re.search(r"[A-Z][a-z]+$", s_name)] if m is not None
                        }
                        m_suf = re.search(r"[A-Z][a-z]+$", ident)
                        if m_suf is not None and m_suf.group(0) in local_suffixes:
                            seen_undef.add(ident)
                            errors.append(
                                f"{rel_md}:{ln}: walkthrough-consistency lint: walkthrough/common-mistake "
                                f"references undefined local type `{ident}` absent from all lesson Rust blocks"
                            )
