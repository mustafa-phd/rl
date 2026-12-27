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
    _CHALLENGE_DETAILS_OPEN_RE,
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


def _return_types_compatible(
    expected: str,
    actual: Optional[str],
    owner_type: Optional[str] = None,
) -> bool:
    """Return True if `actual` return type matches `expected` under AST normalization."""
    exp_norm = _canonicalize_return_type(expected, owner_type=owner_type)
    act_norm = _canonicalize_return_type(actual, owner_type=owner_type)
    if exp_norm == act_norm:
        return True
    # Allow `Result<T, E>` vs `Result<T, CustomErr>` when prompt wrote `Result<T, _>` or generic.
    exp_base = exp_norm.split("<", 1)[0]
    act_base = act_norm.split("<", 1)[0]
    if exp_base == act_base and ("_" in exp_norm):
        return True
    return False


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


def _collect_solution_ast_signatures(
    blocks: Sequence[object],
) -> Tuple[
    Dict[str, List[Optional[str]]],
    Dict[Tuple[str, str], List[Optional[str]]],
    Dict[Tuple[str, str], List[Optional[str]]],
]:
    """Index free functions, impl methods, and trait methods (with return types) from blocks."""
    free_defs: Dict[str, List[Optional[str]]] = {}
    impl_defs: Dict[Tuple[str, str], List[Optional[str]]] = {}
    trait_defs: Dict[Tuple[str, str], List[Optional[str]]] = {}

    for block in blocks:
        sym_idx = symbol_index_via_audit(block.body)
        if not sym_idx.parse_ok:
            continue
        for fn in sym_idx.functions:
            if fn.kind == "free":
                free_defs.setdefault(fn.name, []).append(fn.return_type)
            elif fn.kind == "impl" and fn.owner:
                impl_defs.setdefault((fn.owner, fn.name), []).append(fn.return_type)
                if fn.in_trait_impl:
                    for imp in sym_idx.impls:
                        if (
                            imp.trait_name
                            and imp.self_ty == fn.owner
                            and imp.start_line <= fn.start_line <= imp.end_line
                        ):
                            trait_defs.setdefault((imp.trait_name, fn.name), []).append(
                                fn.return_type
                            )
            elif fn.kind == "trait" and fn.owner:
                trait_defs.setdefault((fn.owner, fn.name), []).append(fn.return_type)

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
            delegated_symbols: Set[str] = set()
            if delegates_to_appendix and appendix_spans:
                for d_line in details_prose.splitlines():
                    if _APPENDIX_REF_RE.search(d_line):
                        for span in _CHALLENGE_BACKTICK_RE.findall(d_line):
                            delegated_symbols.add(span.strip())

            solution_blocks = []
            has_appendix_blocks = False
            for block in extract_fenced_blocks(md_file, text):
                tokens = block.info_tokens
                if not tokens or tokens[0] != "rust":
                    continue
                expectation, _ = classify_block(block)
                if expectation in ("compile_fail", "runtime_fail"):
                    continue
                in_details = any(s <= block.line_no <= e for s, e in details_spans)
                in_appendix = any(s <= block.line_no < e for s, e in appendix_spans)
                if in_appendix:
                    has_appendix_blocks = True
                if in_details or in_appendix:
                    solution_blocks.append(block)

            if not solution_blocks:
                continue

            free_defs, impl_defs, trait_defs = _collect_solution_ast_signatures(solution_blocks)
            rel_md = md_file.relative_to(repo_root).as_posix()

            for fn_name, exp_ret in sorted(req_free.items()):
                if fn_name not in free_defs:
                    # Also check if defined as an impl/trait method with the same name when prompt omitted receiver
                    method_rets = [
                        r
                        for (_, m_name), rets in impl_defs.items()
                        if m_name == fn_name
                        for r in rets
                    ]
                    if not method_rets:
                        if has_appendix_blocks and fn_name in delegated_symbols:
                            continue
                        errors.append(
                            f"{rel_md}:{challenge_line_no}: challenge-solution-parity lint: "
                            f"`<details>` solution is missing requested free function `fn {fn_name}`"
                        )
                        continue
                    actual_rets = method_rets
                else:
                    actual_rets = free_defs[fn_name]
                if exp_ret is not None and not any(
                    _return_types_compatible(exp_ret, act) for act in actual_rets
                ):
                    got = ", ".join(r or "()" for r in actual_rets)
                    errors.append(
                        f"{rel_md}:{challenge_line_no}: challenge-solution-parity lint: "
                        f"`fn {fn_name}` return type mismatch in `<details>` solution "
                        f"(expected `-> {exp_ret}`, found `{got}`)"
                    )

            for (type_name, method_name), exp_ret in sorted(req_impl.items()):
                actual_rets = impl_defs.get((type_name, method_name))
                if not actual_rets:
                    errors.append(
                        f"{rel_md}:{challenge_line_no}: challenge-solution-parity lint: "
                        f"`<details>` solution is missing requested impl method "
                        f"`{type_name}::{method_name}`"
                    )
                    continue
                if exp_ret is not None and not any(
                    _return_types_compatible(exp_ret, act, owner_type=type_name)
                    for act in actual_rets
                ):
                    got = ", ".join(r or "()" for r in actual_rets)
                    errors.append(
                        f"{rel_md}:{challenge_line_no}: challenge-solution-parity lint: "
                        f"`{type_name}::{method_name}` return type mismatch in `<details>` solution "
                        f"(expected `-> {exp_ret}`, found `{got}`)"
                    )

            for (trait_name, method_name), exp_ret in sorted(req_trait.items()):
                actual_rets = trait_defs.get((trait_name, method_name))
                if not actual_rets:
                    errors.append(
                        f"{rel_md}:{challenge_line_no}: challenge-solution-parity lint: "
                        f"`<details>` solution is missing requested trait method "
                        f"`trait {trait_name}::{method_name}`"
                    )
                    continue
                if exp_ret is not None and not any(
                    _return_types_compatible(exp_ret, act) for act in actual_rets
                ):
                    got = ", ".join(r or "()" for r in actual_rets)
                    errors.append(
                        f"{rel_md}:{challenge_line_no}: challenge-solution-parity lint: "
                        f"`trait {trait_name}::{method_name}` return type mismatch in `<details>` "
                        f"solution (expected `-> {exp_ret}`, found `{got}`)"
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
                            m.group(0)
                            for s_name in struct_has_copy
                            for m in [re.search(r"[A-Z][a-z]+$", s_name)]
                            if m is not None
                        }
                        m_suf = re.search(r"[A-Z][a-z]+$", ident)
                        if m_suf is not None and m_suf.group(0) in local_suffixes:
                            seen_undef.add(ident)
                            errors.append(
                                f"{rel_md}:{ln}: walkthrough-consistency lint: walkthrough/common-mistake "
                                f"references undefined local type `{ident}` absent from all lesson Rust blocks"
                            )
