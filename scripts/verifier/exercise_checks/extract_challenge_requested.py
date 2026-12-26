"""Submodule `extract_challenge_requested` for `verifier.exercise_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Set, Tuple
from verifier.core import (
    ANTI_SPOILER_EXERCISE_DIR_RE, ANTI_SPOILER_LEVEL_DIR_RE, _is_fence_close,
    _parse_fence_open, classify_block, extract_fenced_blocks,
)
from verifier.rust_audit import inspect_exercise_via_audit
from verifier.snapshot import snapshot_iter_rs_files, snapshot_read_text

from .drill_comment_spoilers import (
    extract_free_fn_definitions, extract_impl_method_definitions,
    extract_trait_method_definitions,
)
from .lesson_exercise_anti import (
    _CHALLENGE_BACKTICK_RE, _CHALLENGE_BARE_IDENT_CREATE_RE, _CHALLENGE_BARE_PREFIX_RE,
    _CHALLENGE_CREATE_FN_BEFORE_RE, _CHALLENGE_FN_PREFIX_RE, _CHALLENGE_HEADING_RE,
    _CHALLENGE_HELPER_BEFORE_RE, _CHALLENGE_IMPL_HEADER_RE, _CHALLENGE_NEXT_SECTION_RE,
    _CHALLENGE_QUALIFIED_PREFIX_RE, _CHALLENGE_SELF_PARAM_RE, _CHALLENGE_TRAIT_CTX_BEFORE_RE,
    _CHALLENGE_TRAIT_INLINE_RE, _CHALLENGE_TYPED_PARAM_RE, _CHALLENGE_TYPE_CTX_AFTER_RE,
    _CHALLENGE_TYPE_CTX_BEFORE_RE, _CHALLENGE_TYPE_IDENT_RE, _split_balanced_parens,
    extract_lesson_challenge_prompt,
)


def extract_challenge_requested_symbols(
    prompt: str,
) -> Tuple[Set[str], Set[Tuple[str, str]], Set[Tuple[str, str]]]:
    """Parse a `## تحدي` prompt (before `<details>`) for requested free functions,
    `(TypeName, method_name)` impl methods, and `(TraitName, method_name)` trait methods."""
    free_fns: Set[str] = set()
    impl_methods: Set[Tuple[str, str]] = set()
    trait_methods: Set[Tuple[str, str]] = set()
    current_ctx: Optional[Tuple[str, ...]] = None

    def _record_signature(name: str, params: str, rest: str) -> None:
        if name == "main":
            return
        has_self = bool(_CHALLENGE_SELF_PARAM_RE.match(params))
        has_self_ret = bool(re.search(r"\bSelf\b", rest))
        if has_self or (has_self_ret and current_ctx is not None):
            if current_ctx is not None:
                if current_ctx[0] == "trait":
                    trait_methods.add((current_ctx[1], name))
                elif current_ctx[0] == "type":
                    impl_methods.add((current_ctx[1], name))
                elif current_ctx[0] == "impl_trait":
                    trait_methods.add((current_ctx[1], name))
                    impl_methods.add((current_ctx[2], name))
        else:
            free_fns.add(name)

    for m in _CHALLENGE_BACKTICK_RE.finditer(prompt):
        span = m.group(1).strip()
        before = prompt[max(0, m.start() - 60) : m.start()].rstrip()
        after = prompt[m.end() : min(len(prompt), m.end() + 30)].lstrip()

        m_trait = _CHALLENGE_TRAIT_INLINE_RE.match(span)
        if m_trait is not None:
            trait_name = m_trait.group(1)
            current_ctx = ("trait", trait_name)
            for m_fn in re.finditer(r"\bfn\s+([a-z_][a-z0-9_]*)\b", m_trait.group(2)):
                if m_fn.group(1) != "main":
                    trait_methods.add((trait_name, m_fn.group(1)))
            continue

        m_impl = _CHALLENGE_IMPL_HEADER_RE.match(span)
        if m_impl is not None:
            if m_impl.group(1):
                current_ctx = ("impl_trait", m_impl.group(1), m_impl.group(2))
            else:
                current_ctx = ("type", m_impl.group(2))
            continue

        m_type = _CHALLENGE_TYPE_IDENT_RE.match(span)
        if m_type is not None and "::" not in span and "(" not in span.split("{", 1)[0]:
            type_name = m_type.group(1) or m_type.group(2)
            if _CHALLENGE_TRAIT_CTX_BEFORE_RE.search(before):
                current_ctx = ("trait", type_name)
                continue
            if _CHALLENGE_TYPE_CTX_BEFORE_RE.search(before) or _CHALLENGE_TYPE_CTX_AFTER_RE.match(after):
                current_ctx = ("type", type_name)
                continue

        m_fn = _CHALLENGE_FN_PREFIX_RE.match(span)
        if m_fn is not None:
            split = _split_balanced_parens(span, m_fn.end() - 1)
            if split is not None:
                _record_signature(m_fn.group(1), split[0], split[1])
            continue

        m_qual = _CHALLENGE_QUALIFIED_PREFIX_RE.match(span)
        if m_qual is not None and not _CHALLENGE_HELPER_BEFORE_RE.search(before):
            split = _split_balanced_parens(span, m_qual.end() - 1)
            if split is not None:
                params, rest = split
                is_sig = (
                    bool(_CHALLENGE_SELF_PARAM_RE.match(params))
                    or bool(_CHALLENGE_TYPED_PARAM_RE.search(params))
                    or ("->" in rest)
                )
                if is_sig and m_qual.group(2) != "main":
                    impl_methods.add((m_qual.group(1), m_qual.group(2)))
            continue

        m_bare = _CHALLENGE_BARE_PREFIX_RE.match(span)
        if m_bare is not None and not _CHALLENGE_HELPER_BEFORE_RE.search(before):
            split = _split_balanced_parens(span, m_bare.end() - 1)
            if split is not None:
                params, rest = split
                has_self = bool(_CHALLENGE_SELF_PARAM_RE.match(params))
                has_typed = bool(_CHALLENGE_TYPED_PARAM_RE.search(params))
                has_arrow = "->" in rest
                is_empty_created = params.strip() == "" and bool(
                    _CHALLENGE_CREATE_FN_BEFORE_RE.search(before)
                )
                if has_self or has_typed or has_arrow or is_empty_created:
                    _record_signature(m_bare.group(1), params, rest)
            continue

        if re.match(r"^[a-z_][a-z0-9_]*$", span) and span != "main":
            if _CHALLENGE_BARE_IDENT_CREATE_RE.search(before):
                free_fns.add(span)

    return free_fns, impl_methods, trait_methods


def verify_lesson_challenge_self_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Fail if any earlier positive fenced `rust` block (before `## تحدي`) in a lesson
    already defines a free function, `impl` method, or `trait` method requested by that
    lesson's own `## تحدي` prompt.

    Scans all lesson files (`level-NN-*/*.md`, excluding `README.md`) across all 12 levels.
    Exempts near-miss blocks (`compile_fail` / `runtime_fail`) and blocks inside or after
    the `## تحدي` section (such as its `<details>` hidden solution).
    """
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
            req_free_fns, req_impl_methods, req_trait_methods = (
                extract_challenge_requested_symbols(prompt)
            )
            if not req_free_fns and not req_impl_methods and not req_trait_methods:
                continue
            rel_md = md_file.relative_to(repo_root).as_posix()
            for block in extract_fenced_blocks(md_file, text):
                if block.line_no >= challenge_line_no:
                    continue
                tokens = block.info_tokens
                if not tokens or tokens[0] != "rust":
                    continue
                expectation, _ = classify_block(block)
                if expectation in ("compile_fail", "runtime_fail"):
                    continue
                if req_free_fns:
                    defined_fns = extract_free_fn_definitions(block.body)
                    for fn_name in sorted(defined_fns & req_free_fns):
                        errors.append(
                            f"{rel_md}:{block.line_no}: challenge self-spoiler lint: positive Rust "
                            f"block before '## تحدي' defines requested free function 'fn {fn_name}'"
                        )
                if req_impl_methods:
                    defined_impls = extract_impl_method_definitions(block.body)
                    for type_name, method_name in sorted(defined_impls & req_impl_methods):
                        errors.append(
                            f"{rel_md}:{block.line_no}: challenge self-spoiler lint: positive Rust "
                            f"block before '## تحدي' defines requested impl method "
                            f"'impl {type_name}::{method_name}'"
                        )
                if req_trait_methods:
                    defined_traits = extract_trait_method_definitions(block.body)
                    for trait_name, method_name in sorted(defined_traits & req_trait_methods):
                        errors.append(
                            f"{rel_md}:{block.line_no}: challenge self-spoiler lint: positive Rust "
                            f"block before '## تحدي' defines requested trait method "
                            f"'trait {trait_name}::{method_name}'"
                        )


def _extract_lesson_challenge_spans(text: str) -> List[Tuple[int, int]]:
    """Return `(start_line, end_line_exclusive)` spans for every `## تحدي` section.

    Includes `<details>...</details>` solution blocks inside each challenge section up to
    the next `## ` heading, horizontal rule (`---`), or EOF, while ignoring lines inside
    fenced code blocks.
    """
    lines = text.splitlines()
    spans: List[Tuple[int, int]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    current_start: Optional[int] = None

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

        if current_start is None:
            if _CHALLENGE_HEADING_RE.match(line):
                current_start = idx
        elif _CHALLENGE_NEXT_SECTION_RE.match(line):
            spans.append((current_start, idx))
            current_start = idx if _CHALLENGE_HEADING_RE.match(line) else None

    if current_start is not None:
        spans.append((current_start, len(lines) + 1))
    return spans


def _collect_all_exercise_todo_free_fns(repo_root: pathlib.Path) -> Dict[str, List[str]]:
    """Collect all unsolved `todo!()` free `pub fn` stubs across every `exercises/ex-NN-*/src`."""
    stubs: Dict[str, List[str]] = {}
    exercises_root = repo_root / "exercises"
    if not exercises_root.is_dir():
        return stubs

    for ex_dir in sorted(exercises_root.iterdir()):
        if not ex_dir.is_dir() or ANTI_SPOILER_EXERCISE_DIR_RE.match(ex_dir.name) is None:
            continue
        src_dir = ex_dir / "src"
        if not src_dir.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(src_dir):
            if not rs_file.is_file():
                continue
            rel = rs_file.relative_to(repo_root).as_posix()
            insp = inspect_exercise_via_audit(snapshot_read_text(rs_file))
            raw_stubs = insp.get("todo_free_fns", [])
            if isinstance(raw_stubs, list):
                for fn_name in raw_stubs:
                    if isinstance(fn_name, str):
                        locs = stubs.setdefault(fn_name, [])
                        if rel not in locs:
                            locs.append(rel)
    return stubs


def verify_cross_level_challenge_anti_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Fail if any positive Rust block inside a lesson's `## تحدي` challenge section
    across any of the 12 levels defines an unsolved `todo!()` free function from ANY
    `exercises/ex-NN-*/src` starter crate (e.g., leaking Level 9 `pae_encode` inside a
    Level 5 lesson challenge).

    Exempts `compile_fail` and `runtime_fail` blocks (including `ignore`/`no_run` near-miss
    blocks classified as failing by `classify_block`).
    """
    all_todo_free_fns = _collect_all_exercise_todo_free_fns(repo_root)
    if not all_todo_free_fns:
        return

    for entry in sorted(repo_root.iterdir()):
        if not entry.is_dir() or ANTI_SPOILER_LEVEL_DIR_RE.match(entry.name) is None:
            continue
        for md_file in sorted(entry.glob("*.md")):
            if not md_file.is_file() or md_file.name == "README.md":
                continue
            text = snapshot_read_text(md_file)
            challenge_spans = _extract_lesson_challenge_spans(text)
            if not challenge_spans:
                continue
            rel_md = md_file.relative_to(repo_root).as_posix()
            for block in extract_fenced_blocks(md_file, text):
                if not any(start <= block.line_no < end for start, end in challenge_spans):
                    continue
                tokens = block.info_tokens
                if not tokens or tokens[0] != "rust":
                    continue
                expectation, _ = classify_block(block)
                if (
                    expectation in ("compile_fail", "runtime_fail")
                    or "compile_fail" in tokens
                    or "runtime_fail" in tokens
                ):
                    continue
                defined_fns = extract_free_fn_definitions(block.body)
                for fn_name in sorted(defined_fns & all_todo_free_fns.keys()):
                    locs_str = ", ".join(all_todo_free_fns[fn_name])
                    errors.append(
                        f"{rel_md}:{block.line_no}: cross-level anti-spoiler lint: positive Rust "
                        f"block in challenge section defines unsolved exercise stub 'fn {fn_name}' "
                        f"from {locs_str}; use an abstract trait contract or orthogonal helper instead"
                    )


_CROSS_LEVEL_DRILL_IGNORED_TRAITS: frozenset[str] = frozenset({"Sealed"})


_CROSS_LEVEL_DRILL_IGNORED_FNS: frozenset[str] = frozenset({"main"})


_UNIFIED_DRILL_IGNORED_SYMBOLS: frozenset[str] = frozenset(
    {
        "main",
        "new",
        "get",
        "default",
        "from",
        "into",
        "fmt",
        "drop",
        "clone",
        "len",
        "byte_len",
        "Sealed",
        "Unverified",
        "run",
        "assert_send",
    }
)


def _extract_top_level_rust_symbols(code: str) -> Set[str]:
    """Extract top-level free `fn`, `struct`, `enum`, and `trait` names from Rust code.

    Ignores methods inside `impl`/`trait` blocks and comments/string literals.
    """
    insp = inspect_exercise_via_audit(code)
    raw_syms = insp.get("top_level_symbols", [])
    syms = {s for s in raw_syms if isinstance(s, str)} if isinstance(raw_syms, list) else set()
    return syms - _UNIFIED_DRILL_IGNORED_SYMBOLS


def _collect_unified_drill_symbols(
    crate_dir: pathlib.Path,
    repo_root: pathlib.Path,
) -> Dict[str, str]:
    """Collect `{symbol: rel_drill_path}` for top-level items in `drills/*.rs` and `src/*drill*.rs`."""
    symbols: Dict[str, str] = {}
    drill_files: List[pathlib.Path] = []
    drills_dir = crate_dir / "drills"
    if drills_dir.is_dir():
        drill_files.extend(sorted(p for p in drills_dir.glob("*.rs") if p.is_file()))
    src_dir = crate_dir / "src"
    if src_dir.is_dir():
        drill_files.extend(
            sorted(
                p
                for p in snapshot_iter_rs_files(src_dir)
                if p.is_file() and "drill" in p.stem.lower()
            )
        )
    for drill_file in drill_files:
        rel_drill = drill_file.relative_to(repo_root).as_posix()
        drill_text = snapshot_read_text(drill_file)
        for sym in sorted(_extract_top_level_rust_symbols(drill_text)):
            symbols.setdefault(sym, rel_drill)
    return symbols
