"""Submodule `extract_challenge_requested` for `verifier.exercise_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple
from verifier.core import (
    CHALLENGE_H2_HEADING_RE,
    ANTI_SPOILER_EXERCISE_DIR_RE,
    ANTI_SPOILER_LEVEL_DIR_RE,
    extract_fenced_blocks,
)
from verifier.rust_audit import classify_block, inspect_exercise_via_audit
from verifier.snapshot import get_parsed_markdown_view_for_text, snapshot_glob_files, snapshot_is_dir, snapshot_is_file, snapshot_iter_rs_entries, snapshot_iter_rs_files, snapshot_iterdir, snapshot_read_text, get_active_snapshot, snapshot_rel_posix

from .drill_comment_spoilers import (
    extract_free_fn_definitions, extract_impl_method_definitions,
    extract_trait_method_definitions,
)
from .lesson_exercise_anti import (
    _CHALLENGE_BACKTICK_RE, _CHALLENGE_BARE_IDENT_CREATE_RE, _CHALLENGE_BARE_PREFIX_RE,
    _CHALLENGE_CREATE_FN_BEFORE_RE, _CHALLENGE_FN_PREFIX_RE,
    _CHALLENGE_HELPER_BEFORE_RE, _CHALLENGE_IMPL_HEADER_RE, _CHALLENGE_NEXT_SECTION_RE,
    _CHALLENGE_QUALIFIED_PREFIX_RE, _CHALLENGE_SELF_PARAM_RE, _CHALLENGE_TRAIT_CTX_BEFORE_RE,
    _CHALLENGE_TRAIT_INLINE_RE, _CHALLENGE_TYPED_PARAM_RE, _CHALLENGE_TYPE_CTX_AFTER_RE,
    _CHALLENGE_TYPE_CTX_BEFORE_RE, _CHALLENGE_TYPE_IDENT_RE, _split_balanced_parens,
    extract_lesson_challenge_prompt,
)


_CHALLENGE_RETURN_TYPE_TRIM_RE = re.compile(r"\s*(?:\{|;|where\b).*$")


def _normalize_rust_type_str(raw: str) -> str:
    """Normalize Rust type token spacing to match `ex-guard-audit`'s `normalize_tokens`."""
    cleaned = raw.strip()
    if not cleaned:
        return ""
    # Tokenize into punctuation vs words/lifetimes and glue matching Rust rules.
    tokens = re.findall(r"'[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*|\d+|::|->|[^\s]", cleaned)
    if not tokens:
        return ""
    out: List[str] = [tokens[0]]
    for tok in tokens[1:]:
        prev = out[-1]
        p = prev[-1]
        nx = tok[0]
        glue = (
            prev == "::"
            or tok == "::"
            or p in (":", "<", "(", "[", "&", "'", "!", ".")
            or nx in (":", "<", ">", ")", "]", ",", ";", ".")
        )
        if not glue:
            out.append(" ")
        out.append(tok)
    return "".join(out)


def _extract_explicit_return_type(rest: str) -> Optional[str]:
    """Extract normalized explicit return type from signature suffix after `)` (if `-> ...` present)."""
    idx = rest.find("->")
    if idx == -1:
        return None
    tail = rest[idx + 2 :].strip()
    tail = _CHALLENGE_RETURN_TYPE_TRIM_RE.sub("", tail).strip()
    if not tail:
        return None
    return _normalize_rust_type_str(tail)


def extract_challenge_requested_signatures(
    prompt: str,
) -> Tuple[
    Dict[str, Optional[str]],
    Dict[Tuple[str, str], Optional[str]],
    Dict[Tuple[str, str], Optional[str]],
]:
    """Parse a `## تحدي` prompt (before `<details>`) for requested free functions,
    `(TypeName, method_name)` impl methods, and `(TraitName, method_name)` trait methods,
    capturing each symbol's normalized explicit return type when specified."""
    free_fns: Dict[str, Optional[str]] = {}
    impl_methods: Dict[Tuple[str, str], Optional[str]] = {}
    trait_methods: Dict[Tuple[str, str], Optional[str]] = {}
    current_ctx: Optional[Tuple[str, ...]] = None

    def _put_free(name: str, ret: Optional[str]) -> None:
        if name not in free_fns or (free_fns[name] is None and ret is not None):
            free_fns[name] = ret

    def _put_impl(key: Tuple[str, str], ret: Optional[str]) -> None:
        if key not in impl_methods or (impl_methods[key] is None and ret is not None):
            impl_methods[key] = ret

    def _put_trait(key: Tuple[str, str], ret: Optional[str]) -> None:
        if key not in trait_methods or (trait_methods[key] is None and ret is not None):
            trait_methods[key] = ret

    def _record_signature(name: str, params: str, rest: str) -> None:
        if name == "main":
            return
        ret = _extract_explicit_return_type(rest)
        has_self = bool(_CHALLENGE_SELF_PARAM_RE.match(params))
        has_self_ret = bool(re.search(r"\bSelf\b", rest))
        if has_self or (has_self_ret and current_ctx is not None):
            if current_ctx is not None:
                if current_ctx[0] == "trait":
                    _put_trait((current_ctx[1], name), ret)
                elif current_ctx[0] == "type":
                    _put_impl((current_ctx[1], name), ret)
                elif current_ctx[0] == "impl_trait":
                    _put_trait((current_ctx[1], name), ret)
                    _put_impl((current_ctx[2], name), ret)
        else:
            _put_free(name, ret)

    for m in _CHALLENGE_BACKTICK_RE.finditer(prompt):
        span = m.group(1).strip()
        before = prompt[max(0, m.start() - 60) : m.start()].rstrip()
        after = prompt[m.end() : min(len(prompt), m.end() + 30)].lstrip()

        m_trait = _CHALLENGE_TRAIT_INLINE_RE.match(span)
        if m_trait is not None:
            trait_name = m_trait.group(1)
            current_ctx = ("trait", trait_name)
            body = m_trait.group(2)
            for m_fn in re.finditer(r"\bfn\s+([a-z_][a-z0-9_]*)\s*(?:<[^>]*>)?\s*\(", body):
                fn_name = m_fn.group(1)
                if fn_name != "main":
                    split = _split_balanced_parens(body, m_fn.end() - 1)
                    ret = _extract_explicit_return_type(split[1]) if split is not None else None
                    _put_trait((trait_name, fn_name), ret)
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
                    _put_impl(
                        (m_qual.group(1), m_qual.group(2)),
                        _extract_explicit_return_type(rest),
                    )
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
                _put_free(span, None)

    return free_fns, impl_methods, trait_methods


def extract_challenge_requested_symbols(
    prompt: str,
) -> Tuple[Set[str], Set[Tuple[str, str]], Set[Tuple[str, str]]]:
    """Parse a `## تحدي` prompt (before `<details>`) for requested free functions,
    `(TypeName, method_name)` impl methods, and `(TraitName, method_name)` trait methods."""
    free_fns, impl_methods, trait_methods = extract_challenge_requested_signatures(prompt)
    return set(free_fns.keys()), set(impl_methods.keys()), set(trait_methods.keys())


def _iter_lesson_files(
    repo_root: pathlib.Path,
    lesson_files: Optional[Sequence[pathlib.Path]] = None,
) -> List[pathlib.Path]:
    """Return sorted lesson Markdown files (excluding README.md), scoped if `lesson_files` is given."""
    if lesson_files is not None:
        return [
            p for p in sorted(lesson_files) if snapshot_is_file(p) and p.name != "README.md"
        ]
    found: List[pathlib.Path] = []
    for entry in sorted(snapshot_iterdir(repo_root)):
        if not snapshot_is_dir(entry) or ANTI_SPOILER_LEVEL_DIR_RE.match(entry.name) is None:
            continue
        for md_file in snapshot_glob_files(entry, "*.md"):
            if md_file.name != "README.md":
                found.append(md_file)
    return found


def verify_lesson_challenge_self_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
    lesson_files: Optional[Sequence[pathlib.Path]] = None,
) -> None:
    """Fail if any earlier positive fenced `rust` block (before `## تحدي`) in a lesson
    already defines a free function, `impl` method, or `trait` method requested by that
    lesson's own `## تحدي` prompt.

    Scans all lesson files (`level-NN-*/*.md`, excluding `README.md`) across all 12 levels,
    or only `lesson_files` when provided.
    Exempts near-miss blocks (`compile_fail` / `runtime_fail`) and blocks inside or after
    the `## تحدي` section (such as its `<details>` hidden solution).
    """
    for md_file in _iter_lesson_files(repo_root, lesson_files):
        text = snapshot_read_text(md_file)
        challenge_line_no, prompt = extract_lesson_challenge_prompt(text)
        if challenge_line_no is None or not prompt.strip():
            continue
        req_free_fns, req_impl_methods, req_trait_methods = (
            extract_challenge_requested_symbols(prompt)
        )
        if not req_free_fns and not req_impl_methods and not req_trait_methods:
            continue
        rel_md = (_s.rel_posix(md_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(md_file, repo_root))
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
    view = get_parsed_markdown_view_for_text(text)
    spans: List[Tuple[int, int]] = []
    current_start: Optional[int] = None

    for idx, line in view.non_fenced_lines:
        if current_start is None:
            if CHALLENGE_H2_HEADING_RE.match(line):
                current_start = idx
        elif _CHALLENGE_NEXT_SECTION_RE.match(line):
            spans.append((current_start, idx))
            current_start = idx if CHALLENGE_H2_HEADING_RE.match(line) else None

    if current_start is not None:
        spans.append((current_start, len(view.lines) + 1))
    return spans


def _collect_all_exercise_todo_free_fns(repo_root: pathlib.Path) -> Dict[str, List[str]]:
    """Collect all unsolved `todo!()` free `pub fn` stubs across every `exercises/ex-NN-*/src`."""
    stubs: Dict[str, List[str]] = {}
    exercises_root = repo_root / "exercises"
    if not snapshot_is_dir(exercises_root):
        return stubs

    for ex_dir in sorted(snapshot_iterdir(exercises_root)):
        if not snapshot_is_dir(ex_dir) or ANTI_SPOILER_EXERCISE_DIR_RE.match(ex_dir.name) is None:
            continue
        src_dir = ex_dir / "src"
        if not snapshot_is_dir(src_dir):
            continue
        for _rel_rs_file, rs_file in snapshot_iter_rs_entries(src_dir, repo_root):
            if not snapshot_is_file(rs_file):
                continue
            rel = _rel_rs_file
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

    for entry in sorted(snapshot_iterdir(repo_root)):
        if not snapshot_is_dir(entry) or ANTI_SPOILER_LEVEL_DIR_RE.match(entry.name) is None:
            continue
        for md_file in snapshot_glob_files(entry, "*.md"):
            if md_file.name == "README.md":
                continue
            text = snapshot_read_text(md_file)
            challenge_spans = _extract_lesson_challenge_spans(text)
            if not challenge_spans:
                continue
            rel_md = (_s.rel_posix(md_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(md_file, repo_root))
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
    if snapshot_is_dir(drills_dir):
        drill_files.extend(snapshot_glob_files(drills_dir, "*.rs"))
    src_dir = crate_dir / "src"
    if snapshot_is_dir(src_dir):
        drill_files.extend(
            sorted(
                p
                for p in snapshot_iter_rs_files(src_dir)
                if snapshot_is_file(p) and "drill" in p.stem.lower()
            )
        )
    for drill_file in drill_files:
        rel_drill = (_s.rel_posix(drill_file) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(drill_file, repo_root))
        drill_text = snapshot_read_text(drill_file)
        for sym in sorted(_extract_top_level_rust_symbols(drill_text)):
            symbols.setdefault(sym, rel_drill)
    return symbols
