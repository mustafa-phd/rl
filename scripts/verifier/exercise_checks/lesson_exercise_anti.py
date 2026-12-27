"""Submodule `lesson_exercise_anti` for `verifier.exercise_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple
from verifier.core import (
    DETAILS_OPEN_TAG_RE, is_fence_close, parse_fence_open, extract_fenced_blocks,
)
from verifier.rust_audit import (
    classify_block,
    get_rust_symbol_index,
    lex_rust2024_via_audit,
    symbol_index_via_audit,
)
from verifier.snapshot import snapshot_read_text, snapshot_rel_posix

from .drill_comment_spoilers import (
    _GENERIC_IMPL_METHOD_NAMES, _STRUCT_DEF_RE, collect_exercise_todo_free_fns,
    collect_exercise_todo_impl_methods, collect_exercise_todo_trait_methods,
    discover_anti_spoiler_level_mappings, extract_free_fn_definitions,
    extract_impl_method_definitions, extract_trait_method_definitions,
)


def _extract_challenge_line_ranges(text: str) -> List[Tuple[int, int]]:
    """Return 1-based `[start, end)` line ranges for `## تحدي` sections in a lesson."""
    lines = text.splitlines()
    ranges: List[Tuple[int, int]] = []
    start: Optional[int] = None
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line_no, line in enumerate(lines, 1):
        if not in_fence:
            opened = parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                continue
            if _CHALLENGE_HEADING_RE.match(line):
                if start is not None:
                    ranges.append((start, line_no))
                start = line_no
            elif start is not None and _CHALLENGE_NEXT_SECTION_RE.match(line):
                ranges.append((start, line_no))
                start = None
        else:
            if is_fence_close(line, fence_char, fence_len):
                in_fence = False
    if start is not None:
        ranges.append((start, len(lines) + 1))
    return ranges


def _collect_drill_target_symbols(
    drills_dir: pathlib.Path,
    repo_root: Optional[pathlib.Path] = None,
) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Collect top-level `pub fn` and `pub struct` names from `drills/*.rs`."""
    drill_fns: Dict[str, str] = {}
    drill_structs: Dict[str, str] = {}
    if not drills_dir.is_dir():
        return drill_fns, drill_structs
    for rs_file in sorted(drills_dir.glob("*.rs")):
        if not rs_file.is_file():
            continue
        rel = (
            snapshot_rel_posix(rs_file, repo_root)
            if repo_root is not None
            else rs_file.as_posix()
        )
        sym_idx = get_rust_symbol_index(rs_file)
        for fn in sym_idx.functions:
            if fn.visibility.startswith("pub") and not fn.in_fn_body:
                if fn.name not in _GENERIC_IMPL_METHOD_NAMES:
                    drill_fns[fn.name] = rel
        for st in sym_idx.structs:
            if st.visibility.startswith("pub") and not st.in_fn_body and st.name and st.name[0].isupper():
                drill_structs[st.name] = rel
    return drill_fns, drill_structs


_STD_TRAIT_METHOD_ALLOWLIST = frozenset(
    {"fmt", "default", "deref", "eq", "source", "borrow"}
)


def _collect_cross_level_stubs(
    repo_root: pathlib.Path,
    resolved_mappings: Sequence[Tuple[str, str]],
) -> Tuple[
    List[
        Tuple[
            pathlib.Path,
            pathlib.Path,
            Dict[str, str],
            Dict[Tuple[str, str], str],
            Dict[Tuple[str, str], str],
        ]
    ],
    Dict[str, str],
    Dict[Tuple[str, str], str],
    Dict[Tuple[str, str], str],
]:
    """Collect per-level and cross-level unsolved exercise stubs across all mapped crates."""
    per_level_stubs: List[
        Tuple[
            pathlib.Path,
            pathlib.Path,
            Dict[str, str],
            Dict[Tuple[str, str], str],
            Dict[Tuple[str, str], str],
        ]
    ] = []
    all_free: Dict[str, str] = {}
    all_impl: Dict[Tuple[str, str], str] = {}
    all_trait: Dict[Tuple[str, str], str] = {}

    for level_dir_rel, exercise_src_rel in resolved_mappings:
        level_dir = repo_root / level_dir_rel
        exercise_src_dir = repo_root / exercise_src_rel
        if not level_dir.is_dir() or not exercise_src_dir.is_dir():
            continue
        todo_free = collect_exercise_todo_free_fns(exercise_src_dir, repo_root=repo_root)
        todo_impl = collect_exercise_todo_impl_methods(exercise_src_dir, repo_root=repo_root)
        todo_trait = collect_exercise_todo_trait_methods(exercise_src_dir, repo_root=repo_root)
        per_level_stubs.append((level_dir, exercise_src_dir, todo_free, todo_impl, todo_trait))
        for fn_name, src_rel in todo_free.items():
            all_free.setdefault(fn_name, src_rel)
        for (type_name, method_name), src_rel in todo_impl.items():
            if method_name not in _STD_TRAIT_METHOD_ALLOWLIST:
                all_impl.setdefault((type_name, method_name), src_rel)
        for (trait_name, method_name), src_rel in todo_trait.items():
            if method_name not in _STD_TRAIT_METHOD_ALLOWLIST:
                all_trait.setdefault((trait_name, method_name), src_rel)

    return per_level_stubs, all_free, all_impl, all_trait


def verify_lesson_exercise_anti_spoilers(
    repo_root: pathlib.Path,
    errors: List[str],
    level_mappings: Optional[Sequence[Tuple[str, str]]] = None,
) -> None:
    """Fail if any positive fenced `rust` block in level lessons defines an unsolved
    exercise stub (a top-level free `pub fn`, a type-qualified `impl` method, or a
    trait-qualified `trait` method containing `todo!(` or an explicit broken-stub marker)
    from any exercise crate across all levels, or if a lesson challenge block mirrors
    exercise `impl` method names or `drills/*.rs` target symbols.

    Auto-discovers all `level-NN-*` <-> `exercises/ex-NN-*/src` pairs when
    `level_mappings` is None, reporting any unpaired level or exercise crate.
    Exempts near-miss blocks (`compile_fail` / `runtime_fail`), standard trait methods
    across levels (`fmt`, `default`, `deref`, `eq`, `source`, `borrow`), and unrelated types.
    """
    resolved_mappings: Sequence[Tuple[str, str]] = (
        discover_anti_spoiler_level_mappings(repo_root, errors)
        if level_mappings is None
        else level_mappings
    )
    (
        per_level_stubs,
        all_todo_free_stubs,
        all_todo_impl_stubs,
        all_todo_trait_stubs,
    ) = _collect_cross_level_stubs(repo_root, resolved_mappings)

    for (
        level_dir,
        exercise_src_dir,
        todo_free_stubs,
        todo_impl_stubs,
        todo_trait_stubs,
    ) in per_level_stubs:
        effective_free_stubs = {**all_todo_free_stubs, **todo_free_stubs}
        effective_impl_stubs = {**all_todo_impl_stubs, **todo_impl_stubs}
        effective_trait_stubs = {**all_todo_trait_stubs, **todo_trait_stubs}
        distinctive_impl_methods: Dict[str, str] = {
            method_name: f"{type_name}::{method_name} ({src_rel})"
            for (type_name, method_name), src_rel in todo_impl_stubs.items()
            if method_name not in _GENERIC_IMPL_METHOD_NAMES
        }
        drill_fns, drill_structs = _collect_drill_target_symbols(
            exercise_src_dir.parent / "drills", repo_root=repo_root
        )
        has_permit_spawn_drill = any(
            "permit" in name.lower() and "spawn" in name.lower()
            for name in (*drill_fns.keys(), *drill_structs.keys())
        )
        if (
            not effective_free_stubs
            and not effective_impl_stubs
            and not effective_trait_stubs
            and not drill_fns
            and not drill_structs
        ):
            continue
        for md_file in sorted(level_dir.glob("*.md")):
            if not md_file.is_file() or md_file.name == "README.md":
                continue
            text = snapshot_read_text(md_file)
            rel_md = snapshot_rel_posix(md_file, repo_root)
            challenge_ranges = _extract_challenge_line_ranges(text)
            for block in extract_fenced_blocks(md_file, text):
                tokens = block.info_tokens
                if not tokens or tokens[0] != "rust":
                    continue
                expectation, _ = classify_block(block)
                if expectation in ("compile_fail", "runtime_fail"):
                    continue
                in_challenge = any(
                    start <= block.line_no < end for start, end in challenge_ranges
                )
                defined_fns: Optional[Set[str]] = None
                if effective_free_stubs:
                    defined_fns = extract_free_fn_definitions(block.body)
                    for fn_name in sorted(defined_fns & effective_free_stubs.keys()):
                        errors.append(
                            f"{rel_md}:{block.line_no}: anti-spoiler lint: positive Rust block "
                            f"defines unsolved exercise stub 'fn {fn_name}' from "
                            f"{effective_free_stubs[fn_name]}"
                        )
                if effective_impl_stubs:
                    defined_impls = extract_impl_method_definitions(block.body)
                    for type_name, method_name in sorted(
                        defined_impls & effective_impl_stubs.keys()
                    ):
                        errors.append(
                            f"{rel_md}:{block.line_no}: anti-spoiler lint: positive Rust block "
                            f"defines unsolved exercise impl stub 'impl {type_name}::{method_name}' "
                            f"from {effective_impl_stubs[(type_name, method_name)]}"
                        )
                if effective_trait_stubs:
                    defined_traits = extract_trait_method_definitions(block.body)
                    for trait_name, method_name in sorted(
                        defined_traits & effective_trait_stubs.keys()
                    ):
                        errors.append(
                            f"{rel_md}:{block.line_no}: anti-spoiler lint: positive Rust block "
                            f"defines unsolved exercise trait stub 'trait {trait_name}::{method_name}' "
                            f"from {effective_trait_stubs[(trait_name, method_name)]}"
                        )
                if in_challenge:
                    if defined_fns is None:
                        defined_fns = extract_free_fn_definitions(block.body)
                    for fn_name in sorted(defined_fns & distinctive_impl_methods.keys()):
                        if fn_name not in todo_free_stubs:
                            errors.append(
                                f"{rel_md}:{block.line_no}: anti-spoiler lint: lesson challenge "
                                f"free function 'fn {fn_name}' mirrors unsolved exercise impl stub "
                                f"'{distinctive_impl_methods[fn_name]}'"
                            )
                    for fn_name in sorted(defined_fns & drill_fns.keys()):
                        errors.append(
                            f"{rel_md}:{block.line_no}: anti-spoiler lint: lesson challenge "
                            f"defines drill target function 'fn {fn_name}' from {drill_fns[fn_name]}"
                        )
                    block_sym = symbol_index_via_audit(block.body)
                    masked_body = lex_rust2024_via_audit(block.body).masked_code
                    if block_sym.parse_ok:
                        defined_structs = {
                            st.name
                            for st in block_sym.structs
                            if st.name and st.name[0].isupper()
                        }
                        has_drop_impl = any(im.trait_name == "Drop" for im in block_sym.impls)
                    else:
                        defined_structs = set(_STRUCT_DEF_RE.findall(masked_body))
                        has_drop_impl = "impl Drop for" in masked_body
                    for struct_name in sorted(defined_structs & drill_structs.keys()):
                        errors.append(
                            f"{rel_md}:{block.line_no}: anti-spoiler lint: lesson challenge "
                            f"defines drill target struct '{struct_name}' from "
                            f"{drill_structs[struct_name]}"
                        )
                    if (
                        has_permit_spawn_drill
                        and any(s.endswith("Permit") for s in defined_structs)
                        and has_drop_impl
                        and "thread::spawn" in masked_body
                    ):
                        errors.append(
                            f"{rel_md}:{block.line_no}: anti-spoiler lint: lesson challenge "
                            "mirrors owned-permit `Drop` + `thread::spawn` transfer drill"
                        )


_CHALLENGE_HEADING_RE = re.compile(r"^##\s+تحدي\b")


_CHALLENGE_NEXT_SECTION_RE = re.compile(r"^(?:##\s+|---\s*$)")


_CHALLENGE_DETAILS_OPEN_RE = DETAILS_OPEN_TAG_RE


_CHALLENGE_BACKTICK_RE = re.compile(r"`([^`\n]+)`")


_CHALLENGE_FN_PREFIX_RE = re.compile(
    r"^(?:#\[[^\]]+\]\s*)*"
    r"(?:pub(?:\([^)]*\))?\s+)?"
    r"(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?"
    r'(?:extern\s+"[^"]*"\s+)?'
    r"fn\s+([a-z_][a-z0-9_]*)\s*(?:<[^>]*>)?\s*\("
)


_CHALLENGE_QUALIFIED_PREFIX_RE = re.compile(
    r"^([A-Z][A-Za-z0-9_]*)(?:<[^>]*>)?::([a-z_][a-z0-9_]*)\s*(?:<[^>]*>)?\s*\("
)


_CHALLENGE_BARE_PREFIX_RE = re.compile(
    r"^([a-z_][a-z0-9_]*)\s*(?:<[^>]*>)?\s*\("
)


_CHALLENGE_SELF_PARAM_RE = re.compile(
    r"^\s*(?:&\s*(?:'[a-z_][a-z0-9_]*\s+)?(?:mut\s+)?|mut\s+)?self\b"
)


_CHALLENGE_TYPED_PARAM_RE = re.compile(r"\b[a-z_][a-z0-9_]*\s*:\s*[^,\s]")


_CHALLENGE_IMPL_HEADER_RE = re.compile(
    r"^impl(?:\s*<[^>]*>)?\s+(?:([A-Z][A-Za-z0-9_]*)(?:<[^>]*>)?\s+for\s+)?([A-Z][A-Za-z0-9_]*)"
)


_CHALLENGE_TRAIT_INLINE_RE = re.compile(
    r"^trait\s+([A-Z][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\{(.*)\}\s*$"
)


_CHALLENGE_TYPE_IDENT_RE = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum)\s+([A-Z][A-Za-z0-9_]*)\b"
    r"|^([A-Z][A-Za-z0-9_]*)(?:<[^>]*>)?(?:\s*[\{\(].*)?$"
)


_CHALLENGE_TRAIT_CTX_BEFORE_RE = re.compile(r"(?:سمة|لسمة|السمة|trait)\s*$", re.I)


_CHALLENGE_TYPE_CTX_BEFORE_RE = re.compile(
    r"(?:هيكلًا|هيكل|تعدادًا|تعداد|نوعًا|نوع|كتلة|إلى|على|فوق|لـ|لنوع|للهيكل|struct|enum|type|for)\s*$",
    re.I,
)


_CHALLENGE_TYPE_CTX_AFTER_RE = re.compile(r"^(?:يملك|تملك|يحوي|تحوي)\b")


_CHALLENGE_CREATE_FN_BEFORE_RE = re.compile(
    r"(?:اكتب|عرّف|أضف|نفّذ|طبّق|write|define|implement|add)\s+"
    r"(?:(?:دالة|function)(?:\s+(?:آمنة|مساعدة|عامة|مستقلة))*\s*)?$",
    re.I,
)


_CHALLENGE_BARE_IDENT_CREATE_RE = re.compile(
    r"(?:اكتب|عرّف|نفّذ|write|define|implement)\s+(?:دالة|function)\s*$",
    re.I,
)


_CHALLENGE_HELPER_BEFORE_RE = re.compile(
    r"(?:باستخدام|عبر|مثل|من|using|via)\s+(?:دالة\s+)?$",
    re.I,
)


def _split_balanced_parens(span: str, open_idx: int) -> Optional[Tuple[str, str]]:
    """Given `span[open_idx] == '('`, return `(inside_parens, after_close_paren)`."""
    depth = 0
    for idx in range(open_idx, len(span)):
        ch = span[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return span[open_idx + 1 : idx], span[idx + 1 :].strip()
    return None


def extract_lesson_challenge_prompt(text: str) -> Tuple[Optional[int], str]:
    """Locate `## تحدي` outside fenced code blocks and return `(line_no, prompt_before_details)`."""
    lines = text.splitlines(keepends=True)
    in_fence = False
    fence_char = ""
    fence_len = 0
    challenge_line: Optional[int] = None
    prompt_lines: List[str] = []

    for idx, line in enumerate(lines, 1):
        if not in_fence:
            opened = parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                if challenge_line is not None:
                    prompt_lines.append(line)
                continue
        else:
            if is_fence_close(line, fence_char, fence_len):
                in_fence = False
            if challenge_line is not None:
                prompt_lines.append(line)
            continue

        if challenge_line is None:
            if _CHALLENGE_HEADING_RE.match(line):
                challenge_line = idx
        else:
            if _CHALLENGE_DETAILS_OPEN_RE.search(line) or _CHALLENGE_NEXT_SECTION_RE.match(line):
                break
            prompt_lines.append(line)

    if challenge_line is None:
        return None, ""
    return challenge_line, "".join(prompt_lines)
