"""Submodule `lesson_code_block` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple
from verifier.core import CodeBlock, RUST2024_LEGACY_ADDR_OF_MACRO_RE
from verifier.core.shared_patterns import FN_LOWER_NAME_RE
from verifier.rust_audit import (
    audit_ast_checks_via_audit,
    classify_block,
    extract_block_expected_error_codes,
    is_miri_compile_only_tool_block,
    lex_rust2024_via_audit,
    should_skip_block,
    symbol_index_via_audit,
)
from verifier.snapshot import is_course_track_dir, snapshot_rel_posix

from .lesson_readme_backlink import (
    _append_lesson_safety_finding, _has_lesson_uncoded_compile_fail_marker,
)
from .markdown_bold_delimiters import (
    _check_ignored_rust_block_governance, _check_skipped_rust_block_governance,
    _unsafe_fn_has_safety_doc,
)


_E0599_METHOD_CALL_RE = re.compile(r"\.\s*([a-z_][a-z0-9_]*)\s*(?:::<[^>]*>)?\s*\(")
_E0599_STDLIB_METHODS: frozenset[str] = frozenset(
    {
        "insert", "poll", "as_mut", "as_ref", "clone", "unwrap", "expect", "len", "is_empty",
        "push", "pop", "get", "get_mut", "iter", "iter_mut", "into_iter", "read", "write",
        "send", "recv", "lock", "try_lock", "borrow", "borrow_mut", "to_string", "parse",
        "sort", "dedup", "contains", "remove", "clear", "drain", "extend", "collect", "map",
        "filter", "fold", "find", "any", "all", "count", "sum", "next", "peek", "into", "from",
        "as_bytes", "as_str", "as_slice", "as_ptr", "as_mut_ptr", "to_owned", "to_vec",
        "chars", "bytes", "lines", "split", "trim", "starts_with", "ends_with", "replace",
        "is_some", "is_none", "is_ok", "is_err", "ok", "err", "unwrap_or", "unwrap_or_default",
    }
)


def _check_non_tautological_e0599_block(
    rel: str,
    block: CodeBlock,
    errors: List[str],
) -> None:
    """Ensure `E0599` Near-Miss blocks calling a custom method actually define that method
    on another type/state or trait in the snippet rather than failing tautologically."""
    masked = lex_rust2024_via_audit(block.body).masked_code
    raw_lines = block.body.splitlines()
    masked_lines = masked.splitlines()
    target_methods: List[str] = []
    for raw_ln, masked_ln in zip(raw_lines, masked_lines):
        if "E0599" in raw_ln or "❌" in raw_ln:
            target_methods.extend(_E0599_METHOD_CALL_RE.findall(masked_ln))
    if not target_methods:
        target_methods = _E0599_METHOD_CALL_RE.findall(masked)
    custom_methods = [m for m in target_methods if m not in _E0599_STDLIB_METHODS]
    if not custom_methods:
        return
    defined_fns = set(re.findall(r"\bfn\s+([a-z_][a-z0-9_]*)\b", masked))
    if not any(m in defined_fns for m in custom_methods):
        errors.append(
            f"{rel}:{block.line_no}: lesson-governance lint: `E0599` Near-Miss block calls "
            f"custom method(s) {sorted(set(custom_methods))} that are not defined on any "
            "type, state, or trait in the snippet (tautological E0599)"
        )


def verify_lesson_code_block_governance(
    md_file: pathlib.Path,
    text: str,
    rust_blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Enforce lesson Rust code block governance across all lessons."""
    rel = (rel_posix or snapshot_rel_posix(md_file, repo_root))
    text_lines = text.splitlines()

    for block in rust_blocks:
        tokens = block.info_tokens
        if not tokens or tokens[0] != "rust":
            continue

        expectation, _ = classify_block(block)
        if expectation != "compile_fail":
            masked_body = lex_rust2024_via_audit(block.body).masked_code
            for match in RUST2024_LEGACY_ADDR_OF_MACRO_RE.finditer(masked_body):
                inner_line = masked_body.count("\n", 0, match.start()) + 1
                macro_name = re.sub(r"\s+", "", match.group(0))
                errors.append(
                    f"{rel}:{block.line_no} (block line {inner_line}): "
                    f"lesson-governance lint: legacy Rust 2021 macro `{macro_name}` "
                    "is forbidden in Rust 2024 code blocks; use `&raw const` / `&raw mut` instead"
                )

        if "ignore" in tokens:
            _check_ignored_rust_block_governance(rel, block, expectation, repo_root, errors)
            continue

        skip_reason = should_skip_block(block)
        if skip_reason is not None:
            _check_skipped_rust_block_governance(rel, block, expectation, repo_root, errors)
            continue

        if expectation in ("positive", "positive_norun") and not is_miri_compile_only_tool_block(block):
            if "unsafe" in block.body:
                for finding in audit_ast_checks_via_audit(
                    block.body, ["safety"], repo_root=repo_root
                ):
                    _append_lesson_safety_finding(
                        errors, rel, block.line_no, "compiled positive Rust block", finding
                    )
                sym_idx = symbol_index_via_audit(block.body)
                if sym_idx.parse_ok:
                    body_lines = block.body.splitlines()
                    for fn_sym in sym_idx.functions:
                        if (
                            fn_sym.is_unsafe
                            and not fn_sym.in_trait_impl
                            and not _unsafe_fn_has_safety_doc(body_lines, fn_sym.start_line)
                        ):
                            errors.append(
                                f"{rel}:{block.line_no} (block line {fn_sym.start_line}): "
                                "lesson-governance lint: compiled positive Rust block "
                                f"declares `unsafe fn {fn_sym.name}` without a preceding "
                                "'/// # Safety' or '// SAFETY:' comment"
                            )

        if expectation == "compile_fail":
            expected_codes = extract_block_expected_error_codes(block)
            if not expected_codes and not _has_lesson_uncoded_compile_fail_marker(
                text_lines, block
            ):
                errors.append(
                    f"{rel}:{block.line_no}: lesson-governance lint: `compile_fail` block "
                    "must pin an explicit E#### error code (e.g. ```rust,compile_fail,E0308) "
                    "or declare `<!-- verify: uncoded-compile-fail -->` immediately above the fence"
                )
            elif "E0599" in expected_codes:
                _check_non_tautological_e0599_block(rel, block, errors)


_EXTERNAL_RUST_KEYWORDS: frozenset[str] = frozenset(
    {
        "as", "async", "await", "box", "break", "const", "continue", "crate", "dyn",
        "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let",
        "loop", "macro_rules", "match", "mod", "move", "mut", "pub", "ref", "return",
        "self", "Self", "static", "struct", "super", "trait", "true", "type", "unsafe",
        "use", "where", "while", "yield",
    }
)


_EXTERNAL_STD_PRELUDE_FNS: frozenset[str] = frozenset({"drop"})


_EXTERNAL_TOPLEVEL_ITEM_START_RE = re.compile(
    r"^(?:"
    r"#!?\["
    r"|pub(?:\s*\([^)]*\))?\s+"
    r"|(?:async\s+|unsafe\s+|const\s+|default\s+|auto\s+|extern(?:\s+\"[^\"]*\")?\s+)*"
    r"(?:fn|struct|enum|trait|impl|type|mod|const|static|union|use|extern)\b"
    r"|macro_rules!\s"
    r"|[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*\s*!"
    r")"
)


_EXTERNAL_ITEM_HEADER_START_RE = re.compile(
    r"^(?:pub(?:\s*\([^)]*\))?\s+)?"
    r"(?:async\s+|unsafe\s+|const\s+|default\s+|auto\s+|extern(?:\s+\"[^\"]*\")?\s+)*"
    r"(?:fn|struct|enum|trait|impl|type|const|static|union|use|mod)\b"
)


_EXTERNAL_FN_DEF_RE = FN_LOWER_NAME_RE


_EXTERNAL_LET_BIND_RE = re.compile(r"\b(?:let|for)\s+(?:mut\s+|ref\s+)?([a-z_][a-z0-9_]*)\b")


_EXTERNAL_PATTERN_BIND_RE = re.compile(r"\b(?:Some|Ok|Err)\s*\(\s*(?:mut\s+)?([a-z_][a-z0-9_]*)\s*\)")


_EXTERNAL_PARAM_RE = re.compile(r"\b([a-z_][a-z0-9_]*)\s*:")


_EXTERNAL_CLOSURE_PARAM_RE = re.compile(r"\|([^|\n]+)\|")


_EXTERNAL_USE_STMT_RE = re.compile(r"\buse\s+[^;]+;")


_EXTERNAL_ATTR_RE = re.compile(r"#!?\[[^\]]*\]")


_EXTERNAL_FREE_CALL_RE = re.compile(
    r"(?<![.\w:])([a-z][a-z0-9_]*)\s*(?:::<[^>]*>)?\s*\("
)


_EXTERNAL_MACRO_RULES_RE = re.compile(r"\bmacro_rules!\s+[A-Za-z_]\w*\s*[\{\(\[]")


def _strip_macro_rules_bodies(masked: str) -> str:
    """Replace `macro_rules! name { ... }` bodies with spaces to avoid false positives."""
    out = list(masked)
    pairs = {"{": "}", "(": ")", "[": "]"}
    for m in _EXTERNAL_MACRO_RULES_RE.finditer(masked):
        opener = masked[m.end() - 1]
        closer = pairs[opener]
        end = _skip_balanced(masked, m.end() - 1, opener, closer)
        if end > m.end() - 1:
            for idx in range(m.end() - 1, end):
                if out[idx] != "\n":
                    out[idx] = " "
    return "".join(out)


def _check_balanced_delimiters(masked: str) -> Optional[str]:
    """Return an error detail if `()`, `[]`, or `{}` are unbalanced in masked Rust source."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    closers = {")", "]", "}"}
    stack: List[str] = []
    for ch in masked:
        if ch in pairs:
            stack.append(ch)
        elif ch in closers:
            if not stack or pairs[stack[-1]] != ch:
                return f"unexpected closing delimiter `{ch}`"
            stack.pop()
    if stack:
        return f"unclosed delimiter(s) {''.join(stack)!r}"
    return None


_EXTERNAL_SAFE_GLOB_USE_RE = re.compile(
    r"(?:([a-z][a-z0-9_]*)(?:::[a-z][a-z0-9_]*)*::prelude::\*|Error::\{[^}]*\*\})"
)


_EXTERNAL_PRELUDE_HELPER_FNS: Dict[str, frozenset[str]] = {
    "proptest": frozenset({"any", "any_with"}),
    "diesel": frozenset({"insert_into", "update", "delete", "sql_query", "select"}),
    "rand": frozenset({"random", "thread_rng", "rng"}),
    "tracing_subscriber": frozenset(),
    "rayon": frozenset(),
    "futures": frozenset(),
}


_EXTERNAL_MULTIPART_CHUNK_RE = re.compile(r"الجزء\s+(\d+)/(\d+)(?:\s+من\s+([^\s—–\]]+))?")


def _first_external_comment(body: str) -> str:
    for raw_line in body.splitlines():
        stripped_raw = raw_line.strip()
        if stripped_raw.startswith("// [خارجي:"):
            return stripped_raw
    return ""


def _extract_block_fn_defs(body: str, masked: str) -> Set[str]:
    fn_defs: Set[str] = set()
    sym_idx = symbol_index_via_audit(body)
    if sym_idx.parse_ok:
        fn_defs.update(fn.name for fn in sym_idx.functions)
    for fm in _EXTERNAL_FN_DEF_RE.finditer(masked):
        fn_defs.add(fm.group(1))
    return fn_defs


def _build_multipart_group_fn_defs(
    rust_blocks: Sequence[CodeBlock],
    block_fn_defs_list: Sequence[Set[str]],
) -> Dict[int, Set[str]]:
    """Map each `الجزء N/M` block index to the `fn` defs of its matching/contiguous chunk group."""
    named_groups: Dict[Tuple[int, str], List[int]] = {}
    unnamed_groups: List[List[int]] = []
    cur_unnamed_total: Optional[int] = None
    cur_unnamed_last_part: int = 0

    for idx, blk in enumerate(rust_blocks):
        comment = _first_external_comment(blk.body)
        m = _EXTERNAL_MULTIPART_CHUNK_RE.search(comment) if comment else None
        if not m:
            cur_unnamed_total = None
            cur_unnamed_last_part = 0
            continue
        part_num = int(m.group(1))
        total_parts = int(m.group(2))
        target_name = m.group(3)
        if target_name:
            named_groups.setdefault((total_parts, target_name), []).append(idx)
            cur_unnamed_total = None
            cur_unnamed_last_part = 0
        else:
            if (
                cur_unnamed_total == total_parts
                and part_num > cur_unnamed_last_part
                and unnamed_groups
            ):
                unnamed_groups[-1].append(idx)
            else:
                unnamed_groups.append([idx])
            cur_unnamed_total = total_parts
            cur_unnamed_last_part = part_num

    group_defs_by_idx: Dict[int, Set[str]] = {}
    for (_, target_name), indices in named_groups.items():
        pooled: Set[str] = set()
        for idx in indices:
            pooled |= block_fn_defs_list[idx]
        for other_idx, other_blk in enumerate(rust_blocks):
            if other_idx in indices:
                continue
            other_comment = _first_external_comment(other_blk.body)
            if other_comment and target_name in other_comment:
                pooled |= block_fn_defs_list[other_idx]
        for idx in indices:
            group_defs_by_idx[idx] = pooled
    for indices in unnamed_groups:
        pooled = set()
        for idx in indices:
            pooled |= block_fn_defs_list[idx]
        for idx in indices:
            group_defs_by_idx[idx] = pooled
    return group_defs_by_idx


def verify_external_snippet_hygiene(
    md_file: pathlib.Path,
    rust_blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Validate structural hygiene of every `// [خارجي: ...]` fenced Rust block in `level-*/**/*.md`.

    Checks:
    1. Balanced `()`, `[]`, and `{}` delimiters.
    2. No bare executable top-level statements outside a `fn`/item/macro block
       (exempting pure short `rust,ignore` inline excerpts tagged `مقتطف` with no item declarations).
    3. No undefined local `snake_case` helper function calls within each block's own scope
       (only matching/contiguous `الجزء N/M` chunk groups share sibling definitions, and
       `::prelude::*` imports contribute only explicitly allowlisted prelude helper symbols).
    """
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(md_file, repo_root)))
    if not (rel.parts and is_course_track_dir(rel.parts[0]) and rel.suffix == ".md"):
        return

    masked_blocks = [lex_rust2024_via_audit(blk.body).masked_code for blk in rust_blocks]
    block_fn_defs_list = [
        _extract_block_fn_defs(blk.body, masked_blk)
        for blk, masked_blk in zip(rust_blocks, masked_blocks)
    ]
    multipart_group_defs = _build_multipart_group_fn_defs(rust_blocks, block_fn_defs_list)

    for idx, block in enumerate(rust_blocks):
        if "// [خارجي:" not in block.body:
            continue
        if "// ❌" in block.body or "compile_fail" in block.info_tokens:
            continue

        loc = f"{rel}:{block.line_no}"
        masked = masked_blocks[idx]

        # 1. Balanced delimiters
        delim_err = _check_balanced_delimiters(masked)
        if delim_err is not None:
            errors.append(
                f"{loc}: external-snippet lint: unbalanced delimiters in `// [خارجي: ...]` "
                f"Rust block ({delim_err})"
            )
            continue

        # 2. No bare executable top-level statements
        first_comment = _first_external_comment(block.body)
        is_ignore_excerpt = (
            "ignore" in block.info_tokens
            and "مقتطف" in first_comment
            and not any(
                _EXTERNAL_ITEM_HEADER_START_RE.match(ln.strip())
                for ln in masked.splitlines()
                if ln.strip()
            )
        )

        if not is_ignore_excerpt:
            depth = 0
            in_item_header = False
            for ln_off, line in enumerate(masked.splitlines()):
                stripped = line.strip()
                if depth == 0 and stripped:
                    if in_item_header:
                        pass
                    elif _EXTERNAL_TOPLEVEL_ITEM_START_RE.match(stripped):
                        if _EXTERNAL_ITEM_HEADER_START_RE.match(stripped):
                            in_item_header = True
                    elif stripped.startswith(("where", "}", ")", "]")):
                        pass
                    else:
                        raw_off = block.body.splitlines()[ln_off].strip()
                        errors.append(
                            f"{loc}: external-snippet lint: bare executable top-level statement "
                            f"outside a `fn`/item/macro block: `{raw_off[:80]}`"
                        )
                        break

                for ch in line:
                    if ch in "([{":
                        if depth == 0 and ch == "{":
                            in_item_header = False
                        depth += 1
                    elif ch in ")]}":
                        depth = max(0, depth - 1)
                    elif ch == ";" and depth == 0:
                        in_item_header = False

        # 3. No undefined local helper calls (block-local scope + chunk-group + prelude allowlist)
        defined: Set[str] = (
            set(_EXTERNAL_RUST_KEYWORDS)
            | set(_EXTERNAL_STD_PRELUDE_FNS)
            | block_fn_defs_list[idx]
        )
        if idx in multipart_group_defs:
            defined |= multipart_group_defs[idx]
        if idx > 0 and "proptest!" in masked:
            defined |= block_fn_defs_list[idx - 1]

        for um in _EXTERNAL_USE_STMT_RE.finditer(masked):
            utext = um.group(0)
            if "*" in utext:
                for gm in _EXTERNAL_SAFE_GLOB_USE_RE.finditer(utext):
                    crate_root = gm.group(1)
                    if crate_root:
                        defined |= _EXTERNAL_PRELUDE_HELPER_FNS.get(crate_root, frozenset())
            for ident in re.findall(r"\b([a-z_][a-z0-9_]*)\b", utext):
                defined.add(ident)

        cleaned = _EXTERNAL_ATTR_RE.sub(" ", _strip_macro_rules_bodies(masked))
        for m in _EXTERNAL_LET_BIND_RE.finditer(cleaned):
            defined.add(m.group(1))
        for m in _EXTERNAL_PATTERN_BIND_RE.finditer(cleaned):
            defined.add(m.group(1))
        for m in _EXTERNAL_PARAM_RE.finditer(cleaned):
            defined.add(m.group(1))
        for m in _EXTERNAL_CLOSURE_PARAM_RE.finditer(cleaned):
            for ident in re.findall(r"\b([a-z_][a-z0-9_]*)\b", m.group(1)):
                defined.add(ident)

        undefined_helpers: List[str] = []
        for cm in _EXTERNAL_FREE_CALL_RE.finditer(cleaned):
            name = cm.group(1)
            prefix = cleaned[max(0, cm.start() - 16) : cm.start()]
            if re.search(r"\bfn\s+$", prefix):
                continue
            if name in defined:
                continue
            if name not in undefined_helpers:
                undefined_helpers.append(name)

        if undefined_helpers:
            errors.append(
                f"{loc}: external-snippet lint: undefined local helper call(s) "
                f"{undefined_helpers} in `// [خارجي: ...]` block; define or import via `use`"
            )


_BINCODE_WORD_RE = re.compile(r"\bbincode\b", re.I)


_BINCODE_ADVISORY_RE = re.compile(
    r"(?:"
    r"RUSTSEC-2025-0141"
    r"|\b(?:deprecated|abandoned|unmaintained|archived|sunset|avoid|do\s+not\s+use|don't\s+use|replaced\s+by|instead\s+of)\b"
    r"|لا\s+تستخدم"
    r"|تجن[ّ]?ب"
    r"|متوق[ّ]?ف"
    r"|توق[ّ]?ف\s+تطويره"
    r"|بدل\s+`?bincode"
    r"|بدلًا\s+من"
    r"|مهجور"
    r"|محظور"
    r")",
    re.I,
)
