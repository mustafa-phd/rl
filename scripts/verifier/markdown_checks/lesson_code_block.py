"""Submodule `lesson_code_block` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional, Sequence, Set
from verifier.core import (
    CodeBlock, RUST2024_LEGACY_ADDR_OF_MACRO_RE, _mask_rust_strings_and_comments,
    classify_block, extract_block_expected_error_codes, is_miri_compile_only_tool_block,
    should_skip_block,
)
from verifier.rust_audit import audit_ast_checks_via_audit, symbol_index_via_audit

from .lesson_readme_backlink import (
    _append_lesson_safety_finding, _has_lesson_uncoded_compile_fail_marker,
)
from .markdown_bold_delimiters import (
    _check_ignored_rust_block_governance, _check_skipped_rust_block_governance,
    _unsafe_fn_has_safety_doc,
)


def verify_lesson_code_block_governance(
    md_file: pathlib.Path,
    text: str,
    rust_blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce lesson Rust code block governance across all lessons."""
    rel = md_file.relative_to(repo_root).as_posix()
    text_lines = text.splitlines()

    for block in rust_blocks:
        tokens = block.info_tokens
        if not tokens or tokens[0] != "rust":
            continue

        expectation, _ = classify_block(block)
        if expectation != "compile_fail":
            masked_body = _mask_rust_strings_and_comments(block.body)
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


_EXTERNAL_FN_DEF_RE = re.compile(r"\bfn\s+([a-z_][a-z0-9_]*)\b")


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
    r"(?:::prelude::\*|Error::\{[^}]*\*\})"
)


_EXTERNAL_MULTIPART_CHUNK_RE = re.compile(r"الجزء\s+\d+/\d+")


def verify_external_snippet_hygiene(
    md_file: pathlib.Path,
    rust_blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Validate structural hygiene of every `// [خارجي: ...]` fenced Rust block in `level-*/**/*.md`.

    Checks:
    1. Balanced `()`, `[]`, and `{}` delimiters.
    2. No bare executable top-level statements outside a `fn`/item/macro block
       (exempting pure short `rust,ignore` inline excerpts tagged `مقتطف` with no item declarations).
    3. No undefined local `snake_case` helper function calls within each block's own scope
       (only explicitly tagged multi-part file chunks `الجزء N/M` share sibling definitions, and
       only known safe prelude/enum-variant glob imports bypass undefined-helper checks).
    """
    rel = md_file.relative_to(repo_root)
    if not (rel.parts and rel.parts[0].startswith("level-") and rel.suffix == ".md"):
        return

    multipart_fn_defs: Set[str] = set()
    for blk in rust_blocks:
        sym_idx = symbol_index_via_audit(blk.body)
        if sym_idx.parse_ok:
            multipart_fn_defs.update(fn.name for fn in sym_idx.functions)
        blk_masked = _mask_rust_strings_and_comments(blk.body)
        for fm in _EXTERNAL_FN_DEF_RE.finditer(blk_masked):
            multipart_fn_defs.add(fm.group(1))

    for block in rust_blocks:
        if "// [خارجي:" not in block.body:
            continue
        if "// ❌" in block.body or "compile_fail" in block.info_tokens:
            continue

        loc = f"{rel}:{block.line_no}"
        masked = _mask_rust_strings_and_comments(block.body)

        # 1. Balanced delimiters
        delim_err = _check_balanced_delimiters(masked)
        if delim_err is not None:
            errors.append(
                f"{loc}: external-snippet lint: unbalanced delimiters in `// [خارجي: ...]` "
                f"Rust block ({delim_err})"
            )
            continue

        # 2. No bare executable top-level statements
        first_comment = ""
        for raw_line in block.body.splitlines():
            stripped_raw = raw_line.strip()
            if stripped_raw.startswith("// [خارجي:"):
                first_comment = stripped_raw
                break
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

        # 3. No undefined local helper calls (block-local scope; narrowed glob exemption)
        block_fn_defs: Set[str] = set()
        sym_idx = symbol_index_via_audit(block.body)
        if sym_idx.parse_ok:
            block_fn_defs.update(fn.name for fn in sym_idx.functions)
        for fm in _EXTERNAL_FN_DEF_RE.finditer(masked):
            block_fn_defs.add(fm.group(1))

        defined: Set[str] = set(_EXTERNAL_RUST_KEYWORDS) | set(_EXTERNAL_STD_PRELUDE_FNS) | block_fn_defs
        if _EXTERNAL_MULTIPART_CHUNK_RE.search(first_comment):
            defined |= multipart_fn_defs

        has_safe_glob_use = False
        has_unsafe_glob_use = False
        for um in _EXTERNAL_USE_STMT_RE.finditer(masked):
            utext = um.group(0)
            if "*" in utext:
                if _EXTERNAL_SAFE_GLOB_USE_RE.search(utext):
                    has_safe_glob_use = True
                else:
                    has_unsafe_glob_use = True
            for ident in re.findall(r"\b([a-z_][a-z0-9_]*)\b", utext):
                defined.add(ident)

        if has_safe_glob_use and not has_unsafe_glob_use:
            continue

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
