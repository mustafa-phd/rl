"""Submodule `concept_first_opening` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
import sys
from typing import List, Optional, Set, Tuple
from verifier.core import (
    MARKDOWN_TABLE_SEP_RE, REBUILT_WORKING_OPENING_LEVELS,
    strip_fenced_blocks_for_links,
    ARABIC_CHAR_RE,
)
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import get_rust_symbol_index, lex_rust2024_via_audit
from verifier.snapshot import (
    ParsedMarkdownDoc,
    get_parsed_markdown_doc,
    is_course_track_dir,
    snapshot_is_dir,
    snapshot_is_file,
    snapshot_iter_rs_files,
    snapshot_rel_posix,
)

from .bincode_ban_markdown import _LESSON_01_TARGET_REL
from .pedagogical_ordering import (
    _FNV1A_BAN_RE, _L10_CRATE_SRC_DIRS,
    _L10_EXTERNAL_AND_KERNEL_SYMBOLS, _L10_PROSE_BACKTICK_FN_RE, _L10_RUST_IDENT_RE,
    _L1_1_CARGO_CLOSING_HEADING_RE, _L1_1_CAST_PITFALL_HEADING_RE, _L1_1_CLEAN_CAST_HEADING_RE,
    _L1_1_PREMATURE_CARGO_RE, _POST_CODE_SYNTAX_BREAKDOWN_RE, _strip_html_comment_state,
)


def _handle_concept_first_fence_open(
    rel_posix: str,
    line_no: int,
    info: str,
    is_readme: bool,
    enforce_working_opening: bool,
    first_rust_start: Optional[int],
    seen_any_heading: bool,
    arabic_prose_since_heading: int,
    reported_pre_rust_fence: bool,
    errors: List[str],
) -> Tuple[bool, Optional[int], bool, bool]:
    """Handle opening a fenced block inside `verify_concept_first_opening`."""
    fence_is_rust = is_rust_fence_info(info)
    counting_first_rust = False
    if fence_is_rust and not is_readme:
        is_first_rust = first_rust_start is None
        if is_first_rust:
            first_rust_start = line_no
            counting_first_rust = True
        if seen_any_heading and arabic_prose_since_heading == 0:
            block_label = "first Rust code block" if is_first_rust else "Rust code block"
            errors.append(
                f"{rel_posix}:{line_no}: concept-first lint: {block_label} "
                "appears immediately after a heading with zero preceding explanation; "
                "explain the concept in plain Arabic BEFORE showing code"
            )
    else:
        fence_kind = info.strip().split()[0] if info.strip() else "diagram/code"
        if (
            enforce_working_opening
            and first_rust_start is None
            and not reported_pre_rust_fence
            and fence_kind.lower() not in sys.modules["verifier.markdown_checks"]._PRE_RUST_CONTRACT_FENCE_LANGS
        ):
            reported_pre_rust_fence = True
            errors.append(
                f"{rel_posix}:{line_no}: working-opening lint: fenced `{fence_kind}` "
                "block appears before the opening Rust program; open with a working Rust "
                "program before any table or diagram"
            )
        if seen_any_heading and arabic_prose_since_heading == 0:
            errors.append(
                f"{rel_posix}:{line_no}: concept-first lint: fenced `{fence_kind}` block "
                "appears immediately after a heading with zero preceding Arabic prose; "
                "introduce the concept in plain Arabic BEFORE showing code or diagrams"
            )
    return fence_is_rust, first_rust_start, counting_first_rust, reported_pre_rust_fence


def _check_concept_first_heading_rules(
    rel_posix: str,
    line_no: int,
    visible_line: str,
    stripped: str,
    is_readme: bool,
    is_l1_1: bool,
    first_rust_start: Optional[int],
    cargo_closing_line: Optional[int],
    clean_cast_line: Optional[int],
    cast_pitfall_line: Optional[int],
    errors: List[str],
) -> Tuple[Optional[int], Optional[int], Optional[int]]:
    """Check post-code breakdown headings and Lesson 1.1 section ordering landmarks."""
    if (
        not is_readme
        and first_rust_start is not None
        and _POST_CODE_SYNTAX_BREAKDOWN_RE.match(visible_line)
    ):
        errors.append(
            f"{rel_posix}:{line_no}: concept-first lint: post-code syntax breakdown "
            f"heading `{stripped}` appears after the first Rust code block; "
            "explain concepts BEFORE showing code"
        )
    if is_l1_1:
        if cargo_closing_line is None and _L1_1_CARGO_CLOSING_HEADING_RE.match(visible_line):
            cargo_closing_line = line_no
        if clean_cast_line is None and _L1_1_CLEAN_CAST_HEADING_RE.match(visible_line):
            clean_cast_line = line_no
        if cast_pitfall_line is None and _L1_1_CAST_PITFALL_HEADING_RE.match(visible_line):
            cast_pitfall_line = line_no
    return cargo_closing_line, clean_cast_line, cast_pitfall_line


def verify_concept_first_opening(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce concept-first lesson openings across all course tracks."""
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    rel_posix = rel.as_posix()
    if len(rel.parts) != 2 or rel.suffix != ".md":
        return
    level_dir = rel.parts[0]
    if not is_course_track_dir(level_dir):
        return
    is_readme = rel.name == "README.md"
    is_l1_1 = rel_posix == _LESSON_01_TARGET_REL
    enforce_working_opening = (not is_readme) and (level_dir in REBUILT_WORKING_OPENING_LEVELS)
    enforce_fnv1a_ban = True
    max_first_lines = 10 if is_l1_1 else 0

    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    block_by_start = {b.line_no: b for b in parsed.code_blocks}
    unclosed_start = parsed.unclosed_fence_start

    in_html_comment = False
    seen_any_heading = reported_pre_rust_table = reported_pre_rust_fence = False
    arabic_prose_since_heading = 0
    first_rust_start: Optional[int] = None
    cargo_closing_line: Optional[int] = None
    clean_cast_line: Optional[int] = None
    cast_pitfall_line: Optional[int] = None

    for line_no, line in enumerate(parsed.lines, 1):
        block = block_by_start.get(line_no)
        if block is not None:
            fence_is_rust, first_rust_start, started_first, reported_pre_rust_fence = (
                _handle_concept_first_fence_open(
                    rel_posix, line_no, block.info, is_readme, enforce_working_opening,
                    first_rust_start, seen_any_heading, arabic_prose_since_heading,
                    reported_pre_rust_fence, errors,
                )
            )
            body_lines = block.body.splitlines()
            if started_first and max_first_lines > 0:
                first_rust_lines = sum(1 for bl in body_lines if bl.strip())
                if first_rust_lines > max_first_lines:
                    errors.append(
                        f"{rel_posix}:{first_rust_start}: concept-first lint: opening Rust code "
                        f"block has {first_rust_lines} non-empty lines (exceeds limit of "
                        f"{max_first_lines}); break into smaller concept-first micro-sections"
                    )
            if enforce_fnv1a_ban and fence_is_rust:
                for offset, bl in enumerate(body_lines, 1):
                    m_fnv = _FNV1A_BAN_RE.search(bl)
                    if m_fnv:
                        errors.append(
                            f"{rel_posix}:{block.line_no + offset}: concept-first lint: non-cryptographic FNV-1a "
                            f"(`{m_fnv.group(0)}`) is forbidden in lesson Rust code; use a typed "
                            "HMAC-SHA256 / SHA-256 abstraction or exact canonical matching instead"
                        )
            continue

        if unclosed_start is not None and line_no >= unclosed_start:
            if line_no == unclosed_start:
                info = line.lstrip(" \t").lstrip("`~").strip()
                fence_is_rust, first_rust_start, _, reported_pre_rust_fence = (
                    _handle_concept_first_fence_open(
                        rel_posix, line_no, info, is_readme, enforce_working_opening,
                        first_rust_start, seen_any_heading, arabic_prose_since_heading,
                        reported_pre_rust_fence, errors,
                    )
                )
                if enforce_fnv1a_ban and fence_is_rust:
                    for u_ln in range(unclosed_start + 1, len(parsed.lines) + 1):
                        m_fnv = _FNV1A_BAN_RE.search(parsed.lines[u_ln - 1])
                        if m_fnv:
                            errors.append(
                                f"{rel_posix}:{u_ln}: concept-first lint: non-cryptographic FNV-1a "
                                f"(`{m_fnv.group(0)}`) is forbidden in lesson Rust code; use a typed "
                                "HMAC-SHA256 / SHA-256 abstraction or exact canonical matching instead"
                            )
            continue

        if line_no in parsed.fenced_line_numbers or line_no in parsed.fence_delim_lines:
            continue

        visible_line, in_html_comment = _strip_html_comment_state(line, in_html_comment)
        if visible_line is None:
            continue
        stripped = visible_line.strip()
        if (
            enforce_working_opening
            and first_rust_start is None
            and not reported_pre_rust_table
            and MARKDOWN_TABLE_SEP_RE.match(stripped)
        ):
            reported_pre_rust_table = True
            errors.append(
                f"{rel_posix}:{line_no}: working-opening lint: Markdown table appears before "
                "the opening Rust program; open with a working Rust program before any table or diagram"
            )
        if visible_line.startswith("#"):
            seen_any_heading = True
            arabic_prose_since_heading = 0
            cargo_closing_line, clean_cast_line, cast_pitfall_line = (
                _check_concept_first_heading_rules(
                    rel_posix, line_no, visible_line, stripped, is_readme, is_l1_1,
                    first_rust_start, cargo_closing_line, clean_cast_line,
                    cast_pitfall_line, errors,
                )
            )
        elif stripped and ARABIC_CHAR_RE.search(stripped):
            arabic_prose_since_heading += 1

        if is_l1_1 and cargo_closing_line is None and line_no > 1:
            m_cargo = _L1_1_PREMATURE_CARGO_RE.search(line)
            if m_cargo:
                errors.append(
                    f"{rel_posix}:{line_no}: concept-first lint: Lesson 1.1 mentions "
                    f"`{m_cargo.group(0)}` before the closing how-to-run section; "
                    "do not introduce Cargo tooling at the start of Lesson 1.1"
                )

    if is_l1_1 and cast_pitfall_line is not None:
        if clean_cast_line is None or cast_pitfall_line <= clean_cast_line:
            errors.append(
                f"{rel_posix}:{cast_pitfall_line}: concept-first lint: Lesson 1.1 explains `as` "
                "casting pitfalls before teaching basic `as` type conversion"
            )


def _collect_level10_crate_fn_symbols(repo_root: pathlib.Path) -> Set[str]:
    """Collect `fn <name>` symbols defined across Level 10 workspace crates via AST `symbol_index`."""
    symbols: Set[str] = set()
    for rel_dir in _L10_CRATE_SRC_DIRS:
        src_dir = repo_root / rel_dir
        if not snapshot_is_dir(src_dir):
            continue
        for rs_file in snapshot_iter_rs_files(src_dir):
            if not snapshot_is_file(rs_file):
                continue
            sym_idx = get_rust_symbol_index(rs_file)
            symbols.update(fn.name for fn in sym_idx.functions)
    return symbols


def verify_level10_prose_function_parity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    crate_fn_symbols: Optional[Set[str]] = None,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Verify backticked function names promised in Level 10 lesson prose exist in code or Level 10 crates.

    Checks all Level 10 lesson files (`level-10-os-nostd-and-ebpf/0*.md`) so local function names
    cited in prose (e.g., `xdp_guard_udp_amp`, `strip_vlan_tags`, `parse_ipv4`) actually exist in
    the lesson's masked Rust code blocks or referenced Level 10 crate modules, while ignoring
    well-known stdlib, Linux kernel, eBPF, and `embedded-hal` external APIs.
    """
    rel = pathlib.PurePosixPath((rel_posix or snapshot_rel_posix(file_path, repo_root)))
    rel_posix = rel.as_posix()
    if (
        len(rel.parts) != 2
        or rel.parts[0] != sys.modules["verifier.markdown_checks"]._LEVEL_10_DIR_NAME
        or rel.name == "README.md"
        or rel.suffix != ".md"
    ):
        return

    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    code_idents: Set[str] = set()
    for block in parsed.rust_blocks:
        masked_body = lex_rust2024_via_audit(block.body).masked_code
        code_idents.update(_L10_RUST_IDENT_RE.findall(masked_body))

    crate_fns = (
        crate_fn_symbols
        if crate_fn_symbols is not None
        else _collect_level10_crate_fn_symbols(repo_root)
    )
    known_symbols = code_idents | crate_fns | _L10_EXTERNAL_AND_KERNEL_SYMBOLS

    reported: Set[str] = set()
    for line_no, line in strip_fenced_blocks_for_links(text):
        for match in _L10_PROSE_BACKTICK_FN_RE.finditer(line):
            sym = match.group(1) or match.group(2)
            if not sym or sym in known_symbols or sym in reported:
                continue
            reported.add(sym)
            errors.append(
                f"{rel_posix}:{line_no}: level10-symbol-parity lint: prose references "
                f"function `{sym}` which is not defined in this lesson's Rust code blocks "
                "or Level 10 crate modules"
            )
