"""Submodule `concept_first_opening` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
import sys
from typing import List, Optional, Set, Tuple
from verifier.core import (
    MARKDOWN_TABLE_SEP_RE, REBUILT_WORKING_OPENING_LEVELS, _is_fence_close,
    _parse_fence_open, extract_fenced_blocks, strip_fenced_blocks_for_links,
)
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import get_rust_symbol_index, lex_rust2024_via_audit
from verifier.snapshot import is_course_track_dir, snapshot_iter_rs_files

from .bincode_ban_markdown import _LESSON_01_TARGET_REL
from .pedagogical_ordering import (
    _ARABIC_PROSE_CHAR_RE, _FNV1A_BAN_RE, _FNV1A_BENIGN_ALLOWLIST, _L10_CRATE_SRC_DIRS,
    _L10_EXTERNAL_AND_KERNEL_SYMBOLS, _L10_PROSE_BACKTICK_FN_RE, _L10_RUST_IDENT_RE,
    _L1_1_CARGO_CLOSING_HEADING_RE, _L1_1_CAST_PITFALL_HEADING_RE, _L1_1_CLEAN_CAST_HEADING_RE,
    _L1_1_PREMATURE_CARGO_RE, _POST_CODE_SYNTAX_BREAKDOWN_RE, _strip_html_comment_state,
)


_STEP1_PROBLEM_LEVELS: frozenset[str] = frozenset(
    {
        "level-01-foundations",
        "level-02-domain-and-abstractions",
        "level-03-tooling-errors-testing-macros",
        "level-04-concurrency-and-tokio",
        "level-05-web-and-databases",
        "level-06-web-and-application-security",
        "level-07-unsafe-ffi-and-miri",
        "level-08-performance-profiling-simd",
        "level-09-networking-crypto-and-pqc",
        "level-10-os-nostd-and-ebpf",
        "level-11-reverse-engineering-and-hardening",
        "level-12-formal-verification-and-capstone",
        "principal-judgment",
    }
)
_STEP1_PROBLEM_LINE_RE = re.compile(r"^\*\*المشكلة(?:\s+في\s+جملة(?:\s+واحدة)?)?:\*\*")
_STEP1_ANALOGY_LINE_RE = re.compile(r"^\*\*التشبيه(?:\s+[^:]+)?:\*\*")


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
                "block appears before the opening Rust program; open with a short "
                "working Rust program (<= 15 lines) before any table or diagram"
            )
        if seen_any_heading and arabic_prose_since_heading == 0:
            errors.append(
                f"{rel_posix}:{line_no}: concept-first lint: fenced `{fence_kind}` block "
                "appears immediately after a heading with zero preceding Arabic prose; "
                "introduce the concept in plain Arabic BEFORE showing code or diagrams"
            )
    return fence_is_rust, first_rust_start, counting_first_rust, reported_pre_rust_fence


def verify_concept_first_opening(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce concept-first lesson openings across all 12 levels and anti-regression invariants."""
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if len(rel.parts) != 2 or rel.suffix != ".md":
        return
    level_dir = rel.parts[0]
    if not is_course_track_dir(level_dir):
        return
    is_readme = rel.name == "README.md"

    is_l1_1 = rel_posix == _LESSON_01_TARGET_REL
    enforce_working_opening = (not is_readme) and (level_dir in REBUILT_WORKING_OPENING_LEVELS)
    enforce_step1_problem = (not is_readme) and (level_dir in _STEP1_PROBLEM_LEVELS)
    enforce_fnv1a_ban = rel_posix not in _FNV1A_BENIGN_ALLOWLIST
    max_first_lines = 10 if is_l1_1 else 15

    in_fence = False
    in_html_comment = False
    fence_char = ""
    fence_len = 0
    fence_is_rust = False
    first_rust_start: Optional[int] = None
    first_rust_lines = 0
    counting_first_rust = False
    arabic_prose_since_heading = 0
    seen_any_heading = False
    seen_first_h2 = False
    step1_problem_line: Optional[int] = None
    step1_analogy_line: Optional[int] = None
    reported_pre_rust_table = False
    reported_pre_rust_fence = False
    cargo_closing_line: Optional[int] = None
    clean_cast_line: Optional[int] = None
    cast_pitfall_line: Optional[int] = None

    for line_no, line in enumerate(text.splitlines(), 1):
        if in_fence:
            if _is_fence_close(line, fence_char, fence_len):
                if counting_first_rust:
                    if first_rust_lines > max_first_lines:
                        errors.append(
                            f"{rel_posix}:{first_rust_start}: concept-first lint: opening Rust code "
                            f"block has {first_rust_lines} non-empty lines (exceeds limit of "
                            f"{max_first_lines}); break into smaller concept-first micro-sections"
                        )
                    counting_first_rust = False
                in_fence = False
                fence_is_rust = False
                continue
            if counting_first_rust and line.strip():
                first_rust_lines += 1
            if enforce_fnv1a_ban and fence_is_rust:
                m_fnv = _FNV1A_BAN_RE.search(line)
                if m_fnv:
                    errors.append(
                        f"{rel_posix}:{line_no}: concept-first lint: non-cryptographic FNV-1a "
                        f"(`{m_fnv.group(0)}`) is forbidden in lesson Rust code; use a typed "
                        "HMAC-SHA256 / SHA-256 abstraction or exact canonical matching instead"
                    )
            continue

        opened = _parse_fence_open(line)
        if opened is not None:
            fence_char, fence_len, info = opened
            in_fence = True
            fence_is_rust, first_rust_start, started_first, reported_pre_rust_fence = (
                _handle_concept_first_fence_open(
                    rel_posix,
                    line_no,
                    info,
                    is_readme,
                    enforce_working_opening,
                    first_rust_start,
                    seen_any_heading,
                    arabic_prose_since_heading,
                    reported_pre_rust_fence,
                    errors,
                )
            )
            if started_first:
                first_rust_lines = 0
                counting_first_rust = True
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
                "the opening Rust program; open with a short working Rust program (<= 15 lines) "
                "before any table or diagram"
            )
        if visible_line.startswith("#"):
            seen_any_heading = True
            arabic_prose_since_heading = 0
            if visible_line.startswith("## ") and not seen_first_h2:
                seen_first_h2 = True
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
        elif stripped and _ARABIC_PROSE_CHAR_RE.search(stripped):
            arabic_prose_since_heading += 1
            if enforce_step1_problem and seen_first_h2 and first_rust_start is None:
                if step1_problem_line is None and _STEP1_PROBLEM_LINE_RE.match(stripped):
                    step1_problem_line = line_no
                if step1_analogy_line is None and _STEP1_ANALOGY_LINE_RE.match(stripped):
                    step1_analogy_line = line_no

        if is_l1_1 and cargo_closing_line is None and line_no > 1:
            m_cargo = _L1_1_PREMATURE_CARGO_RE.search(line)
            if m_cargo:
                errors.append(
                    f"{rel_posix}:{line_no}: concept-first lint: Lesson 1.1 mentions "
                    f"`{m_cargo.group(0)}` before the closing how-to-run section; "
                    "do not introduce Cargo tooling at the start of Lesson 1.1"
                )

    _report_l1_and_step1_opening_errors(
        rel_posix, is_l1_1, clean_cast_line, cast_pitfall_line,
        enforce_step1_problem, first_rust_start, step1_problem_line,
        step1_analogy_line, errors,
    )


def _report_l1_and_step1_opening_errors(
    rel_posix: str,
    is_l1_1: bool,
    clean_cast_line: int | None,
    cast_pitfall_line: int | None,
    enforce_step1_problem: bool,
    first_rust_start: int | None,
    step1_problem_line: int | None,
    step1_analogy_line: int | None,
    errors: List[str],
) -> None:
    """Emit Lesson 1.1 cast-ordering and Levels 5-6 Step-1 problem-line opening errors."""
    if is_l1_1 and cast_pitfall_line is not None:
        if clean_cast_line is None or cast_pitfall_line <= clean_cast_line:
            errors.append(
                f"{rel_posix}:{cast_pitfall_line}: concept-first lint: Lesson 1.1 explains `as` "
                "casting pitfalls before teaching basic `as` type conversion"
            )

    if enforce_step1_problem and first_rust_start is not None:
        if step1_problem_line is None:
            errors.append(
                f"{rel_posix}:{first_rust_start}: concept-first lint: missing Step 1 problem line "
                "(`**المشكلة:**`) before the analogy and first Rust code block"
            )
        elif step1_analogy_line is not None and step1_problem_line > step1_analogy_line:
            errors.append(
                f"{rel_posix}:{step1_analogy_line}: concept-first lint: Step 1 problem line "
                "(`**المشكلة:**`) must appear before the analogy (`**التشبيه:**`)"
            )


def _collect_level10_crate_fn_symbols(repo_root: pathlib.Path) -> Set[str]:
    """Collect `fn <name>` symbols defined across Level 10 workspace crates via AST `symbol_index`."""
    symbols: Set[str] = set()
    for rel_dir in _L10_CRATE_SRC_DIRS:
        src_dir = repo_root / rel_dir
        if not src_dir.is_dir():
            continue
        for rs_file in snapshot_iter_rs_files(src_dir):
            if not rs_file.is_file():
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
) -> None:
    """Verify backticked function names promised in Level 10 lesson prose exist in code or Level 10 crates.

    Checks all Level 10 lesson files (`level-10-os-nostd-and-ebpf/0*.md`) so local function names
    cited in prose (e.g., `xdp_guard_udp_amp`, `strip_vlan_tags`, `parse_ipv4`) actually exist in
    the lesson's masked Rust code blocks or referenced Level 10 crate modules, while ignoring
    well-known stdlib, Linux kernel, eBPF, and `embedded-hal` external APIs.
    """
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if (
        len(rel.parts) != 2
        or rel.parts[0] != sys.modules["verifier.markdown_checks"]._LEVEL_10_DIR_NAME
        or rel.name == "README.md"
        or rel.suffix != ".md"
    ):
        return

    code_idents: Set[str] = set()
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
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
