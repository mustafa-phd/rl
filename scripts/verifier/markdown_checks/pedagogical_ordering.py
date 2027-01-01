"""Submodule `pedagogical_ordering` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
import sys
from typing import Dict, List, Optional, Sequence, Tuple
from verifier.core import (
    ARABIC_CHAR_RE,
    REBUILT_WORKING_OPENING_LEVELS,
)
from verifier.core.shared_patterns import HOW_TO_RUN_H2_RE, TYPESTATE_LINT_ALLOW_RE
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import lex_rust2024_via_audit

from .rust_block_length import _HTML_COMMENT_INLINE_RE
from .bincode_ban_markdown import (
    _LESSON_01_TARGET_REL, _LESSON_02_TARGET_REL, _LEVEL_01_README_REL,
    _PEDAGOGICAL_L1_1_PRINTLN_RE, _PEDAGOGICAL_LEVEL_01_CHEAT_SHEET_HEADING_RE,
    _PEDAGOGICAL_LEVEL_01_README_DEFERRED_CONSTRUCT_RE, _PEDAGOGICAL_SHORT_FN_MAIN_RE,
    _PREDICT_OUTPUT_HEADING_RE,
)
from .level01_02_pedagogy_tables import (
    OPENING_FN_MAIN_MAX_LINES, PEDAGOGY_TABLES,
)
from verifier.snapshot import get_parsed_markdown_view_for_text, snapshot_rel_posix


def _scan_pedagogical_document(
    text: str,
    spec: Optional[LessonPedagogySpec],
) -> Tuple[
    List[Tuple[int, str, bool, str]],
    List[Tuple[int, str]],
    Dict[str, Optional[int]],
    Optional[int],
]:
    """Scan a lesson into Rust code blocks, prose lines, heading line map, and println prose line."""
    heading_lines: Dict[str, Optional[int]] = {k: None for k in (spec.headings if spec else {})}
    println_prose_line: Optional[int] = None
    rust_blocks: List[Tuple[int, str, bool, str]] = []
    prose_lines: List[Tuple[int, str]] = []
    view = get_parsed_markdown_view_for_text(text)
    predict_transitions: List[Tuple[int, bool]] = []

    if spec is not None:
        for line_no, line in view.non_fenced_lines:
            if line.startswith("##"):
                if _PREDICT_OUTPUT_HEADING_RE.match(line):
                    predict_transitions.append((line_no, True))
                elif line.startswith("## "):
                    predict_transitions.append((line_no, False))
            if (
                spec.require_println_prose_before_code
                and println_prose_line is None
                and _PEDAGOGICAL_L1_1_PRINTLN_RE.search(line)
            ):
                println_prose_line = line_no
            for key, pattern in spec.headings.items():
                if heading_lines[key] is None and pattern.match(line):
                    heading_lines[key] = line_no
            prose_lines.append((line_no, line))

    for start_line, _fence_len, info, body, _end_line in view.raw_fenced_blocks:
        if not is_rust_fence_info(info):
            continue
        in_predict = False
        for t_line, t_state in predict_transitions:
            if t_line < start_line:
                in_predict = t_state
            else:
                break
        rust_blocks.append((start_line, "\n".join(body.splitlines()), in_predict, info))

    return rust_blocks, prose_lines, heading_lines, println_prose_line


def _check_pedagogical_rust_blocks(
    rel_posix: str,
    spec: LessonPedagogySpec,
    rust_blocks: Sequence[Tuple[int, str, bool, str]],
    heading_lines: Dict[str, Optional[int]],
    println_prose_line: Optional[int],
    errors: List[str],
    opening_block_line: Optional[int] = None,
) -> None:
    """Run per-block Rust pedagogical checks with comments and string literals masked."""
    for block_start, body, block_in_predict, _block_info in rust_blocks:
        masked_body = lex_rust2024_via_audit(body).masked_code
        masked_lines = masked_body.splitlines()
        block_has_println = False
        is_error_block = "// ❌" in body
        non_empty_count = sum(1 for ln in body.splitlines() if ln.strip())
        is_exempt_opening = (
            rel_posix != _LESSON_01_TARGET_REL
            and rel_posix.split("/", 1)[0] in REBUILT_WORKING_OPENING_LEVELS
            and opening_block_line is not None
            and block_start == opening_block_line
            and (OPENING_FN_MAIN_MAX_LINES <= 0 or non_empty_count <= OPENING_FN_MAIN_MAX_LINES)
        )

        if (
            not is_exempt_opening
            and spec.ban_short_fn_main_max_lines is not None
            and non_empty_count <= spec.ban_short_fn_main_max_lines
            and _PEDAGOGICAL_SHORT_FN_MAIN_RE.search(masked_body)
        ):
            errors.append(
                f"{rel_posix}:{block_start}: pedagogical-ordering lint: short Rust "
                f"snippet ({non_empty_count} non-empty lines) wraps code in `fn main()`; "
                "omit `fn main()` boilerplate and rely on background auto-wrapping"
            )

        for offset, code_line in enumerate(masked_lines, 1):
            abs_line = block_start + offset
            for rule in spec.forbidden_code:
                for m in rule.pattern.finditer(code_line):
                    errors.append(
                        f"{rel_posix}:{abs_line}: pedagogical-ordering lint: "
                        + rule.message_template.format(match=m.group(0).strip())
                    )
            for g_rule in spec.gated_rules:
                if not g_rule.check_code:
                    continue
                gate_line = heading_lines.get(g_rule.heading_key)
                if gate_line is None or abs_line < gate_line:
                    for m in g_rule.pattern.finditer(code_line):
                        errors.append(
                            f"{rel_posix}:{abs_line}: pedagogical-ordering lint: "
                            + g_rule.message_template.format(match=m.group(0).strip())
                        )
            if _PEDAGOGICAL_L1_1_PRINTLN_RE.search(code_line):
                block_has_println = True
                if spec.require_println_prose_before_code:
                    if println_prose_line is None or abs_line < println_prose_line:
                        errors.append(
                            f"{rel_posix}:{abs_line}: pedagogical-ordering lint: `println!` used "
                            "in code before being explained in prose in Lesson 1.1"
                        )

        if (
            spec.require_println_output_comments
            and block_has_println
            and not is_error_block
            and not block_in_predict
            and not sys.modules["verifier.markdown_checks"]._has_println_output_comment(body)
        ):
            errors.append(
                f"{rel_posix}:{block_start}: pedagogical-ordering lint: Lesson 1.1 `println!` "
                "Rust block must end with trailing `// ...` expected output comment(s)"
            )


_L1_2_MATCHES_PATTERN_OR_RE = re.compile(r"\bmatches!\s*\([^;\n]*\|")
_L1_2_PATTERN_OR_PROSE_RE = re.compile(
    r"(?:Pattern\s+OR|نمط\s+الاختيار|`\|`.*(?:أنماط|الأنماط|نمط|الاختيار|أحد))",
    re.I,
)


def _check_l1_2_pattern_or_before_matches(
    rel_posix: str,
    rust_blocks: Sequence[Tuple[int, str, bool, str]],
    prose_lines: Sequence[Tuple[int, str]],
    heading_lines: Dict[str, Optional[int]],
    errors: List[str],
) -> None:
    """Require Lesson 1.2 prose to explain pattern-OR `|` before `matches!(..., ... | ...)`."""
    if rel_posix != _LESSON_02_TARGET_REL:
        return
    match_heading = heading_lines.get("match")
    pattern_or_prose_line: Optional[int] = None
    first_match_section_prose: Optional[int] = None
    for line_no, line in prose_lines:
        if match_heading is not None and line_no <= match_heading:
            continue
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            if first_match_section_prose is None:
                first_match_section_prose = line_no
            if pattern_or_prose_line is None and _L1_2_PATTERN_OR_PROSE_RE.search(line):
                pattern_or_prose_line = line_no
                break
    for block_start, body, _in_predict, _info in rust_blocks:
        masked_body = lex_rust2024_via_audit(body).masked_code
        for offset, code_line in enumerate(masked_body.splitlines(), 1):
            if _L1_2_MATCHES_PATTERN_OR_RE.search(code_line):
                abs_line = block_start + offset
                before_match_heading = match_heading is None or abs_line < match_heading
                has_match_prose_before_block = (
                    first_match_section_prose is not None
                    and first_match_section_prose < block_start
                )
                if before_match_heading or (
                    has_match_prose_before_block
                    and (pattern_or_prose_line is None or abs_line < pattern_or_prose_line)
                ):
                    errors.append(
                        f"{rel_posix}:{abs_line}: pedagogical-ordering lint: `matches!` uses "
                        "pattern-OR `|` before pattern-OR is explained in Lesson 1.2 prose "
                        "(distinguish it from bitwise OR `|`)"
                    )


def verify_pedagogical_ordering(
    md_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    max_first_block_lines: Optional[int] = None,
    rel_posix: Optional[str] = None,
) -> None:
    """Enforce unified curriculum-ordered pedagogical checks across registered levels (Levels 1 & 2)."""
    from verifier.concept_manifest import extract_level_number, verify_cross_level_concepts

    rel_posix = (rel_posix or snapshot_rel_posix(md_file, repo_root))
    spec = PEDAGOGY_TABLES.get(rel_posix)
    level_num = extract_level_number(rel_posix)
    is_level_lesson = level_num is not None and not rel_posix.endswith("/README.md")
    if spec is None and not is_level_lesson:
        return

    rust_blocks, prose_lines, heading_lines, println_prose_line = _scan_pedagogical_document(
        text, spec
    )

    if is_level_lesson:
        verify_cross_level_concepts(
            rel_posix,
            [(start, body) for start, body, _, _ in rust_blocks],
            lambda code: lex_rust2024_via_audit(code).masked_code,
            errors,
        )

    if spec is None:
        return

    for order_rule in spec.section_orders:
        before_ln = heading_lines.get(order_rule.before_key)
        after_ln = heading_lines.get(order_rule.after_key)
        if before_ln is not None and after_ln is not None and before_ln > after_ln:
            errors.append(
                f"{rel_posix}:{after_ln}: pedagogical-ordering lint: {order_rule.message}"
            )

    for line_no, line in prose_lines:
        if spec.ban_cheat_sheet_headings and _PEDAGOGICAL_LEVEL_01_CHEAT_SHEET_HEADING_RE.match(
            line
        ):
            errors.append(
                f"{rel_posix}:{line_no}: pedagogical-ordering lint: upfront patch cheat-sheet "
                f"heading `{line.strip()}` is forbidden in Level 1; teach concepts organically without forward-reference cheat sheets"
            )
        is_l1_scope_disclaimer = (
            rel_posix == _LEVEL_01_README_REL
            and line.lstrip().startswith(">")
            and "توضيح صادق للنطاق" in line
        )
        for rule in spec.forbidden_prose:
            if (
                is_l1_scope_disclaimer
                and rule.pattern is _PEDAGOGICAL_LEVEL_01_README_DEFERRED_CONSTRUCT_RE
            ):
                continue
            for m in rule.pattern.finditer(line):
                errors.append(
                    f"{rel_posix}:{line_no}: pedagogical-ordering lint: "
                    + rule.message_template.format(match=m.group(0).strip())
                )
        if line_no > 1:
            for g_rule in spec.gated_rules:
                if not g_rule.check_prose:
                    continue
                gate_line = heading_lines.get(g_rule.heading_key)
                if gate_line is None or line_no < gate_line:
                    for m in g_rule.pattern.finditer(line):
                        errors.append(
                            f"{rel_posix}:{line_no}: pedagogical-ordering lint: "
                            + g_rule.message_template.format(match=m.group(0).strip())
                        )

    first_limit = (
        max_first_block_lines
        if max_first_block_lines is not None
        else spec.max_first_block_lines
    )
    if rust_blocks and first_limit is not None:
        first_start, first_body, _, _ = rust_blocks[0]
        non_empty = [ln for ln in first_body.splitlines() if ln.strip()]
        if len(non_empty) > first_limit:
            errors.append(
                f"{rel_posix}:{first_start}: pedagogical-ordering lint: first Rust block "
                f"has {len(non_empty)} non-empty lines (exceeds limit of {first_limit}); "
                "keep the opening example tiny and focused"
            )
        first_masked = lex_rust2024_via_audit(first_body).masked_code
        for fb_rule in spec.first_block_forbidden:
            m = fb_rule.pattern.search(first_masked)
            if m:
                errors.append(
                    f"{rel_posix}:{first_start}: pedagogical-ordering lint: "
                    + fb_rule.message_template.format(match=m.group(0).strip())
                )

    from .short_fn_main import resolve_opening_runnable_rust_block

    opening_block = resolve_opening_runnable_rust_block(md_file, text)
    opening_block_line = opening_block.line_no if opening_block is not None else None
    _check_pedagogical_rust_blocks(
        rel_posix,
        spec,
        rust_blocks,
        heading_lines,
        println_prose_line,
        errors,
        opening_block_line=opening_block_line,
    )
    _check_l1_2_pattern_or_before_matches(
        rel_posix,
        rust_blocks,
        prose_lines,
        heading_lines,
        errors,
    )


_POST_CODE_SYNTAX_BREAKDOWN_RE = re.compile(
    r"^#{2,3}\s+(?:\d+\.\s+)?(?:تفكيك صياغة|تشريح تراكيب|تشريح سمات|تفكيك التواقيع)\b"
)


_FNV1A_BAN_RE = re.compile(
    r"(?:\bfnv1a(?:_[a-z0-9_]+)?\b|\bfnv64\b|0xcbf29ce484222325|0x100000001b3|0x811c9dc5|0x01000193)",
    re.I,
)


_L1_1_PREMATURE_CARGO_RE = re.compile(
    r"(?:\bCargo\.toml\b|\bcargo\s+(?:new|run|build|check|clippy|doc|fmt|test)\b)",
    re.I,
)


_L1_1_CARGO_CLOSING_HEADING_RE = HOW_TO_RUN_H2_RE


_L1_1_CLEAN_CAST_HEADING_RE = re.compile(
    r"^#{2,3}\s+.*(?:ما هو تحويل الأنواع|تحويل الأنواع)", re.I
)


_L1_1_CAST_PITFALL_HEADING_RE = re.compile(
    r"^#{2,3}\s+.*(?:فخاخ\s+`?as`?|Truncation|اقتطاع)", re.I
)


DEFAULT_CURRICULUM_SHORT_FN_MAIN_MAX_LINES = 45


_SHORT_FN_MAIN_EXEMPT_FENCE_TOKENS = frozenset({"lib", "ignore", "test", "nostd_lib"})


_ALL_LEVEL_PREFIXES = (
    tuple(f"level-{n:02d}-" for n in range(1, 13)) + ("level-20-", "principal-judgment")
)


_LEVEL_QUALITY_ENFORCED_PREFIXES = _ALL_LEVEL_PREFIXES


_TYPESTATE_ALLOW_PRAGMA_RE = TYPESTATE_LINT_ALLOW_RE


_SECURITY_DRIFT_ALLOW_PRAGMA_RE = re.compile(r"//\s*security-drift-lint:\s*allow\b", re.I)


_PRINTLN_MACRO_RE = re.compile(r"\bprintln!\s*\(")


_PREDICT_SECTION_HEADING_RE = re.compile(r"^#{2,3}\s+.*توقّع النتيجة")


_JAMMED_MULTI_FN_RE = re.compile(
    r"\}\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:unsafe\s+)?(?:async\s+)?"
    r"(?:extern\s+(?:\"[^\"]*\"\s+)?)?fn\b"
)


_LEVEL_10_DIR_NAME = "level-10-os-nostd-and-ebpf"




_L10_RUST_IDENT_RE = re.compile(r"\b[a-z_][a-z0-9_]*\b")


_L10_PROSE_BACKTICK_FN_RE = re.compile(
    r"`([a-z][a-z0-9_]*)\(\)`|`([a-z][a-z0-9_]*(?:_[a-z0-9]+)+)`"
)


_L10_CRATE_SRC_DIRS: Tuple[str, ...] = (
    "examples/level-10-nostd/src",
    "exercises/ex-10-nostd-mmio/src",
    "examples/stack-buf-primitives/src",
)


# Standard library, Rust built-ins, Linux kernel / DMA / seccomp / Landlock / eBPF /
# embedded-hal / hardware / protocol identifiers legitimately discussed in Level 10 prose
# without being defined locally in the lesson's Rust snippets or Level 10 crates.
_L10_EXTERNAL_AND_KERNEL_SYMBOLS: frozenset[str] = frozenset(
    {
        # Rust core / std / attributes
        "main",
        "unwrap",
        "write_volatile",
        "read_volatile",
        "compare_exchange",
        "fetch_add",
        "no_std",
        "panic_handler",
        "no_mangle",
        "export_name",
        "link_section",
        "unsafe_code",
        # embedded-hal trait methods / SPI control concepts
        "write_read",
        "delay_ms",
        "delay_ns",
        "delay_us",
        "cs_low",
        "cs_high",
        # Linux DMA, syscalls, seccomp, Landlock, seccompiler
        "dma_rmb",
        "dma_wmb",
        "dma_alloc_coherent",
        "dma_sync_single_for_device",
        "io_uring",
        "pivot_root",
        "clock_gettime",
        "linux_raw",
        "instruction_pointer",
        "siginfo_t",
        "seccomp_data",
        "copy_from_user",
        "rt_sigreturn",
        "handled_access_fs",
        "landlock_create_ruleset",
        "landlock_add_rule",
        "landlock_restrict_self",
        "memfd_create",
        "execve",
        "exit_group",
        "apply_filter_all_threads",
        # Linux eBPF / XDP / kernel structs / fields / architectures
        "bpf_get_current_pid_tgid",
        "bpf_loop",
        "linux_binprm",
        "payload_length",
        "total_length",
        "sched_ext",
        "scx_lavd",
        "scx_rusty",
        "sk_buff",
        "sys_enter_openat",
        "task_struct",
        "virtio_net",
        "x86_64",
        "xdp_exception",
        "xdp_md",
    }
)


def _strip_html_comment_state(line: str, in_html_comment: bool) -> Tuple[Optional[str], bool]:
    """Strip HTML comments from a Markdown line while tracking multiline comment state."""
    if in_html_comment:
        if "-->" in line:
            line = line.split("-->", 1)[1]
            in_html_comment = False
        else:
            return None, True
    visible_line = _HTML_COMMENT_INLINE_RE.sub("", line)
    if "<!--" in visible_line:
        visible_line = visible_line.split("<!--", 1)[0]
        in_html_comment = True
    return visible_line, in_html_comment
