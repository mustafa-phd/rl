"""Submodule `short_fn_main` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Sequence
from verifier.core import (
    REBUILT_STRICT_NON_RUST_LINE_LEVELS,
    SKIP_COMMENT_PREFIXES,
    STRICT_MAX_NON_RUST_LINE_CHARS,
    is_fence_close,
    parse_fence_open,
    extract_fenced_blocks,
)
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import (
    classify_block,
    lex_rust2024_via_audit,
    strip_line_comments,
    symbol_index_via_audit,
)
from verifier.snapshot import is_course_lesson_path

from .bincode_ban_markdown import _LESSON_01_TARGET_REL, _PEDAGOGICAL_SHORT_FN_MAIN_RE
from .level01_02_pedagogy_tables import (
    OPENING_FN_MAIN_MAX_LINES, OPENING_FN_MAIN_MIN_LINES, _has_trailing_output_comment,
)
from .pedagogical_ordering import (
    DEFAULT_CURRICULUM_SHORT_FN_MAIN_MAX_LINES, _JAMMED_MULTI_FN_RE,
    _L1_1_CARGO_CLOSING_HEADING_RE, _LEVEL_QUALITY_ENFORCED_PREFIXES,
    _PREDICT_SECTION_HEADING_RE, _PRINTLN_MACRO_RE, _SHORT_FN_MAIN_EXEMPT_FENCE_TOKENS,
)


def verify_short_fn_main_wrappers(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    max_lines: int = DEFAULT_CURRICULUM_SHORT_FN_MAIN_MAX_LINES,
) -> None:
    """Flag short Rust lesson snippets (<= max_lines non-empty lines) wrapped in `fn main()`.

    Applies across all 12 levels (Levels 1.1–12), aligning exemptions with
    `prepare_rust_block_source` in `scripts/verifier/core.py`:
    - skips `test` (`#[test]` / `test` fence), `nostd_lib` (`#![no_std]` / `nostd_lib` fence),
      `lib`, and `ignore` blocks,
    - skips non-`Result` return signatures (e.g., `ExitCode`, `!`) and fallible `Result`
      `main` wrappers (using `?`, `Err(...)`, or non-`Ok(())` tail expressions like `.ok_or(...)`),
      while flagging infallible `fn main() -> ...Result...` wrappers that unconditionally return
      `Ok(())`,
    - permits the first runnable Rust opening program (5..=15 non-empty lines) of lessons in
      Levels 1–12 (including Lesson 1.1 and `principal-judgment/`) to use plain `fn main()` so
      learners can copy-paste and run the opening program directly, while keeping tiny <= 4-line
      concept snippets and all mid-lesson concept snippets strictly enforced,
    - skips Lesson 1.1 closing `cargo_run` section blocks.
    """
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if not is_course_lesson_path(rel):
        return

    is_l1_1 = rel_posix == _LESSON_01_TARGET_REL
    cargo_closing_line: Optional[int] = None
    if is_l1_1:
        in_fence = False
        fence_char = ""
        fence_len = 0
        for line_no, line in enumerate(text.splitlines(), 1):
            if not in_fence:
                opened = parse_fence_open(line)
                if opened is not None:
                    fence_char, fence_len, _ = opened
                    in_fence = True
                    continue
                if line.startswith("##") and _L1_1_CARGO_CLOSING_HEADING_RE.match(line):
                    cargo_closing_line = line_no
                    break
            elif is_fence_close(line, fence_char, fence_len):
                in_fence = False

    seen_opening_runnable = False
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        lowered_tokens = {tok.lower() for tok in block.info_tokens}
        if lowered_tokens & _SHORT_FN_MAIN_EXEMPT_FENCE_TOKENS:
            continue
        first_nonempty = next(
            (ln.strip() for ln in block.body.splitlines() if ln.strip()), ""
        )
        if first_nonempty.startswith("// [أداة:") and "build.rs" in first_nonempty.lower():
            continue
        expectation, compile_mode = classify_block(block)
        if compile_mode != "bin":
            continue
        is_opening_runnable = False
        if not seen_opening_runnable and expectation == "positive":
            seen_opening_runnable = True
            is_opening_runnable = True
        if is_l1_1 and cargo_closing_line is not None and block.line_no >= cargo_closing_line:
            continue

        non_empty_count = sum(1 for ln in block.body.splitlines() if ln.strip())
        if non_empty_count > max_lines:
            continue
        allow_opening_unit_main = (
            is_opening_runnable
            and OPENING_FN_MAIN_MIN_LINES <= non_empty_count <= _REBUILT_OPENING_MAX_NON_EMPTY_LINES
        )

        sym_idx = symbol_index_via_audit(block.body)
        if sym_idx.parse_ok:
            if (
                any(fn.is_test for fn in sym_idx.functions)
                or sym_idx.crate_attrs.no_std
                or sym_idx.crate_attrs.cfg_attr_no_std
            ):
                continue
            main_fns = [
                fn for fn in sym_idx.functions if fn.name == "main" and not fn.in_fn_body
            ]
            if not main_fns:
                continue
            raw_lines = block.body.splitlines()
            flagged_kind: Optional[str] = None
            for fn in main_fns:
                fn_start = max(0, fn.start_line - 1)
                fn_end = min(len(raw_lines), max(fn.end_line, fn.start_line))
                sig_start = fn_start
                for idx in range(fn_start, fn_end):
                    if "fn" in raw_lines[idx] and "main" in raw_lines[idx]:
                        sig_start = idx
                        break
                decl_window = "\n".join(
                    raw_lines[sig_start : min(fn_end, sig_start + 3)]
                )
                if _PEDAGOGICAL_SHORT_FN_MAIN_RE.search(decl_window):
                    flagged_kind = "unit"
                    break
                if fn.is_infallible_result_main:
                    flagged_kind = "result"
                    break
            if flagged_kind == "unit" and allow_opening_unit_main:
                continue
            if flagged_kind == "unit":
                errors.append(
                    f"{rel_posix}:{block.line_no}: short-fn-main lint: short Rust snippet "
                    f"({non_empty_count} non-empty lines <= {max_lines}) wraps code in `fn main()`; "
                    "omit `fn main()` boilerplate and rely on background auto-wrapping"
                )
            elif flagged_kind == "result":
                errors.append(
                    f"{rel_posix}:{block.line_no}: short-fn-main lint: short Rust snippet "
                    f"({non_empty_count} non-empty lines <= {max_lines}) wraps infallible code in "
                    "`fn main() -> Result<...>` returning unconditional `Ok(())`; omit the "
                    "`fn main()` wrapper and rely on background auto-wrapping"
                )
            continue

        if allow_opening_unit_main:
            continue
        if _PEDAGOGICAL_SHORT_FN_MAIN_RE.search(strip_line_comments(block.body)):
            errors.append(
                f"{rel_posix}:{block.line_no}: short-fn-main lint: short Rust snippet "
                f"({non_empty_count} non-empty lines <= {max_lines}) wraps code in `fn main()`; "
                "omit `fn main()` boilerplate and rely on background auto-wrapping"
            )


def verify_opening_fn_main_guard(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    max_non_empty_lines: int = OPENING_FN_MAIN_MAX_LINES,
) -> None:
    """Require every course lesson's first runnable Rust block to be a complete `fn main()` program.

    Applies across all course lessons (`level-01-*` through `level-12-*` and `principal-judgment/`,
    excluding `README.md` and `exercises/`). Ensures the opening runnable program defines a top-level
    `fn main(...)` within `<= max_non_empty_lines` (default 15) non-empty lines while mid-lesson
    concept snippets remain unwrapped (enforced by `verify_short_fn_main_wrappers`).
    """
    rel = file_path.relative_to(repo_root)
    if not is_course_lesson_path(rel):
        return
    rel_posix = rel.as_posix()

    opening_block = None
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        lowered_tokens = {tok.lower() for tok in block.info_tokens}
        if lowered_tokens & _SHORT_FN_MAIN_EXEMPT_FENCE_TOKENS:
            continue
        first_nonempty = next(
            (ln.strip() for ln in block.body.splitlines() if ln.strip()), ""
        )
        if first_nonempty.startswith("// [أداة:") and "build.rs" in first_nonempty.lower():
            continue
        expectation, compile_mode = classify_block(block)
        if expectation != "positive" or compile_mode != "bin":
            continue
        opening_block = block
        break

    if opening_block is None:
        errors.append(
            f"{rel_posix}:1: opening-fn-main lint: lesson has no runnable positive Rust "
            f"opening block; add a complete paste-and-run `fn main()` program "
            f"(<= {max_non_empty_lines} non-empty lines)"
        )
        return

    non_empty_count = sum(1 for ln in opening_block.body.splitlines() if ln.strip())
    sym_idx = symbol_index_via_audit(opening_block.body)
    has_top_level_main = sym_idx.parse_ok and any(
        fn.name == "main" and not fn.in_fn_body for fn in sym_idx.functions
    )
    if not has_top_level_main:
        errors.append(
            f"{rel_posix}:{opening_block.line_no}: opening-fn-main lint: lesson's first runnable "
            "Rust block must be a complete paste-and-run `fn main()` program "
            f"(<= {max_non_empty_lines} non-empty lines)"
        )
    if non_empty_count > max_non_empty_lines:
        errors.append(
            f"{rel_posix}:{opening_block.line_no}: opening-fn-main lint: lesson's opening "
            f"`fn main()` block has {non_empty_count} non-empty lines "
            f"(exceeds max <= {max_non_empty_lines}); keep the opening program concise"
        )


def _has_println_output_comment(raw_body: str) -> bool:
    """Return True if every instructional `println!` statement has an adjacent `// ...` output comment.

    Accepts for each `println!` statement (handling multi-line macro calls):
    - an inline `// ...` comment on the closing line of the `println!` statement, or
    - a standalone `// ...` comment line immediately following the `println!` statement.

    Exempts `println!` calls defined inside helper functions/methods (non-`main` `fn` items)
    when the block still provides an explicit output comment at the call site or trailing line.
    """
    lines = raw_body.splitlines()
    masked_lines = lex_rust2024_via_audit(raw_body).masked_code.splitlines()
    helper_fn_lines: set[int] = set()
    sym_idx = symbol_index_via_audit(raw_body)
    if sym_idx.parse_ok:
        for fn in sym_idx.functions:
            if fn.name != "main":
                for ln_no in range(fn.start_line, fn.end_line + 1):
                    helper_fn_lines.add(ln_no - 1)

    println_indices: List[int] = []
    helper_println_count = 0
    for idx, masked_line in enumerate(masked_lines):
        if _PRINTLN_MACRO_RE.search(masked_line):
            if idx in helper_fn_lines:
                helper_println_count += 1
            else:
                println_indices.append(idx)

    if not println_indices:
        if helper_println_count > 0:
            if _has_trailing_output_comment(raw_body):
                return True
            for idx, masked_line in enumerate(masked_lines):
                if not _PRINTLN_MACRO_RE.search(masked_line):
                    continue
                end_line = lines[idx]
                cpos = end_line.find("//", len(masked_line.rstrip()))
                if cpos != -1 and end_line[cpos + 2 :].strip() and not end_line[cpos + 2 :].strip().startswith("❌"):
                    return True
                for next_line in lines[idx + 1 :]:
                    stripped = next_line.strip()
                    if not stripped:
                        continue
                    if stripped.startswith("//") and stripped[2:].strip() and not stripped[2:].strip().startswith("❌"):
                        return True
                    break
        return False

    has_any_adjacent = False
    missing_non_branch = False
    for idx in println_indices:
        end_idx = idx
        depth = 0
        seen_open = False
        for j in range(idx, len(masked_lines)):
            for ch in masked_lines[j]:
                if ch in "([{":
                    depth += 1
                    seen_open = True
                elif ch in ")]}":
                    depth -= 1
            if seen_open and depth <= 0:
                end_idx = j
                break
        end_line = lines[end_idx]
        comment_pos = end_line.find("//", len(masked_lines[end_idx].rstrip()))
        has_adjacent = False
        if comment_pos != -1:
            comment_text = end_line[comment_pos + 2 :].strip()
            if comment_text and not comment_text.startswith("❌"):
                has_adjacent = True
        if not has_adjacent:
            for next_line in lines[end_idx + 1 :]:
                stripped = next_line.strip()
                if not stripped:
                    continue
                if stripped.startswith("//"):
                    comment_text = stripped[2:].strip()
                    if comment_text and not comment_text.startswith("❌"):
                        has_adjacent = True
                break
        if has_adjacent:
            has_any_adjacent = True
        else:
            before_println = masked_lines[idx].split("println!", 1)[0]
            if "=>" not in before_println:
                missing_non_branch = True
    return has_any_adjacent and not missing_non_branch


def _is_jammed_multi_statement_line(masked_line: str) -> bool:
    """Return True when a comment/string-masked Rust line jams multiple statements, items,
    or paired inline `match` arms onto a single line.

    Uses a balanced-delimiter stack so semicolons inside nested array types/repeats
    (e.g., `[&[u16]; 5]`, `[[0u8; 4]; 2]`) or macro token groups `(...)` and `=>` inside
    macro rules/invocations (`(...)`, `[...]`, `ident! { ... }`) never trigger false
    positives, while jammed statements or paired `match` arms at top level or inside
    `{...}` are caught.
    """
    cleaned = masked_line.strip()
    if not cleaned:
        return False
    if _JAMMED_MULTI_FN_RE.search(cleaned):
        return True
    stack: List[str] = []
    fat_arrow_count = 0
    idx = 0
    n = len(cleaned)
    while idx < n:
        ch = cleaned[idx]
        if ch == "{":
            before = cleaned[:idx].rstrip()
            stack.append("!{" if before.endswith("!") else "{")
        elif ch in "[(":
            stack.append(ch)
        elif ch in "]})":
            if stack:
                stack.pop()
        elif ch == "=" and idx + 1 < n and cleaned[idx + 1] == ">":
            if not any(tok in ("(", "[", "!{") for tok in stack):
                fat_arrow_count += 1
                if fat_arrow_count >= 2:
                    return True
            idx += 2
            continue
        elif ch == ";":
            if stack and stack[-1] in ("[", "("):
                idx += 1
                continue
            after = cleaned[idx + 1 :].lstrip()
            if after and after[0] not in ("}", ")", ","):
                return True
        idx += 1
    return False


def verify_level_quality_guardrails(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce rebuilt-level Rust snippet quality guardrails (scoped to enforced levels).

    Checks:
    1. Instructional `println!` blocks must include an explicit `// ...` expected output comment
       (exempts `توقّع النتيجة` predict sections, Near-Miss blocks, `ignore`/external/lib/test blocks).
    2. Near-Miss Rust blocks must not contain an empty `fn main() {}` stub.
    3. Rust code blocks must not jam multiple statements or items onto a single line.
    """
    rel = file_path.relative_to(repo_root)
    rel_posix = rel.as_posix()
    if len(rel.parts) != 2 or rel.name == "README.md" or rel.suffix != ".md":
        return
    if not rel.parts[0].startswith(_LEVEL_QUALITY_ENFORCED_PREFIXES):
        return

    predict_lines: set[int] = set()
    in_predict = False
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line_no, line in enumerate(text.splitlines(), 1):
        if not in_fence:
            opened = parse_fence_open(line)
            if opened is not None:
                fence_char, fence_len, _ = opened
                in_fence = True
                if in_predict:
                    predict_lines.add(line_no)
                continue
            if line.startswith("##"):
                in_predict = bool(_PREDICT_SECTION_HEADING_RE.match(line))
        else:
            if is_fence_close(line, fence_char, fence_len):
                in_fence = False

    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        lowered_tokens = {tok.lower() for tok in block.info_tokens}
        expectation, compile_mode = classify_block(block)
        masked_body = lex_rust2024_via_audit(block.body).masked_code

        if expectation in ("compile_fail", "runtime_fail"):
            sym_idx = symbol_index_via_audit(block.body)
            if sym_idx.parse_ok and any(
                fn.name == "main" and not fn.in_fn_body and fn.is_empty_body
                for fn in sym_idx.functions
            ):
                errors.append(
                    f"{rel_posix}:{block.line_no}: empty-nearmiss-stub lint: Near-Miss Rust block "
                    "contains an empty `fn main() {}` stub; omit `fn main()` boilerplate and "
                    "demonstrate the exact bug directly"
                )

        body_l = block.body.lstrip()
        is_external = any(body_l.startswith(prefix) for prefix in SKIP_COMMENT_PREFIXES)
        if (
            compile_mode == "bin"
            and expectation == "positive"
            and not (lowered_tokens & _SHORT_FN_MAIN_EXEMPT_FENCE_TOKENS)
            and not is_external
            and block.line_no not in predict_lines
            and _PRINTLN_MACRO_RE.search(masked_body)
            and not _has_println_output_comment(block.body)
        ):
            errors.append(
                f"{rel_posix}:{block.line_no}: println-output-comment lint: instructional "
                "`println!` Rust block must include an explicit `// ...` expected output comment"
            )

        for offset, masked_line in enumerate(masked_body.splitlines(), 1):
            if _is_jammed_multi_statement_line(masked_line):
                errors.append(
                    f"{rel_posix}:{block.line_no + offset}: jammed-line lint: multiple Rust "
                    "statements or items jammed onto one line; format one statement/item per line"
                )


def verify_rebuilt_non_rust_line_lengths(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = STRICT_MAX_NON_RUST_LINE_CHARS,
) -> None:
    """Enforce strict `<= 110`-char line width on non-Rust fenced blocks across all 12 levels."""
    if max_chars <= 0:
        return
    rel = file_path.relative_to(repo_root)
    if len(rel.parts) != 2 or rel.name == "README.md" or rel.suffix != ".md":
        return
    if rel.parts[0] not in REBUILT_STRICT_NON_RUST_LINE_LEVELS:
        return
    rel_posix = rel.as_posix()
    for block in extract_fenced_blocks(file_path, text):
        if is_rust_fence_info(block.info):
            continue
        fence_kind = block.info.strip().split()[0] if block.info.strip() else "text"
        for offset, raw_line in enumerate(block.body.splitlines(), start=1):
            line_len = len(raw_line.rstrip())
            if line_len > max_chars:
                errors.append(
                    f"{rel_posix}:{block.line_no + offset}: strict-non-rust-line lint: "
                    f"`{fence_kind}` fence line has {line_len} chars (exceeds strict "
                    f"rebuilt-level guardrail limit of {max_chars} chars); wrap to <= {max_chars} chars"
                )


_REBUILT_OPENING_MAX_NON_EMPTY_LINES = OPENING_FN_MAIN_MAX_LINES


_OPTIONAL_APPENDIX_HEADING_RE = re.compile(
    r"^##\s+(?:ملحق(?:\s+التحصين(?:\s+الإنتاجي)?)?|قسم\s+متقدّ?م\s+يمكن\s+تخطّ?يه)\s*:"
)


_HORIZONTAL_RULE_LINE_RE = re.compile(r"^(?:[-*_]\s*){3,}$")


_LEVEL06_CURL_STEP_HEADING_RE = re.compile(
    r"^###\s+الخطوة\s+[24]\b.*`curl`"
)


_TAXONOMY_TABLE_HEADING_RE = re.compile(
    r"^##\s+(?:\d+\.\s+)?(?:مقارنة|خريطة|تشريح)\b"
)


def _is_substantive_prose_line(raw_line: str) -> bool:
    """Return True iff `raw_line` is genuine concept-first prose (rejecting headings,
    horizontal rules, HTML comments, metadata blockquotes, and bare HTML/table markers)."""
    stripped = raw_line.strip()
    if not stripped:
        return False
    if stripped.startswith(("#", "<!--", ">", "|", "<details", "</details", "<summary", "</summary")):
        return False
    if _HORIZONTAL_RULE_LINE_RE.fullmatch(stripped):
        return False
    return True


_DETAILS_OPEN_TAG_RE = re.compile(r"<details\b([^>]*)>", re.I)
_DETAILS_OPEN_ATTR_RE = re.compile(
    r"(?:^|\s)open(?:\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+))?(?=\s|$)",
    re.I,
)
_DETAILS_CLOSE_TAG_RE = re.compile(r"</details\s*>", re.I)


def _compute_details_line_flags(lines: Sequence[str]) -> Dict[int, bool]:
    """Return 1-indexed map of whether each line lies inside a collapsed `<details>...</details>` block.

    Open `<details open>` (case-insensitive `open`, `open=""`, `open="open"`) blocks are visible
    to the reader and map to `False`, while plain `<details>` blocks (or nested plain `<details>`
    inside `<details open>`) map to `True`.
    """
    stack: List[bool] = []
    flags: Dict[int, bool] = {}
    for idx, line in enumerate(lines, start=1):
        for m in _DETAILS_OPEN_TAG_RE.finditer(line):
            is_open = bool(_DETAILS_OPEN_ATTR_RE.search(m.group(1)))
            stack.append(not is_open)
        flags[idx] = any(stack)
        for _ in _DETAILS_CLOSE_TAG_RE.finditer(line):
            if stack:
                stack.pop()
    return flags
