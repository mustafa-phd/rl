"""Submodule `short_fn_main` for `verifier.markdown_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional, Sequence, Tuple
from verifier.core import (
    CodeBlock,
    DETAILS_OPEN_TAG_RE,
    REBUILT_STRICT_NON_RUST_LINE_LEVELS,
    REBUILT_WORKING_OPENING_LEVELS,
    SKIP_COMMENT_PREFIXES,
    STRICT_MAX_NON_RUST_LINE_CHARS,
    DETAILS_CLOSE_TAG_RE,
)
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import (
    classify_block,
    lex_rust2024_via_audit,
    strip_line_comments,
    symbol_index_via_audit,
)
from verifier.snapshot import (
    get_parsed_markdown_doc,
    get_parsed_markdown_view_for_text,
    is_course_lesson_path,
    is_extended_teaching_markdown_path,
    get_active_snapshot, snapshot_rel_posix,
)

from .bincode_ban_markdown import _LESSON_01_TARGET_REL, _PEDAGOGICAL_SHORT_FN_MAIN_RE
from .level01_02_pedagogy_tables import (
    OPENING_FN_MAIN_MAX_LINES, _has_trailing_output_comment,
)
from .pedagogical_ordering import (
    DEFAULT_CURRICULUM_SHORT_FN_MAIN_MAX_LINES, _JAMMED_MULTI_FN_RE,
    _L1_1_CARGO_CLOSING_HEADING_RE, _LEVEL_QUALITY_ENFORCED_PREFIXES,
    _PREDICT_SECTION_HEADING_RE, _PRINTLN_MACRO_RE, _SHORT_FN_MAIN_EXEMPT_FENCE_TOKENS,
)


def resolve_opening_runnable_rust_block(
    file_path: pathlib.Path,
    text: str,
) -> Optional[CodeBlock]:
    """Return the first positive binary Rust block in a lesson's opening section.

    Includes external-crate opening blocks (`// [خارجي:...]`) while excluding `build.rs`
    tool blocks, non-binary/exempt fences, error blocks, blocks inside collapsed `<details>`,
    and blocks at or after optional appendix or closing Cargo headings.
    """
    view = get_parsed_markdown_view_for_text(text)
    in_details = _compute_details_line_flags(view.lines)
    boundary_line: Optional[int] = None
    for line_no, line in view.non_fenced_lines:
        if line.startswith("##") and (
            _OPTIONAL_APPENDIX_HEADING_RE.match(line)
            or _L1_1_CARGO_CLOSING_HEADING_RE.match(line)
        ):
            boundary_line = line_no
            break

    for block in get_parsed_markdown_doc(file_path, text).code_blocks:
        if boundary_line is not None and block.line_no >= boundary_line:
            break
        if in_details.get(block.line_no, False):
            continue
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
        return block
    return None


def verify_short_fn_main_wrappers(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    max_lines: int = DEFAULT_CURRICULUM_SHORT_FN_MAIN_MAX_LINES,
) -> None:
    """Flag short Rust lesson snippets (<= max_lines non-empty lines) wrapped in `fn main()`.

    Applies across all course lessons, aligning exemptions with `prepare_rust_block_source`:
    - skips `test`, `nostd_lib`, `lib`, and `ignore` blocks,
    - skips non-`Result` return signatures and fallible `Result` `main` wrappers,
    - permits the resolved opening runnable program (unit or `Result`)
      in applied levels and non-Lesson-1.1 lessons, while forbidding any `fn main()` before the
      closing Cargo section in Lesson 1.1 and keeping all mid-lesson snippets unwrapped,
    - skips Lesson 1.1 closing `cargo_run` section blocks.
    """
    rel = pathlib.PurePosixPath((_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root)))
    rel_posix = rel.as_posix()
    if not is_extended_teaching_markdown_path(rel):
        return

    is_l1_1 = rel_posix == _LESSON_01_TARGET_REL
    cargo_closing_line: Optional[int] = None
    if is_l1_1:
        for line_no, line in get_parsed_markdown_view_for_text(text).non_fenced_lines:
            if line.startswith("##") and _L1_1_CARGO_CLOSING_HEADING_RE.match(line):
                cargo_closing_line = line_no
                break

    opening_block = resolve_opening_runnable_rust_block(file_path, text)
    opening_line = opening_block.line_no if opening_block is not None else None
    for block in get_parsed_markdown_doc(file_path, text).code_blocks:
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
        is_opening_runnable = opening_line is not None and block.line_no == opening_line
        if is_l1_1 and cargo_closing_line is not None and block.line_no >= cargo_closing_line:
            continue

        non_empty_count = sum(1 for ln in block.body.splitlines() if ln.strip())
        if non_empty_count > max_lines:
            continue
        allow_opening_main = (
            is_opening_runnable
            and not is_l1_1
            and bool(rel.parts)
            and rel.parts[0] in REBUILT_WORKING_OPENING_LEVELS
            and (
                _REBUILT_OPENING_MAX_NON_EMPTY_LINES <= 0
                or non_empty_count <= _REBUILT_OPENING_MAX_NON_EMPTY_LINES
            )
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
                if re.search(r"\b(?:async\s+)?fn\s+main\s*\(\s*\)\s*\{", decl_window):
                    flagged_kind = "unit"
                    break
                if fn.is_infallible_result_main:
                    flagged_kind = "result"
                    break
            if flagged_kind in ("unit", "result") and allow_opening_main:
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

        if allow_opening_main:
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
    rel_posix: Optional[str] = None,
) -> None:
    """Require applied-level lessons (`REBUILT_WORKING_OPENING_LEVELS`) to open with a non-empty `fn main()`.

    Scoped strictly to `level-05-*` through `level-12-*`, `level-20-*`, and `principal-judgment/`.
    Uses `resolve_opening_runnable_rust_block` to bound selection to the opening section, and
    rejects empty `fn main() {}` stubs via AST `is_empty_body` metadata.
    """
    rel = pathlib.PurePosixPath((rel_posix or (_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root))))
    if not is_course_lesson_path(rel):
        return
    if rel.parts[0] not in REBUILT_WORKING_OPENING_LEVELS:
        return
    rel_posix = rel.as_posix()

    opening_block = resolve_opening_runnable_rust_block(file_path, text)
    if opening_block is None:
        limit_suffix = (
            f" (<= {max_non_empty_lines} non-empty lines)"
            if max_non_empty_lines > 0
            else ""
        )
        errors.append(
            f"{rel_posix}:1: opening-fn-main lint: lesson has no runnable positive Rust "
            f"opening block; add a complete paste-and-run `fn main()` program{limit_suffix}"
        )
        return

    non_empty_count = sum(1 for ln in opening_block.body.splitlines() if ln.strip())
    sym_idx = symbol_index_via_audit(opening_block.body)
    main_fns = (
        [fn for fn in sym_idx.functions if fn.name == "main" and not fn.in_fn_body]
        if sym_idx.parse_ok
        else []
    )
    if not main_fns:
        limit_suffix = (
            f" (<= {max_non_empty_lines} non-empty lines)"
            if max_non_empty_lines > 0
            else ""
        )
        errors.append(
            f"{rel_posix}:{opening_block.line_no}: opening-fn-main lint: lesson's first runnable "
            f"Rust block must be a complete paste-and-run `fn main()` program{limit_suffix}"
        )
    elif not any(not fn.is_empty_body for fn in main_fns):
        errors.append(
            f"{rel_posix}:{opening_block.line_no}: opening-fn-main lint: lesson's opening "
            "`fn main()` has an empty body; provide a non-empty runnable opening program"
        )
    if max_non_empty_lines > 0 and non_empty_count > max_non_empty_lines:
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


_PAREN_STMT_KW_RE = re.compile(r"\b(?:let|return|fn|struct|enum|impl|trait)\b")


def _is_jammed_multi_statement_line(masked_line: str) -> bool:
    """Return True when a comment/string-masked Rust line jams multiple statements, items,
    or paired inline `match`/macro arms onto a single line.

    Exempts semicolons inside array types/repeats (`[0u8; 4]`) and non-statement macro DSL
    arguments, as well as `=>` inside bracket macros (`prop_oneof![...]`) and simple
    single-line map literals (`str_map! { "k" => v, ... }`), while catching jammed `;`
    inside statement parentheses and paired `=>` inside `{...}` or macro blocks with bodies.
    """
    cleaned = masked_line.strip()
    if not cleaned:
        return False
    if _JAMMED_MULTI_FN_RE.search(cleaned):
        return True
    stack: List[Tuple[str, int]] = []
    fat_arrow_count = 0
    macro_block_arrow_count = 0
    idx = 0
    n = len(cleaned)
    while idx < n:
        ch = cleaned[idx]
        if ch == "{":
            before = cleaned[:idx].rstrip()
            stack.append(("!{" if before.endswith("!") else "{", idx))
        elif ch in "[(":
            stack.append((ch, idx))
        elif ch in "]})":
            if stack:
                stack.pop()
        elif ch == "=" and idx + 1 < n and cleaned[idx + 1] == ">":
            kinds = [tok for tok, _ in stack]
            if not any(tok in ("(", "[", "!{") for tok in kinds):
                fat_arrow_count += 1
                if fat_arrow_count >= 2:
                    return True
            elif "!{" in kinds and "[" not in kinds and "(" not in kinds:
                mb_start = next(pos for tok, pos in reversed(stack) if tok == "!{")
                mb_end = cleaned.rfind("}")
                mb_slice = (
                    cleaned[mb_start + 1 : mb_end]
                    if mb_end > mb_start
                    else cleaned[mb_start + 1 :]
                )
                if "{" in mb_slice or ";" in mb_slice:
                    macro_block_arrow_count += 1
                    if macro_block_arrow_count >= 2:
                        return True
            idx += 2
            continue
        elif ch == ";":
            after = cleaned[idx + 1 :].lstrip()
            if not after or after[0] in ("}", ")", ","):
                idx += 1
                continue
            if stack and stack[-1][0] == "[":
                idx += 1
                continue
            if stack and stack[-1][0] == "(":
                open_pos = stack[-1][1]
                before_paren = cleaned[:open_pos].rstrip()
                paren_prefix = cleaned[open_pos + 1 : idx]
                if before_paren.endswith("=>") or _PAREN_STMT_KW_RE.search(paren_prefix):
                    return True
                idx += 1
                continue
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
    rel = pathlib.PurePosixPath((_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root)))
    rel_posix = rel.as_posix()
    if len(rel.parts) != 2 or rel.name == "README.md" or rel.suffix != ".md":
        return
    if not rel.parts[0].startswith(_LEVEL_QUALITY_ENFORCED_PREFIXES):
        return

    view = get_parsed_markdown_view_for_text(text)
    predict_transitions = [
        (line_no, bool(_PREDICT_SECTION_HEADING_RE.match(line)))
        for line_no, line in view.non_fenced_lines
        if line.startswith("##")
    ]
    predict_lines: set[int] = set()
    for start_line, _fence_len, _info, _body, _end_line in view.raw_fenced_blocks:
        in_predict = False
        for t_line, t_state in predict_transitions:
            if t_line < start_line:
                in_predict = t_state
            else:
                break
        if in_predict:
            predict_lines.add(start_line)

    for block in get_parsed_markdown_doc(file_path, text).code_blocks:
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
        first_ln = body_l.splitlines()[0] if body_l else ""
        is_non_ext_skip = any(
            body_l.startswith(p) for p in SKIP_COMMENT_PREFIXES if p != "// [خارجي:"
        )
        is_ext_exempt = body_l.startswith("// [خارجي:") and (
            "build.rs" in first_ln.lower()
            or "println!(\"cargo:" in block.body
            or (
                not re.search(r"\bfn\s+(?:main|demo)\s*\(", masked_body)
                and bool(re.search(r"\b(?:async\s+)?fn\s+[A-Za-z_][A-Za-z0-9_]*\s*\([^)]+\)", masked_body))
            )
        )
        if (
            compile_mode == "bin"
            and expectation == "positive"
            and not (lowered_tokens & _SHORT_FN_MAIN_EXEMPT_FENCE_TOKENS)
            and not is_non_ext_skip
            and not is_ext_exempt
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
    rel = pathlib.PurePosixPath((_s.rel_posix(file_path) if (_s := get_active_snapshot(repo_root)) is not None else snapshot_rel_posix(file_path, repo_root)))
    if len(rel.parts) != 2 or rel.name == "README.md" or rel.suffix != ".md":
        return
    if rel.parts[0] not in REBUILT_STRICT_NON_RUST_LINE_LEVELS:
        return
    rel_posix = rel.as_posix()
    for block in get_parsed_markdown_doc(file_path, text).code_blocks:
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
_LEVEL06_CURL_STEP_HEADING_RE = re.compile(r"^###\s+الخطوة\s+[24]\b.*`curl`")
_TAXONOMY_TABLE_HEADING_RE = re.compile(r"^##\s+(?:\d+\.\s+)?(?:مقارنة|خريطة|تشريح)\b")


def _is_substantive_prose_line(raw_line: str) -> bool:
    """Return True iff `raw_line` is genuine concept-first prose."""
    stripped = raw_line.strip()
    if not stripped or stripped.startswith(
        ("#", "<!--", ">", "|", "<details", "</details", "<summary", "</summary")
    ):
        return False
    return not _HORIZONTAL_RULE_LINE_RE.fullmatch(stripped)


_DETAILS_OPEN_ATTR_RE = re.compile(
    r"(?:^|\s)open(?:\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+))?(?=\s|$)", re.I
)


def _compute_details_line_flags(lines: Sequence[str]) -> Dict[int, bool]:
    """Return 1-indexed map of whether each line lies inside a collapsed `<details>` block."""
    stack: List[bool] = []
    flags: Dict[int, bool] = {}
    for idx, line in enumerate(lines, start=1):
        for m in DETAILS_OPEN_TAG_RE.finditer(line):
            stack.append(not bool(_DETAILS_OPEN_ATTR_RE.search(m.group(1))))
        flags[idx] = any(stack)
        for _ in DETAILS_CLOSE_TAG_RE.finditer(line):
            if stack:
                stack.pop()
    return flags
