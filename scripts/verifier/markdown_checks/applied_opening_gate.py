"""Anti-regression gate for Level 5+ applied-systems lesson openings and short concept snippets."""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional

from verifier.core import REBUILT_WORKING_OPENING_LEVELS
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import classify_block, lex_rust2024_via_audit, symbol_index_via_audit
from verifier.snapshot import (
    ParsedMarkdownDoc,
    get_parsed_markdown_doc,
    is_course_lesson_path,
    snapshot_rel_posix,
)

from .short_fn_main import resolve_opening_runnable_rust_block

APPLIED_OPENING_TOY_MAX_LINES = 12
LEVEL_20_DIR_NAME = "level-20-network-edge-and-protocols"

_LOCAL_PROTOCOL_EXCHANGE_RE = re.compile(
    r"\b(?:TcpListener|TcpStream|UdpSocket|UnixStream|UnixListener|mpsc::channel|axum::serve)\b"
)
_UNIT_FN_MAIN_RE = re.compile(r"\b(?:async\s+)?fn\s+main\s*\(\s*\)\s*\{")
_EXEMPT_FENCE_TOKENS = frozenset({"ignore", "no_run", "compile_fail", "should_panic", "lib", "test"})


def _has_observed_output_comment(body: str) -> bool:
    """Return True if the snippet prints output and documents an observed `// ...` output line."""
    lines = body.splitlines()
    masked_lines = lex_rust2024_via_audit(body).masked_code.splitlines()
    saw_println = False
    for idx, masked in enumerate(masked_lines):
        if "println!" not in masked:
            continue
        saw_println = True
        for next_line in lines[idx + 1 :]:
            stripped = next_line.strip()
            if not stripped:
                continue
            if stripped.startswith("//") and stripped[2:].strip():
                return True
            break
    return not saw_println


def _non_empty_line_count(body: str) -> int:
    return sum(1 for line in body.splitlines() if line.strip())


def _is_unit_fn_main(body: str) -> bool:
    sym_idx = symbol_index_via_audit(body)
    if sym_idx.parse_ok:
        if (
            any(fn.is_test for fn in sym_idx.functions)
            or sym_idx.crate_attrs.no_std
            or sym_idx.crate_attrs.cfg_attr_no_std
        ):
            return False
        main_fns = [fn for fn in sym_idx.functions if fn.name == "main" and not fn.in_fn_body]
        if not main_fns:
            return False
        raw_lines = body.splitlines()
        for fn in main_fns:
            start = max(0, fn.start_line - 1)
            end = min(len(raw_lines), max(fn.end_line, fn.start_line))
            window = "\n".join(raw_lines[start : min(end, start + 3)])
            if _UNIT_FN_MAIN_RE.search(window):
                return True
        return False
    return bool(_UNIT_FN_MAIN_RE.search(lex_rust2024_via_audit(body).masked_code))


def verify_applied_opening_gate(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
    toy_max_lines: int = APPLIED_OPENING_TOY_MAX_LINES,
) -> None:
    """Reject short toy `fn main()` openings in Level 5+ lessons and enforce bare mid-lesson snippets.

    Enforces:
    1. Applied-level lessons (`REBUILT_WORKING_OPENING_LEVELS`) must not open with a short
       toy `fn main()` micro-expression (`<= toy_max_lines` non-empty lines).
    2. Level 20 (`level-20-network-edge-and-protocols/`) openings must execute a real local
       request/response protocol exchange (loopback socket or channel) and show observed output.
    3. Non-opening short concept snippets (`<= toy_max_lines` non-empty lines) in Level 5+
       lessons must use bare statements without `fn main()` boilerplate.
    """
    rel = pathlib.PurePosixPath(rel_posix or snapshot_rel_posix(file_path, repo_root))
    if not is_course_lesson_path(rel):
        return
    level_dir = rel.parts[0]
    if level_dir not in REBUILT_WORKING_OPENING_LEVELS:
        return
    rel_str = rel.as_posix()

    opening_block = resolve_opening_runnable_rust_block(file_path, text)
    opening_line = opening_block.line_no if opening_block is not None else None

    if opening_block is not None:
        opening_non_empty = _non_empty_line_count(opening_block.body)
        if opening_non_empty <= toy_max_lines:
            errors.append(
                f"{rel_str}:{opening_block.line_no}: applied-opening-gate lint: opening "
                f"`fn main()` block has only {opening_non_empty} non-empty lines "
                f"(<= {toy_max_lines}); replace toy micro-expression with a runnable "
                "end-to-end protocol or hardening workflow"
            )
        if level_dir == LEVEL_20_DIR_NAME:
            masked_opening = lex_rust2024_via_audit(opening_block.body).masked_code
            if not _LOCAL_PROTOCOL_EXCHANGE_RE.search(masked_opening):
                errors.append(
                    f"{rel_str}:{opening_block.line_no}: applied-opening-gate lint: Level 20 "
                    "opening program must execute a real local request/response protocol exchange "
                    "(e.g. loopback `UdpSocket` or `TcpListener`/`TcpStream`)"
                )
            if not _has_observed_output_comment(opening_block.body):
                errors.append(
                    f"{rel_str}:{opening_block.line_no}: applied-opening-gate lint: Level 20 "
                    "opening program must display observed wire output via a `// ...` comment "
                    "immediately below `println!`"
                )

    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    for block in parsed.code_blocks:
        if opening_line is not None and block.line_no == opening_line:
            continue
        if not is_rust_fence_info(block.info):
            continue
        lowered_tokens = {tok.lower() for tok in block.info_tokens}
        if lowered_tokens & _EXEMPT_FENCE_TOKENS:
            continue
        first_nonempty = next((ln.strip() for ln in block.body.splitlines() if ln.strip()), "")
        if first_nonempty.startswith("// [أداة:") and "build.rs" in first_nonempty.lower():
            continue
        expectation, compile_mode = classify_block(block)
        if expectation != "positive" or compile_mode != "bin":
            continue
        non_empty = _non_empty_line_count(block.body)
        if non_empty <= toy_max_lines and _is_unit_fn_main(block.body):
            errors.append(
                f"{rel_str}:{block.line_no}: applied-opening-gate lint: short mid-lesson "
                f"concept snippet ({non_empty} non-empty lines <= {toy_max_lines}) wraps bare "
                "statements in `fn main()`; omit `fn main()` boilerplate"
            )
