"""Extra walkthrough parity, duplicate-heading, and `.lines().map_while(Result::ok)` guards."""

from __future__ import annotations

import pathlib
import re
from typing import List, Sequence, Set, Tuple

from verifier.core import CodeBlock, extract_fenced_blocks
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import classify_block, lex_rust2024_via_audit
from verifier.snapshot import snapshot_rel_posix

_LHS_BINDING_SPAN_RE = re.compile(r"^(?:let\s+(?:mut\s+)?)?([a-z][a-z0-9_]{1,})\s*=\s*(?!=)")
_ASSERT_CLAIM_RE = re.compile(
    r"(?:`assert(?:_eq|_ne)?!`|تؤكّ?د\s+`?assert|يتحقّ?ق\s+عبر\s+`?assert|باستخدام\s+`?assert(?:_eq|_ne)?!?`?)"
)
_RUST_ASSERT_MACRO_RE = re.compile(r"\b(?:debug_)?assert(?:_eq|_ne)?\s*!")
_PRINT_CLAIM_RE = re.compile(
    r"(?:`(?:e?print(?:ln)?|dbg)!`|"
    r"(?:تطبع|يطبع|نطبع|تُطبع|يُطبع)\s+(?:[^\n`]{0,30}?`([^`\n]+)`|(?:السطر|الناتج|النتيجة|المخرج|القيمة)))"
)
_PRINT_NEGATION_RE = re.compile(
    r"(?:لا|لن|دون|بدون|عدم|تمنع|يمنع|تتجنّ?ب|يتجنّ?ب|ليس|ليست)\s+$"
)
_RUST_PRINT_MACRO_RE = re.compile(r"\b(?:[eh]?print(?:ln)?|dbg|format)\s*!")
_LINES_MAP_WHILE_OK_RE = re.compile(
    r"\.\s*lines\s*\(\s*\)\s*\.\s*map_while\s*\(\s*(?:std::result::|core::result::)?Result::ok\s*\)",
    re.S,
)
_IGNORED_BINDING_LHS: frozenset[str] = frozenset(
    {
        "let", "mut", "const", "static", "pub", "type", "fn", "mod", "use", "true", "false",
        "key", "val", "value", "len", "cap", "idx", "pos", "err", "res", "ret", "out",
        "opt", "url", "uri", "uid", "pid", "tid", "gid", "ttl", "exp", "iat", "nbf",
        "sub", "iss", "aud", "jti", "alg", "kid", "typ", "nonce", "state", "scope",
        "code", "token", "header", "body", "status", "method", "path", "host", "port",
        "user", "role", "name", "email", "pass", "hash", "salt", "seed", "size", "align",
        "count", "total", "limit", "max", "min", "sum", "acc", "cur", "next", "prev",
        "head", "tail", "start", "end", "low", "high", "left", "right", "mid",
        "edition", "resolver", "version", "default", "features", "optional", "workspace",
        "profile", "debug", "panic", "lto", "strip", "codegen",
        "ready", "cancelled",
    }
)


def check_walkthrough_binding_and_assertion_parity(
    rel_posix: str,
    ln_no: int,
    raw: str,
    span: str,
    match_start: int,
    last_rust_body: str,
    preceding_body: str,
    last_rust_idents: Set[str],
    preceding_idents: Set[str],
    has_comp_ref: bool,
    wt_has_comp_ref: bool,
    example_prefix_re: re.Pattern[str],
    errors: List[str],
) -> None:
    """Flag backticked `lhs = expr` bindings whose `lhs` is absent from preceding Rust code."""
    if has_comp_ref or wt_has_comp_ref:
        return
    if example_prefix_re.search(raw[:match_start]):
        return
    s = span.strip()
    m_bind = _LHS_BINDING_SPAN_RE.match(s)
    if m_bind:
        lhs = m_bind.group(1)
        if (
            lhs not in _IGNORED_BINDING_LHS
            and lhs not in last_rust_idents
            and lhs not in preceding_idents
            and not re.search(rf"\b{re.escape(lhs)}\b", preceding_body)
        ):
            errors.append(
                f"{rel_posix}:{ln_no}: walkthrough-identifier-parity lint: "
                f"walkthrough cites binding `{s}` whose variable `{lhs}` is absent from the "
                "immediately preceding Rust snippet"
            )


def check_walkthrough_assertion_claim_parity(
    rel_posix: str,
    ln_no: int,
    raw: str,
    last_rust_body: str,
    preceding_body: str,
    has_comp_ref: bool,
    wt_has_comp_ref: bool,
    errors: List[str],
) -> None:
    """Flag walkthrough steps claiming an `assert` macro ran when preceding code has none."""
    if has_comp_ref or wt_has_comp_ref:
        return
    if not _ASSERT_CLAIM_RE.search(raw):
        return
    if not _RUST_ASSERT_MACRO_RE.search(last_rust_body) and not _RUST_ASSERT_MACRO_RE.search(preceding_body):
        errors.append(
            f"{rel_posix}:{ln_no}: walkthrough-identifier-parity lint: "
            "walkthrough claims an `assert` check ran, but the immediately preceding Rust "
            "snippet contains no `assert!`/`assert_eq!`/`assert_ne!` macro"
        )


def check_walkthrough_print_claim_parity(
    rel_posix: str,
    ln_no: int,
    raw: str,
    last_rust_body: str,
    preceding_body: str,
    has_comp_ref: bool,
    wt_has_comp_ref: bool,
    errors: List[str],
) -> None:
    """Flag walkthrough steps claiming a snippet prints output when paired Rust code has no print macro."""
    if has_comp_ref or wt_has_comp_ref:
        return
    m = _PRINT_CLAIM_RE.search(raw)
    if not m:
        return
    if _PRINT_NEGATION_RE.search(raw[: m.start()]):
        return
    if _RUST_PRINT_MACRO_RE.search(last_rust_body) or _RUST_PRINT_MACRO_RE.search(preceding_body):
        return
    claimed_tok = (m.group(1) or "").strip()
    if claimed_tok:
        for ln in last_rust_body.splitlines():
            s = ln.strip()
            if s.startswith("//") and claimed_tok in s:
                return
    errors.append(
        f"{rel_posix}:{ln_no}: walkthrough-print-claim-parity lint: "
        "walkthrough claims the snippet prints output, but the paired Rust snippet "
        "contains no `println!`/`print!`/`eprintln!`/`dbg!` statement"
    )


def verify_no_duplicate_walkthrough_headings(
    rel_posix: str,
    wt_ranges: Sequence[Tuple[int, int]],
    all_blocks: Sequence[CodeBlock],
    lines: Sequence[str],
    errors: List[str],
) -> None:
    """Reject consecutive walkthrough headings (`**ما يحدث خطوة خطوة:**` / `**شرح خطوةً بخطوة:**`)
    in the same section with no intervening fenced code block."""
    if len(wt_ranges) < 2:
        return
    for idx in range(1, len(wt_ranges)):
        prev_start, _ = wt_ranges[idx - 1]
        cur_start, _ = wt_ranges[idx]
        has_intervening_heading = any(
            lines[ln - 1].lstrip().startswith(("# ", "## ", "### ", "#### "))
            for ln in range(prev_start + 1, cur_start)
        )
        if has_intervening_heading:
            continue
        has_intervening_code = any(prev_start < b.line_no < cur_start for b in all_blocks)
        if not has_intervening_code:
            errors.append(
                f"{rel_posix}:{cur_start}: duplicate-walkthrough-heading lint: "
                f"duplicate walkthrough heading (`{lines[cur_start - 1].strip()}`) in the same "
                f"section after line {prev_start} with no intervening fenced code block"
            )


def verify_no_lines_map_while_result_ok(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject `.lines().map_while(Result::ok)` in positive lesson Rust snippets because it
    silently discards I/O errors instead of propagating them."""
    if "map_while" not in text:
        return
    rel_posix = snapshot_rel_posix(file_path, repo_root)
    for block in extract_fenced_blocks(file_path, text):
        if not is_rust_fence_info(block.info):
            continue
        if classify_block(block)[0] == "compile_fail" or "// ❌" in block.body:
            continue
        if "map_while" not in block.body:
            continue
        masked = lex_rust2024_via_audit(block.body).masked_code
        if _LINES_MAP_WHILE_OK_RE.search(masked):
            errors.append(
                f"{rel_posix}:{block.line_no}: lines-map-while-ok lint: "
                "avoid `.lines().map_while(Result::ok)` which silently swallows I/O errors; "
                "propagate `io::Result` explicitly (e.g. `for line in reader.lines() { let line = line?; ... }`)"
            )
