"""Extra walkthrough parity, duplicate-heading, and `.lines().map_while(Result::ok)` guards."""

from __future__ import annotations

import pathlib
import re
from typing import List, Sequence, Set, Tuple, Optional

from verifier.core import CodeBlock, INLINE_CODE_RE, RUST_IDENT_CAPTURE_RE
from verifier.core.shared_patterns import PROPOSED_SOLUTION_DETAILS_RE
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import classify_block, lex_rust2024_via_audit
from verifier.snapshot import snapshot_rel_posix, get_parsed_markdown_doc

_LHS_BINDING_SPAN_RE = re.compile(r"^(?:let\s+(?:mut\s+)?)?([a-z][a-z0-9_]{1,})\s*=\s*(?!=)")
_BORROWED_IDENT_SPAN_RE = re.compile(r"^&(?:mut\s+)?([a-z][a-z0-9_]{1,})$")
_HTML_TAG_INPUT_SPAN_RE = re.compile(r"^<(svg|script|img|iframe|object|embed|body|style)>$", re.I)
_UPLOAD_PATH_LIT_RE = re.compile(
    r"^(?!examples/|exercises/|level-|capstones/|src/|https?://|application/|image/|text/|audio/|video/)"
    r"([a-z][a-z0-9_-]+/[a-z0-9_.-]+\.[a-z0-9]{2,5})$"
)
_SHORT_KEY_TOKEN_LIT_RE = re.compile(r'^"?([a-z]\d{2,}[a-z0-9_-]*)"?$')
_IGNORED_SHORT_KEY_TOKENS: frozenset[str] = frozenset({"p99", "p95", "p50", "x86_64"})
_DUAL_ASSERT_CLAIM_RE = re.compile(
    r"(?:جملتا\s+`?assert|الاختبار\s+الثاني|تؤكّ?د\s+[^\n]{0,30}كلتا\s+الحالتين)"
)
_CHALLENGE_H2_RE = re.compile(r"^##\s+(?:تحد[ّي]|التحد[ّي])\b")
_CHALLENGE_DETAILS_RE = PROPOSED_SOLUTION_DETAILS_RE
_CHALLENGE_PASCAL_REQ_RE = re.compile(r"^[A-Z][a-z0-9]+[A-Z][A-Za-z0-9]*(?:<[^>]*>|\([^)]*\))?$")
_EMPTY_SLICE_CALL_RE = re.compile(r"\b([a-z_][a-z0-9_]*)\s*\(\s*&\s*\[\s*\]")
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
    ignored_idents: frozenset[str] = frozenset(),
) -> None:
    """Flag backticked `lhs = expr` bindings, borrowed `&ident` references, and concrete
    test inputs (`<svg>`, path literals, key IDs) absent from the preceding Rust snippet."""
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
        return

    m_borrow = _BORROWED_IDENT_SPAN_RE.match(s)
    if m_borrow:
        ident = m_borrow.group(1)
        if (
            ident not in ignored_idents
            and ident not in last_rust_idents
            and ident not in preceding_idents
        ):
            errors.append(
                f"{rel_posix}:{ln_no}: walkthrough-identifier-parity lint: "
                f"walkthrough references borrowed `{s}` whose binding `{ident}` is absent from "
                "the immediately preceding Rust snippet"
            )
        return

    m_tag = _HTML_TAG_INPUT_SPAN_RE.match(s)
    if m_tag:
        tag_name = m_tag.group(1).lower()
        if (
            _RUST_ASSERT_MACRO_RE.search(preceding_body)
            and f"<{tag_name}" not in preceding_body.lower()
            and f"</{tag_name}" not in preceding_body.lower()
        ):
            errors.append(
                f"{rel_posix}:{ln_no}: walkthrough-test-input-parity lint: "
                f"walkthrough cites test input `{s}` which is absent from the immediately "
                "preceding Rust snippet"
            )
        return

    m_path = _UPLOAD_PATH_LIT_RE.match(s)
    if m_path:
        path_lit = m_path.group(1)
        stem = path_lit.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        if (
            _RUST_ASSERT_MACRO_RE.search(preceding_body)
            and path_lit not in preceding_body
            and stem not in preceding_body
        ):
            errors.append(
                f"{rel_posix}:{ln_no}: walkthrough-test-input-parity lint: "
                f"walkthrough cites test path `{path_lit}` which is absent from the immediately "
                "preceding Rust snippet"
            )
        return

    m_key = _SHORT_KEY_TOKEN_LIT_RE.match(s)
    if m_key:
        tok = m_key.group(1)
        if (
            tok not in ignored_idents
            and tok not in _IGNORED_SHORT_KEY_TOKENS
            and f'"{tok}"' not in preceding_body
            and tok not in preceding_idents
        ):
            errors.append(
                f"{rel_posix}:{ln_no}: walkthrough-test-input-parity lint: "
                f"walkthrough cites test key/input `{s}` which is absent from the immediately "
                "preceding Rust snippet"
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
    """Flag walkthrough steps claiming `assert` checks ran when preceding code lacks them."""
    if has_comp_ref or wt_has_comp_ref:
        return
    assert_count = len(_RUST_ASSERT_MACRO_RE.findall(preceding_body))
    if _ASSERT_CLAIM_RE.search(raw) and assert_count == 0:
        errors.append(
            f"{rel_posix}:{ln_no}: walkthrough-identifier-parity lint: "
            "walkthrough claims an `assert` check ran, but the immediately preceding Rust "
            "snippet contains no `assert!`/`assert_eq!`/`assert_ne!` macro"
        )
        return
    if _DUAL_ASSERT_CLAIM_RE.search(raw) and assert_count < 2:
        errors.append(
            f"{rel_posix}:{ln_no}: walkthrough-test-input-parity lint: "
            f"walkthrough claims multiple test assertions, but the preceding Rust snippet "
            f"contains only {assert_count} `assert*!` macro(s)"
        )


def verify_challenge_solution_parity(
    file_path: pathlib.Path,
    rel_posix: str,
    lines: Sequence[str],
    std_or_external_roots: frozenset[str],
    ignored_walkthrough_idents: frozenset[str],
    ignored_pascal_terms: frozenset[str],
    explicit_companion_ref_re: re.Pattern[str],
    errors: List[str],
    all_blocks: Optional[Sequence[CodeBlock]] = None,
) -> None:
    """Validate `## تحدي` `<details>` solutions against prompt-required types and reject
    tautological empty-slice-only tests (e.g. `any_allows(&[], ...)`)."""
    for idx, line in enumerate(lines):
        if not _CHALLENGE_H2_RE.match(line.strip()):
            continue
        end_idx = len(lines)
        for j in range(idx + 1, len(lines)):
            if lines[j].lstrip().startswith("## "):
                end_idx = j
                break
        sec_text = "\n".join(lines[idx + 1 : end_idx])
        dm = _CHALLENGE_DETAILS_RE.search(sec_text)
        if dm is None:
            continue
        prompt_text = sec_text[: dm.start()]
        if all_blocks is not None:
            sec_base_line = idx + 2
            det_start_line = sec_base_line + sec_text[: dm.start(1)].count("\n")
            det_end_line = sec_base_line + sec_text[: dm.end(1)].count("\n")
            cand_blocks = [b for b in all_blocks if det_start_line <= b.line_no <= det_end_line]
        else:
            cand_blocks = get_parsed_markdown_doc(file_path, dm.group(1).code_blocks)
        sol_blocks = [
            b
            for b in cand_blocks
            if is_rust_fence_info(b.info) and classify_block(b)[0] != "compile_fail"
        ]
        if not sol_blocks:
            continue
        sol_code = "\n".join(b.body for b in sol_blocks)
        sol_masked = "\n".join(lex_rust2024_via_audit(b.body).masked_code for b in sol_blocks)
        sol_idents = set(RUST_IDENT_CAPTURE_RE.findall(sol_code))

        # 1. Prompt-required PascalCase types/traits must appear in the challenge solution
        for p_line in prompt_text.splitlines():
            if explicit_companion_ref_re.search(p_line):
                continue
            for m in INLINE_CODE_RE.finditer(p_line):
                span = m.group(0).strip("`").strip()
                if not _CHALLENGE_PASCAL_REQ_RE.match(span):
                    continue
                base = re.split(r"[<(]", span, 1)[0]
                if (
                    base not in std_or_external_roots
                    and base not in ignored_walkthrough_idents
                    and base not in ignored_pascal_terms
                    and base not in sol_idents
                ):
                    errors.append(
                        f"{rel_posix}:{idx + 1}: challenge-solution-parity lint: challenge prompt "
                        f"requires `{base}` but `<details>` solution omits it"
                    )

        # 2. Reject tautological empty-slice-only tests (e.g. `any_allows(&[], ...)`)
        for m_empty in _EMPTY_SLICE_CALL_RE.finditer(sol_masked):
            fn_name = m_empty.group(1)
            has_non_empty = bool(
                re.search(rf"\b{re.escape(fn_name)}\s*\(\s*&\s*(?:\[\s*[^\s\]]|[a-zA-Z_])", sol_masked)
            )
            if not has_non_empty:
                errors.append(
                    f"{rel_posix}:{idx + 1}: challenge-solution-parity lint: tautological "
                    f"empty-slice test `{fn_name}(&[], ...)` without a non-empty slice test"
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
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Reject `.lines().map_while(Result::ok)` in positive lesson Rust snippets because it
    silently discards I/O errors instead of propagating them."""
    if "map_while" not in text:
        return
    rel_posix = (rel_posix or snapshot_rel_posix(file_path, repo_root))
    for block in get_parsed_markdown_doc(file_path, text).code_blocks:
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
