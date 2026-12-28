"""Rust-audit-backed snippet classification, comment stripping, and brace/fn span helpers.

Lives in `verifier.rust_audit` (above `verifier.core` in the package DAG) so
`verifier.core` stays strictly free of `verifier.rust_audit` imports.
"""

from __future__ import annotations

import functools
import re
from typing import List, Optional, Sequence, Set, Tuple, overload

from verifier.core import (
    ACTIVE_NO_STD_RE,
    CodeBlock,
    EXPECT_ERROR_COMMENT_RE,
    EXPECT_ERROR_FENCE_RE,
    EXTERNAL_CODE_PATTERNS,
    FN_MAIN_RE,
    MIRI_COMPILE_ONLY_TOOL_TAG_RE,
    RUNTIME_MARKER_RE,
    RUSTC_ERROR_CODE_RE,
    SKIP_COMMENT_PREFIXES,
    mask_spans,
    skip_balanced_delims,
)

from verifier.core.shared_patterns import INNER_ATTR_LINE_RE

from .lazy_variants import register_comment_stripped_variant
from .lex_rust2024_via import lex_rust2024_via_audit, symbol_index_via_audit

_CFG_ATTR_NO_STD_FALLBACK_RE = re.compile(
    r"^\s*#!\[cfg_attr\s*\([^]]*\bno_std\b[^]]*\)\]", re.M
)
_BLOCK_FN_MAIN_RE = FN_MAIN_RE
_BLOCK_CRATE_ATTR_RE = INNER_ATTR_LINE_RE
_FN_DECL_RE = re.compile(r"\bfn\s+([A-Za-z_]\w*)\b")
_FN_SIG_DELIM_RE = re.compile(r"[()\[\]<>;{]")


def strip_line_comments(code: str) -> str:
    """Strip Rust `//` line comments and nested `/* ... */` block comments outside string/char literals."""
    lex = lex_rust2024_via_audit(code)
    if not lex.comment_spans:
        return code
    out: List[str] = []
    pos = 0
    for cspan in lex.comment_spans:
        if cspan.start > pos:
            out.append(code[pos : cspan.start])
        if cspan.is_block:
            nl_count = cspan.text.count("\n")
            if nl_count:
                out.append("\n" * nl_count)
            else:
                out.append(" ")
        pos = cspan.end
    if pos < len(code):
        out.append(code[pos:])
    stripped = "".join(out)
    register_comment_stripped_variant(code, lex, stripped)
    return stripped


def is_miri_compile_only_tool_block(block: CodeBlock) -> bool:
    """Return True for pure-stdlib `// [أداة: ... Miri/ASan/TSan/UB ...]` demos that should be
    compiled in `positive_norun` mode under Rust 2024 without executing UB."""
    if "ignore" in block.info_tokens:
        return False
    first_nonempty = next(
        (line.strip() for line in block.body.splitlines() if line.strip()), ""
    )
    if not MIRI_COMPILE_ONLY_TOOL_TAG_RE.match(first_nonempty):
        return False
    code_no_comments = strip_line_comments(block.body)
    if not code_no_comments.strip():
        return False
    return not any(pat.search(code_no_comments) for pat in EXTERNAL_CODE_PATTERNS)


def should_skip_block(block: CodeBlock) -> Optional[str]:
    """Return a skip reason if the Rust block is conceptual / external-crate / tool-specific."""
    tokens = block.info_tokens
    if "ignore" in tokens:
        return "rust,ignore fence"

    if is_miri_compile_only_tool_block(block):
        return None

    first_nonempty = next((line.strip() for line in block.body.splitlines() if line.strip()), "")
    for prefix in SKIP_COMMENT_PREFIXES:
        if first_nonempty.startswith(prefix):
            return f"tagged conceptual block ({prefix}...)"

    code_no_comments = strip_line_comments(block.body)
    if not code_no_comments.strip():
        return "comment-only block"

    for pat in EXTERNAL_CODE_PATTERNS:
        if pat.search(code_no_comments):
            return f"external crate/tool/nightly feature ({pat.pattern[:32]})"

    return None


def classify_block(block: CodeBlock) -> Tuple[str, str]:
    """Classify a non-skipped Rust block.

    Returns (expectation, compile_mode):
      - expectation: 'positive' | 'positive_norun' | 'compile_fail' | 'runtime_fail'
      - compile_mode: 'bin' | 'test' | 'nostd_lib' | 'lib'
    """
    tokens = block.info_tokens
    lowered_tokens = {tok.lower() for tok in tokens}
    body = block.body
    if (
        '"' not in body
        and "'" not in body
        and "//" not in body
        and "/*" not in body
        and "#[" not in body
        and "#![" not in body
    ):
        has_main = bool(_BLOCK_FN_MAIN_RE.search(body))
        has_test = False
        is_nostd = False
    else:
        sym_idx = symbol_index_via_audit(body)
        if sym_idx.parse_ok:
            has_main = any(fn.name == "main" and not fn.in_fn_body for fn in sym_idx.functions)
            has_test = any(fn.is_test for fn in sym_idx.functions)
            is_nostd = sym_idx.crate_attrs.no_std or sym_idx.crate_attrs.cfg_attr_no_std
        else:
            masked_code = lex_rust2024_via_audit(body).masked_code
            has_main = bool(_BLOCK_FN_MAIN_RE.search(masked_code))
            has_test = bool(re.search(r"#\[\s*test\s*\]", masked_code))
            is_nostd = bool(
                ACTIVE_NO_STD_RE.search(masked_code)
                or _CFG_ATTR_NO_STD_FALLBACK_RE.search(masked_code)
            )

    is_nostd_lib = is_nostd or ("nostd_lib" in lowered_tokens)
    is_lib_fence = "lib" in lowered_tokens

    if has_test and not has_main:
        compile_mode = "test"
    elif is_nostd_lib and not has_main:
        compile_mode = "nostd_lib"
    elif is_lib_fence and not has_main:
        compile_mode = "lib"
    else:
        compile_mode = "bin"

    if is_miri_compile_only_tool_block(block):
        return "positive_norun", compile_mode

    is_nearmiss = ("// ❌" in block.body) or ("compile_fail" in tokens)
    is_runtime_marker = bool(RUNTIME_MARKER_RE.search(block.body)) or ("runtime_fail" in tokens)

    if is_nearmiss:
        if is_runtime_marker and "compile_fail" not in tokens:
            expectation = "runtime_fail"
        else:
            expectation = "compile_fail"
    elif "no_run" in tokens or compile_mode in ("nostd_lib", "lib"):
        expectation = "positive_norun"
    else:
        expectation = "positive"

    return expectation, compile_mode


def prepare_rust_block_source(
    body: str,
    compile_mode: str = "bin",
    info_tokens: Sequence[str] = (),
) -> str:
    """Wrap a short Rust lesson snippet in `fn main() { ... }` when needed (like `rustdoc`)."""
    if compile_mode != "bin":
        return body
    lowered_tokens = {tok.lower() for tok in info_tokens}
    if "lib" in lowered_tokens or "ignore" in lowered_tokens:
        return body

    if (
        '"' not in body
        and "'" not in body
        and "//" not in body
        and "/*" not in body
        and "#[" not in body
        and "#![" not in body
    ):
        if _BLOCK_FN_MAIN_RE.search(body):
            return body
    else:
        sym_idx = symbol_index_via_audit(body)
        if sym_idx.parse_ok:
            if any(fn.name == "main" and not fn.in_fn_body for fn in sym_idx.functions):
                return body
        else:
            masked_fallback = lex_rust2024_via_audit(body).masked_code
            if _BLOCK_FN_MAIN_RE.search(masked_fallback):
                return body

    raw_lines = body.splitlines()
    crate_attrs: List[str] = []
    body_lines: List[str] = []

    if "#![" in body:
        masked_lines = lex_rust2024_via_audit(body).masked_code.splitlines()
        in_crate_attr = False
        bracket_depth = 0
        for idx, raw_line in enumerate(raw_lines):
            masked_line = masked_lines[idx] if idx < len(masked_lines) else ""
            if in_crate_attr:
                crate_attrs.append(raw_line)
                bracket_depth += masked_line.count("[") - masked_line.count("]")
                if bracket_depth <= 0:
                    in_crate_attr = False
                    bracket_depth = 0
            elif _BLOCK_CRATE_ATTR_RE.match(masked_line):
                crate_attrs.append(raw_line)
                bracket_depth = masked_line.count("[") - masked_line.count("]")
                if bracket_depth > 0:
                    in_crate_attr = True
            else:
                body_lines.append(raw_line)
    else:
        body_lines = raw_lines

    parts: List[str] = []
    if crate_attrs:
        parts.extend(crate_attrs)
    parts.append("fn main() {")
    parts.extend(body_lines)
    parts.append("}")
    return "\n".join(parts) + "\n"


def collect_rust_literal_ranges(code: str) -> List[Tuple[int, int]]:
    """Return `(start, end)` index spans of Rust string and char literals in `code`."""
    return list(lex_rust2024_via_audit(code).literal_spans)


def mask_rust_literals(code: str) -> str:
    """Replace non-newline characters inside Rust string/char literals with spaces."""
    return mask_spans(code, collect_rust_literal_ranges(code))


def extract_block_expected_error_codes(block: CodeBlock) -> List[str]:
    """Extract deduplicated `E####` codes from explicit annotations or inline `//` comments."""
    codes: List[str] = []
    seen: Set[str] = set()

    def _add_codes(raw: str) -> None:
        for code in RUSTC_ERROR_CODE_RE.findall(raw.upper()):
            if code not in seen:
                seen.add(code)
                codes.append(code)

    for tok in block.info_tokens:
        upper = tok.upper()
        if re.fullmatch(r"E\d{4}", upper) and upper not in seen:
            seen.add(upper)
            codes.append(upper)
    for m in EXPECT_ERROR_FENCE_RE.finditer(block.info):
        _add_codes(m.group(1))

    masked_body = mask_rust_literals(block.body)

    for line in masked_body.splitlines():
        comment_idx = line.find("//")
        if comment_idx == -1:
            continue
        m = EXPECT_ERROR_COMMENT_RE.search(line[comment_idx:])
        if m:
            _add_codes(m.group(1))

    if codes:
        return codes

    for line in masked_body.splitlines():
        comment_idx = line.find("//")
        if comment_idx != -1:
            _add_codes(line[comment_idx + 2 :])

    return codes


@functools.lru_cache(maxsize=2048)
def find_matching_brace(code: str, open_brace_idx: int) -> Optional[int]:
    """Return index of the matching `}` for `code[open_brace_idx] == '{'`, skipping string/char literals."""
    n = len(code)
    if open_brace_idx < 0 or open_brace_idx >= n or code[open_brace_idx] != "{":
        return None
    masked = lex_rust2024_via_audit(code).masked_code
    depth = 1
    for pos in range(open_brace_idx + 1, n):
        ch = masked[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return pos
    return None


def extract_brace_body(code: str, open_brace_idx: int, *, already_masked: bool = False) -> Optional[str]:
    """Return the substring inside balanced `{ ... }` starting at `open_brace_idx`."""
    if already_masked:
        end_after = skip_balanced_delims(code, open_brace_idx, "{", "}")
        if end_after is None:
            return None
        return code[open_brace_idx + 1 : end_after - 1]
    close_idx = find_matching_brace(code, open_brace_idx)
    if close_idx is None:
        return None
    return code[open_brace_idx + 1 : close_idx]


@functools.lru_cache(maxsize=2048)
def _extract_fn_decl_and_body_spans_cached(
    code: str,
    already_masked: bool = False,
) -> Tuple[Tuple[str, int, int, int], ...]:
    """Cached immutable implementation of `extract_fn_decl_and_body_spans`."""
    masked = code if already_masked else lex_rust2024_via_audit(code).masked_code
    n = len(masked)
    sig_search = _FN_SIG_DELIM_RE.search

    spans: List[Tuple[str, int, int, int]] = []
    for m in _FN_DECL_RE.finditer(masked):
        fn_name = m.group(1)
        scan = m.end()
        paren_depth = 0
        angle_depth = 0
        bracket_depth = 0
        saw_params = False
        brace_idx: Optional[int] = None
        while scan < n:
            sm = sig_search(masked, scan)
            if sm is None:
                break
            tok_start = sm.start()
            tok_end = sm.end()
            ch = masked[tok_start]
            if ch == "(":
                paren_depth += 1
                saw_params = True
                scan = tok_end
            elif ch == ")":
                if paren_depth > 0:
                    paren_depth -= 1
                scan = tok_end
            elif ch == "[":
                bracket_depth += 1
                scan = tok_end
            elif ch == "]":
                if bracket_depth > 0:
                    bracket_depth -= 1
                scan = tok_end
            elif ch == "<":
                if paren_depth == 0 and bracket_depth == 0:
                    angle_depth += 1
                scan = tok_end
            elif ch == ">":
                if paren_depth == 0 and bracket_depth == 0:
                    if tok_start > 0 and masked[tok_start - 1] == "-":
                        pass
                    elif angle_depth > 0:
                        angle_depth -= 1
                scan = tok_end
            elif ch == ";":
                if paren_depth == 0 and bracket_depth == 0 and angle_depth == 0 and saw_params:
                    break
                scan = tok_end
            elif ch == "{":
                if paren_depth == 0 and bracket_depth == 0 and angle_depth == 0 and saw_params:
                    brace_idx = tok_start
                    break
                scan = tok_end
        if brace_idx is not None:
            close_after = skip_balanced_delims(masked, brace_idx, "{", "}")
            if close_after is not None:
                spans.append((fn_name, m.start(), brace_idx, close_after))
    return tuple(spans)


def extract_fn_decl_and_body_spans(
    code: str, *, already_masked: bool = False
) -> List[Tuple[str, int, int, int]]:
    """Extract `(fn_name, decl_start, body_start, body_end)` spans for Rust function definitions."""
    return list(_extract_fn_decl_and_body_spans_cached(code, already_masked))


def extract_fn_body_spans(code: str) -> List[Tuple[str, int, int]]:
    """Extract `(fn_name, body_start, body_end)` spans for Rust function definitions."""
    return [
        (fn_name, body_start, body_end)
        for fn_name, _, body_start, body_end in extract_fn_decl_and_body_spans(code)
    ]


@overload
def extract_fn_body(code: str, target: int, *, already_masked: bool = False) -> str: ...


@overload
def extract_fn_body(code: str, target: str, *, already_masked: bool = False) -> Optional[str]: ...


def extract_fn_body(
    code: str,
    target: int | str,
    *,
    already_masked: bool = False,
) -> Optional[str]:
    """Extract a Rust function `{ ... }` body by starting offset (`int`) or function name (`str`)."""
    masked = code if already_masked else lex_rust2024_via_audit(code).masked_code
    if isinstance(target, int):
        brace_start = masked.find("{", target)
        if brace_start == -1:
            return ""
        end_after = skip_balanced_delims(masked, brace_start, "{", "}")
        return code[brace_start:end_after] if end_after is not None else code[brace_start:]
    for fn_name, _decl_start, body_start, body_end in extract_fn_decl_and_body_spans(code):
        if fn_name == target:
            return masked[body_start:body_end]
    return None
