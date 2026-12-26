"""Submodule `is_miri_compile` for `verifier.core`."""

from __future__ import annotations

import functools
import re
import sys
from typing import List, Optional, Sequence, Set, Tuple
from verifier.rust_audit import lex_rust2024_via_audit, symbol_index_via_audit
from verifier.snapshot import snapshot_read_text

from .constants_and_patterns import (
    ACTIVE_NO_STD_RE, EXTERNAL_CODE_PATTERNS, MOD_DECL_RE, PHANTOM_DATA_START_RE,
    RUNTIME_MARKER_RE, SKIP_COMMENT_PREFIXES,
)
from .basic_syntax_reteach_rule import (
    DISALLOWED_BLOCK_EDITIONS, REDUNDANT_BLOCK_EDITIONS, REQUIRED_WORKSPACE_EDITION,
)
from .code_block import (
    CodeBlock, _INLINE_UNCODED_COMPILE_FAIL_RE, _MIRI_COMPILE_ONLY_TOOL_TAG_RE,
    strip_line_comments,
)
from .compile_fail_doctest import UNCODED_COMPILE_FAIL_MARKER_RE


def is_miri_compile_only_tool_block(block: CodeBlock) -> bool:
    """Return True for pure-stdlib `// [أداة: ... Miri/ASan/TSan/UB ...]` demos that should be
    compiled in `positive_norun` mode under Rust 2024 without executing UB."""
    if "ignore" in block.info_tokens:
        return False
    first_nonempty = next(
        (line.strip() for line in block.body.splitlines() if line.strip()), ""
    )
    if not _MIRI_COMPILE_ONLY_TOOL_TAG_RE.match(first_nonempty):
        return False
    code_no_comments = strip_line_comments(block.body)
    if not code_no_comments.strip():
        return False
    return not any(pat.search(code_no_comments) for pat in EXTERNAL_CODE_PATTERNS)


def has_uncoded_compile_fail_marker(block: CodeBlock) -> bool:
    """Return True if a `compile_fail` block is explicitly exempted from E#### pinning via
    `<!-- verify: uncoded-compile-fail -->` above the fence or `// verify: uncoded-compile-fail` inside."""
    first_nonempty = next(
        (ln.strip() for ln in block.body.splitlines() if ln.strip()), ""
    )
    if _INLINE_UNCODED_COMPILE_FAIL_RE.match(first_nonempty):
        return True
    if block.file_path.is_file() and block.line_no >= 2:
        try:
            text_lines = snapshot_read_text(block.file_path).splitlines()
        except OSError:
            return False
        prev_idx = block.line_no - 2
        while prev_idx >= 0 and prev_idx < len(text_lines) and not text_lines[prev_idx].strip():
            prev_idx -= 1
        if (
            0 <= prev_idx < len(text_lines)
            and UNCODED_COMPILE_FAIL_MARKER_RE.fullmatch(text_lines[prev_idx].strip())
        ):
            return True
    return False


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


_CFG_ATTR_NO_STD_FALLBACK_RE = re.compile(
    r"^\s*#!\[cfg_attr\s*\([^]]*\bno_std\b[^]]*\)\]", re.M
)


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


_BLOCK_FN_MAIN_RE = re.compile(r"\bfn\s+main\s*\(")


_BLOCK_CRATE_ATTR_RE = re.compile(r"^\s*#!\[")


def prepare_rust_block_source(
    body: str,
    compile_mode: str = "bin",
    info_tokens: Sequence[str] = (),
) -> str:
    """Wrap a short Rust lesson snippet in `fn main() { ... }` when needed (like `rustdoc`).

    Skips wrapping when:
      - `compile_mode` is not `'bin'` (e.g. `'test'`, `'nostd_lib'`, or `'lib'`),
      - the fence info includes `'lib'` or `'ignore'`, or
      - the snippet already defines `fn main(` (outside comments/strings).

    Crate-level inner attributes (`#![...]`, including multi-line attributes) are kept
    outside `fn main()` at the top of the generated crate root, while `const`, `static`,
    `use`, `let`, expressions, and statements compile cleanly inside `fn main()`.
    """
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


def find_disallowed_block_editions(block: CodeBlock) -> List[str]:
    """Return any legacy Rust edition fence tags (2015/2018/2021) present on a code block."""
    return sorted(tok for tok in set(block.info_tokens) if tok in DISALLOWED_BLOCK_EDITIONS)


def find_redundant_block_editions(block: CodeBlock) -> List[str]:
    """Return any redundant `edition2024` fence tags present on a code block."""
    return sorted(tok for tok in set(block.info_tokens) if tok in REDUNDANT_BLOCK_EDITIONS)


def resolve_block_edition(block: CodeBlock) -> str:
    """Return the required Rust edition ("2024") for a Markdown code block.

    Legacy edition opt-outs (`edition2021`, `edition2018`, `edition2015`) and
    redundant `edition2024` fence tags are disallowed because the course targets
    Rust 2024 Edition exclusively.
    """
    disallowed = find_disallowed_block_editions(block)
    if disallowed:
        raise ValueError(
            f"legacy Rust edition tag(s) {disallowed} are disallowed; only Rust {REQUIRED_WORKSPACE_EDITION} is supported"
        )
    redundant = find_redundant_block_editions(block)
    if redundant:
        raise ValueError(
            f"redundant Rust edition tag(s) {redundant} are disallowed; use plain ```rust fences (Rust {REQUIRED_WORKSPACE_EDITION} is the sole course edition)"
        )
    return REQUIRED_WORKSPACE_EDITION


def _miri_manifest_text(edition: str = REQUIRED_WORKSPACE_EDITION) -> str:
    if edition != REQUIRED_WORKSPACE_EDITION:
        raise ValueError(
            f"Miri crate edition must be '{REQUIRED_WORKSPACE_EDITION}', got {edition!r}"
        )
    return (
        '[package]\n'
        'name = "miri_check"\n'
        'version = "0.1.0"\n'
        f'edition = "{edition}"\n'
        '\n'
        '[lints.rust]\n'
        'unsafe_op_in_unsafe_fn = "deny"\n'
    )


EXPECT_ERROR_COMMENT_RE = re.compile(r"//[^\n]*\bexpect_error\s*[:=]([^\n]*)", re.I)


EXPECT_ERROR_FENCE_RE = re.compile(r"\bexpect_error\s*[:=]\s*([^\s,]+)", re.I)


def extract_block_expected_error_codes(block: CodeBlock) -> List[str]:
    """Extract deduplicated `E####` codes from explicit annotations or inline `//` comments.

    Explicit `compile_fail,E####` / `expect_error` fence attributes and `// expect_error:`
    comments take precedence over general inline `//` comment scanning. String and char
    literals are masked before scanning comments so URLs or strings containing `//` are ignored.
    """
    codes: List[str] = []
    seen: Set[str] = set()

    def _add_codes(raw: str) -> None:
        for code in sys.modules["verifier.core"].RUSTC_ERROR_CODE_RE.findall(raw.upper()):
            if code not in seen:
                seen.add(code)
                codes.append(code)

    # 1. Explicit fence info attributes: `compile_fail,E0382`, `expect_error=E0382`, `expect_error: E0382`
    for tok in block.info_tokens:
        upper = tok.upper()
        if re.fullmatch(r"E\d{4}", upper) and upper not in seen:
            seen.add(upper)
            codes.append(upper)
    for m in EXPECT_ERROR_FENCE_RE.finditer(block.info):
        _add_codes(m.group(1))

    masked_body = _mask_rust_literals(block.body)

    # 2. Explicit `// expect_error:` or `// expect_error=` comments (after masking literals)
    for line in masked_body.splitlines():
        comment_idx = line.find("//")
        if comment_idx == -1:
            continue
        m = EXPECT_ERROR_COMMENT_RE.search(line[comment_idx:])
        if m:
            _add_codes(m.group(1))

    if codes:
        return codes

    # 3. Fallback: general inline `//` comments mentioning `E####` codes
    for line in masked_body.splitlines():
        comment_idx = line.find("//")
        if comment_idx != -1:
            _add_codes(line[comment_idx + 2 :])

    return codes


def first_diagnostic_line(stderr: str) -> str:
    for line in stderr.splitlines():
        s = line.strip()
        if s:
            return s
    return "(no stderr output)"


@functools.lru_cache(maxsize=2048)
def _find_matching_brace(code: str, open_brace_idx: int) -> Optional[int]:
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


def _extract_brace_span(code: str, open_brace_idx: int) -> int:
    """Return index immediately after the matching '}' for code[open_brace_idx] == '{'."""
    close_idx = _find_matching_brace(code, open_brace_idx)
    return close_idx + 1 if close_idx is not None else len(code)


def _find_mod_spans(code: str) -> List[Tuple[str, int, int]]:
    """Return (mod_name, brace_start, brace_end) for all inline `mod name { ... }` blocks."""
    spans: List[Tuple[str, int, int]] = []
    for m in MOD_DECL_RE.finditer(code):
        brace_start = m.end() - 1
        brace_end = _extract_brace_span(code, brace_start)
        spans.append((m.group(1), brace_start, brace_end))
    return spans


def _extract_phantom_data_inners(struct_body: str) -> List[str]:
    """Extract inner type arguments of `PhantomData<...>`, handling `->` and nested `<...>`."""
    inners: List[str] = []
    length = len(struct_body)
    for m in PHANTOM_DATA_START_RE.finditer(struct_body):
        depth = 1
        pos = m.end()
        while pos < length and depth > 0:
            ch = struct_body[pos]
            if ch == "<":
                depth += 1
            elif ch == ">":
                if pos > 0 and struct_body[pos - 1] == "-":
                    pass
                else:
                    depth -= 1
                    if depth == 0:
                        inners.append(struct_body[m.end() : pos].strip())
                        break
            pos += 1
    return inners


def _enclosing_non_sealed_mod(
    pos: int, mod_spans: List[Tuple[str, int, int]]
) -> Optional[Tuple[str, int, int]]:
    """Return the innermost non-`sealed` inline module span enclosing `pos`, if any."""
    candidates = [
        span for span in mod_spans if span[0] != "sealed" and span[1] <= pos < span[2]
    ]
    if not candidates:
        return None
    return min(candidates, key=lambda span: span[2] - span[1])


_FN_DECL_RE = re.compile(r"\bfn\s+([A-Za-z_]\w*)\b")


_FN_QUALIFIER_WORDS = ("pub", "const", "async", "unsafe", "default", "extern")


def _collect_rust_literal_ranges(code: str) -> List[Tuple[int, int]]:
    """Return `(start, end)` index spans of Rust string and char literals in `code`."""
    return list(lex_rust2024_via_audit(code).literal_spans)


def _mask_rust_literals(code: str) -> str:
    """Replace non-newline characters inside Rust string/char literals with spaces."""
    return sys.modules["verifier.core"]._mask_spans(code, _collect_rust_literal_ranges(code))
