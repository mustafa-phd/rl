#!/usr/bin/env python3
"""Automated verification for the Arabic Rust Systems & Security course.

Checks:
1. Fenced `rust` code blocks in README.md, examples/README.md, exercises/README.md,
   and level-*/*.md:
   - Positive blocks compile and execute with `rustc --edition 2021`
     (or `--test` for `#[test]` blocks without `fn main`, or `--crate-type lib`
     for self-contained `#![no_std]` library blocks without `fn main`).
   - Near-miss blocks (`// ❌` or `compile_fail`) fail compilation (unless
     explicitly marked as runtime failures, which must compile and exit non-zero).
   - Tagged external-crate / tool-specific / nightly / bare-metal conceptual
     blocks are cleanly skipped.
2. Optional `--miri` mode runs `cargo +nightly miri` on self-contained positive
   `unsafe` blocks to catch undefined behavior.
3. Relative Markdown links and heading anchors in README.md, examples/README.md,
   exercises/README.md, and level-*/*.md resolve to existing files and headings.
4. Core `len` instructional structure is present in every lesson file.
5. Repo-wide policy exclusions (WebAssembly, Game Dev, Desktop GUI, `rusqlite`,
   Windows Internals, macOS XNU) are enforced across all lessons, READMEs,
   `مصادر.txt`, `Cargo.toml`, `examples/` and `exercises/` `.rs` files, `.sh`
   scripts, and `.github/workflows/*.yml`/`.yaml`.
"""

from __future__ import annotations

import argparse
import dataclasses
import pathlib
import re
import subprocess
import sys
import tempfile
import unicodedata
import urllib.parse
from typing import Dict, List, Optional, Set, Tuple


SKIP_COMMENT_PREFIXES = (
    "// [خارجي:",
    "// [أداة:",
    "// [ليلي:",
    "// [no_std:",
)

EXTERNAL_CODE_PATTERNS = (
    re.compile(r"\buse\s+(?:tokio|proptest|kani|vstd|creusot_contracts|prusti_contracts|aya|aya_ebpf|embedded_hal|libfuzzer_sys|criterion|thiserror|anyhow|ml_kem|ml_dsa|x25519_dalek|ed25519_dalek|chacha20poly1305|aes_gcm|blake2|base64ct|hmac|hkdf|sha2|serde_json|rustix|seccompiler|syn|quote|proc_macro2|subtle|zeroize|rustls|quinn|snow|io_uring|opentelemetry|tss_esapi|cryptoki|axum|axum_extra|hyper|reqwest|tonic|tower|tower_http|tower_cookies|sqlx|libsql|turso|diesel|redb|sled|jsonwebtoken|argon2|ammonia|cookie|ipnet|url|pasetors|rusty_paseto|oauth2|openidconnect)\b"),
    re.compile(r"\b(?:tokio|kani|proptest|creusot_contracts|prusti_contracts|aya|aya_ebpf|embedded_hal|libfuzzer_sys|criterion|thiserror|anyhow|ml_kem|ml_dsa|x25519_dalek|ed25519_dalek|chacha20poly1305|aes_gcm|blake2|base64ct|hmac|hkdf|sha2|serde_json|rustix|seccompiler|rustls|quinn|snow|io_uring|opentelemetry|tss_esapi|cryptoki|axum|axum_extra|hyper|reqwest|tonic|tower|tower_http|tower_cookies|sqlx|libsql|turso|diesel|redb|sled|jsonwebtoken|argon2|ammonia|cookie|ipnet|url|pasetors|rusty_paseto|oauth2|openidconnect)::"),
    re.compile(r"#\[\s*(?:tokio::main|tokio::test|kani::|creusot::|prusti::|proc_macro|sqlx::test|tonic::async_trait)"),
    re.compile(r"\b(?:proptest|verus|fuzz_target)!\s*[\{\(\[]"),
    re.compile(r"^\s*#!\[feature\(", re.M),
)

REQUIRED_LEN_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("## مثال عملي", re.compile(r"^##\s+مثال عملي", re.M)),
    ("### خطأ قريب", re.compile(r"^###\s+خطأ قريب", re.M)),
    ("## لماذا يعمل هكذا ومتى يتوقف؟", re.compile(r"^##\s+لماذا يعمل هكذا ومتى يتوقف؟", re.M)),
    ("## خطأ شائع", re.compile(r"^##\s+خطأ شائع", re.M)),
    ("## توقّع النتيجة", re.compile(r"^##\s+توقّع النتيجة", re.M)),
    ("## تحدي", re.compile(r"^##\s+تحدي", re.M)),
    ("<details>", re.compile(r"<details>")),
    ("**المصادر:**", re.compile(r"\*\*المصادر:\*\*")),
)

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
HTTPS_MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\(https://[^)\s]+\)")
DEFAULT_SOURCE_URL_LEVELS = tuple(f"level-{n:02d}" for n in range(1, 13))
DEFAULT_SOURCE_URL_LEVELS_STR = ",".join(DEFAULT_SOURCE_URL_LEVELS)
DEFAULT_MAX_RUST_BLOCK_LINES = 100
DEFAULT_MAX_CONSECUTIVE_RUST_LINES = 100
DEFAULT_MIN_INTERLEAVED_PROSE_LINES = 3
DEFAULT_MAX_README_TABLE_ROW_CHARS = 600
DEFAULT_MAX_LESSON_TABLE_ROW_CHARS = 550
MARKDOWN_HEADING_RE = re.compile(r"^#{1,6}\s+")
MARKDOWN_HR_RE = re.compile(r"^(?:---+|\*\*\*+|___+)$")
MARKDOWN_TABLE_SEP_RE = re.compile(r"^\|?(?:\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?$")
HTML_DETAILS_SUMMARY_RE = re.compile(r"^</?(?:details|summary)(?:\s[^>]*)?>(?:.*</summary>)?$", re.I)
README_TABLE_ROW_GUARDRAIL_PATHS = frozenset({"README.md", "examples/README.md", "exercises/README.md"})
OPENING_META_ANNOUNCEMENT_RE = re.compile(r"^\s*في هذا الدرس\b", re.M)
INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
ACTIVE_NO_STD_RE = re.compile(r"^\s*#!\[no_std\]", re.M)
UNSAFE_CODE_RE = re.compile(r"\bunsafe\s*(?:\{|fn\b|trait\b|impl\b|extern\b)")
INLINE_ASM_RE = re.compile(r"\b(?:global_)?asm!")
COURSE_FORBIDDEN_WASM_RE = re.compile(r"(?:wasm-bindgen|wasm32|\bwasi\b|webassembly)", re.I)
COURSE_FORBIDDEN_GAMEDEV_RE = re.compile(r"\b(?:bevy|wgpu|ggez|macroquad|fyrox)\b", re.I)
COURSE_FORBIDDEN_GUI_RE = re.compile(r"\b(?:tauri|gtk(?:-rs|4)?|relm4?)\b", re.I)
COURSE_FORBIDDEN_RUSQLITE_RE = re.compile(r"\brusqlite\b", re.I)
COURSE_FORBIDDEN_WINDOWS_INTERNALS_RE = re.compile(
    r"\b(?:windows\s+internals|ntdll|ntoskrnl|winapi|windows-sys|windows-rs)\b",
    re.I,
)
COURSE_FORBIDDEN_MACOS_XNU_RE = re.compile(
    r"\b(?:macos\s+(?:xnu|internals)|xnu|mach_msg|iokit|kext)\b",
    re.I,
)
README_OUT_OF_SCOPE_DISCLAIMER_RE = re.compile(
    r"^\s*-\s+\*\*خارج النطاق \(مستبعَد صراحةً\):\*\*"
)
LEVEL_DIR_NUM_RE = re.compile(r"^level-(\d+)(?:-|$)")
RUNTIME_MARKER_RE = re.compile(
    r"(?://\s*(?:\[?\s*runtime\b|❌\s*\[?\s*runtime\b|runtime-fail\b)|//\s*\[تشغيل:)",
    re.I,
)
TYPESTATE_LINT_ALLOW_RE = re.compile(r"//\s*typestate-lint:\s*allow\b")
MOD_DECL_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_]\w*)\s*\{")
GENERIC_STRUCT_DECL_RE = re.compile(
    r"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Z]\w*)\s*<([^>]+)>\s*\{"
)
SIMPLE_STRUCT_DECL_RE = re.compile(
    r"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Z]\w*)\s*\{"
)
ZST_STRUCT_DECL_RE = re.compile(
    r"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Z]\w*)\s*(?:;|\(\s*(?:\(\s*\))?\s*\)\s*;)"
)
PHANTOM_DATA_START_RE = re.compile(r"\bPhantomData\s*<")
PUB_FIELD_RE = re.compile(r"(?:^|[,{])\s*pub(?:\([^)]*\))?\s+[A-Za-z_]\w*\s*:", re.M)
MAX_JWT_LEEWAY_SECS = 30
JWT_VALIDATION_NEW_RE = re.compile(r"\bValidation::new\s*\(")
JWT_LEEWAY_ASSIGN_RE = re.compile(r"\.\s*leeway\s*=\s*(\d[\d_]*)(?:_?(?:u64|usize))?\b")
JWT_VALIDATE_NBF_RE = re.compile(r"\.\s*validate_nbf\s*=\s*true\b")
JWT_NBF_EXP_WINDOW_GUARD_RE = re.compile(
    r"(?:\b(?:[A-Za-z_]\w*\.)*nbf\s*>=\s*(?:[A-Za-z_]\w*\.)*exp\b"
    r"|\b(?:[A-Za-z_]\w*\.)*exp\s*<=\s*(?:[A-Za-z_]\w*\.)*nbf\b"
    r"|\bvalidate_jwt_temporal_claims\b)"
)
JWT_LIFETIME_BOUND_GUARD_RE = re.compile(
    r"(?:\b(?:[A-Za-z_]\w*\.)*exp\s*(?:\.\s*(?:saturating_sub|checked_sub)\s*\([^)\n]+\)|-\s*(?:[A-Za-z_]\w*\.)*(?:iat|now(?:_unix)?)\b)\s*(?:>=?|<=?)\s*"
    r"|\bvalidate_jwt_temporal_claims\b)"
)
JWT_CASE_SENSITIVE_TYP_RE = re.compile(
    r'(?:\bheader\.typ\b[^\n;]*?(?:==|!=)\s*(?:Some\s*\(\s*)?"at\+jwt"|'
    r'(?:Some\s*\(\s*)?"at\+jwt"\s*\)?\s*(?:==|!=)\s*header\.typ\b)',
    re.I,
)
GRAPHQL_VALIDATE_FRAGMENT_GRAPH_RE = re.compile(r"\bfn\s+validate_fragment_graph\b")
GRAPHQL_RECURSIVE_DFS_RE = re.compile(r"\bfn\s+dfs\s*(?:<[^>]*>)?\s*\(")
CHECKED_ARITH_OPTION_ORD_RE = re.compile(
    r"(?:\.|::)\s*checked_(?:mul|add|sub)\s*\([^()\n]*(?:\([^()\n]*\)[^()\n]*)*\)\s*<=?\s*Some\s*\("
)
REVOCATION_STORE_TRAIT_RE = re.compile(r"\btrait\s+RevocationStore\b[^{]*\{")
RETENTION_LEEWAY_FN_RE = re.compile(r"\bfn\s+retention_leeway_secs\s*\(")
JWT_CLAIMS_STRUCT_RE = re.compile(r"\bstruct\s+\w*Claims\w*\s*(?:<[^>]*>)?\s*\{")
JWT_CLAIMS_FIELD_RE = re.compile(r"\b(?:sub|iss|aud|exp|iat|nbf)\s*:")
JWT_AUD_STRING_RE = re.compile(r"\baud\s*:\s*(?:String|&\s*(?:'[A-Za-z_]\w*\s+)?str)\b")
JWT_TIMESTAMP_USIZE_RE = re.compile(r"\b(exp|iat|nbf)\s*:\s*usize\b")
PASETORS_IMPLICIT_ASSERTION_RE = re.compile(
    r"\bpasetors::(?:[\w:]*\bImplicitAssertion\b|\{[^}]*\bImplicitAssertion\b)"
)
SERDE_DERIVE_RE = re.compile(r"#\[\s*derive\s*\([^)]*\b(?:serde::)?(?:De)?[Ss]erialize\b")
EXTERNAL_HEADER_SERDE_RE = re.compile(r"\bserde\b", re.I)
CANONICAL_PORT_REJECTION_VECTORS = (":0443", ":00080", ":+443")
EX05_JWKS_COOLDOWN_VECTORS = (
    "SUPPORTED_JWKS_ALGORITHMS",
    "JwksResolveError::UnsupportedAlgorithm",
    'resolve_and_pin_alg("unknown-attacker"',
)
EX05_ALG_NONE_WHITESPACE_VECTORS = (
    '" none "',
    "JwtHeaderError::AlgNoneRejected",
)
EX09_TOKEN_LIFETIME_VECTORS = (
    "DEFAULT_MAX_TOKEN_AGE_SECS",
    "max_token_age_secs",
    "TokenLifetimeExceeded",
)
SECURITY_DRIFT_LINT_ALLOW_RE = re.compile(r"//\s*security-drift-lint:\s*allow\b")
SECURITY_DRIFT_LINT_ALLOW_FILE_RE = re.compile(r"//\s*security-drift-lint:\s*allow-file\b")
CARGO_TOML_PACKAGE_NAME_RE = re.compile(r'^\s*name\s*=\s*"([^"]+)"', re.M)


@dataclasses.dataclass
class CodeBlock:
    file_path: pathlib.Path
    line_no: int
    fence_len: int
    info: str
    body: str
    end_line: int = 0

    @property
    def info_tokens(self) -> List[str]:
        return [tok.strip().lower() for tok in re.split(r"[,\s]+", self.info) if tok.strip()]


@dataclasses.dataclass
class Stats:
    files_checked: int = 0
    policy_files_checked: int = 0
    positive_ok: int = 0
    nostd_lib_ok: int = 0
    test_ok: int = 0
    nearmiss_ok: int = 0
    skipped: int = 0
    links_checked: int = 0
    miri_ok: int = 0
    miri_skipped: int = 0


def strip_line_comments(code: str) -> str:
    """Remove `// ...` line comments for lightweight code inspection."""
    return "\n".join(re.sub(r"//.*$", "", line) for line in code.splitlines())


def extract_fenced_blocks(
    file_path: pathlib.Path,
    text: str,
    errors: Optional[List[str]] = None,
    repo_root: Optional[pathlib.Path] = None,
) -> List[CodeBlock]:
    """Extract fenced code blocks supporting 3+ backticks (handles nested fences)."""
    blocks: List[CodeBlock] = []
    lines = text.splitlines(keepends=True)
    in_fence = False
    fence_len = 0
    info = ""
    start_line = 0
    body_lines: List[str] = []

    for idx, line in enumerate(lines, 1):
        stripped = line.lstrip(" ")
        raw = stripped.rstrip("\r\n")
        if not in_fence:
            m = re.match(r"^(`{3,})([^\n]*)$", raw)
            if m:
                in_fence = True
                fence_len = len(m.group(1))
                info = m.group(2).strip()
                start_line = idx
                body_lines = []
        else:
            if re.match(r"^`{" + str(fence_len) + r",}[ \t]*$", raw):
                blocks.append(
                    CodeBlock(
                        file_path=file_path,
                        line_no=start_line,
                        fence_len=fence_len,
                        info=info,
                        body="".join(body_lines),
                        end_line=idx,
                    )
                )
                in_fence = False
            else:
                body_lines.append(line)

    if in_fence and errors is not None:
        rel = file_path.relative_to(repo_root) if repo_root is not None else file_path
        errors.append(f"{rel}:{start_line}: unclosed fenced code block")

    return blocks


def should_skip_block(block: CodeBlock) -> Optional[str]:
    """Return a skip reason if the Rust block is conceptual / external-crate / tool-specific."""
    tokens = block.info_tokens
    if "ignore" in tokens:
        return "rust,ignore fence"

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
      - compile_mode: 'bin' | 'test' | 'nostd_lib'
    """
    tokens = block.info_tokens
    code_no_comments = strip_line_comments(block.body)

    has_main = bool(re.search(r"\bfn\s+main\s*\(", code_no_comments))
    has_test = bool(re.search(r"#\[\s*test\s*\]", code_no_comments))
    is_nostd = bool(ACTIVE_NO_STD_RE.search(code_no_comments))

    if has_test and not has_main:
        compile_mode = "test"
    elif is_nostd and not has_main:
        compile_mode = "nostd_lib"
    else:
        compile_mode = "bin"

    is_nearmiss = ("// ❌" in block.body) or ("compile_fail" in tokens)
    is_runtime_marker = bool(RUNTIME_MARKER_RE.search(block.body)) or ("runtime_fail" in tokens)

    if is_nearmiss:
        if is_runtime_marker and "compile_fail" not in tokens:
            expectation = "runtime_fail"
        else:
            expectation = "compile_fail"
    elif "no_run" in tokens or compile_mode == "nostd_lib":
        expectation = "positive_norun"
    else:
        expectation = "positive"

    return expectation, compile_mode


def first_diagnostic_line(stderr: str) -> str:
    for line in stderr.splitlines():
        s = line.strip()
        if s:
            return s
    return "(no stderr output)"


def verify_rust_block(
    block: CodeBlock,
    repo_root: pathlib.Path,
    tmp_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool,
) -> None:
    rel = block.file_path.relative_to(repo_root)
    loc = f"{rel}:{block.line_no}"

    skip_reason = should_skip_block(block)
    if skip_reason is not None:
        stats.skipped += 1
        if verbose:
            print(f"  [SKIP] {loc} ({skip_reason})")
        return

    expectation, compile_mode = classify_block(block)

    src_path = tmp_dir / "snippet.rs"
    out_path = tmp_dir / ("libsnippet.rlib" if compile_mode == "nostd_lib" else "snippet_bin")
    src_path.write_text(block.body, encoding="utf-8")

    edition = "2024" if "edition2024" in block.info_tokens else "2021"
    cmd = ["rustc", "--edition", edition, str(src_path), "-o", str(out_path)]
    if expectation in ("positive", "positive_norun"):
        cmd.extend(["-D", "warnings"])
    if compile_mode == "test":
        cmd.append("--test")
    elif compile_mode == "nostd_lib":
        cmd.extend(["--crate-type", "lib"])

    try:
        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        errors.append(f"{loc}: rustc timed out after 30s")
        return

    if expectation == "compile_fail":
        if comp.returncode != 0:
            stats.nearmiss_ok += 1
            if verbose:
                print(f"  [OK near-miss] {loc}")
        else:
            errors.append(
                f"{loc}: near-miss block (// ❌ or compile_fail) unexpectedly compiled cleanly"
            )
        return

    if comp.returncode != 0:
        errors.append(
            f"{loc}: compilation failed ({compile_mode}): {first_diagnostic_line(comp.stderr)}"
        )
        return

    if expectation == "positive_norun":
        if compile_mode == "nostd_lib":
            stats.nostd_lib_ok += 1
        else:
            stats.positive_ok += 1
        if verbose:
            print(f"  [OK compile-only:{compile_mode}] {loc}")
        return

    try:
        run = subprocess.run([str(out_path)], capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired:
        errors.append(f"{loc}: compiled binary timed out after 15s")
        return

    if expectation == "runtime_fail":
        if run.returncode != 0:
            stats.nearmiss_ok += 1
            if verbose:
                print(f"  [OK runtime-fail] {loc}")
        else:
            errors.append(
                f"{loc}: runtime near-miss block unexpectedly exited with status 0"
            )
        return

    if run.returncode != 0:
        detail = first_diagnostic_line(run.stderr or run.stdout)
        errors.append(f"{loc}: execution failed (exit {run.returncode}): {detail}")
        return

    if compile_mode == "test":
        stats.test_ok += 1
    else:
        stats.positive_ok += 1
    if verbose:
        print(f"  [OK {compile_mode}] {loc}")


def _extract_brace_span(code: str, open_brace_idx: int) -> int:
    """Return index immediately after the matching '}' for code[open_brace_idx] == '{'."""
    depth = 0
    pos = open_brace_idx
    length = len(code)
    while pos < length:
        ch = code[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return pos + 1
        pos += 1
    return length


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


def verify_typestate_compliance(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce typestate hardening rules on non-skipped lesson Rust blocks.

    Checks generic PhantomData typestate structs and non-generic affine
    struct-to-struct typestate transitions for:
      - Encapsulation inside a `mod` boundary (no top-level state structs).
      - Private struct fields (no `pub` fields on typestate structs).
      - `PhantomData<fn() -> ...>` (or `fn(...) -> ...`) instead of bare `PhantomData<S>`.
      - `mod sealed` and a trait-bounded state parameter for generic typestates.

    Intentional vulnerability or variance anti-pattern demos can opt out with
    `// typestate-lint: allow`.
    """
    if TYPESTATE_LINT_ALLOW_RE.search(block.body):
        return

    rel = block.file_path.relative_to(repo_root)
    loc = f"{rel}:{block.line_no}"
    code = strip_line_comments(block.body)
    mod_spans = _find_mod_spans(code)
    zst_structs = set(ZST_STRUCT_DECL_RE.findall(code))

    # 1. Generic typestate structs with PhantomData<...>
    for m in GENERIC_STRUCT_DECL_RE.finditer(code):
        struct_name = m.group(1)
        raw_params = m.group(2)
        body_start = m.end() - 1
        body_end = _extract_brace_span(code, body_start)
        struct_body = code[body_start + 1 : body_end - 1]

        phantom_inners = _extract_phantom_data_inners(struct_body)
        if not phantom_inners:
            continue

        type_params: Dict[str, Optional[str]] = {}
        all_param_names: Set[str] = set()
        for raw_param in raw_params.split(","):
            tok = raw_param.strip()
            if not tok:
                continue
            if tok.startswith("'"):
                all_param_names.add(tok.split(":", 1)[0].strip())
                continue
            if tok.startswith("const "):
                const_name = tok[len("const ") :].split(":", 1)[0].strip()
                all_param_names.add(const_name)
                continue
            if ":" in tok:
                pname, pbound = tok.split(":", 1)
                pname = pname.strip()
                pbound = pbound.strip() or None
            else:
                pname, pbound = tok, None
            type_params[pname] = pbound
            all_param_names.add(pname)

        if not type_params:
            continue

        phantom_params = [
            p
            for p in type_params
            if any(re.search(rf"\b{re.escape(p)}\b", inner) for inner in phantom_inners)
        ]
        if not phantom_params:
            continue

        # Detect whether this generic struct is a typestate machine
        has_concrete_state_impl = False
        impl_re = re.compile(
            rf"\bimpl(?:\s*<[^>]*>)?\s+{re.escape(struct_name)}\s*<([^>]+)>\s*\{{"
        )
        for im in impl_re.finditer(code):
            impl_args = [arg.strip() for arg in im.group(1).split(",")]
            for arg in impl_args:
                if arg.startswith("'"):
                    continue
                if re.match(r"^[A-Z]\w*$", arg) and arg not in all_param_names:
                    has_concrete_state_impl = True
                    break
            if has_concrete_state_impl:
                break

        has_trait_bound = any(type_params[p] is not None for p in phantom_params)

        has_state_param_signal = False
        for p in phantom_params:
            if p not in ("S", "State"):
                continue
            if any(inner == p for inner in phantom_inners):
                has_state_param_signal = True
                break
            if any(
                re.search(
                    rf"\b{re.escape(struct_name)}(?:::)?<\s*(?:'\w+\s*,\s*)?{re.escape(z)}\b",
                    code,
                )
                for z in zst_structs
            ):
                has_state_param_signal = True
                break

        if not (has_concrete_state_impl or has_trait_bound or has_state_param_signal):
            continue

        enclosing_mod = _enclosing_non_sealed_mod(m.start(), mod_spans)
        if enclosing_mod is None:
            errors.append(
                f"{loc}: typestate struct '{struct_name}' must be encapsulated inside a `mod` boundary "
                "(or tag intentional demos with `// typestate-lint: allow`)"
            )

        if PUB_FIELD_RE.search(struct_body):
            errors.append(
                f"{loc}: typestate struct '{struct_name}' must not expose `pub` fields "
                "(or tag intentional demos with `// typestate-lint: allow`)"
            )

        for inner in phantom_inners:
            if any(re.search(rf"\b{re.escape(p)}\b", inner) for p in phantom_params):
                if not re.match(r"^fn\s*\([^)]*\)\s*->", inner):
                    errors.append(
                        f"{loc}: typestate struct '{struct_name}' uses `PhantomData<{inner}>` "
                        "instead of `PhantomData<fn() -> ...>` "
                        "(or tag intentional demos with `// typestate-lint: allow`)"
                    )

        has_mod_sealed = any(
            name == "sealed"
            and (
                enclosing_mod is None
                or (enclosing_mod[1] <= start and end <= enclosing_mod[2])
            )
            for name, start, end in mod_spans
        )
        if not has_trait_bound or not has_mod_sealed:
            errors.append(
                f"{loc}: typestate struct '{struct_name}' must bind its state parameter to a "
                "`mod sealed` state trait (or tag intentional demos with `// typestate-lint: allow`)"
            )

    # 2. Non-generic paired typestate structs (e.g. BootstrapPolicy::drop_privileges(self) -> WorkerPolicy)
    simple_structs: Dict[str, Tuple[int, str]] = {}
    for sm in SIMPLE_STRUCT_DECL_RE.finditer(code):
        sname = sm.group(1)
        bstart = sm.end() - 1
        bend = _extract_brace_span(code, bstart)
        simple_structs[sname] = (sm.start(), code[bstart + 1 : bend - 1])

    if len(simple_structs) >= 2:
        reported_transitions: Set[Tuple[str, str]] = set()
        for im in re.finditer(r"\bimpl\s+([A-Z]\w*)\s*\{", code):
            src = im.group(1)
            if src not in simple_structs:
                continue
            ib_start = im.end() - 1
            ib_end = _extract_brace_span(code, ib_start)
            impl_body = code[ib_start + 1 : ib_end - 1]
            for fm in re.finditer(
                r"\bfn\s+(\w+)\s*\(\s*(?:mut\s+)?self\b[^)]*\)\s*->\s*(?:(?:Result|Option)<\s*)?([A-Z]\w*)",
                impl_body,
            ):
                fn_name, dst = fm.group(1), fm.group(2)
                if dst not in simple_structs or dst == src:
                    continue
                if (src, dst) in reported_transitions:
                    continue
                reported_transitions.add((src, dst))

                src_mod = _enclosing_non_sealed_mod(simple_structs[src][0], mod_spans)
                dst_mod = _enclosing_non_sealed_mod(simple_structs[dst][0], mod_spans)
                if src_mod is None or dst_mod is None:
                    errors.append(
                        f"{loc}: typestate transition '{src}::{fn_name}(self) -> {dst}' must be "
                        "encapsulated inside a `mod` boundary "
                        "(or tag intentional demos with `// typestate-lint: allow`)"
                    )
                if PUB_FIELD_RE.search(simple_structs[dst][1]):
                    errors.append(
                        f"{loc}: typestate target struct '{dst}' must not expose `pub` fields "
                        "(or tag intentional demos with `// typestate-lint: allow`)"
                    )


def _verify_security_drift_code(
    raw_text: str,
    code: str,
    loc: str,
    errors: List[str],
    *,
    check_external_serde: bool = False,
) -> None:
    """Shared security-drift guardrail checks for Markdown Rust blocks and `.rs` files."""
    if JWT_VALIDATION_NEW_RE.search(code):
        leeway_matches = list(JWT_LEEWAY_ASSIGN_RE.finditer(code))
        if not leeway_matches:
            errors.append(
                f"{loc}: security-drift lint: Validation::new(...) must explicitly set "
                f"`.leeway = <secs>` capped at <= {MAX_JWT_LEEWAY_SECS}s "
                "(jsonwebtoken defaults to 60s)"
            )
        else:
            for lm in leeway_matches:
                leeway_val = int(lm.group(1).replace("_", ""))
                if leeway_val > MAX_JWT_LEEWAY_SECS:
                    errors.append(
                        f"{loc}: security-drift lint: Validation::new(...) sets "
                        f"`.leeway = {leeway_val}` which exceeds the {MAX_JWT_LEEWAY_SECS}s cap"
                    )
        if not JWT_VALIDATE_NBF_RE.search(code):
            errors.append(
                f"{loc}: security-drift lint: Validation::new(...) must enable "
                "`.validate_nbf = true`"
            )
        if not JWT_NBF_EXP_WINDOW_GUARD_RE.search(code):
            errors.append(
                f"{loc}: security-drift lint: Validation::new(...) must reject inverted or empty "
                "`nbf >= exp` windows (e.g., `if data.claims.nbf >= data.claims.exp`, "
                "`exp <= nbf`, or `validate_jwt_temporal_claims`)"
            )
        if not JWT_LIFETIME_BOUND_GUARD_RE.search(code):
            errors.append(
                f"{loc}: security-drift lint: Validation::new(...) must enforce a bounded token "
                "lifetime check (e.g., `exp.saturating_sub(iat) > ...`, `exp.saturating_sub(now) > ...`, "
                "`exp - iat > ...`, or `validate_jwt_temporal_claims`)"
            )

    if JWT_CASE_SENSITIVE_TYP_RE.search(code):
        errors.append(
            f'{loc}: security-drift lint: header.typ must not be compared case-sensitively '
            'against "at+jwt"; normalize optional "application/" prefix and compare with '
            "`eq_ignore_ascii_case`"
        )

    if GRAPHQL_VALIDATE_FRAGMENT_GRAPH_RE.search(code) and GRAPHQL_RECURSIVE_DFS_RE.search(code):
        errors.append(
            f"{loc}: security-drift lint: `validate_fragment_graph` must not define recursive "
            "`fn dfs(...)`; use an explicit heap `Vec` stack with Enter/Exit frames"
        )

    if CHECKED_ARITH_OPTION_ORD_RE.search(raw_text):
        errors.append(
            f"{loc}: security-drift lint: checked arithmetic (`checked_mul`/`checked_add`/"
            "`checked_sub`) must not be compared with `<` or `<=` against `Some(...)` "
            "(`None < Some(_)` passes on overflow); use `.is_some_and(|v| v <= ...)` instead"
        )

    if PASETORS_IMPLICIT_ASSERTION_RE.search(code):
        errors.append(
            f"{loc}: security-drift lint: `pasetors::ImplicitAssertion` does not exist in "
            "`pasetors` 0.7; pass `Option<&[u8]>` (e.g., `Some(tenant_id.as_bytes())`) directly"
        )

    if check_external_serde:
        first_nonempty = next((line.strip() for line in raw_text.splitlines() if line.strip()), "")
        if (
            first_nonempty.startswith("// [خارجي:")
            and SERDE_DERIVE_RE.search(code)
            and not EXTERNAL_HEADER_SERDE_RE.search(first_nonempty)
        ):
            errors.append(
                f"{loc}: security-drift lint: skipped external block derives `serde::Deserialize`/"
                "`serde::Serialize` but omits `serde` from its `// [خارجي: ...]` crate header"
            )

    for tm in REVOCATION_STORE_TRAIT_RE.finditer(code):
        body = _extract_brace_body(code, tm.end() - 1)
        if body is not None and not RETENTION_LEEWAY_FN_RE.search(body):
            errors.append(
                f"{loc}: security-drift lint: `trait RevocationStore` must declare "
                "`fn retention_leeway_secs(&self) -> u64` to enforce fail-closed leeway checks"
            )

    verify_jwt_claims_guardrails(code, loc, errors)


def verify_security_drift_guardrails(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject known auth/JWT and GraphQL security regressions in positive lesson blocks.

    Intentional negative demos tagged as near-miss blocks (`// ❌` or `compile_fail`)
    are exempt.
    """
    if ("// ❌" in block.body) or ("compile_fail" in block.info_tokens):
        return

    rel = block.file_path.relative_to(repo_root)
    loc = f"{rel}:{block.line_no}"
    code = strip_line_comments(block.body)
    _verify_security_drift_code(block.body, code, loc, errors, check_external_serde=True)


def _strip_rust_file_exemptions(text: str) -> str:
    """Remove intentional negative-test exemptions from a `.rs` file before drift scanning.

    Strips:
    - Fenced `compile_fail` doctest blocks inside `///` or `//!` doc comments.
    - Individual lines tagged with `// ❌` or `// security-drift-lint: allow`.
    """
    out_lines: List[str] = []
    in_compile_fail_doc = False
    doc_fence_len = 0

    for line in text.splitlines():
        stripped = line.lstrip()
        doc_match = re.match(r"^(///|//!)(.*)$", stripped)
        if in_compile_fail_doc:
            if doc_match:
                doc_body = doc_match.group(2).strip()
                if re.match(r"^`{" + str(doc_fence_len) + r",}[ \t]*$", doc_body):
                    in_compile_fail_doc = False
                continue
            in_compile_fail_doc = False

        if doc_match:
            doc_body = doc_match.group(2).strip()
            fence_m = re.match(r"^(`{3,})([^\n]*)$", doc_body)
            if fence_m:
                tokens = [
                    tok.strip().lower()
                    for tok in re.split(r"[,\s]+", fence_m.group(2).strip())
                    if tok.strip()
                ]
                if "compile_fail" in tokens:
                    in_compile_fail_doc = True
                    doc_fence_len = len(fence_m.group(1))
                    continue

        if "// ❌" in line or SECURITY_DRIFT_LINT_ALLOW_RE.search(line):
            continue

        out_lines.append(line)

    return "\n".join(out_lines)


def verify_rust_file_security_drift_guardrails(
    rs_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Run security-drift guardrails on `.rs` files under `examples/` and `exercises/`.

    Preserves deliberate negative-test exemptions: `tests/ui/` trybuild compile-fail
    fixtures, `// security-drift-lint: allow-file`, `///`/`//!` `compile_fail` doctests,
    and lines tagged with `// ❌` or `// security-drift-lint: allow`.
    """
    rel = rs_file.relative_to(repo_root)
    if "tests" in rel.parts and "ui" in rel.parts:
        return
    if SECURITY_DRIFT_LINT_ALLOW_FILE_RE.search(text):
        return
    filtered_raw = _strip_rust_file_exemptions(text)
    code = strip_line_comments(filtered_raw)
    _verify_security_drift_code(
        filtered_raw, code, rel.as_posix(), errors, check_external_serde=False
    )


def verify_jwt_claims_guardrails(
    code: str,
    loc: str,
    errors: List[str],
) -> None:
    """Reject single-string `aud` (`String`, `&str`, `&'a str`) and `usize` timestamps on JWT Claims structs."""
    for cm in JWT_CLAIMS_STRUCT_RE.finditer(code):
        body = _extract_brace_body(code, cm.end() - 1)
        if body is None:
            continue
        if len(set(JWT_CLAIMS_FIELD_RE.findall(body))) < 2:
            continue
        if JWT_AUD_STRING_RE.search(body):
            errors.append(
                f"{loc}: security-drift lint: JWT `Claims` struct must model `aud` as an "
                "RFC 7519 `Audience` enum (`Single`/`Multiple` or `One`/`Many`), not "
                "`aud: String`, `aud: &'a str`, or `aud: &str`"
            )
        usize_ts = sorted({m.group(1) for m in JWT_TIMESTAMP_USIZE_RE.finditer(body)})
        if usize_ts:
            fields = ", ".join(f"`{f}: usize`" for f in usize_ts)
            errors.append(
                f"{loc}: security-drift lint: JWT `Claims` struct must use `u64` for "
                f"Unix timestamps instead of {fields}"
            )


def verify_rust_file_jwt_claims_guardrails(
    rs_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Run JWT `Claims` audience and timestamp guardrails on `.rs` files in `examples/` and `exercises/`."""
    rel = rs_file.relative_to(repo_root)
    code = strip_line_comments(text)
    verify_jwt_claims_guardrails(code, str(rel), errors)


def _extract_brace_body(code: str, open_brace_idx: int) -> Optional[str]:
    """Return the substring inside balanced `{ ... }` starting at `open_brace_idx`."""
    if open_brace_idx < 0 or open_brace_idx >= len(code) or code[open_brace_idx] != "{":
        return None
    depth = 0
    for idx in range(open_brace_idx, len(code)):
        ch = code[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return code[open_brace_idx + 1 : idx]
    return None


def _read_rs_tree_text(src_dir: pathlib.Path) -> Optional[str]:
    """Read and concatenate all `*.rs` files recursively under `src_dir`, or return None if missing/empty."""
    if not src_dir.is_dir():
        return None
    rs_files = [
        p
        for p in sorted(src_dir.rglob("*.rs"))
        if p.is_file() and not any(part in ("target", ".git") for part in p.parts)
    ]
    if not rs_files:
        return None
    return "\n".join(p.read_text(encoding="utf-8") for p in rs_files)


def verify_exercise_security_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify starter exercises keep parity with hardened companion-crate security vectors.

    Scans `exercises/ex-06-web-security/src`, `exercises/ex-05-web-db/src`, and
    `exercises/ex-09-constant-time/src` recursively and fails closed if any source
    directory is missing or contains no `.rs` files.
    """
    ex06_src = repo_root / "exercises" / "ex-06-web-security" / "src"
    ex06_rel = ex06_src.relative_to(repo_root).as_posix()
    ex06_text = _read_rs_tree_text(ex06_src)
    if ex06_text is None:
        errors.append(
            f"{ex06_rel}: security-parity lint: required exercise source directory is missing "
            "or contains no `.rs` files"
        )
    else:
        missing = [vec for vec in CANONICAL_PORT_REJECTION_VECTORS if vec not in ex06_text]
        if missing:
            joined = ", ".join(missing)
            errors.append(
                f"{ex06_rel}: security-parity lint: missing canonical decimal port rejection test "
                f"vector(s): {joined}"
            )

    ex05_src = repo_root / "exercises" / "ex-05-web-db" / "src"
    ex05_rel = ex05_src.relative_to(repo_root).as_posix()
    ex05_text = _read_rs_tree_text(ex05_src)
    if ex05_text is None:
        errors.append(
            f"{ex05_rel}: security-parity lint: required exercise source directory is missing "
            "or contains no `.rs` files"
        )
    else:
        missing_cooldown = [vec for vec in EX05_JWKS_COOLDOWN_VECTORS if vec not in ex05_text]
        if missing_cooldown:
            joined = ", ".join(missing_cooldown)
            errors.append(
                f"{ex05_rel}: security-parity lint: missing JWKS unsupported-alg cooldown-burn "
                f"protection vector(s): {joined}"
            )
        missing_alg_none = [vec for vec in EX05_ALG_NONE_WHITESPACE_VECTORS if vec not in ex05_text]
        if missing_alg_none:
            joined = ", ".join(missing_alg_none)
            errors.append(
                f"{ex05_rel}: security-parity lint: missing whitespace `alg: none` rejection test "
                f"vector(s): {joined}"
            )

    ex09_src = repo_root / "exercises" / "ex-09-constant-time" / "src"
    ex09_rel = ex09_src.relative_to(repo_root).as_posix()
    ex09_text = _read_rs_tree_text(ex09_src)
    if ex09_text is None:
        errors.append(
            f"{ex09_rel}: security-parity lint: required exercise source directory is missing "
            "or contains no `.rs` files"
        )
    else:
        missing_lifetime = [vec for vec in EX09_TOKEN_LIFETIME_VECTORS if vec not in ex09_text]
        if missing_lifetime:
            joined = ", ".join(missing_lifetime)
            errors.append(
                f"{ex09_rel}: security-parity lint: missing JWT token lifetime bound parity "
                f"vector(s): {joined}"
            )


def _crate_package_name(crate_dir: pathlib.Path) -> str:
    """Return `[package] name` from `crate_dir/Cargo.toml`, falling back to `crate_dir.name`."""
    manifest = crate_dir / "Cargo.toml"
    if manifest.is_file():
        text = manifest.read_text(encoding="utf-8")
        pkg_section = re.search(r"(?ms)^\[package\]\s*(.*?)(?:^\[|\Z)", text)
        if pkg_section:
            m = CARGO_TOML_PACKAGE_NAME_RE.search(pkg_section.group(1))
            if m:
                return m.group(1)
    return crate_dir.name


def verify_ci_example_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure every `examples/*/src/main.rs` and `examples/*/examples/*.rs` is run by verify-lessons.yml."""
    examples_root = repo_root / "examples"
    if not examples_root.is_dir():
        return

    binaries: List[Tuple[str, pathlib.Path]] = []
    named_examples: List[Tuple[str, str, pathlib.Path]] = []

    for crate_dir in sorted(examples_root.iterdir()):
        if not crate_dir.is_dir() or crate_dir.name in ("target", ".git"):
            continue
        pkg_name = _crate_package_name(crate_dir)
        main_rs = crate_dir / "src" / "main.rs"
        if main_rs.is_file():
            binaries.append((pkg_name, main_rs))
        ex_dir = crate_dir / "examples"
        if ex_dir.is_dir():
            for ex_file in sorted(ex_dir.glob("*.rs")):
                if ex_file.is_file():
                    named_examples.append((pkg_name, ex_file.stem, ex_file))

    if not binaries and not named_examples:
        return

    workflow_path = repo_root / ".github" / "workflows" / "verify-lessons.yml"
    workflow_rel = ".github/workflows/verify-lessons.yml"
    if not workflow_path.is_file():
        errors.append(
            f"{workflow_rel}: ci-parity lint: workflow file is missing while `examples/` defines "
            f"{len(binaries)} binary target(s) and {len(named_examples)} example target(s)"
        )
        return

    active_lines = [
        line
        for line in workflow_path.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    ]

    for pkg_name, main_rs in binaries:
        pkg_re = re.compile(rf"\bcargo\s+run\b[^\n]*?(?:-p|--package)\s+{re.escape(pkg_name)}(?:\s|$)")
        found = any(
            pkg_re.search(line) and not re.search(r"--example\s+", line) for line in active_lines
        )
        if not found:
            rel = main_rs.relative_to(repo_root).as_posix()
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing `cargo run ... -p {pkg_name}` step for {rel}"
            )

    for pkg_name, ex_name, ex_file in named_examples:
        pkg_re = re.compile(rf"(?:-p|--package)\s+{re.escape(pkg_name)}(?:\s|$)")
        ex_re = re.compile(rf"--example\s+{re.escape(ex_name)}(?:\s|$)")
        found = any(
            re.search(r"\bcargo\s+run\b", line) and pkg_re.search(line) and ex_re.search(line)
            for line in active_lines
        )
        if not found:
            rel = ex_file.relative_to(repo_root).as_posix()
            errors.append(
                f"{workflow_rel}: ci-parity lint: missing `cargo run ... -p {pkg_name} "
                f"--example {ex_name}` step for {rel}"
            )


def is_miri_eligible(block: CodeBlock) -> Tuple[bool, Optional[str]]:
    """Determine whether a positive block has self-contained unsafe code suitable for Miri."""
    if should_skip_block(block) is not None:
        return False, None

    expectation, compile_mode = classify_block(block)
    code_no_comments = strip_line_comments(block.body)
    if not UNSAFE_CODE_RE.search(code_no_comments):
        return False, None

    if compile_mode == "nostd_lib" and expectation in ("positive", "positive_norun"):
        return False, "no_std library block"

    if expectation != "positive":
        return False, None

    if "miri-skip" in block.body:
        return False, "marked miri-skip"
    if 'extern "C"' in code_no_comments:
        return False, "FFI extern \"C\""
    if (
        "std::arch" in code_no_comments
        or "core::arch" in code_no_comments
        or "is_x86_feature_detected" in code_no_comments
    ):
        return False, "target-specific arch/SIMD intrinsics"
    if INLINE_ASM_RE.search(code_no_comments):
        return False, "inline assembly"

    return True, None


def verify_miri_block(
    block: CodeBlock,
    repo_root: pathlib.Path,
    miri_crate_dir: pathlib.Path,
    stats: Stats,
    errors: List[str],
    verbose: bool,
) -> None:
    rel = block.file_path.relative_to(repo_root)
    loc = f"{rel}:{block.line_no}"

    eligible, skip_reason = is_miri_eligible(block)
    if not eligible:
        if skip_reason is not None:
            stats.miri_skipped += 1
            if verbose:
                print(f"  [MIRI SKIP] {loc} ({skip_reason})")
        return

    _, compile_mode = classify_block(block)
    edition = "2024" if "edition2024" in block.info_tokens else "2021"
    (miri_crate_dir / "Cargo.toml").write_text(
        f'[package]\nname = "miri_check"\nversion = "0.1.0"\nedition = "{edition}"\n',
        encoding="utf-8",
    )
    (miri_crate_dir / "src" / "main.rs").write_text(block.body, encoding="utf-8")

    subcmd = "test" if compile_mode == "test" else "run"
    cmd = ["cargo", "+nightly", "miri", subcmd, "--quiet"]
    try:
        res = subprocess.run(
            cmd,
            cwd=miri_crate_dir,
            capture_output=True,
            text=True,
            timeout=60,
        )
    except subprocess.TimeoutExpired:
        errors.append(f"{loc}: Miri timed out after 60s")
        return

    if res.returncode != 0:
        detail = first_diagnostic_line(res.stderr or res.stdout)
        errors.append(f"{loc}: Miri failed: {detail}")
    else:
        stats.miri_ok += 1
        if verbose:
            print(f"  [MIRI OK] {loc}")


def strip_fenced_blocks_for_links(text: str) -> List[Tuple[int, str]]:
    """Return (line_no, line_text) pairs outside fenced code blocks."""
    result: List[Tuple[int, str]] = []
    in_fence = False
    fence_len = 0
    for idx, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip(" ")
        if not in_fence:
            m = re.match(r"^(`{3,})", stripped)
            if m:
                in_fence = True
                fence_len = len(m.group(1))
                continue
            result.append((idx, line))
        else:
            if re.match(r"^`{" + str(fence_len) + r",}[ \t]*$", stripped):
                in_fence = False
    return result


HEADING_RE = re.compile(r"^\s{0,3}#{1,6}[ \t]+(.+?)(?:[ \t]+#+[ \t]*)?$")
HTML_TAG_RE = re.compile(r"<[^>]+>")


def slugify_heading(heading_text: str) -> str:
    """Convert a Markdown heading to a GitHub-compatible anchor slug.

    Preserves Unicode letters (including Arabic), digits, combining marks,
    hyphens, and underscores; converts spaces to hyphens and strips other
    punctuation/symbols.
    """
    cleaned = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", heading_text)
    cleaned = HTML_TAG_RE.sub("", cleaned).strip().lower()
    out: List[str] = []
    for ch in cleaned:
        if ch in (" ", "\t"):
            out.append("-")
            continue
        if ch in ("-", "_"):
            out.append(ch)
            continue
        cat = unicodedata.category(ch)
        if cat[0] in ("L", "M", "N"):
            out.append(ch)
    return "".join(out)


def extract_markdown_heading_slugs(text: str) -> Set[str]:
    """Extract GitHub-compatible heading slugs outside fenced code blocks."""
    slugs: Set[str] = set()
    counts: Dict[str, int] = {}
    for _, line in strip_fenced_blocks_for_links(text):
        m = HEADING_RE.match(line)
        if not m:
            continue
        base = slugify_heading(m.group(1))
        if not base:
            continue
        if base not in counts:
            counts[base] = 0
            slug = base
        else:
            counts[base] += 1
            slug = f"{base}-{counts[base]}"
        while slug in slugs:
            counts[base] += 1
            slug = f"{base}-{counts[base]}"
        slugs.add(slug)
    return slugs


def _get_cached_heading_slugs(
    md_path: pathlib.Path,
    heading_cache: Dict[pathlib.Path, Set[str]],
    text: Optional[str] = None,
) -> Set[str]:
    resolved = md_path.resolve()
    cached = heading_cache.get(resolved)
    if cached is not None:
        return cached
    content = text if text is not None else resolved.read_text(encoding="utf-8")
    slugs = extract_markdown_heading_slugs(content)
    heading_cache[resolved] = slugs
    return slugs


def verify_relative_links(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    stats: Stats,
    errors: List[str],
    heading_cache: Optional[Dict[pathlib.Path, Set[str]]] = None,
) -> None:
    rel = file_path.relative_to(repo_root)
    cache = heading_cache if heading_cache is not None else {}
    for line_no, line in strip_fenced_blocks_for_links(text):
        cleaned = INLINE_CODE_RE.sub("", line)
        for m in LINK_RE.finditer(cleaned):
            raw_target = m.group(1).strip()
            if not raw_target:
                continue
            # Strip optional Markdown link title: (path "title")
            target = raw_target.split()[0].strip("<>")
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            if "#" in target:
                raw_path, raw_fragment = target.split("#", 1)
            else:
                raw_path, raw_fragment = target, None
            target_path = urllib.parse.unquote(raw_path)
            fragment = urllib.parse.unquote(raw_fragment) if raw_fragment is not None else None

            if not target_path:
                if fragment is None:
                    continue
                stats.links_checked += 1
                slugs = _get_cached_heading_slugs(file_path, cache, text=text)
                if not fragment or fragment.lower() not in slugs:
                    errors.append(f"{rel}:{line_no}: broken anchor link '{target}'")
                continue

            stats.links_checked += 1
            resolved = (file_path.parent / target_path).resolve()
            if not resolved.exists():
                errors.append(f"{rel}:{line_no}: broken relative link '{target}'")
                continue
            if fragment is not None and resolved.is_file() and resolved.suffix.lower() == ".md":
                target_slugs = _get_cached_heading_slugs(resolved, cache)
                if not fragment or fragment.lower() not in target_slugs:
                    errors.append(f"{rel}:{line_no}: broken anchor link '{target}'")


def format_level_label(dir_name: str) -> str:
    m = LEVEL_DIR_NUM_RE.match(dir_name)
    if m:
        return f"Level {int(m.group(1))}"
    return dir_name


def parse_source_url_levels(raw: str) -> Set[str]:
    levels: Set[str] = set()
    for part in raw.split(","):
        tok = part.strip().lower()
        if not tok:
            continue
        if tok.isdigit():
            levels.add(f"level-{int(tok):02d}")
        elif tok.startswith("level-"):
            levels.add(tok)
        else:
            levels.add(tok)
    return levels


def verify_source_urls(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    strict_all: bool = False,
    enforced_levels: Optional[Set[str]] = None,
) -> None:
    rel = file_path.relative_to(repo_root)
    if len(rel.parts) != 2 or not rel.parts[0].startswith("level-") or rel.suffix != ".md":
        return
    if not strict_all:
        active_levels = (
            enforced_levels if enforced_levels is not None else set(DEFAULT_SOURCE_URL_LEVELS)
        )
        if not any(rel.parts[0].startswith(prefix) for prefix in active_levels):
            return
    level_label = format_level_label(rel.parts[0])
    for line_no, line in strip_fenced_blocks_for_links(text):
        if "**المصادر:**" not in line:
            continue
        sources_segment = line.split("**المصادر:**", 1)[1].split("|", 1)[0]
        if not HTTPS_MARKDOWN_LINK_RE.search(sources_segment):
            errors.append(
                f"{rel}:{line_no}: {level_label} '**المصادر:**' line must include at least one clickable https:// Markdown link before '|'"
            )


def describe_exclusion_scope(rel: pathlib.Path) -> str:
    if (
        len(rel.parts) == 2
        and rel.parts[0].startswith("level-")
        and rel.suffix == ".md"
        and rel.name != "README.md"
    ):
        return f"{format_level_label(rel.parts[0])} lesson"
    return str(rel)


def verify_course_exclusions(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    rel = file_path.relative_to(repo_root)
    scope_label = describe_exclusion_scope(rel)
    is_root_readme = rel == pathlib.Path("README.md")

    for line_no, line in enumerate(text.splitlines(), 1):
        allow_readme_out_of_scope_disclaimer = is_root_readme and bool(
            README_OUT_OF_SCOPE_DISCLAIMER_RE.match(line)
        )
        for m_wasm in COURSE_FORBIDDEN_WASM_RE.finditer(line):
            if allow_readme_out_of_scope_disclaimer and m_wasm.group(0).lower() == "webassembly":
                continue
            errors.append(
                f"{rel}:{line_no}: forbidden WebAssembly reference '{m_wasm.group(0)}' in {scope_label}"
            )
        for m_game in COURSE_FORBIDDEN_GAMEDEV_RE.finditer(line):
            errors.append(
                f"{rel}:{line_no}: forbidden Game Development reference '{m_game.group(0)}' in {scope_label}"
            )
        for m_gui in COURSE_FORBIDDEN_GUI_RE.finditer(line):
            errors.append(
                f"{rel}:{line_no}: forbidden Desktop GUI reference '{m_gui.group(0)}' in {scope_label}"
            )
        for m_rusqlite in COURSE_FORBIDDEN_RUSQLITE_RE.finditer(line):
            errors.append(
                f"{rel}:{line_no}: forbidden rusqlite reference '{m_rusqlite.group(0)}' in {scope_label}"
            )
        for m_win in COURSE_FORBIDDEN_WINDOWS_INTERNALS_RE.finditer(line):
            if (
                allow_readme_out_of_scope_disclaimer
                and re.sub(r"\s+", " ", m_win.group(0).lower()) == "windows internals"
            ):
                continue
            errors.append(
                f"{rel}:{line_no}: forbidden Windows Internals reference '{m_win.group(0)}' in {scope_label}"
            )
        for m_mac in COURSE_FORBIDDEN_MACOS_XNU_RE.finditer(line):
            if (
                allow_readme_out_of_scope_disclaimer
                and re.sub(r"\s+", " ", m_mac.group(0).lower()) == "macos xnu"
            ):
                continue
            errors.append(
                f"{rel}:{line_no}: forbidden macOS XNU reference '{m_mac.group(0)}' in {scope_label}"
            )


def verify_companion_crate_links(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Require every lesson under level-*/*.md (excluding README.md) to contain
    at least one valid relative Markdown link outside fenced code blocks whose
    resolved path exists inside examples/ or exercises/.
    """
    rel = file_path.relative_to(repo_root)
    if (
        len(rel.parts) != 2
        or not rel.parts[0].startswith("level-")
        or rel.suffix != ".md"
        or rel.name == "README.md"
    ):
        return

    resolved_root = repo_root.resolve()
    for _, line in strip_fenced_blocks_for_links(text):
        cleaned = INLINE_CODE_RE.sub("", line)
        for m in LINK_RE.finditer(cleaned):
            raw_target = m.group(1).strip()
            if not raw_target:
                continue
            target = raw_target.split()[0].strip("<>")
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            raw_path = target.split("#", 1)[0]
            target_path = urllib.parse.unquote(raw_path)
            if not target_path:
                continue
            resolved = (file_path.parent / target_path).resolve()
            if not resolved.exists():
                continue
            try:
                resolved_rel = resolved.relative_to(resolved_root)
            except ValueError:
                continue
            if resolved_rel.parts and resolved_rel.parts[0] in ("examples", "exercises"):
                return

    errors.append(
        f"{rel}: lesson must include at least one valid relative link to 'examples/' or 'exercises/' outside fenced code blocks"
    )


def verify_rust_block_length(
    block: CodeBlock,
    repo_root: pathlib.Path,
    errors: List[str],
    max_lines: int = DEFAULT_MAX_RUST_BLOCK_LINES,
) -> None:
    """Enforce the len code-wall guardrail on fenced Rust blocks in lessons."""
    if max_lines <= 0:
        return
    line_count = len(block.body.splitlines())
    if line_count > max_lines:
        rel = block.file_path.relative_to(repo_root)
        errors.append(
            f"{rel}:{block.line_no}: rust code block has {line_count} lines "
            f"(exceeds len guardrail limit of {max_lines} lines); split into smaller "
            "progressive chunks interleaved with explanations"
        )


def _count_substantive_prose_lines(
    lines: List[str],
    prev_end_line: int,
    next_start_line: int,
) -> int:
    """Count substantive non-empty prose lines strictly between two fenced blocks.

    Ignores blank lines, bare Markdown headings, horizontal rules, HTML
    <details>/<summary> wrappers, Markdown table delimiter rows, and lines
    inside non-Rust fenced code blocks.
    """
    if next_start_line <= prev_end_line + 1:
        return 0
    count = 0
    in_fence = False
    fence_char = ""
    fence_len = 0
    for raw_line in lines[prev_end_line : next_start_line - 1]:
        stripped = raw_line.strip()
        if not in_fence:
            m_fence = re.match(r"^(`{3,}|~{3,})", stripped)
            if m_fence:
                fence_char = m_fence.group(1)[0]
                fence_len = len(m_fence.group(1))
                in_fence = True
                continue
        else:
            if stripped.startswith(fence_char * fence_len) and stripped.strip(fence_char) == "":
                in_fence = False
            continue
        if not stripped:
            continue
        if MARKDOWN_HEADING_RE.match(stripped):
            continue
        if MARKDOWN_HR_RE.match(stripped):
            continue
        if MARKDOWN_TABLE_SEP_RE.match(stripped):
            continue
        if HTML_DETAILS_SUMMARY_RE.match(stripped):
            continue
        count += 1
    return count


def verify_consecutive_rust_block_walls(
    file_path: pathlib.Path,
    text: str,
    rust_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
    max_lines: int = DEFAULT_MAX_CONSECUTIVE_RUST_LINES,
    min_prose_lines: int = DEFAULT_MIN_INTERLEAVED_PROSE_LINES,
) -> None:
    """Reject back-to-back fenced Rust blocks that form a stacked code wall.

    Adjacent Rust blocks separated by fewer than `min_prose_lines` substantive
    prose lines are grouped into a run. Any multi-block run whose combined body
    lines exceed `max_lines` fails verification.
    """
    if max_lines <= 0 or len(rust_blocks) < 2:
        return

    lines = text.splitlines()
    rel = file_path.relative_to(repo_root)

    def _block_end(block: CodeBlock) -> int:
        if block.end_line > 0:
            return block.end_line
        return block.line_no + len(block.body.splitlines()) + 1

    def _flush_run(run: List[CodeBlock]) -> None:
        if len(run) < 2:
            return
        total_lines = sum(len(b.body.splitlines()) for b in run)
        if total_lines > max_lines:
            run_start = run[0].line_no
            run_end = _block_end(run[-1])
            errors.append(
                f"{rel}:{run_start}-{run_end}: consecutive rust code blocks "
                f"({len(run)} blocks, {total_lines} lines) exceed len guardrail limit "
                f"of {max_lines} lines with fewer than {min_prose_lines} substantive "
                "prose lines between blocks; extract scaffolding to a companion crate "
                "or interleave mental-model checkpoints"
            )

    current_run: List[CodeBlock] = [rust_blocks[0]]
    for block in rust_blocks[1:]:
        prev_end = _block_end(current_run[-1])
        prose_count = _count_substantive_prose_lines(lines, prev_end, block.line_no)
        if prose_count < min_prose_lines:
            current_run.append(block)
        else:
            _flush_run(current_run)
            current_run = [block]
    _flush_run(current_run)


def _count_adjacent_block_separator_lines(
    lines: List[str],
    prev_end_line: int,
    next_start_line: int,
) -> int:
    """Count substantive prose or Markdown heading lines strictly between two fenced blocks."""
    if next_start_line <= prev_end_line + 1:
        return 0
    count = 0
    for raw_line in lines[prev_end_line : next_start_line - 1]:
        stripped = raw_line.strip()
        if not stripped:
            continue
        if MARKDOWN_HR_RE.match(stripped):
            continue
        if MARKDOWN_TABLE_SEP_RE.match(stripped):
            continue
        if HTML_DETAILS_SUMMARY_RE.match(stripped):
            continue
        count += 1
    return count


def verify_adjacent_fenced_blocks(
    file_path: pathlib.Path,
    text: str,
    all_blocks: List[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject any pair of adjacent fenced code blocks (any language) in lessons
    that have zero substantive prose or heading lines between them.
    """
    if len(all_blocks) < 2:
        return

    lines = text.splitlines()
    rel = file_path.relative_to(repo_root).as_posix()

    def _block_end(block: CodeBlock) -> int:
        if block.end_line > 0:
            return block.end_line
        return block.line_no + len(block.body.splitlines()) + 1

    for prev_block, next_block in zip(all_blocks, all_blocks[1:]):
        prev_end = _block_end(prev_block)
        if _count_adjacent_block_separator_lines(lines, prev_end, next_block.line_no) == 0:
            prev_lang = prev_block.info_tokens[0] if prev_block.info_tokens else "plain"
            next_lang = next_block.info_tokens[0] if next_block.info_tokens else "plain"
            next_end = _block_end(next_block)
            errors.append(
                f"{rel}:{prev_block.line_no}-{next_end}: adjacent fenced code blocks "
                f"({prev_lang} -> {next_lang}) have zero substantive prose or heading lines "
                "between them; add a concise transition line explaining the next block"
            )


def _check_table_row_lengths(
    rel_posix: str,
    text: str,
    errors: List[str],
    max_chars: int,
    label: str,
) -> None:
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.lstrip()
        if not in_fence:
            if stripped.startswith("```") or stripped.startswith("~~~"):
                fence_char = stripped[0]
                fence_len = len(stripped) - len(stripped.lstrip(fence_char))
                in_fence = True
                continue
        else:
            if stripped.startswith(fence_char * fence_len) and stripped.strip(fence_char) == "":
                in_fence = False
            continue
        if stripped.startswith("|") and len(raw_line) > max_chars:
            errors.append(
                f"{rel_posix}:{line_no}: {label} table row has {len(raw_line)} chars "
                f"(exceeds len guardrail limit of {max_chars} chars); condense cell content"
            )


def verify_readme_table_row_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_README_TABLE_ROW_CHARS,
) -> None:
    """Enforce the len table-row width ceiling on top-level/workspace README files."""
    if max_chars <= 0:
        return
    rel_posix = file_path.relative_to(repo_root).as_posix()
    if rel_posix not in README_TABLE_ROW_GUARDRAIL_PATHS:
        return
    _check_table_row_lengths(rel_posix, text, errors, max_chars, "README")


def verify_lesson_table_row_length(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    max_chars: int = DEFAULT_MAX_LESSON_TABLE_ROW_CHARS,
) -> None:
    """Enforce the len table-row width ceiling on all level-* lessons and level-*/README.md."""
    if max_chars <= 0:
        return
    rel = file_path.relative_to(repo_root)
    if len(rel.parts) != 2 or not rel.parts[0].startswith("level-") or rel.suffix != ".md":
        return
    label = "level README" if rel.name == "README.md" else "lesson"
    _check_table_row_lengths(rel.as_posix(), text, errors, max_chars, label)


def verify_heading_table_spacing(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Reject any non-fenced Markdown heading immediately followed by a pipe-delimited table row."""
    rel_posix = file_path.relative_to(repo_root).as_posix()
    in_fence = False
    fence_char = ""
    fence_len = 0
    prev_was_heading = False
    prev_line_no = 0
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.lstrip()
        if not in_fence:
            if stripped.startswith("```") or stripped.startswith("~~~"):
                fence_char = stripped[0]
                fence_len = len(stripped) - len(stripped.lstrip(fence_char))
                in_fence = True
                prev_was_heading = False
                continue
        else:
            if stripped.startswith(fence_char * fence_len) and stripped.strip(fence_char) == "":
                in_fence = False
                prev_was_heading = False
            continue
        if prev_was_heading and stripped.startswith("|"):
            errors.append(
                f"{rel_posix}:{prev_line_no}-{line_no}: Markdown heading is immediately followed "
                "by a pipe-delimited table row with zero blank lines; insert a blank line between them"
            )
        prev_was_heading = bool(MARKDOWN_HEADING_RE.match(stripped))
        prev_line_no = line_no


def _is_commonmark_whitespace(ch: Optional[str]) -> bool:
    """Return True if ch is None (line boundary) or CommonMark 0.31.2 Unicode whitespace."""
    if ch is None:
        return True
    return ch in (" ", "\t", "\n", "\r", "\f") or unicodedata.category(ch) == "Zs"


def _is_commonmark_punctuation(ch: Optional[str]) -> bool:
    """Return True if ch is CommonMark 0.31.2 Unicode punctuation (P* or S* categories)."""
    if ch is None:
        return False
    return unicodedata.category(ch)[0] in ("P", "S")


def verify_markdown_bold_delimiters(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Detect glued bold delimiters that cannot open strong emphasis under CommonMark 0.31.2 §6.2.

    Under CommonMark §6.2, a `**` delimiter run followed by Unicode punctuation/symbol
    (such as a backtick, quote, or parenthesis) is only left-flanking when preceded by
    whitespace or punctuation. Gluing a letter directly before `**` (e.g. Arabic `و**`
    before `` `code` ``) prevents strong emphasis from opening and renders literal `**`.
    """
    rel = file_path.relative_to(repo_root).as_posix()
    for line_no, line in strip_fenced_blocks_for_links(text):
        n = len(line)
        i = 0
        in_bold = False
        while i < n:
            ch = line[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "`":
                j = i
                while j < n and line[j] == "`":
                    j += 1
                tick_len = j - i
                pos = j
                found_close = -1
                while pos < n:
                    if line[pos] == "`":
                        k = pos
                        while k < n and line[k] == "`":
                            k += 1
                        if k - pos == tick_len:
                            found_close = k
                            break
                        pos = k
                    else:
                        pos += 1
                i = found_close if found_close != -1 else j
                continue
            if ch == "*":
                j = i
                while j < n and line[j] == "*":
                    j += 1
                run_len = j - i
                if run_len >= 2:
                    prev_ch = line[i - 1] if i > 0 else None
                    next_ch = line[j] if j < n else None
                    prev_ws = _is_commonmark_whitespace(prev_ch)
                    next_ws = _is_commonmark_whitespace(next_ch)
                    prev_punct = _is_commonmark_punctuation(prev_ch)
                    next_punct = _is_commonmark_punctuation(next_ch)
                    left_flanking = (not next_ws) and ((not next_punct) or prev_ws or prev_punct)
                    right_flanking = (not prev_ws) and ((not prev_punct) or next_ws or next_punct)
                    if not in_bold:
                        if left_flanking:
                            in_bold = True
                        elif (not prev_ws) and (not prev_punct) and next_punct:
                            snippet = line[max(0, i - 4) : min(n, j + 16)]
                            errors.append(
                                f"{rel}:{line_no}: glued bold delimiter '{snippet}' cannot open "
                                "strong emphasis under CommonMark 0.31.2 §6.2 "
                                "(insert a space before '**')"
                            )
                            # Track as opened so its paired closing '**' (even if followed by
                            # punctuation like '؛' or '،') resets state cleanly for later spans.
                            in_bold = True
                    else:
                        if right_flanking:
                            in_bold = False
                        elif left_flanking:
                            in_bold = True
                i = j
                continue
            i += 1


def verify_len_structure(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    strict_source_urls: bool = False,
    source_url_levels: Optional[Set[str]] = None,
) -> None:
    rel = file_path.relative_to(repo_root)
    for label, pattern in REQUIRED_LEN_PATTERNS:
        if not pattern.search(text):
            errors.append(f"{rel}: missing required len section '{label}'")
    roadmap_idx = text.find("**خريطة الدرس:**")
    if roadmap_idx != -1:
        opening_preamble = text[:roadmap_idx]
    else:
        first_h2 = re.search(r"^##\s+", text, re.M)
        opening_preamble = text[: first_h2.start()] if first_h2 else text
    if OPENING_META_ANNOUNCEMENT_RE.search(opening_preamble):
        errors.append(
            f"{rel}: opening meta-announcement 'في هذا الدرس' before lesson roadmap "
            "violates len direct-entry rule; start directly with the core concept or roadmap"
        )
    verify_source_urls(
        file_path,
        text,
        repo_root,
        errors,
        strict_all=strict_source_urls,
        enforced_levels=source_url_levels,
    )


def collect_markdown_files(repo_root: pathlib.Path) -> Tuple[List[pathlib.Path], List[pathlib.Path]]:
    readme_candidates = (
        repo_root / "README.md",
        repo_root / "examples" / "README.md",
        repo_root / "exercises" / "README.md",
    )
    doc_files = [path for path in readme_candidates if path.is_file()]
    doc_files.extend(
        path for path in sorted(repo_root.glob("examples/*/README.md")) if path.is_file()
    )
    doc_files.extend(
        path for path in sorted(repo_root.glob("exercises/*/README.md")) if path.is_file()
    )
    doc_files.extend(
        path for path in sorted(repo_root.glob("level-*/README.md")) if path.is_file()
    )
    lessons = [
        path
        for path in sorted(repo_root.glob("level-*/*.md"))
        if path.is_file() and path.name != "README.md"
    ]
    return doc_files, lessons


def collect_policy_extra_files(repo_root: pathlib.Path) -> List[pathlib.Path]:
    extra: List[pathlib.Path] = []
    sources_file = repo_root / "مصادر.txt"
    if sources_file.is_file():
        extra.append(sources_file)
    for manifest in sorted(repo_root.rglob("Cargo.toml")):
        rel = manifest.relative_to(repo_root)
        if any(part in ("target", ".git") for part in rel.parts):
            continue
        extra.append(manifest)
    for code_root in (repo_root / "examples", repo_root / "exercises"):
        if not code_root.is_dir():
            continue
        for rs_file in sorted(code_root.rglob("*.rs")):
            rel = rs_file.relative_to(repo_root)
            if any(part in ("target", ".git") for part in rel.parts):
                continue
            extra.append(rs_file)
    for sh_file in sorted(repo_root.rglob("*.sh")):
        if not sh_file.is_file():
            continue
        rel = sh_file.relative_to(repo_root)
        if any(part in ("target", ".git") for part in rel.parts):
            continue
        extra.append(sh_file)
    workflows_dir = repo_root / ".github" / "workflows"
    if workflows_dir.is_dir():
        for workflow_file in sorted(
            path
            for path in workflows_dir.iterdir()
            if path.is_file() and path.suffix.lower() in (".yml", ".yaml")
        ):
            extra.append(workflow_file)
    return extra


def setup_miri_crate(tmp_dir: pathlib.Path) -> pathlib.Path:
    crate_dir = tmp_dir / "miri_check"
    (crate_dir / "src").mkdir(parents=True, exist_ok=True)
    (crate_dir / "Cargo.toml").write_text(
        '[package]\nname = "miri_check"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    return crate_dir


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Rust code blocks, relative links, and len structure across the course."
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
        help="Repository root directory (defaults to parent of scripts/).",
    )
    parser.add_argument(
        "--miri",
        action="store_true",
        help="Run Miri (cargo +nightly miri) on self-contained positive unsafe blocks.",
    )
    parser.add_argument(
        "--miri-only",
        action="store_true",
        help="Skip standard rustc/link/structure checks and run only Miri checks.",
    )
    parser.add_argument(
        "--strict-source-urls",
        action="store_true",
        help="Require clickable https:// Markdown links in '**المصادر:**' across all level-* lessons.",
    )
    parser.add_argument(
        "--source-url-levels",
        default=DEFAULT_SOURCE_URL_LEVELS_STR,
        help=(
            "Comma-separated level prefixes or numbers to enforce clickable source URLs "
            "(default: level-01 through level-12)."
        ),
    )
    parser.add_argument(
        "--max-rust-block-lines",
        type=int,
        default=DEFAULT_MAX_RUST_BLOCK_LINES,
        help=(
            "Maximum allowed body lines per fenced Rust block in lessons "
            f"(default: {DEFAULT_MAX_RUST_BLOCK_LINES}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-consecutive-rust-lines",
        type=int,
        default=DEFAULT_MAX_CONSECUTIVE_RUST_LINES,
        help=(
            "Maximum allowed combined body lines across consecutive fenced Rust blocks "
            "in lessons separated by fewer than --min-interleaved-prose-lines substantive "
            f"prose lines (default: {DEFAULT_MAX_CONSECUTIVE_RUST_LINES}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--min-interleaved-prose-lines",
        type=int,
        default=DEFAULT_MIN_INTERLEAVED_PROSE_LINES,
        help=(
            "Minimum substantive non-empty prose lines required between adjacent fenced "
            "Rust blocks to reset a consecutive-block run "
            f"(default: {DEFAULT_MIN_INTERLEAVED_PROSE_LINES})."
        ),
    )
    parser.add_argument(
        "--max-readme-table-row-chars",
        type=int,
        default=DEFAULT_MAX_README_TABLE_ROW_CHARS,
        help=(
            "Maximum allowed characters per Markdown table row in README.md, examples/README.md, "
            f"and exercises/README.md (default: {DEFAULT_MAX_README_TABLE_ROW_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-lesson-table-row-chars",
        type=int,
        default=DEFAULT_MAX_LESSON_TABLE_ROW_CHARS,
        help=(
            "Maximum allowed characters per Markdown table row in level-*/*.md lessons and "
            f"level-*/README.md files (default: {DEFAULT_MAX_LESSON_TABLE_ROW_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print per-block verification results.",
    )
    args = parser.parse_args(argv)

    repo_root = args.root.resolve()
    doc_files, lesson_files = collect_markdown_files(repo_root)
    policy_extra_files = collect_policy_extra_files(repo_root)

    if not lesson_files and not doc_files:
        print(f"ERROR: no README.md or level-*/*.md files found under {repo_root}", file=sys.stderr)
        return 1

    all_files: List[pathlib.Path] = [*doc_files, *lesson_files]
    lesson_set = set(lesson_files)
    source_url_levels = parse_source_url_levels(args.source_url_levels)

    stats = Stats(
        files_checked=len(all_files),
        policy_files_checked=len(all_files) + len(policy_extra_files),
    )
    errors: List[str] = []
    heading_cache: Dict[pathlib.Path, Set[str]] = {}
    run_standard = not args.miri_only
    run_miri = args.miri or args.miri_only

    with tempfile.TemporaryDirectory(prefix="verify_course_") as tmp:
        tmp_dir = pathlib.Path(tmp)
        miri_crate_dir = setup_miri_crate(tmp_dir) if run_miri else None

        for md_file in all_files:
            text = md_file.read_text(encoding="utf-8")
            is_lesson = md_file in lesson_set

            if run_standard:
                verify_relative_links(
                    md_file,
                    text,
                    repo_root,
                    stats,
                    errors,
                    heading_cache=heading_cache,
                )
                verify_course_exclusions(md_file, text, repo_root, errors)
                verify_markdown_bold_delimiters(md_file, text, repo_root, errors)
                verify_heading_table_spacing(md_file, text, repo_root, errors)
                if is_lesson:
                    verify_len_structure(
                        md_file,
                        text,
                        repo_root,
                        errors,
                        strict_source_urls=args.strict_source_urls,
                        source_url_levels=source_url_levels,
                    )
                    verify_companion_crate_links(md_file, text, repo_root, errors)
                    verify_lesson_table_row_length(
                        md_file,
                        text,
                        repo_root,
                        errors,
                        max_chars=args.max_lesson_table_row_chars,
                    )
                else:
                    verify_readme_table_row_length(
                        md_file,
                        text,
                        repo_root,
                        errors,
                        max_chars=args.max_readme_table_row_chars,
                    )
                    verify_lesson_table_row_length(
                        md_file,
                        text,
                        repo_root,
                        errors,
                        max_chars=args.max_lesson_table_row_chars,
                    )

            all_blocks = extract_fenced_blocks(md_file, text, errors=errors, repo_root=repo_root)
            rust_blocks: List[CodeBlock] = []
            for block in all_blocks:
                tokens = block.info_tokens
                if not tokens or tokens[0] != "rust":
                    continue
                rust_blocks.append(block)
                if run_standard:
                    verify_rust_block(block, repo_root, tmp_dir, stats, errors, args.verbose)
                    if is_lesson:
                        verify_rust_block_length(
                            block,
                            repo_root,
                            errors,
                            max_lines=args.max_rust_block_lines,
                        )
                        verify_typestate_compliance(block, repo_root, errors)
                        verify_security_drift_guardrails(block, repo_root, errors)
                if run_miri and miri_crate_dir is not None:
                    verify_miri_block(block, repo_root, miri_crate_dir, stats, errors, args.verbose)

            if run_standard and is_lesson:
                verify_adjacent_fenced_blocks(
                    md_file,
                    text,
                    all_blocks,
                    repo_root,
                    errors,
                )
                verify_consecutive_rust_block_walls(
                    md_file,
                    text,
                    rust_blocks,
                    repo_root,
                    errors,
                    max_lines=args.max_consecutive_rust_lines,
                    min_prose_lines=args.min_interleaved_prose_lines,
                )

        if run_standard:
            for extra_file in policy_extra_files:
                extra_text = extra_file.read_text(encoding="utf-8")
                verify_course_exclusions(extra_file, extra_text, repo_root, errors)
                if extra_file.suffix == ".rs":
                    verify_rust_file_security_drift_guardrails(
                        extra_file, extra_text, repo_root, errors
                    )
            if (repo_root / "exercises").is_dir():
                verify_exercise_security_parity(repo_root, errors)
            verify_ci_example_parity(repo_root, errors)

    print("=== Course Verification Summary ===")
    print(f"Files scanned     : {stats.files_checked} ({len(lesson_files)} lessons)")
    if run_standard:
        print(
            f"Policy scanned    : {stats.policy_files_checked} files "
            "(Markdown + مصادر.txt + Cargo.toml + .rs + .sh + workflows)"
        )
        print(f"Positive blocks   : {stats.positive_ok} passed")
        print(f"Test blocks       : {stats.test_ok} passed")
        print(f"no_std lib blocks : {stats.nostd_lib_ok} passed")
        print(f"Near-miss blocks  : {stats.nearmiss_ok} failed as expected")
        print(f"Skipped blocks    : {stats.skipped} (external/tool/nightly/bare-metal)")
        print(f"Relative links    : {stats.links_checked} verified")
    if run_miri:
        print(f"Miri unsafe blocks: {stats.miri_ok} passed ({stats.miri_skipped} skipped)")

    if errors:
        print(f"\nFAILED with {len(errors)} error(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("PASSED: all course checks succeeded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
