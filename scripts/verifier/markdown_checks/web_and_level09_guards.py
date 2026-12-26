"""Permanent anti-regression guards for Levels 5-6 (walkthrough & Axum-curl parity) and Level 9."""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional, Sequence, Set, Tuple
from verifier.core import (
    HARDENING_APPENDIX_HEADING_RE, CodeBlock, INLINE_CODE_RE, classify_block,
    extract_fenced_blocks, strip_fenced_blocks_for_links,
)
from verifier.parsers import is_rust_fence_info

from .short_fn_main import _OPTIONAL_APPENDIX_HEADING_RE


_WEB_PARITY_LEVELS: frozenset[str] = frozenset(
    {
        "level-05-web-and-databases",
        "level-06-web-and-application-security",
    }
)


_WALKTHROUGH_HEADER_RE = re.compile(
    r"^\*\*(?:شرح\s+(?:الكود\s+)?خطوةً?\s+بخطوة|ما\s+يحدث\s+خطوةً?\s+خطوة)\s*:\*\*"
)


_NUMBERED_LIST_ITEM_RE = re.compile(r"^\s*\d+\.\s+")


_NUMBERED_H2_RE = re.compile(r"^##\s+(\d+)\.\s+")


_RUST_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")


_WALKTHROUGH_ATTR_RE = re.compile(r"^#\[\s*(?:derive\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)|([A-Za-z_][A-Za-z0-9_]*))\s*\]$")


_WALKTHROUGH_CODE_EXPR_RE = re.compile(
    r"^(?:[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+(?:\([^)]*\))?"
    r"|[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?)+"
    r"|[A-Za-z_][A-Za-z0-9_]*\([^)]*\)"
    r"|[A-Z][a-z0-9_]+[A-Za-z0-9_]*)$"
)


_WALKTHROUGH_ERROR_CODE_RE = re.compile(r"^E\d{4}$")


_WALKTHROUGH_FILE_EXT_RE = re.compile(
    r"\.(?:rs|toml|c|h|md|sh|yml|yaml|json|txt)$",
    re.I,
)


_WALKTHROUGH_IGNORED_IDENTS: frozenset[str] = frozenset(
    {
        # Rust keywords, builtins, and common std/primitive types & traits
        "self", "Self", "await", "async", "fn", "let", "mut", "ref", "pub", "use",
        "impl", "struct", "enum", "trait", "type", "mod", "const", "static", "true",
        "false", "Ok", "Err", "Some", "None", "Option", "Result", "String", "Vec",
        "Box", "Arc", "str", "bool", "char", "usize", "isize", "u8", "u16", "u32",
        "u64", "u128", "i8", "i16", "i32", "i64", "i128", "f32", "f64",
        "Drop", "Copy", "Clone", "Default", "Debug", "Display", "From", "TryFrom",
        "FromStr", "Ord", "PartialOrd", "Eq", "PartialEq", "Hash", "Send", "Sync",
        "Unpin", "Sized", "Fn", "FnMut", "FnOnce", "Read", "Write", "Error",
        "Iterator", "Future", "Pin", "Rc", "RefCell", "Mutex", "RwLock", "Cell",
        "OnceLock", "Span", "Tuples", "Metavariable", "drop", "panicking", "thread",
        "ident", "to_string",
        # Prose / framework / protocol names frequently backticked in Arabic walkthroughs
        "Axum", "Tokio", "Tower", "Tonic", "Hyper", "Reqwest", "Diesel", "GraphQL",
        "Rust", "Cargo", "HTTP", "HTTPS", "JSON", "SQL", "TCP", "TLS", "gRPC",
        "REST", "HTML", "CORS", "CSRF", "SSRF", "XSS", "JWT", "OIDC", "OAuth",
        "PASETO", "MFA", "API", "URL", "URI", "IP", "IPv4", "IPv6", "DNS", "UTF",
        "Nadia", "Sara", "Order", "User",
    }
)


_HTTP_2XX_COMMENT_RE = re.compile(r"^#\s*HTTP/\d(?:\.\d)?\s+2\d\d\b")


_HTTP_HEADER_COMMENT_RE = re.compile(
    r"^#\s*(?:location|cache-control|content-type|content-length|set-cookie|"
    r"strict-transport-security|www-authenticate|etag|vary|x-[a-z0-9-]+)\s*:",
    re.I,
)


_ARABIC_CHAR_RE = re.compile(r"[\u0600-\u06FF]")


_RUST_DOUBLE_QUOTED_LIT_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


_RUST_FORMAT_LIT_RE = re.compile(r'\bformat!\s*\(\s*"((?:[^"\\]|\\.)*)"')


_FORMAT_PLACEHOLDER_RE = re.compile(r"\{[^{}]*\}")


_LEVEL_09_DIR_NAME = "level-09-networking-crypto-and-pqc"


_LEVEL_09_L2_FILENAME = "02-classical-crypto-constant-time-and-zeroize.md"


_LEVEL_09_TOKEN_LOANWORD_RE = re.compile(
    r"(?:^|[^\u0621-\u064A])(?:ال|لل|[وفبكل])?توكن(?:ات|ز)?(?=$|[^\u0621-\u064A])"
)


_LEVEL_09_TOKEN_QUOTE_ALLOW_RE = re.compile(
    r"(?://\s*❌|#\s*❌|لا\s+تستخدم|تجن[ّ]?ب|بدلًا?\s+من)"
)


_TOKEN_LOANWORD_LEGACY_CEILINGS: dict[str, int] = {
    # Non-increasing upper-bound ceiling for pre-existing locked lesson hit (cleaned in parallel PR).
    "level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md": 1,
}


_OPEN_RECORD_FN_RE = re.compile(r"\bfn\s+open_record\b")


def _extract_walkthrough_candidate_symbols(span: str) -> List[str]:
    """Extract concrete Rust identifier/method symbols from an inline backtick span."""
    s = span.strip()
    if not s or any(ch in s for ch in ('"', "'", "/", "?", "=", "-", "\n")):
        return []
    if _WALKTHROUGH_FILE_EXT_RE.search(s):
        return []
    m_attr = _WALKTHROUGH_ATTR_RE.match(s)
    if m_attr:
        sym = m_attr.group(1) or m_attr.group(2)
        return [sym] if sym and sym not in _WALKTHROUGH_IGNORED_IDENTS else []
    cleaned = s.rstrip("?!;,")
    # Strip trailing generic arguments like `Path<String>` -> `Path`
    cleaned = re.sub(r"<[^>]*>", "", cleaned)
    if not _WALKTHROUGH_CODE_EXPR_RE.match(cleaned):
        return []
    # Keep only the path/method chain identifiers (drop arguments inside `(...)`)
    no_args = re.sub(r"\([^)]*\)", "", cleaned)
    out: List[str] = []
    for ident in _RUST_IDENT_RE.findall(no_args):
        if (
            len(ident) <= 1
            or ident in _WALKTHROUGH_IGNORED_IDENTS
            or _WALKTHROUGH_ERROR_CODE_RE.match(ident)
        ):
            continue
        if ident not in out:
            out.append(ident)
    return out


def verify_opening_walkthrough_symbol_parity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify backticked Rust symbols in opening walkthroughs across all 12 levels exist in the opening Rust snippet(s)."""
    rel = file_path.relative_to(repo_root)
    if (
        len(rel.parts) != 2
        or not rel.parts[0].startswith("level-")
        or not re.match(r"^0\d", rel.name)
        or rel.suffix != ".md"
    ):
        return

    rel_posix = rel.as_posix()
    lines = text.splitlines()
    blocks = extract_fenced_blocks(file_path, text)
    rust_blocks = [b for b in blocks if is_rust_fence_info(b.info)]
    if not rust_blocks:
        return

    first_rust = rust_blocks[0]
    next_h2 = next(
        (
            i
            for i in range(first_rust.end_line + 1, len(lines) + 1)
            if lines[i - 1].startswith("## ")
        ),
        len(lines) + 1,
    )

    wt_start_ln: Optional[int] = None
    for ln_no in range(first_rust.end_line + 1, next_h2):
        if _WALKTHROUGH_HEADER_RE.match(lines[ln_no - 1].strip()):
            wt_start_ln = ln_no
            break
    if wt_start_ln is None:
        return

    preceding_rust = [
        b for b in rust_blocks if first_rust.line_no <= b.line_no < wt_start_ln
    ]
    if not preceding_rust:
        return

    code_idents: Set[str] = set()
    for blk in preceding_rust:
        code_idents.update(_RUST_IDENT_RE.findall(blk.body))

    for ln_no in range(wt_start_ln + 1, next_h2):
        raw = lines[ln_no - 1]
        if not raw.strip():
            continue
        if not _NUMBERED_LIST_ITEM_RE.match(raw):
            break
        for m in INLINE_CODE_RE.finditer(raw):
            span = m.group(0).strip("`")
            for sym in _extract_walkthrough_candidate_symbols(span):
                if sym not in code_idents:
                    errors.append(
                        f"{rel_posix}:{ln_no}: opening-walkthrough-parity lint: walkthrough "
                        f"references symbol `{sym}` (from `{span}`) which does not appear in "
                        "the preceding opening Rust snippet"
                    )


def _body_matches_axum_snippet(expected_body: str, rust_body: str) -> bool:
    """Return True if `expected_body` matches a string literal or `format!` template in `rust_body`."""
    for m in _RUST_DOUBLE_QUOTED_LIT_RE.finditer(rust_body):
        if expected_body in m.group(1):
            return True
    for m in _RUST_FORMAT_LIT_RE.finditer(rust_body):
        template = m.group(1)
        parts = _FORMAT_PLACEHOLDER_RE.split(template)
        if len(parts) > 1:
            pattern = ".*?".join(re.escape(p) for p in parts)
            if re.fullmatch(pattern, expected_body):
                return True
    return False


def _extract_expected_curl_2xx_bodies(curl_block: CodeBlock) -> List[Tuple[int, str]]:
    """Extract `(line_no, expected_body)` pairs following `# HTTP/1.1 2xx` comments in a curl block."""
    results: List[Tuple[int, str]] = []
    body_lines = curl_block.body.splitlines()
    i = 0
    while i < len(body_lines):
        st = body_lines[i].strip()
        if _HTTP_2XX_COMMENT_RE.match(st):
            j = i + 1
            while j < len(body_lines):
                nxt = body_lines[j].strip()
                if not nxt.startswith("#"):
                    break
                if _HTTP_HEADER_COMMENT_RE.match(nxt):
                    j += 1
                    continue
                payload = nxt[1:].strip()
                if (
                    payload
                    and not _ARABIC_CHAR_RE.search(payload)
                    and not re.match(r"^\d+\)", payload)
                    and not payload.startswith("HTTP/")
                ):
                    results.append((curl_block.line_no + 1 + j, payload))
                break
            i = j
        else:
            i += 1
    return results


def verify_axum_curl_response_parity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify expected HTTP 2xx body comments in companion `curl` blocks match the paired Axum Rust snippet."""
    rel = file_path.relative_to(repo_root)
    if (
        len(rel.parts) != 2
        or rel.parts[0] not in _WEB_PARITY_LEVELS
        or not re.match(r"^0\d", rel.name)
        or rel.suffix != ".md"
    ):
        return

    rel_posix = rel.as_posix()
    blocks: Sequence[CodeBlock] = extract_fenced_blocks(file_path, text)
    for idx, blk in enumerate(blocks):
        if not is_rust_fence_info(blk.info):
            continue
        if "axum" not in blk.body or "Router::new()" not in blk.body:
            continue
        companion_curl: Optional[CodeBlock] = None
        for nxt in blocks[idx + 1 : idx + 3]:
            if is_rust_fence_info(nxt.info):
                break
            if nxt.info_tokens and nxt.info_tokens[0] in ("bash", "sh", "shell") and "curl " in nxt.body:
                companion_curl = nxt
                break
        if companion_curl is None:
            continue
        for err_line_no, expected_body in _extract_expected_curl_2xx_bodies(companion_curl):
            if not _body_matches_axum_snippet(expected_body, blk.body):
                errors.append(
                    f"{rel_posix}:{err_line_no}: axum-curl-parity lint: companion `curl` "
                    f"expects response body `{expected_body}` not returned by the paired Axum "
                    f"snippet at line {blk.line_no}"
                )


_LEVEL_09_L1_FILENAME = "01-binary-protocols-and-zero-copy.md"
_LEVEL_09_L2B_FILENAME = "02b-cryptographic-token-security-jwt-paseto-oauth.md"
_LEVEL_09_L3_FILENAME = "03-quantum-threats-and-post-quantum-crypto.md"

_L09_HYBRID_BITWISE_OR_RE = re.compile(r"is_all_zero\([^)]*\)\s*\|\s*is_all_zero\(")
_L09_HYBRID_SHORT_CIRCUIT_RE = re.compile(r"is_all_zero\([^)]*\)\s*(?:&&|\|\|)\s*is_all_zero\(")


def _verify_level09_technical_details(
    rel: pathlib.Path,
    rel_posix: str,
    text: str,
    blocks: Sequence[CodeBlock],
    errors: List[str],
) -> None:
    """Enforce the 4 fixed Level 9 technical invariants (QUIC §14.1, OIDC at_hash/c_hash, PASETO scratch buf, hybrid KEM `|`)."""
    if rel.name == _LEVEL_09_L1_FILENAME:
        for req_tok, desc in (
            ("RFC 9000 §14.1", "QUIC RFC 9000 §14.1 initial packet overhead reference"),
            ("1472", "IPv4 QUIC max UDP payload ceiling (`1472`)"),
            ("1452", "IPv6 QUIC max UDP payload ceiling (`1452`)"),
        ):
            if req_tok not in text:
                errors.append(
                    f"{rel_posix}:1: level09-technical-parity lint: Lesson 9.1 is missing {desc}"
                )
    elif rel.name == _LEVEL_09_L2B_FILENAME:
        for req_tok, desc in (
            ("at_hash", "OIDC `at_hash` discussion"),
            ("c_hash", "OIDC `c_hash` discussion"),
            ("128-bit", "OIDC `128-bit` (SHA-256) half-hash width"),
            ("192-bit", "OIDC `192-bit` (SHA-384) half-hash width"),
            ("256-bit", "OIDC `256-bit` (SHA-512) half-hash width"),
            ("PasetoScratchBuf", "hybrid `PasetoScratchBuf` reference"),
        ):
            if req_tok not in text:
                errors.append(
                    f"{rel_posix}:1: level09-technical-parity lint: Lesson 9.2b is missing {desc}"
                )
        if "StackScratch` (`51 KiB`)" in text or "51 KiB" in text:
            errors.append(
                f"{rel_posix}:1: level09-technical-parity lint: Lesson 9.2b retains stale "
                "`51 KiB` `StackScratch` claim; document `PasetoScratchBuf` instead"
            )
    elif rel.name == _LEVEL_09_L3_FILENAME:
        hybrid_blocks = [
            b
            for b in blocks
            if is_rust_fence_info(b.info) and "fn assemble_hybrid_ikm(" in b.body
        ]
        if not hybrid_blocks:
            errors.append(
                f"{rel_posix}:1: level09-technical-parity lint: Lesson 9.3 is missing "
                "`assemble_hybrid_ikm` constant-time zero-secret check snippet"
            )
        else:
            for blk in hybrid_blocks:
                if _L09_HYBRID_SHORT_CIRCUIT_RE.search(blk.body) or not _L09_HYBRID_BITWISE_OR_RE.search(blk.body):
                    errors.append(
                        f"{rel_posix}:{blk.line_no}: level09-technical-parity lint: "
                        "`assemble_hybrid_ikm` must combine zero-secret checks with non-short-circuiting `|`"
                    )


def verify_level09_pedagogy_and_parity_guards(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce 12-level `توكن` terminology hygiene and Level 9 anti-regression guards:
    1. Ban the loanword `توكن` outside explicit anti-pattern/advisory quotes across all 12 levels.
    2. Every Level 9 numbered core section (`## N.`) has a positive compiling/command snippet and walkthrough.
    3. Verify `RecordIdTooLarge` is enforced in Lesson 9.2 appendix `open_record`.
    """
    rel = file_path.relative_to(repo_root)
    if (
        len(rel.parts) != 2
        or not rel.parts[0].startswith("level-")
        or not re.match(r"^0\d", rel.name)
        or rel.suffix != ".md"
    ):
        return

    rel_posix = rel.as_posix()
    prose_lines = list(strip_fenced_blocks_for_links(text))

    # 1. Ban loanword `توكن` across all 12 levels outside explicit anti-pattern/advisory quotes.
    token_hits = [
        line_no
        for line_no, raw_line in prose_lines
        if _LEVEL_09_TOKEN_LOANWORD_RE.search(raw_line)
        and not _LEVEL_09_TOKEN_QUOTE_ALLOW_RE.search(raw_line)
    ]
    ceiling = _TOKEN_LOANWORD_LEGACY_CEILINGS.get(rel_posix, 0)
    if len(token_hits) > ceiling:
        for line_no in token_hits[ceiling:]:
            errors.append(
                f"{rel_posix}:{line_no}: level09-terminology lint: loanword `توكن` is "
                "forbidden in course lessons; use `رمز المصادقة` / `رمز` (`Token`) instead"
            )

    if rel.parts[0] != _LEVEL_09_DIR_NAME:
        return

    lines = text.splitlines()
    blocks = extract_fenced_blocks(file_path, text)

    # 2. Every numbered core section (`## N.`) before appendix must have a positive snippet/command + walkthrough.
    appendix_line_no = next(
        (ln for ln, raw in prose_lines if _OPTIONAL_APPENDIX_HEADING_RE.match(raw)),
        len(lines) + 1,
    )
    h2_headings = [
        (ln, raw.strip())
        for ln, raw in prose_lines
        if raw.startswith("## ") and ln < appendix_line_no
    ]
    for idx_h, (h_ln, h_text) in enumerate(h2_headings):
        if not _NUMBERED_H2_RE.match(h_text):
            continue
        next_h = h2_headings[idx_h + 1][0] if idx_h + 1 < len(h2_headings) else appendix_line_no
        sec_blocks = [b for b in blocks if h_ln < b.line_no < next_h]
        has_pos_rust = any(
            is_rust_fence_info(b.info) and classify_block(b)[0] in ("positive", "positive_norun")
            for b in sec_blocks
        )
        has_cmd = any(
            bool(b.info_tokens) and b.info_tokens[0] in ("bash", "sh", "shell")
            for b in sec_blocks
        )
        if not (has_pos_rust or has_cmd):
            errors.append(
                f"{rel_posix}:{h_ln}: level09-section-snippet lint: numbered core section "
                f"`{h_text}` must include at least one positive Rust or command snippet"
            )
        has_walkthrough = any(
            _WALKTHROUGH_HEADER_RE.match(raw.strip())
            for ln, raw in prose_lines
            if h_ln < ln < next_h
        )
        if not has_walkthrough:
            errors.append(
                f"{rel_posix}:{h_ln}: level09-section-walkthrough lint: numbered core section "
                f"`{h_text}` must include a step-by-step walkthrough (`**شرح خطوةً بخطوة:**`)"
            )

    # 3. Lesson 9.2 appendix `open_record` must enforce `RecordIdTooLarge`.
    if rel.name == _LEVEL_09_L2_FILENAME:
        hardening_ln = next(
            (ln for ln, raw in prose_lines if HARDENING_APPENDIX_HEADING_RE.match(raw)),
            None,
        )
        appendix_open_record_blocks = [
            b
            for b in blocks
            if is_rust_fence_info(b.info)
            and hardening_ln is not None
            and b.line_no >= hardening_ln
            and _OPEN_RECORD_FN_RE.search(b.body)
        ]
        if not appendix_open_record_blocks:
            errors.append(
                f"{rel_posix}:1: level09-open-record-parity lint: Lesson 9.2 hardening appendix "
                "must define `open_record` enforcing `RecordIdTooLarge`"
            )
        elif not any("RecordIdTooLarge" in b.body for b in appendix_open_record_blocks):
            errors.append(
                f"{rel_posix}:{appendix_open_record_blocks[0].line_no}: "
                "level09-open-record-parity lint: Lesson 9.2 appendix `open_record` must enforce "
                "`RecordIdTooLarge` before KMS unwrap"
            )

    _verify_level09_technical_details(rel, rel_posix, text, blocks, errors)
