"""Domain rule pack: Level 9 API parity, descriptive bindings, glosses, and glossary column guards."""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional, Tuple

from verifier.core.shared_patterns import ARABIC_CHAR_RE, ARABIC_WORD_RE
from verifier.markdown_checks.arabic_glossary_registry import (
    LEVEL09_GLOSSARY_TERMS,
    normalize_arabic_diacritics,
)
from verifier.markdown_checks.arabic_prose_coverage import _has_local_arabic_gloss
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import (
    lex_rust2024_via_audit,
    register_lex_prewarm_collector,
    strip_cfg_test_via_audit,
)
from verifier.security_checks import is_vulnerable_demo_block
from verifier.snapshot import (
    ParsedMarkdownDoc,
    RepoSnapshot,
    get_parsed_markdown_doc,
    is_course_lesson_path,
    snapshot_read_text,
    snapshot_rel_posix,
)

_L09_01_REL = "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md"
_L09_02B_REL = "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md"
_L09_PREFIX = "level-09-networking-crypto-and-pqc/"

_L09_REQUIRED_GLOSSED_TERMS: Tuple[str, ...] = (
    "DF",
    "CBOR",
    "OsRng",
    "GHASH",
    "x5c",
    "PRK",
)

_ALLOWED_SINGLE_LETTER_INDICES = frozenset({"i", "j", "k"})

_SINGLE_LETTER_LET_RE = re.compile(r"\blet\s+(?:mut\s+)?([a-z])\s*(?::[^=;\n]+)?=")
_LET_TUPLE_DESTRUCT_RE = re.compile(r"\blet\s+\(([^)\n;{}]+)\)\s*(?::[^=;\n]+)?=")
_SINGLE_LETTER_FOR_RE = re.compile(r"\bfor\s+(?:&+\s*)?(?:mut\s+)?([a-z])\s+in\b")
_FOR_TUPLE_DESTRUCT_RE = re.compile(r"\bfor\s+\(([^)\n;{}]+)\)\s+in\b")
_IF_WHILE_LET_RE = re.compile(r"\b(?:if|while)\s+let\s+([^=\n;{}]+)=")
_PATTERN_PAREN_INNER_RE = re.compile(r"\(([^()]+)\)")
_CLOSURE_PARAMS_RE = re.compile(r"(?:[(,=]|=>)\s*(?:move\s+)?\|([^|\n;{}]+)\|")
_CLOSURE_BINDING_RE = re.compile(r"(?:^|[,(\s{])(?:&+\s*)?(?:ref\s+)?(?:mut\s+)?([a-z])(?=\s*(?:[,):}]|$))")
_BINARY_OP_IN_BARS_RE = re.compile(r"(?:==|!=|\|\||>>|<<|\^|\+|[A-Za-z0-9_]\s*&&)")
_FN_SIG_PARAMS_RE = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)(?:<[^>{}\n]*>)?\s*\(([^){}]*)\)")
_FN_PARAM_NAME_RE = re.compile(r"(?:^|,)\s*(?:mut\s+)?([a-z])\s*:")
_FN_GENERIC_CLOSURE_PARAM_RE = re.compile(r"(?:^|,)\s*(?:mut\s+)?f\s*:\s*F\b")
_SINGLE_LETTER_MACRO_RULES_RE = re.compile(r"\bmacro_rules!\s+([a-z])\b")

_RUST_BINDING_CLARITY_ENFORCED_PREFIXES: Tuple[str, ...] = (
    "examples/level-09-fuzz/src/",
    "capstones/mini-cms-core/src/",
)
_RUST_BINDING_CLARITY_ENFORCED_FILES: frozenset[str] = frozenset({
    "examples/level-05-web-db/src/grpc_web.rs",
    "examples/level-05-web-db/src/rest_patterns.rs",
    "examples/level-05-web-db/src/web/prefix.rs",
    "examples/level-06-web-security/src/protocol/cache/path.rs",
    "examples/level-06-web-security/src/protocol/encoding.rs",
    "examples/level-06-web-security/src/protocol/smuggling.rs",
    "examples/level-08-performance/examples/profiling_workload.rs",
    "examples/level-09-crypto-pqc/src/aead/oneshot.rs",
    "examples/level-09-crypto-pqc/src/aead/primitives.rs",
    "examples/level-11-security/src/abi.rs",
    "examples/level-12-verification/formal/creusot_bounded_counter.rs",
    "examples/level-12-verification/formal/verus_ring_buffer.rs",
    "examples/level-12-verification/src/handshake.rs",
    "examples/level-12-verification/src/math_rle.rs",
    "examples/level-12-verification/src/protocol.rs",
    "examples/level-12-verification/src/tx.rs",
    "examples/level-20-network-edge/src/routing_dns_edge/edge_cache.rs",
    "examples/level-20-network-edge/src/rpc_mqtt/xmlrpc.rs",
    "examples/level-20-network-edge/src/zero_trust_security.rs",
    "exercises/ex-11-hardening/src/provenance.rs",
})
_RUST_DOCTEST_MODIFIER_TOKENS = frozenset({
    "rust", "no_run", "ignore", "should_panic", "compile_fail",
    "edition2015", "edition2018", "edition2021", "edition2024",
})

_L09_02B_STALE_SINGLE_LETTER_RES: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bfor\s+p\s+in\s+pieces\b"), "for p in pieces"),
    (re.compile(r"\|\s*acc\s*,\s*p\s*\|"), "|acc, p|"),
    (re.compile(r"\bfor\s+f\s+in\s+\[\s*kid\s*,\s*body\s*\]"), "for f in [kid, body]"),
    (re.compile(r"\blet\s+Some\s*\(\s*a\s*\)\s*=\s*encode_pae\b"), "let Some(a) = encode_pae"),
    (re.compile(r"\|\s*a\s*,\s*\(\s*&x\s*,\s*&y\s*\)\s*\|"), "|a, (&x, &y)|"),
)

_L09_SHADOW_FRAME_DECODER_RE = re.compile(r"\bpub\s+struct\s+FrameDecoder\b")
_L09_DRIFTED_EDDSA_ARG_RE = re.compile(r"\bSafeJwtHeader::eddsa\s*\(\s*[\"']")
_ENGLISH_GLOSSARY_HEADER_RE = re.compile(r"^\|\s*المصطلح\s+الإنجليزي\s*\|\s*المصطلح\s+العربي")


def _verify_english_glossary_column_no_arabic(
    doc: ParsedMarkdownDoc,
    rel: str,
    errors: List[str],
) -> None:
    """Reject Arabic text duplicated inside the `المصطلح الإنجليزي` column of Markdown tables."""
    if "المصطلح الإنجليزي" not in doc.text:
        return
    in_english_col_table = False
    for line_no, raw_line in enumerate(doc.lines, start=1):
        stripped = raw_line.strip()
        if _ENGLISH_GLOSSARY_HEADER_RE.match(stripped):
            in_english_col_table = True
            continue
        if not in_english_col_table:
            continue
        if not stripped.startswith("|"):
            in_english_col_table = False
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if not cells or all(set(c) <= {"-", ":", " "} for c in cells):
            continue
        first_col = cells[0]
        if ARABIC_CHAR_RE.search(first_col):
            errors.append(
                f"{rel}:{line_no}: glossary-english-col-arabic lint: English glossary column "
                f"must not duplicate Arabic text (`{first_col}`)"
            )


def _find_disallowed_single_letter_bindings(masked_rust: str) -> List[str]:
    """Return sorted single-letter non-index bindings (`let`/tuple/`for`/`if let`/closure/fn/`macro_rules!`)."""
    found: set[str] = set()
    for pat in (_SINGLE_LETTER_LET_RE, _SINGLE_LETTER_FOR_RE, _SINGLE_LETTER_MACRO_RULES_RE):
        for match in pat.finditer(masked_rust):
            ident = match.group(1)
            if ident not in _ALLOWED_SINGLE_LETTER_INDICES:
                found.add(ident)
    for pat in (_LET_TUPLE_DESTRUCT_RE, _FOR_TUPLE_DESTRUCT_RE):
        for match in pat.finditer(masked_rust):
            for param_match in _CLOSURE_BINDING_RE.finditer(match.group(1)):
                ident = param_match.group(1)
                if ident not in _ALLOWED_SINGLE_LETTER_INDICES:
                    found.add(ident)
    for match in _IF_WHILE_LET_RE.finditer(masked_rust):
        for inner in _PATTERN_PAREN_INNER_RE.findall(match.group(1)):
            for param_match in _CLOSURE_BINDING_RE.finditer(inner):
                ident = param_match.group(1)
                if ident not in _ALLOWED_SINGLE_LETTER_INDICES:
                    found.add(ident)
    for match in _CLOSURE_PARAMS_RE.finditer(masked_rust):
        params = match.group(1)
        if _BINARY_OP_IN_BARS_RE.search(params):
            continue
        for param_match in _CLOSURE_BINDING_RE.finditer(params):
            ident = param_match.group(1)
            if ident not in _ALLOWED_SINGLE_LETTER_INDICES:
                found.add(ident)
    for match in _FN_SIG_PARAMS_RE.finditer(masked_rust):
        fn_name, params = match.group(1), match.group(2)
        for param_match in _FN_PARAM_NAME_RE.finditer(params):
            ident = param_match.group(1)
            if fn_name == "fmt" and ident == "f" and "&mut" in params:
                continue
            if ident == "f" and _FN_GENERIC_CLOSURE_PARAM_RE.search(params):
                continue
            if ident not in _ALLOWED_SINGLE_LETTER_INDICES:
                found.add(ident)
    return sorted(found)


def _is_rust_doctest_fence_info(info: str) -> bool:
    stripped = info.strip()
    if not stripped or is_rust_fence_info(stripped):
        return True
    tokens = [tok.strip().lower() for tok in re.split(r"[\s,]+", stripped) if tok.strip()]
    return bool(tokens) and (
        tokens[0] in _RUST_DOCTEST_MODIFIER_TOKENS
        or any(tok in _RUST_DOCTEST_MODIFIER_TOKENS for tok in tokens)
    )


def _extract_rust_doctest_blocks(text: str) -> List[Tuple[int, str]]:
    """Extract fenced Rust doc-test bodies (with 1-based start line) from `///` and `//!` comments."""
    doc_lines: List[str] = []
    for raw_line in text.splitlines():
        stripped = raw_line.lstrip()
        if stripped.startswith(("///", "//!")):
            content = stripped[3:]
            doc_lines.append(content[1:] if content.startswith(" ") else content)
        else:
            doc_lines.append("")
    from verifier.snapshot import get_parsed_markdown_view_for_text
    view = get_parsed_markdown_view_for_text("\n".join(doc_lines))
    blocks: List[Tuple[int, str]] = []
    for start_line, _fence_len, info, body, _end_line in view.raw_fenced_blocks:
        if not _is_rust_doctest_fence_info(info):
            continue
        cleaned = "\n".join(
            ln[2:] if ln.startswith("# ") else ("" if ln == "#" else ln)
            for ln in body.splitlines()
        )
        if cleaned.strip():
            blocks.append((start_line, cleaned))
    return blocks


def verify_rust_file_binding_clarity(
    rs_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    enforce_all_paths: bool = False,
) -> None:
    """Enforce descriptive non-index Rust bindings in non-test `.rs` code and `///`/`//!` doc-tests."""
    rel = pathlib.PurePosixPath(rel_posix or snapshot_rel_posix(rs_file, repo_root))
    rel_str = rel.as_posix()
    if (
        "tests" in rel.parts
        or "drills" in rel.parts
        or rs_file.name == "tests.rs"
        or rs_file.name.endswith("_tests.rs")
        or rs_file.name.startswith("tests_")
    ):
        return
    if not enforce_all_paths and not (
        rel_str.startswith(_RUST_BINDING_CLARITY_ENFORCED_PREFIXES)
        or rel_str in _RUST_BINDING_CLARITY_ENFORCED_FILES
    ):
        return
    non_test_code = strip_cfg_test_via_audit(text)
    masked = lex_rust2024_via_audit(non_test_code).masked_code
    bad_bindings = _find_disallowed_single_letter_bindings(masked)
    if bad_bindings:
        joined = ", ".join(f"`{name}`" for name in bad_bindings)
        errors.append(
            f"{rel_str}: rust-binding-clarity lint: replace single-letter "
            f"non-index Rust binding(s) {joined} with descriptive identifier(s)"
        )
    for doc_line, doc_body in _extract_rust_doctest_blocks(non_test_code):
        doc_masked = lex_rust2024_via_audit(doc_body).masked_code
        doc_bad = _find_disallowed_single_letter_bindings(doc_masked)
        if doc_bad:
            joined = ", ".join(f"`{name}`" for name in doc_bad)
            errors.append(
                f"{rel_str}:{doc_line}: rust-binding-clarity lint: replace single-letter "
                f"non-index Rust doc-test binding(s) {joined} with descriptive identifier(s)"
            )


def _collect_binding_clarity_doctest_snippets(snapshot: RepoSnapshot) -> List[str]:
    snippets: List[str] = []
    for rs_file in snapshot.rs_files:
        rel_str = snapshot.rel_posix(rs_file) or ""
        parts = rel_str.split("/")
        if (
            "tests" in parts
            or "drills" in parts
            or rs_file.name == "tests.rs"
            or rs_file.name.endswith("_tests.rs")
            or rs_file.name.startswith("tests_")
        ):
            continue
        if not (
            rel_str.startswith(_RUST_BINDING_CLARITY_ENFORCED_PREFIXES)
            or rel_str in _RUST_BINDING_CLARITY_ENFORCED_FILES
        ):
            continue
        text = snapshot_read_text(rs_file)
        for _doc_line, doc_body in _extract_rust_doctest_blocks(text):
            if doc_body:
                snippets.append(doc_body)
    return snippets


register_lex_prewarm_collector(
    "parity_rules:rs_doctests", _collect_binding_clarity_doctest_snippets
)


def verify_global_binding_clarity(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
) -> None:
    """Enforce descriptive non-index Rust bindings, parameters, closures, and macros across all 13 levels."""
    rel = rel_posix or snapshot_rel_posix(file_path, repo_root)
    if not is_course_lesson_path(pathlib.PurePosixPath(rel)):
        return
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    lint_tag = "level09-binding-clarity" if rel.startswith(_L09_PREFIX) else "binding-clarity"
    for block in parsed.rust_blocks:
        masked = lex_rust2024_via_audit(block.body).masked_code
        bad_bindings = _find_disallowed_single_letter_bindings(masked)
        if bad_bindings:
            joined = ", ".join(f"`{name}`" for name in bad_bindings)
            errors.append(
                f"{rel}:{block.line_no}: {lint_tag} lint: replace single-letter "
                f"non-index Rust binding(s) {joined} with descriptive identifier(s)"
            )


def verify_level09_wave37_parity_and_glosses(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
    doc: Optional[ParsedMarkdownDoc] = None,
    check_bindings: bool = True,
) -> None:
    """Guard Level 9 crate-signature parity, descriptive bindings, Arabic term glosses,
    and clean English glossary columns."""
    rel = rel_posix or snapshot_rel_posix(file_path, repo_root)
    parsed = doc if doc is not None else get_parsed_markdown_doc(file_path, text)
    _verify_english_glossary_column_no_arabic(parsed, rel, errors)

    if not rel.startswith(_L09_PREFIX) or rel.endswith("/README.md"):
        return

    prose_lines = parsed.non_fenced_lines
    prose_only = "\n".join(line for _, line in prose_lines)
    for term in _L09_REQUIRED_GLOSSED_TERMS:
        pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(term)}(?![A-Za-z0-9_])")
        m = pat.search(prose_only)
        if m is None:
            continue
        if not _has_local_arabic_gloss(prose_only, m.start(), m.end()):
            idx = prose_only.count("\n", 0, m.start())
            line_no = prose_lines[idx][0] if idx < len(prose_lines) else 1
            errors.append(
                f"{rel}:{line_no}: level09-term-gloss lint: first prose occurrence of `{term}` "
                "must include an explicit local Arabic gloss"
            )

    for spec in LEVEL09_GLOSSARY_TERMS:
        m = spec.pattern.search(prose_only)
        if m is None:
            continue
        win_start = max(0, m.start() - 160)
        win_end = min(len(prose_only), m.end() + 160)
        window = normalize_arabic_diacritics(prose_only[win_start:win_end])
        has_arabic = bool(ARABIC_WORD_RE.search(window))
        has_stem = any(stem in window for stem in spec.gloss_stems)
        if not (has_arabic and has_stem):
            idx = prose_only.count("\n", 0, m.start())
            line_no = prose_lines[idx][0] if idx < len(prose_lines) else 1
            errors.append(
                f"{rel}:{line_no}: level09-term-gloss lint: first prose occurrence of "
                f"`{spec.term}` must include an inline Arabic gloss (e.g. `{spec.canonical_gloss}`)"
            )

    if check_bindings:
        verify_global_binding_clarity(file_path, text, repo_root, errors, rel_posix=rel, doc=parsed)

    for block in parsed.rust_blocks:
        if is_vulnerable_demo_block(block):
            continue
        if "compile_fail" in {tok.lower() for tok in block.info_tokens}:
            continue
        masked = lex_rust2024_via_audit(block.body).masked_code
        if rel == _L09_01_REL and _L09_SHADOW_FRAME_DECODER_RE.search(masked):
            errors.append(
                f"{rel}:{block.line_no}: level09-api-parity lint: Lesson 9.1 simplified inline "
                "decoder must use `MiniDecoder` (not shadow `pub struct FrameDecoder` from "
                "`examples/level-09-crypto-pqc/src/framing.rs`)"
            )
        if rel == _L09_02B_REL:
            if _L09_DRIFTED_EDDSA_ARG_RE.search(block.body):
                errors.append(
                    f"{rel}:{block.line_no}: level09-api-parity lint: `SafeJwtHeader::eddsa()` "
                    "takes zero arguments (chain `.with_kid(...)` to match `token-primitives`)"
                )
            for pat, label in _L09_02B_STALE_SINGLE_LETTER_RES:
                if pat.search(masked):
                    errors.append(
                        f"{rel}:{block.line_no}: level09-binding-clarity lint: replace stale "
                        f"single-letter binding `{label}` with a descriptive identifier"
                    )
