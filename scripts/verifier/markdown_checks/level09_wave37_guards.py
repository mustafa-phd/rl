"""Wave 37A anti-regression guards for Level 9 API parity, glosses, and English glossary columns."""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional, Tuple

from verifier.core import extract_fenced_blocks, strip_fenced_blocks_for_links
from verifier.core.shared_patterns import ARABIC_CHAR_RE
from verifier.markdown_checks.arabic_glossary_registry import (
    LEVEL09_GLOSSARY_TERMS,
    normalize_arabic_diacritics,
)
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import lex_rust2024_via_audit
from verifier.security_checks import is_vulnerable_demo_block
from verifier.snapshot import snapshot_rel_posix

_L09_01_REL = "level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md"
_L09_02B_REL = "level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md"
_L09_PREFIX = "level-09-networking-crypto-and-pqc/"

_ARABIC_GLOSS_WINDOW_RE = re.compile(r"[\u0600-\u06FF]{2,}")

# Wave 37A Level 9 technical terms that must have an inline Arabic gloss on first prose use.
_L09_REQUIRED_GLOSSED_TERMS: Tuple[str, ...] = (
    "DF",
    "CBOR",
    "OsRng",
    "GHASH",
    "x5c",
    "PRK",
)

# Standard loop-index identifiers exempt from the Level 9 descriptive-binding guard.
_ALLOWED_SINGLE_LETTER_INDICES = frozenset({"i", "j", "k"})

_SINGLE_LETTER_LET_RE = re.compile(r"\blet\s+(?:mut\s+)?([a-z])\s*(?::[^=;\n]+)?=")
_SINGLE_LETTER_FOR_RE = re.compile(r"\bfor\s+(?:&?\s*)?(?:mut\s+)?([a-z])\s+in\b")
_CLOSURE_PARAMS_RE = re.compile(r"(?:[(,=]|=>)\s*(?:move\s+)?\|([^|\n;{}]+)\|")
_CLOSURE_BINDING_RE = re.compile(r"(?:^|[,(\s])(?:&+\s*)?(?:mut\s+)?([a-z])(?=\s*(?:[,):]|$))")
_BINARY_OP_IN_BARS_RE = re.compile(r"(?:==|!=|\|\||>>|<<|\^|\+|[A-Za-z0-9_]\s*&&)")
_FN_SIG_PARAMS_RE = re.compile(r"\bfn\s+[A-Za-z_][A-Za-z0-9_]*(?:<[^>{}\n]*>)?\s*\(([^){}]*)\)")
_FN_PARAM_NAME_RE = re.compile(r"(?:^|,)\s*(?:mut\s+)?([a-z])\s*:")

# Stale single-letter bindings fixed in Lesson 9.2b (commit 91d0ec63).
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
    text: str,
    rel: str,
    errors: List[str],
) -> None:
    """Reject Arabic text duplicated inside the `المصطلح الإنجليزي` column of Markdown tables."""
    if "المصطلح الإنجليزي" not in text:
        return
    in_english_col_table = False
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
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
    """Return sorted single-letter non-index bindings (`let`/`for`/closure/fn param) in masked Rust."""
    found: set[str] = set()
    for pat in (_SINGLE_LETTER_LET_RE, _SINGLE_LETTER_FOR_RE):
        for match in pat.finditer(masked_rust):
            ident = match.group(1)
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
        for param_match in _FN_PARAM_NAME_RE.finditer(match.group(1)):
            ident = param_match.group(1)
            if ident not in _ALLOWED_SINGLE_LETTER_INDICES:
                found.add(ident)
    return sorted(found)


def verify_level09_wave37_parity_and_glosses(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Guard Level 9 crate-signature parity, descriptive bindings, Arabic term glosses,
    and clean English glossary columns (Wave 37A + Wave 38A)."""
    rel = rel_posix or snapshot_rel_posix(file_path, repo_root)
    _verify_english_glossary_column_no_arabic(text, rel, errors)

    if not rel.startswith(_L09_PREFIX) or rel.endswith("/README.md"):
        return

    prose_lines = strip_fenced_blocks_for_links(text)
    prose_only = "\n".join(line for _, line in prose_lines)
    for term in _L09_REQUIRED_GLOSSED_TERMS:
        pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(term)}(?![A-Za-z0-9_])")
        m = pat.search(prose_only)
        if m is None:
            continue
        win_start = max(0, m.start() - 150)
        win_end = min(len(prose_only), m.end() + 150)
        if not _ARABIC_GLOSS_WINDOW_RE.search(prose_only[win_start:win_end]):
            idx = prose_only.count("\n", 0, m.start())
            line_no = prose_lines[idx][0] if idx < len(prose_lines) else 1
            errors.append(
                f"{rel}:{line_no}: level09-term-gloss lint: first prose occurrence of `{term}` "
                "must include an inline Arabic gloss within 150 characters"
            )

    for spec in LEVEL09_GLOSSARY_TERMS:
        m = spec.pattern.search(prose_only)
        if m is None:
            continue
        win_start = max(0, m.start() - 160)
        win_end = min(len(prose_only), m.end() + 160)
        window = normalize_arabic_diacritics(prose_only[win_start:win_end])
        has_arabic = bool(_ARABIC_GLOSS_WINDOW_RE.search(window))
        has_stem = any(stem in window for stem in spec.gloss_stems)
        if not (has_arabic and has_stem):
            idx = prose_only.count("\n", 0, m.start())
            line_no = prose_lines[idx][0] if idx < len(prose_lines) else 1
            errors.append(
                f"{rel}:{line_no}: level09-term-gloss lint: first prose occurrence of "
                f"`{spec.term}` must include an inline Arabic gloss (e.g. `{spec.canonical_gloss}`)"
            )

    for block in extract_fenced_blocks(file_path, text, repo_root=repo_root):
        if not is_rust_fence_info(block.info) or is_vulnerable_demo_block(block):
            continue
        if "compile_fail" in {tok.lower() for tok in block.info_tokens}:
            continue
        masked = lex_rust2024_via_audit(block.body).masked_code
        bad_bindings = _find_disallowed_single_letter_bindings(masked)
        if bad_bindings:
            joined = ", ".join(f"`{name}`" for name in bad_bindings)
            errors.append(
                f"{rel}:{block.line_no}: level09-binding-clarity lint: replace single-letter "
                f"non-index Rust binding(s) {joined} with descriptive identifier(s)"
            )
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
