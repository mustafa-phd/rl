"""Consolidated cross-package regex patterns shared across `scripts/verifier/`."""

from __future__ import annotations

import re

RUST_IDENT_WORD_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
RUST_IDENT_CAPTURE_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
DETAILS_CLOSE_TAG_RE = re.compile(r"</details\s*>", re.I)
H2_HEADING_PREFIX_RE = re.compile(r"^##\s+", re.M)
NUMBERED_H2_PREFIX_RE = re.compile(r"^##\s+(\d+)\.\s+")
ARABIC_CHAR_RE = re.compile(r"[\u0600-\u06FF]")
BACKTICK_SLUG_RE = re.compile(r"`([a-z][a-z0-9-]+)`")
BRACKETED_RS_FILE_RE = re.compile(r"\[([^\[\]\s]+\.rs)\]")
MOD_SEALED_OR_PRIVATE_RE = re.compile(r"\bmod\s+(?:sealed|private)\b")
MOD_SEALED_RE = re.compile(r"\bmod\s+sealed\b")
HTTP_URL_STRIP_RE = re.compile(r"https?://\S+")
INLINE_BACKTICK_SPAN_RE = re.compile(r"`([^`]*)`")
UNWRAP_DEK_CALL_RE = re.compile(r"\bunwrap_dek\s*\(")
NUMBERED_LIST_LINE_RE = re.compile(r"^\s*\d+\.\s+")
EXACT_ERROR_CODE_RE = re.compile(r"^E\d{4}$")
FN_OPEN_RECORD_RE = re.compile(r"\bfn\s+open_record\b")
TYPESTATE_LINT_ALLOW_RE = re.compile(r"//\s*typestate-lint:\s*allow\b", re.I)
PROPOSED_SOLUTION_DETAILS_RE = re.compile(
    r"<details(?:\s+open)?>\s*<summary>\s*الحل\s+المقترح\s*</summary>(.*?)</details>",
    re.S,
)
ARABIC_WORD_RE = re.compile(r"[\u0621-\u064A]{2,}")
FN_LOWER_NAME_RE = re.compile(r"\bfn\s+([a-z_][a-z0-9_]*)\b")
NONCE_WORD_RE = re.compile(r"\bnonce\b")
TRAIT_KEYWORD_RE = re.compile(r"\btrait\b")
WHERE_SELF_SIZED_RE = re.compile(r"\bwhere\s+Self\s*:\s*Sized\b")
HOW_TO_RUN_H2_RE = re.compile(r"^##\s+(?:الخطوة الأخيرة:\s*)?كيف تشغ[ّ]?ل", re.I)
VULNERABLE_DEMO_MARKER_RE = re.compile(
    r"^//\s*(?:\[(?:vulnerable|before-fix)\]|vulnerable-demo\b|❌)",
    re.IGNORECASE,
)
UNCODED_COMPILE_FAIL_RE = re.compile(r"^//\s*verify:\s*uncoded-compile-fail\b", re.IGNORECASE)
INNER_ATTR_LINE_RE = re.compile(r"^\s*#!\[")
CRATE_FEATURE_ATTR_RE = re.compile(r"^\s*#!\[feature\(", re.M)
NONEMPTY_BACKTICK_SPAN_RE = re.compile(r"`([^`]+)`")
DETAILS_OPEN_LINE_RE = re.compile(r"^\s*<details(?:\s|>)", re.IGNORECASE)
DETAILS_CLOSE_LINE_RE = re.compile(r"^\s*</details\s*>", re.IGNORECASE)
DETAILS_CLOSE_ONLY_LINE_RE = re.compile(r"^\s*</details\s*>\s*$", re.IGNORECASE)
DETAILS_OPEN_SEARCH_RE = re.compile(r"<\s*details\b", re.I)
CHALLENGE_H2_HEADING_RE = re.compile(r"^##\s+تحدي\b")
CHALLENGE_HEADING_RE = re.compile(r"^#{2,3}\s+تحد")
WALKTHROUGH_BOLD_HEADING_RE = re.compile(
    r"^\*\*(?:شرح\s+(?:الكود\s+)?خطوةً?\s+بخطوة|ما\s+يحدث\s+خطوةً?\s+خطوة|خطوةً?\s+بخطوة)\s*:\*\*"
)
CFG_FEATURE_ATTR_RE = re.compile(r"#\s*\[\s*cfg\s*\([^]]*\bfeature\s*=")
ASSERT_MACRO_RE = re.compile(r"\b(assert|assert_eq|assert_ne)\s*!\s*([(\[{])")
RUST_LINE_COMMENT_FULL_RE = re.compile(r"^\s*(///|//!|//)(.*)$")
RUST_LINE_COMMENT_TAIL_RE = re.compile(r"\s*//.*$")
DEAD_FALSE_BRANCH_RE = re.compile(r"\b(?:if|while)\s*(?:\(\s*)*false(?:\s*\))*\s*\{")
