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
