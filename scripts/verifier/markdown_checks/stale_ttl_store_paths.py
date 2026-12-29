"""Markdown anti-regression guard for removed `ttl_store::` symbol paths."""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional

from verifier.snapshot import snapshot_rel_posix

_REMOVED_TTL_STORE_REPLACEMENTS: Dict[str, str] = {
    "IdempotencyStore": "idempotency_primitives::IdempotencyStore",
    "AuthIssuer": "session_primitives::SessionAuthIssuer / crate-local AuthIssuer",
    "SessionAuthIssuer": "session_primitives::SessionAuthIssuer",
}

_STALE_TTL_STORE_PATH_RE = re.compile(
    r"\bttl_store::(?:keyed::)?"
    r"(?:"
    r"(IdempotencyStore|AuthIssuer|SessionAuthIssuer)\b"
    r"|\{[^}\n]*\b(IdempotencyStore|AuthIssuer|SessionAuthIssuer)\b[^}\n]*\}"
    r")"
)


def verify_stale_ttl_store_paths(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Reject removed `ttl_store::` symbol paths in Markdown prose and fenced code blocks."""
    if "ttl_store::" not in text:
        return
    rel = rel_posix or snapshot_rel_posix(file_path, repo_root)
    for line_no, line in enumerate(text.splitlines(), start=1):
        if "ttl_store::" not in line:
            continue
        for match in _STALE_TTL_STORE_PATH_RE.finditer(line):
            symbol = match.group(1) or match.group(2)
            replacement = _REMOVED_TTL_STORE_REPLACEMENTS.get(symbol or "", "extracted primitive crate")
            errors.append(
                f"{rel}:{line_no}: stale-ttl-store-path lint: removed `ttl_store::` symbol "
                f"`{match.group(0)}`; use `{replacement}` instead"
            )
