"""Shared textual Rust scanning helpers for `verifier.security_checks`."""

from __future__ import annotations

from verifier.rust_audit import lex_rust2024_via_audit, strip_cfg_test_via_audit


def line_number_at(text: str, offset: int) -> int:
    """Return the 1-based line number of character `offset` in `text`."""
    return text.count("\n", 0, offset) + 1


def strip_comments_and_cfg_test(text: str) -> str:
    """Return `text` with `#[cfg(test)]` items and comments/literals masked out."""
    return lex_rust2024_via_audit(strip_cfg_test_via_audit(text)).masked_code


def is_doc_comment(comment_text: str) -> bool:
    """Return True if `comment_text` is a Rust doc comment (`///`, `//!`, `/**`, `/*!`)."""
    if comment_text.startswith(("///", "//!")):
        return not comment_text.startswith("////")
    if comment_text.startswith(("/**", "/*!")) and comment_text != "/**/":
        return not comment_text.startswith("/***")
    return False
