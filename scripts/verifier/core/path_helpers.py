"""Shared Rust test-path classification helpers for `verifier` subpackages."""

from __future__ import annotations


def is_test_file_name(name: str) -> bool:
    """Return True for dedicated Rust test module file names (`tests.rs`, `*_tests.rs`, `tests_*.rs`)."""
    return name == "tests.rs" or name.endswith("_tests.rs") or name.startswith("tests_")


def is_test_only_rs_path(rel_posix: str, *, include_test_dirs: bool = False) -> bool:
    """Return True for dedicated Rust test modules/files outside production sources.

    When `include_test_dirs` is True, also treats paths containing `tests` or
    `mini-cms-tests` directory components as test-only.
    """
    parts = rel_posix.split("/")
    if include_test_dirs and ("tests" in parts or "mini-cms-tests" in parts):
        return True
    base = parts[-1]
    if is_test_file_name(base):
        return True
    return any(part.endswith("_tests") for part in parts[:-1])
