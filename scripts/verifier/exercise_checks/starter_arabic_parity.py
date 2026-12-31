"""Submodule `starter_arabic_parity` for `verifier.exercise_checks`."""

from __future__ import annotations

import pathlib
import re
from typing import List, Tuple

from verifier.core.shared_patterns import ARABIC_CHAR_RE
from verifier.rust_audit import get_cfg_test_spans_via_audit, lex_rust2024_via_audit
from verifier.snapshot import (
    snapshot_is_dir,
    snapshot_iter_rs_entries,
    snapshot_read_text,
)

_TODO_MACRO_RE = re.compile(r"\btodo!\s*([(\[{])")
_CLOSING_DELIM = {"(": ")", "[": "]", "{": "}"}
_STARTER_ROOTS: Tuple[str, ...] = ("exercises", "capstones")


def _find_matching_delim(masked: str, open_idx: int, open_ch: str) -> int:
    """Return index of matching closing delimiter in `masked`, or -1 if unmatched."""
    close_ch = _CLOSING_DELIM[open_ch]
    depth = 0
    for idx in range(open_idx, len(masked)):
        ch = masked[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return idx
    return -1


def _offset_in_spans(offset: int, spans: Tuple[Tuple[int, int], ...]) -> bool:
    return any(start <= offset < end for start, end in spans)


def verify_starter_arabic_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Ensure every non-test `todo!(...)` starter stub under `exercises/*/src/` and `capstones/*/src/`
    contains Arabic guidance (`U+0600..=U+06FF`) instead of English-only placeholders."""
    for root_name in _STARTER_ROOTS:
        root_dir = repo_root / root_name
        if not snapshot_is_dir(root_dir):
            continue
        for rel_posix, rs_file in snapshot_iter_rs_entries(root_dir, repo_root):
            parts = pathlib.PurePosixPath(rel_posix).parts
            if len(parts) < 4 or parts[2] != "src":
                continue
            if rs_file.name.endswith("_tests.rs"):
                continue
            src = snapshot_read_text(rs_file)
            if "todo!" not in src:
                continue
            lex = lex_rust2024_via_audit(src)
            masked = lex.masked_code
            cfg_test_spans = tuple(get_cfg_test_spans_via_audit(src))
            for match in _TODO_MACRO_RE.finditer(masked):
                start = match.start()
                if _offset_in_spans(start, cfg_test_spans):
                    continue
                open_idx = match.start(1)
                close_idx = _find_matching_delim(masked, open_idx, match.group(1))
                if close_idx == -1:
                    continue
                args_raw = src[open_idx + 1 : close_idx]
                if not ARABIC_CHAR_RE.search(args_raw):
                    line_no = src.count("\n", 0, start) + 1
                    errors.append(
                        f"{rel_posix}:{line_no}: starter-arabic-parity lint: `todo!(...)` "
                        "starter stub must contain Arabic learner guidance (U+0600..=U+06FF)"
                    )
