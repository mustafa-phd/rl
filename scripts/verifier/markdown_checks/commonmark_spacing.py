"""Submodule `commonmark_spacing` for `verifier.markdown_checks`.

Enforces CommonMark blank-line spacing across course lessons:
- Trailing blank line after `</summary>` (unless immediately followed by `</details>`).
- MD022: blank lines before and after ATX headings (`# ...` through `###### ...`).
- MD031: blank lines before and after top-level fenced code blocks (cleanly
  exempting blockquote-prefixed and list-indented fences, HTML wrappers, and
  HTML comments such as `<!-- verify: ... -->`).
"""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional

from verifier.core import MARKDOWN_HEADING_RE
from verifier.snapshot import (
    get_active_snapshot,
    is_course_lesson_path,
    snapshot_rel_posix,
)

_ANY_FENCE_RE = re.compile(r"^(\s*(?:>\s*)*)(`{3,}|~{3,})")
_DETAILS_CLOSE_RE = re.compile(r"^\s*</details\s*>\s*$", re.IGNORECASE)
_HTML_WRAPPER_RE = re.compile(
    r"^\s*(?:</?(?:details|summary)(?:\s[^>]*)?>|<details(?:\s[^>]*)?>\s*<summary(?:\s[^>]*)?>.*</summary>)\s*$",
    re.IGNORECASE,
)
_HTML_COMMENT_RE = re.compile(r"^\s*<!--.*-->\s*$")

# Frozen per-file baseline for pre-existing untouched lessons outside the Wave 42
# restoration scope. Any new MD022/MD031 violation in any file fails immediately,
# and `</summary>` violations have zero budget everywhere.
_LEGACY_MD022_MD031_BUDGET: Dict[str, int] = {
    "level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md": 2,
    "level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md": 1,
    "level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md": 2,
}


def _is_exempt_adjacent(line: str) -> bool:
    return (
        line.strip() == ""
        or _HTML_WRAPPER_RE.match(line) is not None
        or _HTML_COMMENT_RE.match(line) is not None
    )


def verify_commonmark_spacing(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Enforce `</summary>`, MD022 heading, and MD031 top-level code-fence spacing."""
    rel_str = rel_posix or (
        _s.rel_posix(file_path)
        if (_s := get_active_snapshot(repo_root)) is not None
        else snapshot_rel_posix(file_path, repo_root)
    )
    rel = pathlib.PurePosixPath(rel_str)
    if not is_course_lesson_path(rel):
        return

    lines = text.splitlines()
    n = len(lines)
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_is_top = False

    summary_errors: List[str] = []
    md_errors: List[str] = []

    for idx, line in enumerate(lines):
        line_no = idx + 1
        m_fence = _ANY_FENCE_RE.match(line)
        if m_fence:
            prefix, tok = m_fence.group(1), m_fence.group(2)
            if not in_fence:
                is_top = prefix == ""
                in_fence = True
                fence_char = tok[0]
                fence_len = len(tok)
                fence_is_top = is_top
                if is_top and idx > 0 and not _is_exempt_adjacent(lines[idx - 1]):
                    md_errors.append(
                        f"{rel_str}:{line_no}: commonmark-spacing (MD031): missing blank line "
                        "before fenced code block"
                    )
                continue
            if (
                tok[0] == fence_char
                and len(tok) >= fence_len
                and re.match(
                    r"^\s*(?:>\s*)*" + re.escape(tok[0]) + r"{" + str(fence_len) + r",}\s*$",
                    line,
                )
            ):
                was_top = fence_is_top
                in_fence = False
                fence_is_top = False
                if was_top and idx + 1 < n and not _is_exempt_adjacent(lines[idx + 1]):
                    md_errors.append(
                        f"{rel_str}:{line_no}: commonmark-spacing (MD031): missing blank line "
                        "after fenced code block"
                    )
                continue

        if in_fence:
            continue

        stripped = line.strip()
        if "</summary>" in stripped.lower():
            if idx + 1 < n:
                nxt = lines[idx + 1]
                if nxt.strip() != "" and not _DETAILS_CLOSE_RE.match(nxt):
                    summary_errors.append(
                        f"{rel_str}:{line_no}: commonmark-spacing: missing blank line after "
                        "`</summary>` tag; insert an empty line so CommonMark parses inner Markdown"
                    )

        if MARKDOWN_HEADING_RE.match(line):
            if idx > 0 and not _is_exempt_adjacent(lines[idx - 1]):
                md_errors.append(
                    f"{rel_str}:{line_no}: commonmark-spacing (MD022): missing blank line "
                    f"before heading '{stripped}'"
                )
            if idx + 1 < n and not _is_exempt_adjacent(lines[idx + 1]):
                md_errors.append(
                    f"{rel_str}:{line_no}: commonmark-spacing (MD022): missing blank line "
                    f"after heading '{stripped}'"
                )

    # `</summary>` violations are never budgeted.
    errors.extend(summary_errors)

    budget = _LEGACY_MD022_MD031_BUDGET.get(rel_str, 0)
    if len(md_errors) > budget:
        errors.extend(md_errors[budget:])
