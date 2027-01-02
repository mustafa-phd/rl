"""Submodule `details_spacing` for `verifier.markdown_checks`.

Enforces blank-line isolation around HTML `<details>`, `</summary>`, and
`</details>` lines in course lessons and track READMEs so CommonMark/GFM
renderers reliably parse Markdown content inside collapsible blocks.
"""

from __future__ import annotations

import pathlib
from typing import List, Optional

from verifier.core import DETAILS_CLOSE_LINE_RE, DETAILS_OPEN_LINE_RE
from verifier.snapshot import (
    get_parsed_markdown_view_for_text,
    is_course_lesson_path,
    is_course_track_readme,
    snapshot_rel_posix,
)


def verify_details_spacing(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    rel_posix: Optional[str] = None,
) -> None:
    """Require blank lines before `<details>`, after `</summary>`, and before `</details>`."""
    rel_str = rel_posix or snapshot_rel_posix(file_path, repo_root)
    rel = pathlib.PurePosixPath(rel_str)
    if not (is_course_lesson_path(rel) or is_course_track_readme(rel)):
        return

    lines = text.splitlines()
    view = get_parsed_markdown_view_for_text(text)
    file_errors: List[str] = []

    for line_no, raw_line in view.non_fenced_lines:
        stripped = raw_line.strip()
        idx = line_no - 1

        if DETAILS_OPEN_LINE_RE.match(stripped):
            if idx > 0 and lines[idx - 1].strip() != "":
                file_errors.append(
                    f"{rel_str}:{line_no}: missing blank line before `<details>` tag; "
                    "insert an empty line so Markdown renderers isolate the HTML block"
                )

        if "</summary>" in stripped.lower():
            if idx + 1 < len(lines) and lines[idx + 1].strip() != "":
                file_errors.append(
                    f"{rel_str}:{line_no}: missing blank line after `</summary>` tag; "
                    "insert an empty line so inner Markdown parses reliably"
                )

        if DETAILS_CLOSE_LINE_RE.match(stripped):
            if idx > 0 and lines[idx - 1].strip() != "":
                file_errors.append(
                    f"{rel_str}:{line_no}: missing blank line before `</details>` tag; "
                    "insert an empty line before closing the collapsible block"
                )

    errors.extend(file_errors)
