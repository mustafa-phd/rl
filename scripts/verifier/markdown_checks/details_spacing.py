"""Submodule `details_spacing` for `verifier.markdown_checks`.

Enforces blank-line isolation around HTML `<details>`, `</summary>`, and
`</details>` lines in course lessons and track READMEs so CommonMark/GFM
renderers reliably parse Markdown content inside collapsible blocks.
"""

from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Optional

from verifier.snapshot import (
    get_parsed_markdown_view_for_text,
    is_course_lesson_path,
    is_course_track_readme,
    snapshot_rel_posix,
)

_DETAILS_OPEN_RE = re.compile(r"^<details(?:\s|>)", re.IGNORECASE)
_DETAILS_CLOSE_RE = re.compile(r"^</details\s*>", re.IGNORECASE)

# Frozen per-file baseline for pre-existing untouched lessons outside Level 6.
# Any new violation in any file (or any violation in Level 6 / clean files) fails.
_LEGACY_DETAILS_SPACING_BUDGET: Dict[str, int] = {
    "level-02-domain-and-abstractions/01-structs-enums-and-adts.md": 1,
    "level-02-domain-and-abstractions/02-generics-and-trait-bounds.md": 1,
    "level-02-domain-and-abstractions/03-associated-types-and-trait-objects.md": 1,
    "level-02-domain-and-abstractions/05-iterators-and-closures.md": 1,
    "level-02-domain-and-abstractions/06-typestate-and-invariants.md": 1,
    "level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md": 1,
    "level-02-domain-and-abstractions/07-collections-complexity-and-hashing.md": 1,
    "level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md": 1,
    "level-05-web-and-databases/01-web-apis-axum-hyper-reqwest.md": 1,
    "level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md": 2,
    "level-05-web-and-databases/01c-graphql-in-rust-and-security.md": 1,
    "level-05-web-and-databases/02-databases-sqlx-libsql-diesel.md": 1,
    "level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md": 1,
    "level-05-web-and-databases/03b-api-keys-and-modern-access-methods.md": 1,
    "level-05-web-and-databases/04-templates-uploads-and-sessions.md": 1,
    "level-05-web-and-databases/advanced-hardening.md": 1,
    "level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md": 1,
    "level-07-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md": 1,
    "level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md": 1,
    "level-07-unsafe-ffi-and-miri/04-custom-allocators-and-miri.md": 1,
    "level-07-unsafe-ffi-and-miri/05-sanitizers-tracing-and-core-dumps.md": 1,
    "level-07-unsafe-ffi-and-miri/06-rust-2024-edition-features.md": 1,
    "level-08-performance-profiling-simd/05-simd-parsers-bitmasks-and-branchless-scanners.md": 2,
    "level-10-os-nostd-and-ebpf/02b-embedded-hal-drivers.md": 1,
    "level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md": 9,
    "level-12-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md": 1,
    "principal-judgment/01-adr-writing.md": 2,
    "principal-judgment/02-tradeoff-analysis.md": 2,
    "principal-judgment/03-principal-code-review.md": 2,
    "principal-judgment/04-incident-postmortem.md": 2,
    "principal-judgment/05-slos-slis-and-error-budgets.md": 2,
    "principal-judgment/06-load-balancing-and-traffic-management.md": 2,
    "principal-judgment/07-capacity-planning-and-cms-scale-architecture.md": 2,
    "principal-judgment/08-principal-design-reviews-and-rfc-defense.md": 2,
}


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

        if _DETAILS_OPEN_RE.match(stripped):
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

        if _DETAILS_CLOSE_RE.match(stripped):
            if idx > 0 and lines[idx - 1].strip() != "":
                file_errors.append(
                    f"{rel_str}:{line_no}: missing blank line before `</details>` tag; "
                    "insert an empty line before closing the collapsible block"
                )

    budget = _LEGACY_DETAILS_SPACING_BUDGET.get(rel_str, 0)
    if len(file_errors) > budget:
        errors.extend(file_errors[budget:])
