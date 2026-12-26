"""Wave 8C Markdown pedagogy, uncompiled-snippet, and shared-primitive parity guardrails."""

from __future__ import annotations

import pathlib
import re
from typing import List, Optional, Sequence, Tuple

from verifier.core import (
    CodeBlock,
    _parse_workspace_members,
    classify_block,
    extract_fenced_blocks,
    strip_fenced_blocks_for_links,
)
from verifier.parsers import is_rust_fence_info
from verifier.snapshot import snapshot_read_text

from .short_fn_main import _OPTIONAL_APPENDIX_HEADING_RE, _compute_details_line_flags


_SYNTHETIC_FIXTURE_NAMES: frozenset[str] = frozenset({"99-demo.md", "99-ext-typestate.md"})

_ANALOGY_MARKER_RE = re.compile(
    r"\*\*(?:التشبيه(?:\s+(?:الملموس|الحسي))?|تشبيه\s+(?:حسي\s+واضح|ملموس(?:\s+وحدوده)?))\s*:\*\*"
)

_WALKTHROUGH_MARKER_RE = re.compile(
    r"\*\*(?:ما يحدث خطوة خطوة|شرح خطوةً? بخطوة|خطوةً? بخطوة)\s*:\*\*"
)

_WALKTHROUGH_STEP_LINE_RE = re.compile(r"^(?:\d+[.)]|[-*])\s+\S")

_NON_CORE_TEACHING_H2_RE = re.compile(
    r"^##\s+(?:توقّ?ع النتيجة|مثال عملي|لماذا يعمل هكذا|تحد[ٍّي]|تمرين|ملحق\s*:|قسم متقدم)"
)

_MIN_ANALOGY_PROSE_CHARS = 40

SHARED_PRIMITIVE_CRATES: Tuple[str, ...] = (
    "authority-primitives",
    "bounded-io-primitives",
    "checksum-primitives",
    "graphql-guard-primitives",
    "redact-primitives",
    "rl-alloc-counter",
    "rl-test-utils",
    "secret-primitives",
    "stack-buf-primitives",
    "token-primitives",
    "ttl-store",
)

_SHARED_PRIMITIVE_COUNT_RE = re.compile(r"(\d+)\s+حزمة\s+بدائيات\s+مشتركة")

_EXAMPLE_PRIMITIVE_REF_RE = re.compile(
    r"examples/([a-z0-9-]+-primitives|ttl-store|rl-alloc-counter|rl-test-utils)(?:[/`)\s]|$)"
)


def _count_walkthrough_steps(lines: Sequence[str], marker_line_1based: int) -> int:
    """Count consecutive numbered or bulleted steps immediately following a walkthrough marker."""
    marker_raw = lines[marker_line_1based - 1]
    marker_m = _WALKTHROUGH_MARKER_RE.search(marker_raw)
    if marker_m and marker_raw[marker_m.end() :].strip():
        return 0
    steps = 0
    for idx in range(marker_line_1based, len(lines)):
        stripped = lines[idx].strip()
        if not stripped:
            if steps > 0:
                break
            continue
        if stripped.startswith(("#", "```", "~~~")):
            break
        if _WALKTHROUGH_STEP_LINE_RE.match(stripped):
            steps += 1
        elif steps > 0:
            break
        else:
            break
    return steps


def _check_opening_analogy_and_walkthrough(
    rel_posix: str,
    lines: Sequence[str],
    non_fenced: Sequence[Tuple[int, str]],
    first_block: CodeBlock,
    errors: List[str],
) -> None:
    """Verify grounded `**التشبيه:**` before opening Rust snippet and walkthrough in opening section."""
    analogy_line: Optional[int] = None
    analogy_text = ""
    for line_no, raw_line in non_fenced:
        if line_no >= first_block.line_no:
            break
        m = _ANALOGY_MARKER_RE.search(raw_line)
        if m:
            analogy_line = line_no
            analogy_text = raw_line[m.end() :].strip()
            break

    if analogy_line is None:
        errors.append(
            f"{rel_posix}:{first_block.line_no}: four-step-pedagogy lint: missing grounded "
            "'**التشبيه:**' analogy before the opening Rust snippet"
        )
    else:
        # Include continuation lines in the same paragraph if the analogy wraps across lines.
        para_parts = [analogy_text] if analogy_text else []
        for idx in range(analogy_line, min(len(lines), first_block.line_no - 1)):
            st = lines[idx].strip()
            if not st or st.startswith(("#", "```", "~~~", "|", "---")):
                break
            para_parts.append(st)
        full_analogy = " ".join(para_parts).strip()
        if len(full_analogy) < _MIN_ANALOGY_PROSE_CHARS:
            errors.append(
                f"{rel_posix}:{analogy_line}: four-step-pedagogy lint: opening '**التشبيه:**' "
                f"analogy is too short ({len(full_analogy)} chars, min {_MIN_ANALOGY_PROSE_CHARS}); "
                "provide a grounded analogy with its conceptual boundary"
            )

    next_h2_line = next(
        (ln for ln, raw in non_fenced if ln > first_block.end_line and raw.startswith("## ")),
        len(lines) + 1,
    )
    has_opening_walkthrough = any(
        first_block.end_line < ln < next_h2_line and _WALKTHROUGH_MARKER_RE.search(raw)
        for ln, raw in non_fenced
    )
    if not has_opening_walkthrough:
        errors.append(
            f"{rel_posix}:{first_block.end_line}: four-step-pedagogy lint: opening Rust snippet "
            "is missing a '**ما يحدث خطوة خطوة:**' / '**شرح خطوةً بخطوة:**' walkthrough before "
            "the next '##' section"
        )


def verify_l5_l6_l11_analogy_and_walkthrough_guards(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce grounded `**التشبيه:**` analogies and multi-step walkthroughs across all 12 levels."""
    rel = file_path.relative_to(repo_root)
    if (
        len(rel.parts) != 2
        or rel.name == "README.md"
        or rel.suffix != ".md"
        or rel.name in _SYNTHETIC_FIXTURE_NAMES
        or not rel.parts[0].startswith("level-")
    ):
        return

    rel_posix = rel.as_posix()
    lines = text.splitlines()
    non_fenced = list(strip_fenced_blocks_for_links(text))
    rust_blocks = [
        b for b in extract_fenced_blocks(file_path, text) if is_rust_fence_info(b.info)
    ]

    if rust_blocks:
        _check_opening_analogy_and_walkthrough(
            rel_posix, lines, non_fenced, rust_blocks[0], errors
        )

    # Reject single-line or empty stub walkthroughs across the entire lesson.
    for line_no, raw_line in non_fenced:
        if _WALKTHROUGH_MARKER_RE.search(raw_line):
            step_count = _count_walkthrough_steps(lines, line_no)
            if step_count < 2:
                errors.append(
                    f"{rel_posix}:{line_no}: four-step-pedagogy lint: walkthrough has "
                    f"{step_count} step(s) (single-line stub); provide at least 2 numbered or "
                    "bulleted steps under '**ما يحدث خطوة خطوة:**' / '**شرح خطوةً بخطوة:**'"
                )

    # Verify every main-body core teaching `## ` section with positive Rust code has a walkthrough.
    appendix_line = next(
        (ln for ln, raw in non_fenced if _OPTIONAL_APPENDIX_HEADING_RE.match(raw)),
        None,
    )
    in_details = _compute_details_line_flags(lines)
    h2_entries = [
        (ln, raw)
        for ln, raw in non_fenced
        if raw.startswith("## ") and (appendix_line is None or ln < appendix_line)
    ]
    for idx_h, (h_ln, h_raw) in enumerate(h2_entries):
        if _NON_CORE_TEACHING_H2_RE.match(h_raw):
            continue
        next_h = (
            h2_entries[idx_h + 1][0]
            if idx_h + 1 < len(h2_entries)
            else (appendix_line or len(lines) + 1)
        )
        sec_positive_blocks = [
            b
            for b in rust_blocks
            if h_ln < b.line_no < next_h
            and not in_details.get(b.line_no, False)
            and classify_block(b)[0] not in ("compile_fail", "runtime_fail")
            and "// ❌" not in b.body
        ]
        if not sec_positive_blocks:
            continue
        first_pos = sec_positive_blocks[0]
        has_sec_walkthrough = any(
            first_pos.end_line < ln < next_h and _WALKTHROUGH_MARKER_RE.search(raw)
            for ln, raw in non_fenced
        )
        if not has_sec_walkthrough:
            errors.append(
                f"{rel_posix}:{first_pos.end_line}: four-step-pedagogy lint: core teaching "
                f"section at line {h_ln} has positive Rust snippet(s) without a multi-step "
                "'**ما يحدث خطوة خطوة:**' / '**شرح خطوةً بخطوة:**' walkthrough"
            )


def verify_no_uncompiled_ignore_or_no_run_regressions(
    file_path: pathlib.Path,
    rust_blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Prevent new `rust,ignore` or `rust,no_run` regressions on host-compilable lesson snippets."""
    rel = file_path.relative_to(repo_root)
    if (
        len(rel.parts) != 2
        or rel.name == "README.md"
        or rel.suffix != ".md"
        or rel.name in _SYNTHETIC_FIXTURE_NAMES
        or not rel.parts[0].startswith("level-")
    ):
        return
    rel_posix = rel.as_posix()
    for block in rust_blocks:
        lowered = {tok.lower() for tok in block.info_tokens}
        if "ignore" in lowered or "no_run" in lowered:
            bad_tags = ", ".join(sorted(lowered & {"ignore", "no_run"}))
            errors.append(
                f"{rel_posix}:{block.line_no}: uncompiled-snippet lint: lesson Rust fence uses "
                f"disallowed `{bad_tags}` tag (`{block.info}`); host-compilable snippets "
                "(including Aya eBPF via `aya_ebpf` shim and runnable `build.rs`) must compile "
                "without `ignore`/`no_run`"
            )


def verify_shared_primitive_crates_parity(
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Verify all 11 shared primitive crates exist under `examples/`, match root `README.md`,
    and resolve every `examples/<primitive>` reference across root `README.md` and lessons."""
    examples_dir = repo_root / "examples"
    root_readme = repo_root / "README.md"
    if not examples_dir.is_dir() or not root_readme.is_file():
        return

    manifest = examples_dir / "Cargo.toml"
    ws_members = set(_parse_workspace_members(manifest) or [])
    readme_text = snapshot_read_text(root_readme)

    check_full_inventory = manifest.is_file() and (
        "بدائيات مشتركة" in readme_text
        or any((examples_dir / c / "Cargo.toml").is_file() for c in SHARED_PRIMITIVE_CRATES)
    )
    if check_full_inventory:
        for crate_name in SHARED_PRIMITIVE_CRATES:
            crate_manifest = examples_dir / crate_name / "Cargo.toml"
            if not crate_manifest.is_file():
                errors.append(
                    f"examples/{crate_name}/Cargo.toml: shared-primitive-parity lint: required "
                    f"shared primitive crate `{crate_name}` is missing under `examples/`"
                )
            if ws_members and crate_name not in ws_members:
                errors.append(
                    f"examples/Cargo.toml: shared-primitive-parity lint: required shared primitive "
                    f"crate `{crate_name}` is missing from `[workspace] members`"
                )
            if f"examples/{crate_name}" not in readme_text:
                errors.append(
                    f"README.md: shared-primitive-parity lint: required shared primitive crate "
                    f"`examples/{crate_name}/` is not referenced in root `README.md`"
                )

    count_m = _SHARED_PRIMITIVE_COUNT_RE.search(readme_text)
    if count_m:
        declared = int(count_m.group(1))
        if declared != len(SHARED_PRIMITIVE_CRATES):
            errors.append(
                f"README.md: shared-primitive-parity lint: declared shared primitive crate count "
                f"({declared}) does not match expected {len(SHARED_PRIMITIVE_CRATES)} crates"
            )

    # Verify every shared-primitive reference in root README.md and level-*/*.md exists on disk.
    docs_to_scan: List[pathlib.Path] = [root_readme]
    for level_dir in sorted(repo_root.glob("level-*")):
        if not level_dir.is_dir():
            continue
        for md_file in sorted(level_dir.glob("*.md")):
            if md_file.is_file():
                docs_to_scan.append(md_file)

    for doc in docs_to_scan:
        rel_posix = doc.relative_to(repo_root).as_posix()
        doc_text = snapshot_read_text(doc)
        seen_missing: set[str] = set()
        for line_no, raw_line in strip_fenced_blocks_for_links(doc_text):
            for m in _EXAMPLE_PRIMITIVE_REF_RE.finditer(raw_line):
                ref_crate = m.group(1)
                if ref_crate in seen_missing:
                    continue
                if not (examples_dir / ref_crate / "Cargo.toml").is_file():
                    seen_missing.add(ref_crate)
                    errors.append(
                        f"{rel_posix}:{line_no}: shared-primitive-parity lint: referenced "
                        f"shared primitive crate `examples/{ref_crate}` does not exist under `examples/`"
                    )
