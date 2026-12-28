"""Wave 8C Markdown pedagogy, uncompiled-snippet, and shared-primitive parity guardrails."""

from __future__ import annotations

import os
import pathlib
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

from verifier.core import (
    CodeBlock,
    WALKTHROUGH_MARKER_RE,
    is_non_core_teaching_h2,
    parse_workspace_members,
    extract_fenced_blocks,
    strip_fenced_blocks_for_links,
)
from verifier.rust_audit import classify_block
from verifier.parsers import is_rust_fence_info
from verifier.snapshot import (
    TOMLDecodeError, is_course_lesson_path, is_course_track_dir, load_manifest,
    snapshot_read_text, snapshot_rel_posix,
)

from .short_fn_main import _OPTIONAL_APPENDIX_HEADING_RE, _compute_details_line_flags


_ANALOGY_MARKER_RE = re.compile(
    r"\*\*(?:التشبيه(?:\s+(?:الملموس|الحسي))?|تشبيه\s+(?:حسي\s+واضح|ملموس(?:\s+وحدوده)?))\s*:\*\*"
)

_WALKTHROUGH_STEP_LINE_RE = re.compile(r"^(?:\d+[.)]|[-*])\s+\S")

_APPENDIX_EXEMPT_H2_RE = re.compile(r"^##\s+(?:توقّ?ع النتيجة|تحد[ٍّي]|تمرين)")
_NON_TEACHING_H3_RE = re.compile(
    r"^###\s+(?:توقّ?ع\s+النتيجة|تحدّ?[ٍّي]\b|تمرين\b|تمارين\b|خطأ\s+شائع|الخلاصة|خلاصة|ملخّ?ص|المصادر)"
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

_LEVEL_PREFIX_RE = re.compile(r"^(level-\d+)-")

_EXERCISE_LEVEL_RE = re.compile(r"^ex-(\d+)-")

_SHARED_PRIMITIVE_SET: frozenset[str] = frozenset(SHARED_PRIMITIVE_CRATES)

_EXCLUDED_EXERCISE_CRATES: frozenset[str] = frozenset({"ex-guard-kit", "ex-guard-audit"})

_EXCLUDED_TEST_RS_NAMES: frozenset[str] = frozenset({"tests.rs", "unit_tests.rs"})


def _count_walkthrough_steps(lines: Sequence[str], marker_line_1based: int) -> int:
    """Count consecutive numbered or bulleted steps immediately following a walkthrough marker."""
    marker_raw = lines[marker_line_1based - 1]
    marker_m = WALKTHROUGH_MARKER_RE.search(marker_raw)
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


def _check_grounded_analogy(
    rel_posix: str,
    lines: Sequence[str],
    non_fenced: Sequence[Tuple[int, str]],
    start_after_line: int,
    target_block: CodeBlock,
    errors: List[str],
    *,
    section_line: Optional[int] = None,
) -> None:
    """Verify a grounded `**التشبيه:**` analogy appears in `(start_after_line, target_block.line_no)`."""
    analogy_line: Optional[int] = None
    analogy_text = ""
    for line_no, raw_line in non_fenced:
        if line_no <= start_after_line:
            continue
        if line_no >= target_block.line_no:
            break
        m = _ANALOGY_MARKER_RE.search(raw_line)
        if m:
            analogy_line = line_no
            analogy_text = raw_line[m.end() :].strip()
            break

    if analogy_line is None:
        if section_line is None:
            errors.append(
                f"{rel_posix}:{target_block.line_no}: four-step-pedagogy lint: missing grounded "
                "'**التشبيه:**' analogy before the opening Rust snippet"
            )
        else:
            errors.append(
                f"{rel_posix}:{target_block.line_no}: four-step-pedagogy lint: core teaching "
                f"section at line {section_line} is missing a grounded '**التشبيه:**' analogy "
                "before its first positive Rust snippet"
            )
        return

    para_parts = [analogy_text] if analogy_text else []
    for idx in range(analogy_line, min(len(lines), target_block.line_no - 1)):
        st = lines[idx].strip()
        if not st or st.startswith(("#", "```", "~~~", "|", "---")):
            break
        para_parts.append(st)
    full_analogy = " ".join(para_parts).strip()
    if len(full_analogy) < _MIN_ANALOGY_PROSE_CHARS:
        scope_label = (
            f"core teaching section (line {section_line}) '**التشبيه:**'"
            if section_line is not None
            else "opening '**التشبيه:**'"
        )
        errors.append(
            f"{rel_posix}:{analogy_line}: four-step-pedagogy lint: {scope_label} "
            f"analogy is too short ({len(full_analogy)} chars, min {_MIN_ANALOGY_PROSE_CHARS}); "
            "provide a grounded analogy with its conceptual boundary"
        )


def _check_opening_analogy_and_walkthrough(
    rel_posix: str,
    lines: Sequence[str],
    non_fenced: Sequence[Tuple[int, str]],
    first_block: CodeBlock,
    errors: List[str],
) -> None:
    """Verify grounded `**التشبيه:**` before opening Rust snippet and walkthrough in opening section."""
    _check_grounded_analogy(rel_posix, lines, non_fenced, 0, first_block, errors)

    next_h2_line = next(
        (ln for ln, raw in non_fenced if ln > first_block.end_line and raw.startswith("## ")),
        len(lines) + 1,
    )
    has_opening_walkthrough = any(
        first_block.end_line < ln < next_h2_line and WALKTHROUGH_MARKER_RE.search(raw)
        for ln, raw in non_fenced
    )
    if not has_opening_walkthrough:
        errors.append(
            f"{rel_posix}:{first_block.end_line}: four-step-pedagogy lint: opening Rust snippet "
            "is missing a '**ما يحدث خطوة خطوة:**' / '**شرح خطوةً بخطوة:**' walkthrough before "
            "the next '##' section"
        )


def _collect_positive_blocks(
    rust_blocks: Sequence[CodeBlock],
    start_ln: int,
    end_ln: int,
    in_details: Dict[int, bool],
) -> List[CodeBlock]:
    return [
        b
        for b in rust_blocks
        if start_ln < b.line_no < end_ln
        and not in_details.get(b.line_no, False)
        and classify_block(b)[0] not in ("compile_fail", "runtime_fail")
        and "// ❌" not in b.body
    ]


def _check_positive_block_walkthroughs(
    rel_posix: str,
    scope_label: str,
    h_ln: int,
    next_h: int,
    pos_blocks: Sequence[CodeBlock],
    non_fenced: Sequence[Tuple[int, str]],
    errors: List[str],
) -> None:
    for idx_b, blk in enumerate(pos_blocks):
        next_boundary = pos_blocks[idx_b + 1].line_no if idx_b + 1 < len(pos_blocks) else next_h
        if not any(
            blk.end_line < ln < next_boundary and WALKTHROUGH_MARKER_RE.search(raw)
            for ln, raw in non_fenced
        ):
            errors.append(
                f"{rel_posix}:{blk.end_line}: four-step-pedagogy lint: {scope_label} "
                f"section at line {h_ln} has positive Rust snippet at line {blk.line_no} "
                "without a multi-step '**ما يحدث خطوة خطوة:**' / '**شرح خطوةً بخطوة:**' "
                "walkthrough before the next positive block or heading"
            )


def verify_l5_l6_l11_analogy_and_walkthrough_guards(
    file_path: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Enforce grounded `**التشبيه:**` analogies and multi-step walkthroughs across all course tracks."""
    rel = pathlib.PurePosixPath(snapshot_rel_posix(file_path, repo_root))
    if not is_course_lesson_path(rel):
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
        if WALKTHROUGH_MARKER_RE.search(raw_line):
            step_count = _count_walkthrough_steps(lines, line_no)
            if step_count < 2:
                errors.append(
                    f"{rel_posix}:{line_no}: four-step-pedagogy lint: walkthrough has "
                    f"{step_count} step(s) (single-line stub); provide at least 2 numbered or "
                    "bulleted steps under '**ما يحدث خطوة خطوة:**' / '**شرح خطوةً بخطوة:**'"
                )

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
    first_rust_ln = rust_blocks[0].line_no if rust_blocks else None
    for idx_h, (h_ln, h_raw) in enumerate(h2_entries):
        next_h = (
            h2_entries[idx_h + 1][0]
            if idx_h + 1 < len(h2_entries)
            else (appendix_line or len(lines) + 1)
        )
        is_opening_section = first_rust_ln is not None and h_ln < first_rust_ln < next_h
        if is_non_core_teaching_h2(h_raw, is_opening_section=is_opening_section):
            continue
        sec_positive_blocks = _collect_positive_blocks(rust_blocks, h_ln, next_h, in_details)
        if not sec_positive_blocks:
            continue
        _check_grounded_analogy(
            rel_posix, lines, non_fenced, h_ln, sec_positive_blocks[0], errors, section_line=h_ln
        )
        _check_positive_block_walkthroughs(
            rel_posix, "core teaching", h_ln, next_h, sec_positive_blocks, non_fenced, errors
        )
        h3_entries = [(ln, raw) for ln, raw in non_fenced if h_ln < ln < next_h and raw.startswith("### ")]
        for idx_s, (s_ln, s_raw) in enumerate(h3_entries):
            if _NON_TEACHING_H3_RE.match(s_raw.strip()):
                continue
            next_s = h3_entries[idx_s + 1][0] if idx_s + 1 < len(h3_entries) else next_h
            sub_pos = _collect_positive_blocks(rust_blocks, s_ln, next_s, in_details)
            if sub_pos:
                _check_grounded_analogy(rel_posix, lines, non_fenced, s_ln, sub_pos[0], errors, section_line=s_ln)

    if appendix_line is not None:
        appendix_h2 = [
            (ln, raw) for ln, raw in non_fenced if raw.startswith("## ") and ln >= appendix_line
        ]
        for idx_a, (h_ln, h_raw) in enumerate(appendix_h2):
            if _APPENDIX_EXEMPT_H2_RE.match(h_raw):
                continue
            next_h = (
                appendix_h2[idx_a + 1][0] if idx_a + 1 < len(appendix_h2) else len(lines) + 1
            )
            app_pos_blocks = _collect_positive_blocks(rust_blocks, h_ln, next_h, in_details)
            _check_positive_block_walkthroughs(
                rel_posix, "appendix", h_ln, next_h, app_pos_blocks, non_fenced, errors
            )


def verify_no_uncompiled_ignore_or_no_run_regressions(
    file_path: pathlib.Path,
    rust_blocks: Sequence[CodeBlock],
    repo_root: pathlib.Path,
    errors: List[str],
) -> None:
    """Prevent new `rust,ignore` or `rust,no_run` regressions on host-compilable lesson snippets."""
    rel = pathlib.PurePosixPath(snapshot_rel_posix(file_path, repo_root))
    if not is_course_lesson_path(rel):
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
    ws_members = set(parse_workspace_members(manifest) or [])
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

    # Verify every shared-primitive reference in root README.md and track dirs exists on disk.
    docs_to_scan: List[pathlib.Path] = [root_readme]
    for level_dir in sorted(p for p in repo_root.iterdir() if p.is_dir() and is_course_track_dir(p.name)):
        for md_file in sorted(level_dir.glob("*.md")):
            if md_file.is_file():
                docs_to_scan.append(md_file)

    for doc in docs_to_scan:
        rel_posix = snapshot_rel_posix(doc, repo_root)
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

    level_prose = _collect_level_lesson_prose(repo_root)
    _verify_level_cargo_shared_crate_parity(examples_dir, level_prose, errors)
    verify_workspace_production_module_parity(repo_root, errors, _level_prose=level_prose)


def _extract_level_key(dir_name: str) -> Optional[str]:
    m = _LEVEL_PREFIX_RE.match(dir_name)
    return m.group(1) if m else None


def _collect_level_lesson_prose(repo_root: pathlib.Path) -> Dict[str, Tuple[str, str]]:
    """Map each `level-XX` key to `(level_dir_name, combined_non_fenced_lesson_text)`."""
    level_prose: Dict[str, Tuple[str, str]] = {}
    for level_dir in sorted(p for p in repo_root.iterdir() if p.is_dir() and is_course_track_dir(p.name)):
        lvl_key = _extract_level_key(level_dir.name)
        if not lvl_key:
            continue
        chunks: List[str] = []
        for md_file in sorted(level_dir.glob("*.md")):
            if not md_file.is_file() or md_file.name == "README.md":
                continue
            raw_text = snapshot_read_text(md_file)
            chunks.append("\n".join(line for _, line in strip_fenced_blocks_for_links(raw_text)))
        level_prose[lvl_key] = (level_dir.name, "\n".join(chunks))
    return level_prose


def _parse_cargo_shared_deps(manifest_path: pathlib.Path) -> Set[str]:
    """Return shared primitive crates declared in `[dependencies]` or `[dev-dependencies]`."""
    try:
        parsed = load_manifest(manifest_path)
    except (OSError, TOMLDecodeError):
        return set()
    found: Set[str] = set()
    for section in ("dependencies", "dev-dependencies"):
        table = parsed.get(section)
        if not isinstance(table, dict):
            continue
        for dep_key, dep_spec in table.items():
            pkg_name = (
                dep_spec.get("package", dep_key) if isinstance(dep_spec, dict) else dep_key
            )
            if pkg_name in _SHARED_PRIMITIVE_SET:
                found.add(pkg_name)
            elif dep_key in _SHARED_PRIMITIVE_SET:
                found.add(dep_key)
    return found


def _verify_level_cargo_shared_crate_parity(
    examples_dir: pathlib.Path,
    level_prose: Dict[str, Tuple[str, str]],
    errors: List[str],
) -> None:
    """Require each level's lessons to reference every shared primitive crate its examples depend on."""
    required_by_level: Dict[str, Dict[str, List[str]]] = {}
    for ex_dir in sorted(p for p in examples_dir.iterdir() if p.is_dir() and _extract_level_key(p.name) is not None):
        manifest = ex_dir / "Cargo.toml"
        lvl_key = _extract_level_key(ex_dir.name)
        if not manifest.is_file() or not lvl_key:
            continue
        for shared_crate in sorted(_parse_cargo_shared_deps(manifest)):
            required_by_level.setdefault(lvl_key, {}).setdefault(shared_crate, []).append(
                ex_dir.name
            )

    for lvl_key, crate_map in sorted(required_by_level.items()):
        lvl_name, prose = level_prose.get(lvl_key, (lvl_key, ""))
        for shared_crate, ex_crates in sorted(crate_map.items()):
            if f"examples/{shared_crate}" not in prose:
                dep_list = ", ".join(ex_crates)
                errors.append(
                    f"{lvl_name}/: shared-primitive-parity lint: `{dep_list}` depends on "
                    f"shared crate `{shared_crate}`, but no lesson in `{lvl_name}/` references "
                    f"`examples/{shared_crate}`"
                )


def _is_excluded_test_rs(rel_src_parts: Tuple[str, ...], filename: str) -> bool:
    """Return True for test-only Rust files under `examples/level-*/src/`."""
    if "tests" in rel_src_parts:
        return True
    return (
        filename in _EXCLUDED_TEST_RS_NAMES
        or filename.endswith("_tests.rs")
        or filename.startswith("tests_")
    )


def _iter_non_test_rs_files(src_dir: pathlib.Path, repo_root: pathlib.Path) -> List[str]:
    """Return sorted repo-relative POSIX paths of non-test `.rs` files under `src_dir`."""
    results: List[str] = []
    for dirpath, dirnames, filenames in os.walk(src_dir):
        dirnames[:] = sorted(d for d in dirnames if d != "tests")
        for fname in sorted(filenames):
            if not fname.endswith(".rs"):
                continue
            rs_path = pathlib.Path(dirpath) / fname
            if _is_excluded_test_rs(pathlib.PurePosixPath(snapshot_rel_posix(rs_path, src_dir)).parts, fname):
                continue
            results.append(snapshot_rel_posix(rs_path, repo_root))
    return results


def _collect_level_with_readme_and_guides_prose(
    repo_root: pathlib.Path,
    level_prose: Dict[str, Tuple[str, str]],
) -> Tuple[Dict[str, Tuple[str, str]], str]:
    """Return `(level_with_readme_prose, all_docs_prose)` combining lessons, level READMEs,
    and shared architecture guides."""
    level_with_readme: Dict[str, Tuple[str, str]] = {}
    all_chunks: List[str] = []
    for lvl_key, (lvl_name, lesson_text) in level_prose.items():
        chunks = [lesson_text]
        readme = repo_root / lvl_name / "README.md"
        if readme.is_file():
            readme_text = "\n".join(
                line for _, line in strip_fenced_blocks_for_links(snapshot_read_text(readme))
            )
            chunks.append(readme_text)
        joined = "\n".join(chunks)
        level_with_readme[lvl_key] = (lvl_name, joined)
        all_chunks.append(joined)
    for guide_dir_name in ("principal-judgment", "capstones"):
        guide_dir = repo_root / guide_dir_name
        if not guide_dir.is_dir():
            continue
        for md_file in sorted(guide_dir.glob("*.md")):
            if md_file.is_file():
                all_chunks.append(
                    "\n".join(
                        line
                        for _, line in strip_fenced_blocks_for_links(snapshot_read_text(md_file))
                    )
                )
    return level_with_readme, "\n".join(all_chunks)


def verify_workspace_production_module_parity(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    _level_prose: Optional[Dict[str, Tuple[str, str]]] = None,
) -> None:
    """Require every non-test `.rs` module under `examples/level-*/src/`,
    `exercises/ex-01..12/src/`, and shared primitive crates under `examples/` to be
    referenced in its owning level lessons/README or consuming architecture docs."""
    examples_dir = repo_root / "examples"
    exercises_dir = repo_root / "exercises"
    if not examples_dir.is_dir() and not exercises_dir.is_dir():
        return

    level_prose = _level_prose if _level_prose is not None else _collect_level_lesson_prose(repo_root)
    level_with_readme, all_docs_prose = _collect_level_with_readme_and_guides_prose(repo_root, level_prose)

    if examples_dir.is_dir():
        for ex_dir in sorted(p for p in examples_dir.iterdir() if p.is_dir() and _extract_level_key(p.name) is not None):
            src_dir = ex_dir / "src"
            lvl_key = _extract_level_key(ex_dir.name)
            if not src_dir.is_dir() or not lvl_key:
                continue
            lvl_name, prose = level_prose.get(lvl_key, (lvl_key, ""))
            for rel_posix in _iter_non_test_rs_files(src_dir, repo_root):
                if rel_posix not in prose:
                    errors.append(
                        f"{rel_posix}: workspace-module-parity lint: non-test production module "
                        f"`{rel_posix}` is not referenced in any lesson under `{lvl_name}/`"
                    )

        primitive_dirs: Set[pathlib.Path] = {
            examples_dir / c for c in SHARED_PRIMITIVE_CRATES if (examples_dir / c).is_dir()
        }
        primitive_dirs.update(p for p in examples_dir.glob("*-primitives") if p.is_dir())
        for prim_dir in sorted(primitive_dirs):
            src_dir = prim_dir / "src"
            if not src_dir.is_dir():
                continue
            for rel_posix in _iter_non_test_rs_files(src_dir, repo_root):
                if rel_posix not in all_docs_prose:
                    errors.append(
                        f"{rel_posix}: workspace-module-parity lint: shared primitive submodule "
                        f"`{rel_posix}` is not referenced in any consuming level lesson or "
                        "architecture guide"
                    )

    if exercises_dir.is_dir():
        for ex_dir in sorted(exercises_dir.glob("ex-*")):
            if not ex_dir.is_dir() or ex_dir.name in _EXCLUDED_EXERCISE_CRATES:
                continue
            m = _EXERCISE_LEVEL_RE.match(ex_dir.name)
            src_dir = ex_dir / "src"
            if not m or not src_dir.is_dir():
                continue
            lvl_key = f"level-{m.group(1)}"
            lvl_name, prose = level_with_readme.get(lvl_key, (lvl_key, ""))
            for rel_posix in _iter_non_test_rs_files(src_dir, repo_root):
                if rel_posix not in prose:
                    errors.append(
                        f"{rel_posix}: workspace-module-parity lint: non-test exercise module "
                        f"`{rel_posix}` is not referenced in `{lvl_name}/` lessons or `README.md`"
                    )
