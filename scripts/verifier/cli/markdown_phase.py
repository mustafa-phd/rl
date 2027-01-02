"""Per-file Markdown and fenced-block verification phase for the CLI."""

from __future__ import annotations

import argparse
import concurrent.futures
import multiprocessing
import os
import pathlib
from types import MappingProxyType
from typing import Dict, List, Mapping, Optional, Set, Tuple

from verifier.cargo_checks import (
    CrateSymbolIndex,
    WorkspaceCargoCatalog,
    get_example_crate_symbols,
    get_exercise_crate_symbols,
    verify_fenced_c_blocks,
    verify_miri_block,
    verify_toml_block_split_debuginfo,
)
from verifier.core import (
    REQUIRED_WORKSPACE_EDITION,
    CodeBlock,
    Stats,
    find_disallowed_block_editions,
    find_redundant_block_editions,
)
from verifier.markdown_checks import (
    MarkdownRuleContext,
    dispatch_markdown_rules,
    extract_markdown_heading_slugs,
    verify_adjacent_fenced_blocks,
    verify_arabic_heading_sequence,
    verify_consecutive_rust_block_walls,
    verify_external_snippet_hygiene,
    verify_glossary_registry_parity,
    verify_lesson_code_block_governance,
    verify_lesson_rust_line_lengths,
    verify_main_flow_internal_crate_leak,
    verify_no_uncompiled_ignore_or_no_run_regressions,
    verify_roadmap_symbol_sync,
    verify_rust_block_length,
)
from verifier.rust_audit.crate_id_for import predecode_snapshot_symbol_indexes
from verifier.rust_audit.lex_rust2024_via import detach_inherited_audit_workers
from verifier.security_checks import (
    verify_concurrency_limit_per_route_guardrail,
    verify_duplicate_ct_eq_definitions,
    verify_no_hardcoded_past_clock_timestamps,
    verify_security_drift_guardrails,
    verify_typestate_compliance,
)
from verifier.snapshot import (
    RepoSnapshot,
    get_active_snapshot,
    get_parsed_markdown_doc,
    is_course_track_dir,
    is_extended_teaching_markdown_path,
    snapshot_is_dir,
    snapshot_iterdir,
    snapshot_read_text,
    snapshot_rel_posix,
)


def _verify_single_markdown_file(
    md_file: pathlib.Path,
    lesson_set: Set[pathlib.Path],
    repo_root: pathlib.Path,
    args: argparse.Namespace,
    run_standard: bool,
    run_miri: bool,
    miri_crate_dir: Optional[pathlib.Path],
    source_url_levels: Set[str],
    stats: Stats,
    errors: List[str],
    heading_cache: Mapping[pathlib.Path, Set[str]],
    ws_cargo_catalog: WorkspaceCargoCatalog,
    crate_features_map: Dict[str, Set[str]],
    exercise_symbol_cache: Mapping[str, CrateSymbolIndex],
    example_symbol_cache: Mapping[str, CrateSymbolIndex],
    active_snap: object,
) -> List[CodeBlock]:
    pending_rust_blocks: List[CodeBlock] = []
    effective_max_rust_lines = args.max_rust_block_lines
    if active_snap is not None:
        doc = active_snap.get_parsed_markdown(md_file)  # type: ignore[attr-defined]
        text = doc.text
        rel_md_posix = active_snap.rel_posix(md_file)  # type: ignore[attr-defined]
    else:
        text = snapshot_read_text(md_file)
        doc = get_parsed_markdown_doc(md_file, text)
        rel_md_posix = snapshot_rel_posix(md_file, repo_root)
    is_lesson = md_file in lesson_set
    rel_md = pathlib.PurePosixPath(rel_md_posix)
    is_extended_teaching = is_lesson or is_extended_teaching_markdown_path(rel_md)
    if run_standard:
        dispatch_markdown_rules(
            MarkdownRuleContext(
                doc=doc,
                md_file=md_file,
                text=text,
                rel_md_posix=rel_md_posix,
                is_lesson=is_lesson,
                is_extended_teaching=is_extended_teaching,
                repo_root=repo_root,
                args=args,
                source_url_levels=source_url_levels,
                stats=stats,
                errors=errors,
                heading_cache=heading_cache,
                ws_cargo_catalog=ws_cargo_catalog,
                crate_features_map=crate_features_map,
                exercise_symbol_cache=exercise_symbol_cache,
                example_symbol_cache=example_symbol_cache,
            )
        )

    if doc.unclosed_fence_start is not None:
        errors.append(f"{rel_md_posix}:{doc.unclosed_fence_start}: unclosed fenced code block")

    all_blocks = list(doc.code_blocks)
    rust_blocks = list(doc.rust_blocks)
    for block in rust_blocks:
        if run_standard:
            if not args.skip_compile:
                pending_rust_blocks.append(block)
            else:
                block_loc = f"{rel_md_posix}:{block.line_no}"
                disallowed = find_disallowed_block_editions(block)
                if disallowed:
                    errors.append(
                        f"{block_loc}: disallowed legacy Rust edition fence tag(s) "
                        f"{disallowed}; only Rust {REQUIRED_WORKSPACE_EDITION} is supported"
                    )
                redundant = find_redundant_block_editions(block)
                if redundant:
                    errors.append(
                        f"{block_loc}: redundant Rust edition fence tag(s) "
                        f"{redundant}; use plain ```rust fences because "
                        f"Rust {REQUIRED_WORKSPACE_EDITION} is the sole course edition"
                    )
            if is_lesson:
                verify_rust_block_length(
                    block, repo_root, errors, max_lines=effective_max_rust_lines
                )
                verify_typestate_compliance(block, repo_root, errors)
                verify_security_drift_guardrails(block, repo_root, errors)
                verify_no_hardcoded_past_clock_timestamps(block, repo_root, errors)
                verify_concurrency_limit_per_route_guardrail(block, repo_root, errors)
            else:
                if is_extended_teaching:
                    verify_rust_block_length(
                        block, repo_root, errors, max_lines=effective_max_rust_lines
                    )
                if rel_md.parts and is_course_track_dir(rel_md.parts[0]):
                    verify_security_drift_guardrails(block, repo_root, errors)
        if run_miri and miri_crate_dir is not None:
            verify_miri_block(
                block, repo_root, miri_crate_dir, stats, errors, args.verbose
            )

    if run_standard:
        if not args.skip_compile:
            verify_fenced_c_blocks(
                md_file, text, all_blocks, repo_root, errors, verbose=args.verbose,
                rel_posix=rel_md_posix,
            )
        verify_external_snippet_hygiene(md_file, rust_blocks, repo_root, errors, rel_posix=rel_md_posix)
        verify_toml_block_split_debuginfo(md_file, all_blocks, repo_root, errors, rel_posix=rel_md_posix)
    if run_standard and is_lesson:
        verify_lesson_code_block_governance(md_file, text, rust_blocks, repo_root, errors, rel_posix=rel_md_posix)
        verify_no_uncompiled_ignore_or_no_run_regressions(
            md_file, rust_blocks, repo_root, errors, rel_posix=rel_md_posix,
        )
        verify_duplicate_ct_eq_definitions(md_file, rust_blocks, repo_root, errors, rel_posix=rel_md_posix)
    if run_standard and is_extended_teaching:
        verify_roadmap_symbol_sync(md_file, text, repo_root, errors, rel_posix=rel_md_posix, doc=doc)
        verify_arabic_heading_sequence(md_file, text, repo_root, errors, rel_posix=rel_md_posix, doc=doc)
        verify_main_flow_internal_crate_leak(
            md_file, text, repo_root, errors, rel_posix=rel_md_posix, doc=doc,
        )
        verify_adjacent_fenced_blocks(md_file, text, all_blocks, repo_root, errors, rel_posix=rel_md_posix)
        verify_consecutive_rust_block_walls(
            md_file, text, rust_blocks, repo_root, errors,
            max_lines=args.max_consecutive_rust_lines,
            min_prose_lines=args.min_interleaved_prose_lines,
            rel_posix=rel_md_posix,
        )
        verify_lesson_rust_line_lengths(
            md_file, rust_blocks, repo_root, errors, max_chars=args.max_rust_line_chars,
            rel_posix=rel_md_posix,
        )
    return pending_rust_blocks


_FORK_MD_CTX: Optional[Tuple[object, ...]] = None


def _parse_md_and_headings(
    active_snap: RepoSnapshot, md_path: pathlib.Path
) -> Tuple[pathlib.Path, Set[str]]:
    doc = active_snap.get_parsed_markdown(md_path)
    return md_path, extract_markdown_heading_slugs(doc.text)


def _prepopulate_pre_fork_caches(
    active_snap: RepoSnapshot,
    repo_root: pathlib.Path,
    heading_cache: Dict[pathlib.Path, Set[str]],
    exercise_symbol_cache: Dict[str, CrateSymbolIndex],
    example_symbol_cache: Dict[str, CrateSymbolIndex],
) -> None:
    """Populate Markdown docs, heading slugs (in parallel), crate symbol caches, and decoded symbol indexes before fork()."""
    md_to_compute = [p for p in active_snap.md_files if p not in heading_cache]
    workers = min(max(1, os.cpu_count() or 1), max(1, len(md_to_compute)))
    if workers > 1 and len(md_to_compute) >= 8:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            for md_path, slugs in executor.map(
                lambda p: _parse_md_and_headings(active_snap, p), md_to_compute
            ):
                heading_cache[md_path] = slugs
    else:
        for md_path in active_snap.md_files:
            doc = active_snap.get_parsed_markdown(md_path)
            if md_path not in heading_cache:
                heading_cache[md_path] = extract_markdown_heading_slugs(doc.text)

    examples_dir = repo_root / "examples"
    if snapshot_is_dir(examples_dir):
        for entry in snapshot_iterdir(examples_dir):
            if snapshot_is_dir(entry) and entry.name not in example_symbol_cache:
                get_example_crate_symbols(repo_root, entry.name, example_symbol_cache)

    exercises_dir = repo_root / "exercises"
    if snapshot_is_dir(exercises_dir):
        for entry in snapshot_iterdir(exercises_dir):
            if (
                snapshot_is_dir(entry)
                and entry.name not in exercise_symbol_cache
                and not entry.name.startswith("ex-guard-")
                and entry.name != "ex-ast-core"
            ):
                get_exercise_crate_symbols(repo_root, entry.name, exercise_symbol_cache)

    predecode_snapshot_symbol_indexes(active_snap)


def prepare_fork_markdown_context(
    lesson_set: Set[pathlib.Path],
    repo_root: pathlib.Path,
    args: argparse.Namespace,
    run_standard: bool,
    source_url_levels: Set[str],
    ws_cargo_catalog: WorkspaceCargoCatalog,
    crate_features_map: Dict[str, Set[str]],
    heading_cache: Mapping[pathlib.Path, Set[str]],
    exercise_symbol_cache: Mapping[str, CrateSymbolIndex],
    example_symbol_cache: Mapping[str, CrateSymbolIndex],
    active_snap: RepoSnapshot,
) -> None:
    """Install read-only Markdown worker context before creating a shared fork pool."""
    global _FORK_MD_CTX
    _FORK_MD_CTX = (
        lesson_set,
        repo_root,
        args,
        run_standard,
        source_url_levels,
        ws_cargo_catalog,
        crate_features_map,
        MappingProxyType(heading_cache),
        MappingProxyType(exercise_symbol_cache),
        MappingProxyType(example_symbol_cache),
        active_snap,
    )


def clear_fork_markdown_context() -> None:
    """Clear the module-global fork Markdown worker context."""
    global _FORK_MD_CTX
    _FORK_MD_CTX = None


def _fork_verify_markdown_file_indexed(
    item: Tuple[int, pathlib.Path],
) -> Tuple[int, Stats, List[str], List[CodeBlock]]:
    idx, md_file = item
    local_stats, local_errors, local_pending = _fork_verify_markdown_file(md_file)
    return idx, local_stats, local_errors, local_pending


def _fork_verify_markdown_file(
    md_file: pathlib.Path,
) -> Tuple[Stats, List[str], List[CodeBlock]]:
    assert _FORK_MD_CTX is not None
    (
        lesson_set,
        repo_root,
        args,
        run_standard,
        source_url_levels,
        ws_cargo_catalog,
        crate_features_map,
        heading_cache_ro,
        exercise_symbol_cache_ro,
        example_symbol_cache_ro,
        active_snap,
    ) = _FORK_MD_CTX
    local_stats = Stats()
    local_errors: List[str] = []
    local_pending = _verify_single_markdown_file(
        md_file,
        lesson_set,  # type: ignore[arg-type]
        repo_root,  # type: ignore[arg-type]
        args,  # type: ignore[arg-type]
        run_standard,  # type: ignore[arg-type]
        False,
        None,
        source_url_levels,  # type: ignore[arg-type]
        local_stats,
        local_errors,
        heading_cache_ro,  # type: ignore[arg-type]
        ws_cargo_catalog,  # type: ignore[arg-type]
        crate_features_map,  # type: ignore[arg-type]
        exercise_symbol_cache_ro,  # type: ignore[arg-type]
        example_symbol_cache_ro,  # type: ignore[arg-type]
        active_snap,
    )
    return local_stats, local_errors, local_pending


def run_markdown_files_phase(
    all_files: List[pathlib.Path],
    lesson_set: Set[pathlib.Path],
    repo_root: pathlib.Path,
    args: argparse.Namespace,
    run_standard: bool,
    run_miri: bool,
    miri_crate_dir: Optional[pathlib.Path],
    source_url_levels: Set[str],
    stats: Stats,
    errors: List[str],
    heading_cache: Dict[pathlib.Path, Set[str]],
    ws_cargo_catalog: WorkspaceCargoCatalog,
    crate_features_map: Dict[str, Set[str]],
    exercise_symbol_cache: Dict[str, CrateSymbolIndex],
    example_symbol_cache: Dict[str, CrateSymbolIndex],
    *,
    pool: Optional[object] = None,
) -> List[CodeBlock]:
    pending_rust_blocks: List[CodeBlock] = []
    if run_standard:
        verify_glossary_registry_parity(repo_root, errors)

    active_snap = get_active_snapshot(repo_root)
    if pool is not None and active_snap is not None:
        lpt_items = sorted(
            enumerate(all_files),
            key=lambda pair: len(snapshot_read_text(pair[1])),
            reverse=True,
        )
        ordered: List[Optional[Tuple[Stats, List[str], List[CodeBlock]]]] = [None] * len(all_files)
        for idx, local_stats, local_errors, local_pending in pool.imap_unordered(  # type: ignore[attr-defined]
            _fork_verify_markdown_file_indexed, lpt_items, chunksize=1
        ):
            ordered[idx] = (local_stats, local_errors, local_pending)
        for slot in ordered:
            if slot is not None:
                local_stats, local_errors, local_pending = slot
                stats.merge(local_stats)
                errors.extend(local_errors)
                pending_rust_blocks.extend(local_pending)
        return pending_rust_blocks

    workers = min(max(1, os.cpu_count() or 1), len(all_files))
    use_fork = (
        os.name == "posix"
        and workers > 1
        and len(all_files) >= 8
        and not run_miri
        and not getattr(args, "only_level", None)
        and active_snap is not None
    )
    if use_fork and active_snap is not None:
        if run_standard:
            _prepopulate_pre_fork_caches(
                active_snap,
                repo_root,
                heading_cache,
                exercise_symbol_cache,
                example_symbol_cache,
            )
        prepare_fork_markdown_context(
            lesson_set,
            repo_root,
            args,
            run_standard,
            source_url_levels,
            ws_cargo_catalog,
            crate_features_map,
            heading_cache,
            exercise_symbol_cache,
            example_symbol_cache,
            active_snap,
        )
        try:
            ctx = multiprocessing.get_context("fork")
            with ctx.Pool(
                processes=workers,
                initializer=detach_inherited_audit_workers,
            ) as local_pool:
                for local_stats, local_errors, local_pending in local_pool.map(
                    _fork_verify_markdown_file, all_files
                ):
                    stats.merge(local_stats)
                    errors.extend(local_errors)
                    pending_rust_blocks.extend(local_pending)
        finally:
            clear_fork_markdown_context()
        return pending_rust_blocks

    for md_file in all_files:
        pending_rust_blocks.extend(
            _verify_single_markdown_file(
                md_file,
                lesson_set,
                repo_root,
                args,
                run_standard,
                run_miri,
                miri_crate_dir,
                source_url_levels,
                stats,
                errors,
                heading_cache,
                ws_cargo_catalog,
                crate_features_map,
                exercise_symbol_cache,
                example_symbol_cache,
                active_snap,
            )
        )
    return pending_rust_blocks
