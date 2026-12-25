"""CLI entrypoint (`main`) for the course verification suite."""

from __future__ import annotations

import argparse
import concurrent.futures
import pathlib
import sys
import tempfile
from typing import Dict, List, Optional, Set, Tuple

from verifier.cargo_checks import (
    CrateSymbolIndex,
    WorkspaceCargoCatalog,
    collect_crate_features_map,
    collect_workspace_cargo_metadata,
    setup_miri_crate,
    verify_all_features_flag_usage,
    verify_authority_primitives_boundaries,
    verify_bincode_ban_manifests,
    verify_canonical_auth_ownership,
    verify_canonical_transport_hsm_ownership,
    verify_ci_example_parity,
    verify_ci_exercise_loom_parity,
    verify_ci_shared_crate_parity,
    verify_compile_fail_doctests,
    verify_example_link_symbol_parity,
    verify_examples_readme_inventory,
    verify_examples_readme_symbol_parity,
    verify_exercise_readme_symbol_parity,
    verify_external_rust_blocks,
    verify_manifest_split_debuginfo,
    verify_miri_block,
    verify_protocol_struct_encapsulation,
    verify_root_manifest_paths,
    verify_rust_block,
    verify_starter_lab_symbol_parity,
    verify_toml_block_split_debuginfo,
    verify_workflow_policy,
    verify_workspace_cargo_commands,
    verify_workspace_formatting,
    verify_workspace_manifest_hygiene,
    verify_workspace_primitive_coverage,
)
from verifier.core import (
    DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS,
    DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS,
    DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS,
    DEFAULT_MAX_CONSECUTIVE_RUST_LINES,
    DEFAULT_MAX_LESSON_BULLET_CHARS,
    DEFAULT_MAX_LESSON_PROSE_CHARS,
    DEFAULT_MAX_LESSON_TABLE_ROW_CHARS,
    DEFAULT_MAX_LIST_BLOCK_CHARS,
    DEFAULT_MAX_LIST_BLOCK_ITEMS,
    DEFAULT_MAX_README_TABLE_ROW_CHARS,
    DEFAULT_MAX_RUST_BLOCK_LINES,
    DEFAULT_MAX_RUST_LINE_CHARS,
    DEFAULT_MIN_INTERLEAVED_PROSE_LINES,
    DEFAULT_SOURCE_URL_LEVELS_STR,
    REQUIRED_WORKSPACE_EDITION,
    CodeBlock,
    Stats,
    _rustc_worker_count,
    extract_fenced_blocks,
    find_disallowed_block_editions,
    find_redundant_block_editions,
)
from verifier.exercise_checks import (
    verify_cross_level_challenge_anti_spoilers,
    verify_cross_level_drill_anti_spoilers,
    verify_drill_comment_spoilers,
    verify_drill_harness_guard_coverage,
    verify_drill_stub_rejection,
    verify_embedded_drill_solutions_and_l05_anti_spoilers,
    verify_ex04_concurrency_completeness,
    verify_ex10_nostd_mmio_parity,
    verify_exercise_drills,
    verify_exercise_guard_anti_regression,
    verify_exercise_readme_inventory,
    verify_exercise_structural_and_level3_parity,
    verify_exercise_test_counts,
    verify_exercise_typestate_compile_fail_coverage,
    verify_exercise_zero_dependency_claims,
    verify_lesson_challenge_self_spoilers,
    verify_lesson_exercise_anti_spoilers,
    verify_lesson_prose_symbol_drift,
    verify_level08_abi_and_anti_spoilers,
    verify_level09_structural_anti_spoilers,
    verify_no_exercise_test_fallback_engines,
    verify_starter_tests_fail,
)
from verifier.markdown_checks import (
    parse_source_url_levels,
    verify_adjacent_fenced_blocks,
    verify_arabic_terminology_hygiene,
    verify_bibliography_parity,
    verify_bincode_ban_markdown,
    verify_blockquote_length,
    verify_clippy_lint_group_accuracy,
    verify_closing_takeaway_length,
    verify_companion_crate_links,
    verify_concept_first_opening,
    verify_consecutive_rust_block_walls,
    verify_course_exclusions,
    verify_excluded_platform_domains,
    verify_curriculum_pedagogy,
    verify_external_snippet_hygiene,
    verify_heading_table_spacing,
    verify_index_and_manifest_parity,
    verify_l10_l12_no_typestate_allow_pragmas,
    verify_len_structure,
    verify_let_underscore_drop_myth,
    verify_lesson_bullet_length,
    verify_lesson_code_block_governance,
    verify_lesson_prose_length,
    verify_lesson_readme_backlink,
    verify_lesson_rust_line_lengths,
    verify_lesson_table_row_length,
    verify_level09_crate_symbol_parity,
    verify_level09_structure_and_anti_stub_guardrails,
    verify_level10_parity_guardrails,
    verify_level10_prose_function_parity,
    verify_list_block_limits,
    verify_markdown_bold_delimiters,
    verify_no_duplicate_compile_fail_blocks,
    verify_no_near_duplicate_positive_blocks,
    verify_pedagogical_ordering,
    verify_post_table_duplication,
    verify_readme_table_row_length,
    verify_relative_links,
    verify_rust_block_length,
    verify_scientific_claims,
    verify_standalone_framing,
    verify_starter_lab_no_facade_links,
    verify_toolchain_policy_prose,
)
from verifier.meta_lint import verify_verifier_meta_lint
from verifier.parsers import is_rust_fence_info
from verifier.rust_audit import prewarm_snapshot_snippets
from verifier.security_checks import (
    verify_bft_no_hardcoded_safety_preserved,
    verify_canonical_encoder_no_panics,
    verify_concurrency_limit_per_route_guardrail,
    verify_cve_factual_guardrails,
    verify_durable_persistent_honesty,
    verify_duplicate_ct_eq_definitions,
    verify_examples_target_feature_safety,
    verify_exercise_security_parity,
    verify_invariant_secret_zeroize_guard,
    verify_json_redaction_validity,
    verify_level05_pedagogical_security_parity,
    verify_level1_redaction_hardening,
    verify_no_hardcoded_past_clock_timestamps,
    verify_no_option_unwrap_or_default_in_typestate_builders,
    verify_no_verifier_wildcard_imports,
    verify_rust_file_security_drift_guardrails,
    verify_rust_file_typestate_compliance,
    verify_security_drift_guardrails,
    verify_single_global_alloc_harness,
    verify_stack_buf_and_zeroization_guardrails,
    verify_token_issuer_secret_string_returns,
    verify_ttl_store_consumer_hygiene,
    verify_typestate_compliance,
    verify_unsafe_code_governance,
    verify_verifier_sealing_and_secret_derives,
)
from verifier.snapshot import RepoSnapshot, snapshot_read_text, use_snapshot


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Rust code blocks, relative links, and len structure across the course."
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parents[2],
        help="Repository root directory (defaults to parent of scripts/).",
    )
    parser.add_argument(
        "--miri",
        action="store_true",
        help="Run Miri (cargo +nightly miri) on self-contained positive unsafe blocks.",
    )
    parser.add_argument(
        "--miri-only",
        action="store_true",
        help="Skip standard rustc/link/structure checks and run only Miri checks.",
    )
    parser.add_argument(
        "--strict-source-urls",
        action="store_true",
        help="Require clickable https:// Markdown links in '**المصادر:**' across all level-* lessons.",
    )
    parser.add_argument(
        "--source-url-levels",
        default=DEFAULT_SOURCE_URL_LEVELS_STR,
        help=(
            "Comma-separated level prefixes or numbers to enforce clickable source URLs "
            "(default: level-01 through level-12)."
        ),
    )
    parser.add_argument(
        "--max-rust-block-lines",
        type=int,
        default=DEFAULT_MAX_RUST_BLOCK_LINES,
        help=(
            "Maximum allowed body lines per fenced Rust block in lessons "
            f"(default: {DEFAULT_MAX_RUST_BLOCK_LINES}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-rust-line-chars",
        type=int,
        default=DEFAULT_MAX_RUST_LINE_CHARS,
        help=(
            "Maximum allowed code chars per line in fenced Rust blocks in lessons "
            f"(default: {DEFAULT_MAX_RUST_LINE_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-consecutive-rust-lines",
        type=int,
        default=DEFAULT_MAX_CONSECUTIVE_RUST_LINES,
        help=(
            "Maximum allowed combined body lines across consecutive fenced Rust blocks "
            "in lessons separated by fewer than --min-interleaved-prose-lines substantive "
            f"prose lines (default: {DEFAULT_MAX_CONSECUTIVE_RUST_LINES}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--min-interleaved-prose-lines",
        type=int,
        default=DEFAULT_MIN_INTERLEAVED_PROSE_LINES,
        help=(
            "Minimum substantive non-empty prose lines required between adjacent fenced "
            "Rust blocks to reset a consecutive-block run "
            f"(default: {DEFAULT_MIN_INTERLEAVED_PROSE_LINES})."
        ),
    )
    parser.add_argument(
        "--max-readme-table-row-chars",
        type=int,
        default=DEFAULT_MAX_README_TABLE_ROW_CHARS,
        help=(
            "Maximum allowed characters per Markdown table row in README.md, examples/README.md, "
            "exercises/README.md, and examples|exercises/*/README.md "
            f"(default: {DEFAULT_MAX_README_TABLE_ROW_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-lesson-table-row-chars",
        type=int,
        default=DEFAULT_MAX_LESSON_TABLE_ROW_CHARS,
        help=(
            "Maximum allowed characters per Markdown table row in level-*/*.md lessons and "
            f"level-*/README.md files (default: {DEFAULT_MAX_LESSON_TABLE_ROW_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-lesson-bullet-chars",
        type=int,
        default=DEFAULT_MAX_LESSON_BULLET_CHARS,
        help=(
            "Maximum allowed characters per logical list item (including indented continuations "
            "and quoted bullets) in lessons and READMEs "
            f"(default: {DEFAULT_MAX_LESSON_BULLET_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-list-block-chars",
        type=int,
        default=DEFAULT_MAX_LIST_BLOCK_CHARS,
        help=(
            "Maximum allowed total characters in an uninterrupted list block in lessons and READMEs "
            f"(default: {DEFAULT_MAX_LIST_BLOCK_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-list-block-items",
        type=int,
        default=DEFAULT_MAX_LIST_BLOCK_ITEMS,
        help=(
            "Maximum allowed items in an uninterrupted list block in lessons and READMEs "
            f"(default: {DEFAULT_MAX_LIST_BLOCK_ITEMS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-lesson-prose-chars",
        type=int,
        default=DEFAULT_MAX_LESSON_PROSE_CHARS,
        help=(
            "Maximum allowed characters per logical prose paragraph in lessons and READMEs "
            f"(default: {DEFAULT_MAX_LESSON_PROSE_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-blockquote-line-chars",
        type=int,
        default=DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS,
        help=(
            "Maximum allowed characters per non-fenced blockquote prose line in lessons and READMEs "
            f"(default: {DEFAULT_MAX_BLOCKQUOTE_LINE_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-blockquote-block-chars",
        type=int,
        default=DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS,
        help=(
            "Maximum allowed characters per contiguous blockquote block in lessons and READMEs "
            f"(default: {DEFAULT_MAX_BLOCKQUOTE_BLOCK_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--max-closing-takeaway-chars",
        type=int,
        default=DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS,
        help=(
            "Maximum allowed characters per closing takeaway bullet between the final '---' "
            f"and '**المصادر:**' in level-*/*.md lessons (default: {DEFAULT_MAX_CLOSING_TAKEAWAY_CHARS}; 0 disables)."
        ),
    )
    parser.add_argument(
        "--check-post-table-duplication",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Flag bullets within 4 lines below a Markdown table that duplicate preceding table "
            "rows (enabled by default; pass --no-check-post-table-duplication to disable)."
        ),
    )
    parser.add_argument(
        "--check-starter-fail",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Run starter crate tests in exercises/ and verify 0 passing tests with all starter "
            "tests failing (enabled by default; pass --no-check-starter-fail to disable)."
        ),
    )
    parser.add_argument(
        "--check-drill-stub-rejection",
        action="store_true",
        help=(
            "Copy exercises/ to a temp dir, replace every drills/*.rs with an empty stub, "
            "and assert `cargo test -p <crate> drills_compile_and_pass` fails for every crate."
        ),
    )
    parser.add_argument(
        "--strict-pedagogy-all",
        action="store_true",
        help=(
            "Bypass the per-lesson pedagogy ratchet and report every remaining "
            "concept-first and short `fn main()` violation across all 12 levels."
        ),
    )
    parser.add_argument(
        "--skip-compile",
        action="store_true",
        help=(
            "Skip rustc compilation of Markdown blocks, drill compilation, starter-fail, and "
            "compile_fail doctests (useful with --check-drill-stub-rejection)."
        ),
    )
    parser.add_argument(
        "--skip-external-compile",
        action="store_true",
        help=(
            "Skip external-crate rustc compilation of workspace-eligible Markdown blocks "
            "against examples/ Cargo artifacts."
        ),
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print per-block verification results.",
    )
    args = parser.parse_args(argv)

    repo_root = args.root.resolve()
    snapshot = RepoSnapshot.build(repo_root)

    with use_snapshot(snapshot):
        doc_files = list(snapshot.doc_files)
        lesson_files = list(snapshot.lesson_files)
        policy_extra_files = list(snapshot.policy_extra_files)

        if not lesson_files and not doc_files:
            print(
                f"ERROR: no README.md or level-*/*.md files found under {repo_root}",
                file=sys.stderr,
            )
            return 1

        all_files: List[pathlib.Path] = [*doc_files, *lesson_files]
        lesson_set = set(lesson_files)
        source_url_levels = parse_source_url_levels(args.source_url_levels)

        stats = Stats(
            files_checked=len(all_files),
            policy_files_checked=len(all_files) + len(policy_extra_files),
        )
        errors: List[str] = []
        heading_cache: Dict[pathlib.Path, Set[str]] = {}
        exercise_symbol_cache: Dict[str, CrateSymbolIndex] = {}
        example_symbol_cache: Dict[str, CrateSymbolIndex] = {}
        run_standard = not args.miri_only
        run_miri = args.miri or args.miri_only
        crate_features_map = collect_crate_features_map(repo_root) if run_standard else {}
        ws_cargo_catalog = (
            collect_workspace_cargo_metadata(repo_root)
            if run_standard
            else WorkspaceCargoCatalog(by_name={}, by_workspace={}, manifest_to_workspace={})
        )

        with tempfile.TemporaryDirectory(prefix="verify_course_") as tmp:
            tmp_dir = pathlib.Path(tmp)
            miri_crate_dir = setup_miri_crate(tmp_dir) if run_miri else None
            pending_rust_blocks: List[CodeBlock] = []

            if run_standard:
                prewarm_bodies: List[str] = []
                for md_file in all_files:
                    md_text = snapshot_read_text(md_file)
                    for blk in extract_fenced_blocks(md_file, md_text):
                        if is_rust_fence_info(blk.info) and blk.body:
                            prewarm_bodies.append(blk.body)
                prewarm_snapshot_snippets(
                    snapshot,
                    prewarm_bodies,
                    include_security_checks=True,
                )

            for md_file in all_files:
                text = snapshot_read_text(md_file)
                is_lesson = md_file in lesson_set

                if run_standard:
                    verify_relative_links(
                        md_file,
                        text,
                        repo_root,
                        stats,
                        errors,
                        heading_cache=heading_cache,
                    )
                    verify_course_exclusions(md_file, text, repo_root, errors)
                    verify_excluded_platform_domains(md_file, text, repo_root, errors)
                    verify_bincode_ban_markdown(md_file, text, repo_root, errors)
                    verify_clippy_lint_group_accuracy(md_file, text, repo_root, errors)
                    verify_let_underscore_drop_myth(md_file, text, repo_root, errors)
                    verify_arabic_terminology_hygiene(md_file, text, repo_root, errors)
                    verify_scientific_claims(md_file, text, repo_root, errors)
                    verify_cve_factual_guardrails(md_file, text, repo_root, errors)
                    verify_standalone_framing(md_file, text, repo_root, errors)
                    verify_toolchain_policy_prose(md_file, text, repo_root, errors)
                    verify_markdown_bold_delimiters(md_file, text, repo_root, errors)
                    verify_heading_table_spacing(md_file, text, repo_root, errors)
                    verify_root_manifest_paths(md_file, text, repo_root, errors)
                    verify_workspace_cargo_commands(
                        md_file, text, repo_root, ws_cargo_catalog, errors
                    )
                    verify_all_features_flag_usage(
                        md_file, text, repo_root, crate_features_map, errors
                    )
                    verify_lesson_bullet_length(
                        md_file,
                        text,
                        repo_root,
                        errors,
                        max_chars=args.max_lesson_bullet_chars,
                    )
                    verify_list_block_limits(
                        md_file,
                        text,
                        repo_root,
                        errors,
                        max_chars=args.max_list_block_chars,
                        max_items=args.max_list_block_items,
                    )
                    verify_lesson_prose_length(
                        md_file,
                        text,
                        repo_root,
                        errors,
                        max_chars=args.max_lesson_prose_chars,
                    )
                    verify_blockquote_length(
                        md_file,
                        text,
                        repo_root,
                        errors,
                        max_line_chars=args.max_blockquote_line_chars,
                        max_bullet_chars=args.max_lesson_bullet_chars,
                        max_block_chars=args.max_blockquote_block_chars,
                    )
                    verify_pedagogical_ordering(md_file, text, repo_root, errors)
                    if is_lesson:
                        verify_lesson_readme_backlink(md_file, text, repo_root, errors)
                        verify_curriculum_pedagogy(
                            md_file,
                            text,
                            repo_root,
                            errors,
                            strict_all=args.strict_pedagogy_all,
                        )
                        verify_level10_prose_function_parity(
                            md_file, text, repo_root, errors
                        )
                        verify_l10_l12_no_typestate_allow_pragmas(
                            md_file, text, repo_root, errors
                        )
                        verify_len_structure(
                            md_file,
                            text,
                            repo_root,
                            errors,
                            strict_source_urls=args.strict_source_urls,
                            source_url_levels=source_url_levels,
                        )
                        verify_companion_crate_links(md_file, text, repo_root, errors)
                        verify_starter_lab_no_facade_links(md_file, text, repo_root, errors)
                        verify_starter_lab_symbol_parity(
                            md_file,
                            text,
                            repo_root,
                            errors,
                            crate_symbols_cache=exercise_symbol_cache,
                        )
                        verify_example_link_symbol_parity(
                            md_file,
                            text,
                            repo_root,
                            errors,
                            example_symbols_cache=example_symbol_cache,
                            exercise_symbols_cache=exercise_symbol_cache,
                        )
                        verify_level09_crate_symbol_parity(
                            md_file,
                            text,
                            repo_root,
                            errors,
                            example_symbols_cache=example_symbol_cache,
                        )
                        verify_level09_structure_and_anti_stub_guardrails(
                            md_file,
                            text,
                            repo_root,
                            errors,
                        )
                        verify_level10_parity_guardrails(
                            md_file,
                            text,
                            repo_root,
                            errors,
                        )
                        verify_lesson_table_row_length(
                            md_file,
                            text,
                            repo_root,
                            errors,
                            max_chars=args.max_lesson_table_row_chars,
                        )
                        verify_closing_takeaway_length(
                            md_file,
                            text,
                            repo_root,
                            errors,
                            max_chars=args.max_closing_takeaway_chars,
                        )
                        verify_post_table_duplication(
                            md_file,
                            text,
                            repo_root,
                            errors,
                            enabled=args.check_post_table_duplication,
                        )
                    else:
                        verify_concept_first_opening(
                            md_file, text, repo_root, errors
                        )
                        verify_readme_table_row_length(
                            md_file,
                            text,
                            repo_root,
                            errors,
                            max_chars=args.max_readme_table_row_chars,
                        )
                        verify_level10_parity_guardrails(
                            md_file,
                            text,
                            repo_root,
                            errors,
                        )
                        verify_lesson_table_row_length(
                            md_file,
                            text,
                            repo_root,
                            errors,
                            max_chars=args.max_lesson_table_row_chars,
                        )

                all_blocks = extract_fenced_blocks(
                    md_file, text, errors=errors, repo_root=repo_root
                )
                rust_blocks: List[CodeBlock] = []
                for block in all_blocks:
                    tokens = block.info_tokens
                    if not tokens or tokens[0] != "rust":
                        continue
                    rust_blocks.append(block)
                    if run_standard:
                        if not args.skip_compile:
                            pending_rust_blocks.append(block)
                        else:
                            rel_block = block.file_path.relative_to(repo_root)
                            block_loc = f"{rel_block}:{block.line_no}"
                            disallowed_editions = find_disallowed_block_editions(block)
                            if disallowed_editions:
                                errors.append(
                                    f"{block_loc}: disallowed legacy Rust edition fence tag(s) "
                                    f"{disallowed_editions}; only Rust {REQUIRED_WORKSPACE_EDITION} is supported"
                                )
                            redundant_editions = find_redundant_block_editions(block)
                            if redundant_editions:
                                errors.append(
                                    f"{block_loc}: redundant Rust edition fence tag(s) "
                                    f"{redundant_editions}; use plain ```rust fences because "
                                    f"Rust {REQUIRED_WORKSPACE_EDITION} is the sole course edition"
                                )
                        if is_lesson:
                            verify_rust_block_length(
                                block,
                                repo_root,
                                errors,
                                max_lines=args.max_rust_block_lines,
                            )
                            verify_typestate_compliance(block, repo_root, errors)
                            verify_security_drift_guardrails(block, repo_root, errors)
                            verify_no_hardcoded_past_clock_timestamps(block, repo_root, errors)
                            verify_concurrency_limit_per_route_guardrail(block, repo_root, errors)
                        else:
                            rel_md = md_file.relative_to(repo_root)
                            if rel_md.parts and rel_md.parts[0].startswith("level-"):
                                verify_security_drift_guardrails(block, repo_root, errors)
                    if run_miri and miri_crate_dir is not None:
                        verify_miri_block(
                            block, repo_root, miri_crate_dir, stats, errors, args.verbose
                        )

                if run_standard:
                    verify_external_snippet_hygiene(md_file, rust_blocks, repo_root, errors)
                    verify_toml_block_split_debuginfo(md_file, all_blocks, repo_root, errors)

                if run_standard and is_lesson:
                    verify_lesson_code_block_governance(
                        md_file, text, rust_blocks, repo_root, errors
                    )
                    verify_duplicate_ct_eq_definitions(
                        md_file, rust_blocks, repo_root, errors
                    )
                    verify_adjacent_fenced_blocks(
                        md_file, text, all_blocks, repo_root, errors
                    )
                    verify_consecutive_rust_block_walls(
                        md_file,
                        text,
                        rust_blocks,
                        repo_root,
                        errors,
                        max_lines=args.max_consecutive_rust_lines,
                        min_prose_lines=args.min_interleaved_prose_lines,
                    )
                    verify_lesson_rust_line_lengths(
                        md_file,
                        rust_blocks,
                        repo_root,
                        errors,
                        max_chars=args.max_rust_line_chars,
                    )

            if run_standard:
                if not args.skip_compile and pending_rust_blocks:

                    def _run_rust_block(
                        task: Tuple[int, CodeBlock],
                    ) -> Tuple[Stats, List[str]]:
                        idx, block = task
                        block_tmp = tmp_dir / f"snippet_{idx}"
                        block_tmp.mkdir(parents=True, exist_ok=True)
                        local_stats = Stats()
                        local_errors: List[str] = []
                        verify_rust_block(
                            block,
                            repo_root,
                            block_tmp,
                            local_stats,
                            local_errors,
                            args.verbose,
                        )
                        return local_stats, local_errors

                    workers = min(_rustc_worker_count(), len(pending_rust_blocks))
                    with concurrent.futures.ThreadPoolExecutor(
                        max_workers=workers
                    ) as executor:
                        for local_stats, local_errors in executor.map(
                            _run_rust_block, enumerate(pending_rust_blocks)
                        ):
                            stats.merge(local_stats)
                            errors.extend(local_errors)

                    if not args.skip_external_compile:
                        verify_external_rust_blocks(
                            pending_rust_blocks,
                            repo_root,
                            tmp_dir,
                            stats,
                            errors,
                            verbose=args.verbose,
                        )

                for extra_file in policy_extra_files:
                    extra_text = snapshot_read_text(extra_file)
                    verify_course_exclusions(extra_file, extra_text, repo_root, errors)
                    verify_excluded_platform_domains(
                        extra_file, extra_text, repo_root, errors
                    )
                    if extra_file.suffix == ".rs":
                        verify_let_underscore_drop_myth(
                            extra_file, extra_text, repo_root, errors
                        )
                        verify_rust_file_typestate_compliance(
                            extra_file, extra_text, repo_root, errors
                        )
                        verify_rust_file_security_drift_guardrails(
                            extra_file, extra_text, repo_root, errors
                        )
                        verify_json_redaction_validity(
                            extra_file, extra_text, repo_root, errors
                        )
                verify_level1_redaction_hardening(repo_root, errors)
                verify_level05_pedagogical_security_parity(repo_root, errors)
                verify_lesson_challenge_self_spoilers(repo_root, errors)
                if (repo_root / "exercises").is_dir():
                    verify_exercise_security_parity(repo_root, errors)
                    verify_exercise_guard_anti_regression(repo_root, errors)
                    verify_exercise_structural_and_level3_parity(repo_root, errors)
                    verify_ex04_concurrency_completeness(repo_root, errors)
                    verify_ex10_nostd_mmio_parity(repo_root, errors)
                    verify_lesson_exercise_anti_spoilers(repo_root, errors)
                    verify_cross_level_challenge_anti_spoilers(repo_root, errors)
                    verify_cross_level_drill_anti_spoilers(repo_root, errors)
                    verify_drill_harness_guard_coverage(repo_root, errors)
                    verify_drill_comment_spoilers(repo_root, errors)
                    verify_exercise_typestate_compile_fail_coverage(repo_root, errors)
                    verify_no_exercise_test_fallback_engines(repo_root, errors)
                    verify_embedded_drill_solutions_and_l05_anti_spoilers(
                        repo_root,
                        errors,
                        tmp_dir=tmp_dir,
                        skip_compile=args.skip_compile,
                    )
                    verify_level08_abi_and_anti_spoilers(repo_root, errors)
                    verify_level09_structural_anti_spoilers(repo_root, errors)
                    verify_lesson_prose_symbol_drift(repo_root, errors)
                    if not args.skip_compile:
                        verify_exercise_drills(
                            repo_root, tmp_dir, stats, errors, verbose=args.verbose
                        )
                        if args.check_starter_fail:
                            verify_starter_tests_fail(
                                repo_root, stats, errors, verbose=args.verbose
                            )
                    if args.check_drill_stub_rejection:
                        verify_drill_stub_rejection(
                            repo_root, errors, verbose=args.verbose
                        )
                if not args.skip_compile:
                    verify_compile_fail_doctests(
                        repo_root, tmp_dir, stats, errors, verbose=args.verbose
                    )
                    verify_workspace_formatting(repo_root, errors)
                verify_index_and_manifest_parity(repo_root, errors)
                verify_bibliography_parity(repo_root, errors)
                verify_exercise_test_counts(repo_root, errors)
                verify_exercise_readme_inventory(repo_root, errors)
                verify_exercise_readme_symbol_parity(
                    repo_root,
                    errors,
                    crate_symbols_cache=exercise_symbol_cache,
                )
                verify_examples_readme_inventory(repo_root, errors)
                verify_examples_readme_symbol_parity(
                    repo_root,
                    errors,
                    example_symbols_cache=example_symbol_cache,
                )
                verify_workspace_primitive_coverage(repo_root, errors)
                verify_authority_primitives_boundaries(repo_root, errors)
                verify_canonical_auth_ownership(repo_root, errors)
                verify_canonical_transport_hsm_ownership(repo_root, errors)
                verify_exercise_zero_dependency_claims(repo_root, errors)
                verify_workspace_manifest_hygiene(repo_root, errors)
                verify_bincode_ban_manifests(repo_root, errors)
                verify_manifest_split_debuginfo(repo_root, errors)
                verify_unsafe_code_governance(repo_root, errors)
                verify_verifier_sealing_and_secret_derives(repo_root, errors)
                verify_no_duplicate_compile_fail_blocks(
                    repo_root, errors, lesson_files=lesson_files
                )
                verify_no_near_duplicate_positive_blocks(
                    repo_root, errors, lesson_files=lesson_files
                )
                verify_no_option_unwrap_or_default_in_typestate_builders(
                    repo_root, errors
                )
                verify_examples_target_feature_safety(repo_root, errors)
                verify_single_global_alloc_harness(repo_root, errors)
                verify_token_issuer_secret_string_returns(repo_root, errors)
                verify_ttl_store_consumer_hygiene(repo_root, errors)
                verify_invariant_secret_zeroize_guard(repo_root, errors)
                verify_no_verifier_wildcard_imports(repo_root, errors)
                verify_verifier_meta_lint(repo_root, errors)
                verify_stack_buf_and_zeroization_guardrails(repo_root, errors)
                verify_protocol_struct_encapsulation(repo_root, errors)
                verify_canonical_encoder_no_panics(repo_root, errors)
                verify_durable_persistent_honesty(repo_root, errors)
                verify_bft_no_hardcoded_safety_preserved(repo_root, errors)
                verify_ci_example_parity(repo_root, errors)
                verify_ci_exercise_loom_parity(repo_root, errors)
                verify_ci_shared_crate_parity(repo_root, errors)
                verify_workflow_policy(repo_root, errors)

    print("=== Course Verification Summary ===")
    print(f"Files scanned     : {stats.files_checked} ({len(lesson_files)} lessons)")
    if run_standard:
        print(
            f"Policy scanned    : {stats.policy_files_checked} files "
            "(Markdown + مصادر.txt + Cargo.toml + .rs + .sh + workflows)"
        )
        print(f"Positive blocks   : {stats.positive_ok} passed")
        print(f"External blocks   : {stats.external_ok} passed")
        print(f"Test blocks       : {stats.test_ok} passed")
        print(f"no_std lib blocks : {stats.nostd_lib_ok} passed")
        print(f"Near-miss blocks  : {stats.nearmiss_ok} failed as expected")
        print(f"Skipped blocks    : {stats.skipped} (external/tool/nightly/bare-metal)")
        print(f"Relative links    : {stats.links_checked} verified")
        print(f"Exercise drills   : {stats.drills_ok} verified")
        print(f"Doctest codes     : {stats.compile_fail_doctests_ok} verified")
        if (
            args.check_starter_fail
            and not args.skip_compile
            and (repo_root / "exercises" / "Cargo.toml").is_file()
        ):
            print(
                f"Starter tests     : 0 passed, {stats.starter_tests_failed} failed as expected"
            )
            if stats.starter_loom_tests_failed > 0:
                print(
                    f"Loom starter tests: 0 passed, {stats.starter_loom_tests_failed} "
                    "failed as expected"
                )
    if run_miri:
        print(f"Miri unsafe blocks: {stats.miri_ok} passed ({stats.miri_skipped} skipped)")

    if errors:
        print(f"\nFAILED with {len(errors)} error(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("PASSED: all course checks succeeded.")
    return 0
