"""Per-file Markdown and fenced-block verification phase for the CLI."""

from __future__ import annotations

import argparse
import multiprocessing
import os
import pathlib
from typing import Dict, List, Optional, Set, Tuple

from verifier.cargo_checks import (
    CrateSymbolIndex,
    WorkspaceCargoCatalog,
    verify_all_features_flag_usage,
    verify_example_link_symbol_parity,
    verify_fenced_c_blocks,
    verify_miri_block,
    verify_root_manifest_paths,
    verify_starter_lab_symbol_parity,
    verify_toml_block_split_debuginfo,
    verify_workspace_cargo_commands,
)
from verifier.core import (
    REQUIRED_WORKSPACE_EDITION,
    CodeBlock,
    Stats,
    extract_fenced_blocks,
    find_disallowed_block_editions,
    find_redundant_block_editions,
)
from verifier.markdown_checks import (
    verify_256bit_atoms_myth,
    verify_adjacent_fenced_blocks,
    verify_appendix_snippet_guardrails,
    verify_arabic_terminology_hygiene,
    verify_axum_curl_response_parity,
    verify_bincode_ban_markdown,
    verify_blockquote_length,
    verify_clippy_lint_group_accuracy,
    verify_closing_takeaway_length,
    verify_companion_crate_links,
    verify_concept_first_opening,
    verify_consecutive_rust_block_walls,
    verify_core_snippet_line_cap,
    verify_course_exclusions,
    verify_cross_block_signature_arity,
    verify_curriculum_pedagogy,
    verify_dataloader_new_caching_myth,
    verify_deny_toml_blocks,
    verify_double_negation_sync_send_guard,
    verify_excluded_platform_domains,
    verify_external_snippet_hygiene,
    verify_first_use_term_glossing,
    verify_glossary_registry_parity,
    verify_prose_acronym_coverage,
    verify_gfm_table_columns,
    verify_heading_table_spacing,
    verify_l10_l12_no_typestate_allow_pragmas,
    verify_l5_l6_l11_analogy_and_walkthrough_guards,
    verify_len_structure,
    verify_lesson_bullet_length,
    verify_lesson_code_block_governance,
    verify_lesson_prose_length,
    verify_lesson_readme_backlink,
    verify_lesson_rust_line_lengths,
    verify_lesson_table_row_length,
    verify_let_underscore_drop_myth,
    verify_level03_macro_hygiene_and_route_table_parity,
    verify_level05_03_refresh_token_rotation_guard,
    verify_level05_tower_middleware_ordering,
    verify_level06_snippet_security_guards,
    verify_level07_regression_guards,
    verify_level08_level12_markdown_regression_guards,
    verify_level09_crate_symbol_parity,
    verify_level09_pedagogy_and_parity_guards,
    verify_level09_quic_varint_and_vm_guards,
    verify_level09_security_helper_and_vm_invariants,
    verify_level09_structure_and_anti_stub_guardrails,
    verify_level09_wave37_parity_and_glosses,
    verify_ebpf_unchecked_ctx_data_add_guard,
    verify_ebpf_verifier_invariants,
    verify_level10_mmio_bitmask_add_guard,
    verify_level10_parity_guardrails,
    verify_level10_prose_function_parity,
    verify_level11_05_slsa_ed25519_dsse_pae_guard,
    verify_level11_re_lab_regression_guard,
    verify_level20_readme_and_snippet_harness_parity,
    verify_list_block_limits,
    verify_main_body_table_lead_ins,
    verify_markdown_bold_delimiters,
    verify_no_duplicate_pub_mod_in_challenge_solution,
    verify_no_lines_map_while_result_ok,
    verify_no_mechanical_walkthrough_headings,
    verify_no_rustc_ubsan_recommendation,
    verify_no_uncompiled_ignore_or_no_run_regressions,
    verify_opening_concept_ordering_guard,
    verify_opening_fn_main_guard,
    verify_opening_walkthrough_symbol_parity,
    verify_pedagogical_ordering,
    verify_per_section_four_step_flow,
    verify_post_code_walkthroughs,
    verify_post_table_duplication,
    verify_predict_section_no_comment_spoilers,
    verify_readme_no_obsolete_line_cap,
    verify_readme_table_row_length,
    verify_relative_links,
    verify_rust_block_length,
    verify_scientific_claims,
    verify_stale_ttl_store_paths,
    verify_standalone_framing,
    verify_starter_lab_no_facade_links,
    verify_structural_multi_responsibility_guard,
    verify_toolchain_policy_prose,
    verify_w3c_traceparent_spec_guard,
    verify_walkthrough_identifier_parity,
)
from verifier.markdown_checks.details_spacing import verify_details_spacing
from verifier.markdown_checks.protocol_math_guards import verify_protocol_math_guards
from verifier.rust_audit import close_snapshot_audit_worker
from verifier.security_checks import (
    verify_concurrency_limit_per_route_guardrail,
    verify_cve_factual_guardrails,
    verify_duplicate_ct_eq_definitions,
    verify_no_hardcoded_past_clock_timestamps,
    verify_safe_raw_ptr_write_markdown_guard,
    verify_security_drift_guardrails,
    verify_typestate_compliance,
)
from verifier.snapshot import (
    get_active_snapshot,
    is_course_track_dir,
    is_extended_teaching_markdown_path,
    snapshot_read_text,
    snapshot_rel_posix,
)


def _run_common_markdown_checks(
    md_file: pathlib.Path,
    text: str,
    repo_root: pathlib.Path,
    args: argparse.Namespace,
    stats: Stats,
    errors: List[str],
    heading_cache: Dict[pathlib.Path, Set[str]],
    ws_cargo_catalog: WorkspaceCargoCatalog,
    crate_features_map: Dict[str, Set[str]],
    rel_md_posix: str,
) -> None:
    verify_relative_links(
        md_file, text, repo_root, stats, errors, heading_cache=heading_cache
    , rel_posix=rel_md_posix)
    verify_course_exclusions(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_excluded_platform_domains(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_bincode_ban_markdown(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_clippy_lint_group_accuracy(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_let_underscore_drop_myth(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_arabic_terminology_hygiene(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_scientific_claims(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_256bit_atoms_myth(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_dataloader_new_caching_myth(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_w3c_traceparent_spec_guard(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_double_negation_sync_send_guard(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_safe_raw_ptr_write_markdown_guard(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_cve_factual_guardrails(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_standalone_framing(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_toolchain_policy_prose(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_no_rustc_ubsan_recommendation(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_deny_toml_blocks(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_markdown_bold_delimiters(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_heading_table_spacing(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_details_spacing(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_protocol_math_guards(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_gfm_table_columns(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_level09_wave37_parity_and_glosses(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_stale_ttl_store_paths(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_level20_readme_and_snippet_harness_parity(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_root_manifest_paths(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    verify_workspace_cargo_commands(
        md_file, text, repo_root, ws_cargo_catalog, errors
    , rel_posix=rel_md_posix)
    verify_all_features_flag_usage(
        md_file, text, repo_root, crate_features_map, errors
    , rel_posix=rel_md_posix)
    verify_lesson_bullet_length(
        md_file, text, repo_root, errors, max_chars=args.max_lesson_bullet_chars
    , rel_posix=rel_md_posix)
    verify_list_block_limits(
        md_file,
        text,
        repo_root,
        errors,
        max_chars=args.max_list_block_chars,
        max_items=args.max_list_block_items,
     rel_posix=rel_md_posix)
    verify_lesson_prose_length(
        md_file, text, repo_root, errors, max_chars=args.max_lesson_prose_chars
    , rel_posix=rel_md_posix)
    verify_blockquote_length(
        md_file,
        text,
        repo_root,
        errors,
        max_line_chars=args.max_blockquote_line_chars,
        max_bullet_chars=args.max_lesson_bullet_chars,
        max_block_chars=args.max_blockquote_block_chars,
     rel_posix=rel_md_posix)
    verify_pedagogical_ordering(md_file, text, repo_root, errors, rel_posix=rel_md_posix)


def _run_lesson_or_readme_checks(
    md_file: pathlib.Path,
    text: str,
    is_lesson: bool,
    repo_root: pathlib.Path,
    args: argparse.Namespace,
    source_url_levels: Set[str],
    errors: List[str],
    exercise_symbol_cache: Dict[str, CrateSymbolIndex],
    example_symbol_cache: Dict[str, CrateSymbolIndex],
    rel_md_posix: str,
) -> None:
    if is_lesson:
        verify_lesson_readme_backlink(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_curriculum_pedagogy(
            md_file, text, repo_root, errors, strict_all=args.strict_pedagogy_all
        , rel_posix=rel_md_posix)
        verify_level10_prose_function_parity(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_l10_l12_no_typestate_allow_pragmas(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_len_structure(
            md_file,
            text,
            repo_root,
            errors,
            strict_source_urls=args.strict_source_urls,
            source_url_levels=source_url_levels,
         rel_posix=rel_md_posix)
        verify_companion_crate_links(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_starter_lab_no_facade_links(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_starter_lab_symbol_parity(
            md_file, text, repo_root, errors, crate_symbols_cache=exercise_symbol_cache
        , rel_posix=rel_md_posix)
        verify_example_link_symbol_parity(
            md_file,
            text,
            repo_root,
            errors,
            example_symbols_cache=example_symbol_cache,
            exercise_symbols_cache=exercise_symbol_cache,
         rel_posix=rel_md_posix)
        verify_level03_macro_hygiene_and_route_table_parity(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_level06_snippet_security_guards(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_level05_03_refresh_token_rotation_guard(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_level05_tower_middleware_ordering(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_level07_regression_guards(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_level08_level12_markdown_regression_guards(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_level09_crate_symbol_parity(
            md_file, text, repo_root, errors, example_symbols_cache=example_symbol_cache
        , rel_posix=rel_md_posix)
        verify_level09_structure_and_anti_stub_guardrails(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_level09_pedagogy_and_parity_guards(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_level09_quic_varint_and_vm_guards(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_level09_security_helper_and_vm_invariants(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_cross_block_signature_arity(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_opening_walkthrough_symbol_parity(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_walkthrough_identifier_parity(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_no_lines_map_while_result_ok(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_predict_section_no_comment_spoilers(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_no_duplicate_pub_mod_in_challenge_solution(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_first_use_term_glossing(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_axum_curl_response_parity(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_ebpf_unchecked_ctx_data_add_guard(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_ebpf_verifier_invariants(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_level10_mmio_bitmask_add_guard(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_level10_parity_guardrails(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_level11_re_lab_regression_guard(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_level11_05_slsa_ed25519_dsse_pae_guard(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_lesson_table_row_length(
            md_file, text, repo_root, errors, max_chars=args.max_lesson_table_row_chars
        , rel_posix=rel_md_posix)
        verify_closing_takeaway_length(
            md_file, text, repo_root, errors, max_chars=args.max_closing_takeaway_chars
        , rel_posix=rel_md_posix)
        verify_post_table_duplication(
            md_file, text, repo_root, errors, enabled=args.check_post_table_duplication
        , rel_posix=rel_md_posix)
        effective_max_rust_lines = args.max_rust_block_lines
        verify_core_snippet_line_cap(
            md_file, text, repo_root, errors, max_non_empty_lines=effective_max_rust_lines
        , rel_posix=rel_md_posix)
        verify_opening_fn_main_guard(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_opening_concept_ordering_guard(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_structural_multi_responsibility_guard(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_appendix_snippet_guardrails(
            md_file, text, repo_root, errors, max_lines=effective_max_rust_lines
        , rel_posix=rel_md_posix)
        verify_per_section_four_step_flow(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_no_mechanical_walkthrough_headings(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_post_code_walkthroughs(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_l5_l6_l11_analogy_and_walkthrough_guards(md_file, text, repo_root, errors)
        verify_main_body_table_lead_ins(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
    else:
        verify_concept_first_opening(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_first_use_term_glossing(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_readme_no_obsolete_line_cap(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_level06_snippet_security_guards(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_readme_table_row_length(
            md_file, text, repo_root, errors, max_chars=args.max_readme_table_row_chars
        , rel_posix=rel_md_posix)
        verify_level10_parity_guardrails(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
        verify_lesson_table_row_length(
            md_file, text, repo_root, errors, max_chars=args.max_lesson_table_row_chars
        , rel_posix=rel_md_posix)
        rel_doc = pathlib.PurePosixPath(rel_md_posix)
        if is_extended_teaching_markdown_path(rel_doc):
            effective_max_rust_lines = args.max_rust_block_lines
            verify_curriculum_pedagogy(
                md_file, text, repo_root, errors, strict_all=args.strict_pedagogy_all
            , rel_posix=rel_md_posix)
            verify_walkthrough_identifier_parity(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
            verify_predict_section_no_comment_spoilers(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
            verify_no_duplicate_pub_mod_in_challenge_solution(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
            verify_core_snippet_line_cap(
                md_file, text, repo_root, errors, max_non_empty_lines=effective_max_rust_lines
            , rel_posix=rel_md_posix)
            verify_appendix_snippet_guardrails(
                md_file, text, repo_root, errors, max_lines=effective_max_rust_lines
            , rel_posix=rel_md_posix)
            verify_per_section_four_step_flow(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
            verify_no_mechanical_walkthrough_headings(md_file, text, repo_root, errors, rel_posix=rel_md_posix)
            verify_post_code_walkthroughs(md_file, text, repo_root, errors, rel_posix=rel_md_posix)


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
    heading_cache: Dict[pathlib.Path, Set[str]],
    ws_cargo_catalog: WorkspaceCargoCatalog,
    crate_features_map: Dict[str, Set[str]],
    exercise_symbol_cache: Dict[str, CrateSymbolIndex],
    example_symbol_cache: Dict[str, CrateSymbolIndex],
    active_snap: object,
) -> List[CodeBlock]:
    pending_rust_blocks: List[CodeBlock] = []
    effective_max_rust_lines = args.max_rust_block_lines
    if active_snap is not None:
        text = active_snap.get_parsed_markdown(md_file).text  # type: ignore[attr-defined]
        rel_md_posix = active_snap.rel_posix(md_file)  # type: ignore[attr-defined]
    else:
        text = snapshot_read_text(md_file)
        rel_md_posix = snapshot_rel_posix(md_file, repo_root)
    is_lesson = md_file in lesson_set
    rel_md = pathlib.PurePosixPath(rel_md_posix)
    is_extended_teaching = is_lesson or is_extended_teaching_markdown_path(rel_md)
    if run_standard:
        _run_common_markdown_checks(
            md_file, text, repo_root, args, stats, errors,
            heading_cache, ws_cargo_catalog, crate_features_map, rel_md_posix,
        )
        _run_lesson_or_readme_checks(
            md_file, text, is_lesson, repo_root, args, source_url_levels,
            errors, exercise_symbol_cache, example_symbol_cache, rel_md_posix,
        )

    all_blocks = extract_fenced_blocks(md_file, text, errors=errors, repo_root=repo_root)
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
        {},
        ws_cargo_catalog,  # type: ignore[arg-type]
        crate_features_map,  # type: ignore[arg-type]
        {},
        {},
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
) -> List[CodeBlock]:
    global _FORK_MD_CTX
    pending_rust_blocks: List[CodeBlock] = []
    if run_standard:
        verify_glossary_registry_parity(repo_root, errors)
        verify_prose_acronym_coverage(repo_root, all_files, errors)

    active_snap = get_active_snapshot(repo_root)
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
        close_snapshot_audit_worker(active_snap)
        _FORK_MD_CTX = (
            lesson_set,
            repo_root,
            args,
            run_standard,
            source_url_levels,
            ws_cargo_catalog,
            crate_features_map,
            active_snap,
        )
        try:
            ctx = multiprocessing.get_context("fork")
            with ctx.Pool(processes=workers) as pool:
                for local_stats, local_errors, local_pending in pool.map(
                    _fork_verify_markdown_file, all_files
                ):
                    stats.merge(local_stats)
                    errors.extend(local_errors)
                    pending_rust_blocks.extend(local_pending)
        finally:
            _FORK_MD_CTX = None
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
