"""Declarative rule registry and dispatcher for per-file Markdown verification."""

from __future__ import annotations

import argparse
import dataclasses
import pathlib
from typing import Callable, Dict, List, Optional, Set, Tuple

from verifier.cargo_checks import (
    CrateSymbolIndex,
    WorkspaceCargoCatalog,
    verify_all_features_flag_usage,
    verify_example_link_symbol_parity,
    verify_root_manifest_paths,
    verify_starter_lab_symbol_parity,
    verify_workspace_cargo_commands,
)
from verifier.core import Stats
from verifier.security_checks import (
    verify_cve_factual_guardrails,
    verify_safe_raw_ptr_write_markdown_guard,
)
from verifier.snapshot_helpers import ParsedMarkdownDoc

from .adjacent_fenced_blocks import (
    verify_lesson_backtick_token_density, verify_lesson_bullet_length, verify_lesson_prose_length,
    verify_lesson_table_row_length, verify_list_block_limits, verify_readme_table_row_length,
)
from .applied_opening_gate import verify_applied_opening_gate
from .arabic_glossary_registry import verify_glossary_acronym_completeness
from .arabic_prose_coverage import verify_prose_acronym_coverage
from .arabic_term_glossing import verify_first_use_term_glossing
from .bincode_ban_markdown import verify_bincode_ban_markdown, verify_clippy_lint_group_accuracy
from .blockquote_length import (
    verify_blockquote_length, verify_closing_takeaway_length, verify_gfm_table_columns,
    verify_heading_table_spacing, verify_post_table_duplication,
)
from .commonmark_spacing import verify_commonmark_spacing
from .concept_first_opening import verify_concept_first_opening, verify_level10_prose_function_parity
from .concept_ordering_and_structural_guards import (
    verify_h2_multi_concept_density_guard, verify_opening_concept_ordering_guard,
    verify_structural_multi_responsibility_guard,
)
from .core_snippet_line import (
    verify_appendix_snippet_guardrails, verify_core_snippet_line_cap, verify_main_body_table_lead_ins,
    verify_no_mechanical_walkthrough_headings, verify_per_section_four_step_flow, verify_post_code_walkthroughs,
)
from .cross_level_topic import verify_relative_links, verify_scientific_claims
from .curriculum_pedagogy import (
    verify_curriculum_pedagogy, verify_l10_l12_no_typestate_allow_pragmas, verify_readme_no_obsolete_line_cap,
)
from .details_spacing import verify_details_spacing
from .index_and_manifest import verify_bibliography_parity, verify_index_and_manifest_parity
from .lesson_code_block import verify_external_snippet_hygiene, verify_lesson_code_block_governance
from .lesson_code_invariants import (
    verify_crate_lesson_manifest_coverage,
    verify_lesson_code_invariants,
)
from .lesson_nav_chain import verify_lesson_nav_chain
from .lesson_readme_backlink import (
    verify_lesson_readme_backlink, verify_upper_lesson_intra_duplication_and_guards,
)
from .let_underscore_drop import (
    verify_arabic_terminology_hygiene, verify_let_underscore_drop_myth,
    verify_level09_crate_symbol_parity, verify_level09_structure_and_anti_stub_guardrails,
)
from .level03_04_pedagogy_tables import verify_level03_macro_hygiene_and_route_table_parity
from .level06_inline_guard_rules import verify_level06_inline_guard_rules
from .level06_snippet_security import verify_level06_snippet_security_guards
from .level07_regression_guards import verify_level07_regression_guards
from .level08_level12_regression_guards import verify_level08_level12_markdown_regression_guards
from .level08_regression_guards import verify_level08_regression_guards
from .level09_and_toolchain_guards import (
    verify_cross_block_signature_arity, verify_deny_toml_blocks, verify_level09_quic_varint_and_vm_guards,
    verify_level09_security_helper_and_vm_invariants, verify_no_rustc_ubsan_recommendation,
)
from .level10_parity_guardrails import verify_excluded_platform_domains, verify_level10_parity_guardrails
from .level10_xdp_mmio_guardrails import (
    verify_ebpf_unchecked_ctx_data_add_guard, verify_ebpf_verifier_invariants, verify_level10_mmio_bitmask_add_guard,
)
from .level11_regression_guards import (
    verify_double_negation_sync_send_guard, verify_level11_05_slsa_ed25519_dsse_pae_guard,
    verify_level11_re_lab_regression_guard, verify_level20_readme_and_snippet_harness_parity,
    verify_w3c_traceparent_spec_guard,
)
from .markdown_bold_delimiters import verify_len_structure, verify_markdown_bold_delimiters
from .parity_rules import verify_global_binding_clarity, verify_level09_wave37_parity_and_glosses
from .pedagogical_ordering import verify_pedagogical_ordering
from .pedagogy_rules import (
    verify_256bit_atoms_myth, verify_dataloader_new_caching_myth, verify_l5_l6_l11_analogy_and_walkthrough_guards,
)
from .predict_spoiler_guard import (
    verify_no_duplicate_pub_mod_in_challenge_solution, verify_predict_section_no_comment_spoilers,
)
from .protocol_math_guards import verify_protocol_math_guards
from .public_api_export_parity import verify_shared_crate_public_api_export_parity
from .readme_symbol_location import verify_level_readme_symbol_locations
from .rust_block_length import (
    verify_consecutive_rust_block_walls, verify_lesson_rust_line_lengths,
    verify_rust_block_cohesion, verify_rust_block_length,
)
from .security_markdown_rules import (
    verify_level05_03_refresh_token_rotation_guard, verify_level05_tower_middleware_ordering,
)
from .short_fn_main import verify_opening_fn_main_guard
from .snippet_harness_coverage import verify_curriculum_snippet_harness_coverage
from .source_urls import (
    verify_companion_crate_links, verify_course_exclusions, verify_standalone_framing,
    verify_starter_lab_no_facade_links, verify_toolchain_policy_prose,
)
from .stale_ttl_store_paths import verify_stale_ttl_store_paths
from .structure_rules import verify_shared_primitive_crates_parity, verify_workspace_production_module_parity
from .walkthrough_extra_checks import verify_no_lines_map_while_result_ok
from .walkthrough_identifiers import verify_walkthrough_identifier_parity
from .prose_hygiene_and_h2_guards import (
    verify_h2_numbering_continuity, verify_no_legacy_worksheet_scaffolding,
    verify_no_primitive_parse_in_prose, verify_no_zwnj_in_glossary_json,
    verify_no_zwnj_in_markdown, verify_owasp_matrix_bilingual_titles,
)
from .web_and_level09_guards import (
    verify_axum_curl_response_parity, verify_level09_pedagogy_and_parity_guards,
    verify_opening_walkthrough_symbol_parity,
)


@dataclasses.dataclass(frozen=True, slots=True)
class MarkdownRuleContext:
    """Shared per-file context passed to every registered Markdown rule."""

    doc: ParsedMarkdownDoc
    md_file: pathlib.Path
    text: str
    rel_md_posix: str
    is_lesson: bool
    is_extended_teaching: bool
    repo_root: pathlib.Path
    args: argparse.Namespace
    source_url_levels: Set[str]
    stats: Stats
    errors: List[str]
    heading_cache: Dict[pathlib.Path, Set[str]]
    ws_cargo_catalog: WorkspaceCargoCatalog
    crate_features_map: Dict[str, Set[str]]
    exercise_symbol_cache: Dict[str, CrateSymbolIndex]
    example_symbol_cache: Dict[str, CrateSymbolIndex]


RuleFn = Callable[[MarkdownRuleContext], None]


@dataclasses.dataclass(frozen=True, slots=True)
class MarkdownRule:
    """Declarative Markdown verification rule entry."""

    rule_id: str
    scope: str  # "common" | "lesson" | "non_lesson" | "extended_non_lesson"
    runner: RuleFn


def _std(fn: Callable[..., None]) -> RuleFn:
    """Adapt standard `(md_file, text, repo_root, errors, *, rel_posix=...)` checks."""

    def _run(ctx: MarkdownRuleContext) -> None:
        fn(ctx.md_file, ctx.text, ctx.repo_root, ctx.errors, rel_posix=ctx.rel_md_posix)

    return _run


def _std_doc(fn: Callable[..., None]) -> RuleFn:
    """Adapt `(md_file, text, repo_root, errors, *, rel_posix=..., doc=...)` checks."""

    def _run(ctx: MarkdownRuleContext) -> None:
        fn(ctx.md_file, ctx.text, ctx.repo_root, ctx.errors, rel_posix=ctx.rel_md_posix, doc=ctx.doc)

    return _run


MARKDOWN_RULE_REGISTRY: Tuple[MarkdownRule, ...] = (
    # --- Common rules (run on every Markdown file) ---
    MarkdownRule(
        "relative_links",
        "common",
        lambda c: verify_relative_links(
            c.md_file, c.text, c.repo_root, c.stats, c.errors,
            heading_cache=c.heading_cache, rel_posix=c.rel_md_posix, doc=c.doc,
        ),
    ),
    MarkdownRule("course_exclusions", "common", _std_doc(verify_course_exclusions)),
    MarkdownRule("excluded_platform_domains", "common", _std_doc(verify_excluded_platform_domains)),
    MarkdownRule("bincode_ban_markdown", "common", _std_doc(verify_bincode_ban_markdown)),
    MarkdownRule("clippy_lint_group_accuracy", "common", _std(verify_clippy_lint_group_accuracy)),
    MarkdownRule("let_underscore_drop_myth", "common", _std_doc(verify_let_underscore_drop_myth)),
    MarkdownRule("arabic_terminology_hygiene", "common", _std_doc(verify_arabic_terminology_hygiene)),
    MarkdownRule("no_zwnj_in_markdown", "common", _std_doc(verify_no_zwnj_in_markdown)),
    MarkdownRule("no_primitive_parse_prose", "common", _std_doc(verify_no_primitive_parse_in_prose)),
    MarkdownRule("scientific_claims", "common", _std_doc(verify_scientific_claims)),
    MarkdownRule("256bit_atoms_myth", "common", _std_doc(verify_256bit_atoms_myth)),
    MarkdownRule("dataloader_new_caching_myth", "common", _std_doc(verify_dataloader_new_caching_myth)),
    MarkdownRule("w3c_traceparent_spec_guard", "common", _std_doc(verify_w3c_traceparent_spec_guard)),
    MarkdownRule("double_negation_sync_send", "common", _std_doc(verify_double_negation_sync_send_guard)),
    MarkdownRule("safe_raw_ptr_write_markdown", "common", _std(verify_safe_raw_ptr_write_markdown_guard)),
    MarkdownRule("cve_factual_guardrails", "common", _std(verify_cve_factual_guardrails)),
    MarkdownRule("standalone_framing", "common", _std_doc(verify_standalone_framing)),
    MarkdownRule("toolchain_policy_prose", "common", _std_doc(verify_toolchain_policy_prose)),
    MarkdownRule("no_rustc_ubsan_recommendation", "common", _std_doc(verify_no_rustc_ubsan_recommendation)),
    MarkdownRule("deny_toml_blocks", "common", _std_doc(verify_deny_toml_blocks)),
    MarkdownRule("markdown_bold_delimiters", "common", _std_doc(verify_markdown_bold_delimiters)),
    MarkdownRule("heading_table_spacing", "common", _std_doc(verify_heading_table_spacing)),
    MarkdownRule("details_spacing", "common", _std(verify_details_spacing)),
    MarkdownRule("protocol_math_guards", "common", _std(verify_protocol_math_guards)),
    MarkdownRule("gfm_table_columns", "common", _std_doc(verify_gfm_table_columns)),
    MarkdownRule(
        "level09_parity_and_glosses",
        "common",
        lambda c: verify_level09_wave37_parity_and_glosses(
            c.md_file, c.text, c.repo_root, c.errors, rel_posix=c.rel_md_posix, check_bindings=False, doc=c.doc,
        ),
    ),
    MarkdownRule("stale_ttl_store_paths", "common", _std(verify_stale_ttl_store_paths)),
    MarkdownRule("level20_readme_and_harness_parity", "common", _std(verify_level20_readme_and_snippet_harness_parity)),
    MarkdownRule("root_manifest_paths", "common", _std(verify_root_manifest_paths)),
    MarkdownRule(
        "workspace_cargo_commands",
        "common",
        lambda c: verify_workspace_cargo_commands(
            c.md_file, c.text, c.repo_root, c.ws_cargo_catalog, c.errors, rel_posix=c.rel_md_posix,
        ),
    ),
    MarkdownRule(
        "all_features_flag_usage",
        "common",
        lambda c: verify_all_features_flag_usage(
            c.md_file, c.text, c.repo_root, c.crate_features_map, c.errors, rel_posix=c.rel_md_posix,
        ),
    ),
    MarkdownRule(
        "lesson_bullet_length",
        "common",
        lambda c: verify_lesson_bullet_length(
            c.md_file, c.text, c.repo_root, c.errors,
            max_chars=c.args.max_lesson_bullet_chars, rel_posix=c.rel_md_posix, doc=c.doc,
        ),
    ),
    MarkdownRule(
        "list_block_limits",
        "common",
        lambda c: verify_list_block_limits(
            c.md_file, c.text, c.repo_root, c.errors,
            max_chars=c.args.max_list_block_chars,
            max_items=c.args.max_list_block_items,
            rel_posix=c.rel_md_posix, doc=c.doc,
        ),
    ),
    MarkdownRule(
        "lesson_prose_length",
        "common",
        lambda c: verify_lesson_prose_length(
            c.md_file, c.text, c.repo_root, c.errors,
            max_chars=c.args.max_lesson_prose_chars, rel_posix=c.rel_md_posix, doc=c.doc,
        ),
    ),
    MarkdownRule(
        "blockquote_length",
        "common",
        lambda c: verify_blockquote_length(
            c.md_file, c.text, c.repo_root, c.errors,
            max_line_chars=c.args.max_blockquote_line_chars,
            max_bullet_chars=c.args.max_lesson_bullet_chars,
            max_block_chars=c.args.max_blockquote_block_chars,
            rel_posix=c.rel_md_posix, doc=c.doc,
        ),
    ),
    MarkdownRule("pedagogical_ordering", "common", _std(verify_pedagogical_ordering)),
    # --- Lesson-only rules ---
    MarkdownRule("lesson_readme_backlink", "lesson", _std_doc(verify_lesson_readme_backlink)),
    MarkdownRule("upper_lesson_intra_gates", "lesson", _std_doc(verify_upper_lesson_intra_duplication_and_guards)),
    MarkdownRule(
        "curriculum_pedagogy",
        "lesson",
        lambda c: verify_curriculum_pedagogy(
            c.md_file, c.text, c.repo_root, c.errors,
            strict_all=c.args.strict_pedagogy_all, rel_posix=c.rel_md_posix,
        ),
    ),
    MarkdownRule("level10_prose_function_parity", "lesson", _std_doc(verify_level10_prose_function_parity)),
    MarkdownRule("l10_l12_no_typestate_allow_pragmas", "lesson", _std_doc(verify_l10_l12_no_typestate_allow_pragmas)),
    MarkdownRule(
        "len_structure",
        "lesson",
        lambda c: verify_len_structure(
            c.md_file, c.text, c.repo_root, c.errors,
            strict_source_urls=c.args.strict_source_urls,
            source_url_levels=c.source_url_levels,
            rel_posix=c.rel_md_posix, doc=c.doc,
        ),
    ),
    MarkdownRule("companion_crate_links", "lesson", _std_doc(verify_companion_crate_links)),
    MarkdownRule("starter_lab_no_facade_links", "lesson", _std_doc(verify_starter_lab_no_facade_links)),
    MarkdownRule(
        "starter_lab_symbol_parity",
        "lesson",
        lambda c: verify_starter_lab_symbol_parity(
            c.md_file, c.text, c.repo_root, c.errors,
            crate_symbols_cache=c.exercise_symbol_cache, rel_posix=c.rel_md_posix,
        ),
    ),
    MarkdownRule(
        "example_link_symbol_parity",
        "lesson",
        lambda c: verify_example_link_symbol_parity(
            c.md_file, c.text, c.repo_root, c.errors,
            example_symbols_cache=c.example_symbol_cache,
            exercise_symbols_cache=c.exercise_symbol_cache,
            rel_posix=c.rel_md_posix,
        ),
    ),
    MarkdownRule("level03_macro_and_route_table", "lesson", _std(verify_level03_macro_hygiene_and_route_table_parity)),
    MarkdownRule("level06_inline_guard_rules", "lesson", _std_doc(verify_level06_inline_guard_rules)),
    MarkdownRule("level06_snippet_security", "lesson", _std_doc(verify_level06_snippet_security_guards)),
    MarkdownRule("owasp_matrix_bilingual_titles", "lesson", _std_doc(verify_owasp_matrix_bilingual_titles)),
    MarkdownRule("h2_numbering_continuity", "lesson", _std_doc(verify_h2_numbering_continuity)),
    MarkdownRule("no_legacy_worksheet_scaffolding", "lesson", _std_doc(verify_no_legacy_worksheet_scaffolding)),
    MarkdownRule("level05_03_refresh_token_rotation", "lesson", _std_doc(verify_level05_03_refresh_token_rotation_guard)),
    MarkdownRule("level05_tower_middleware_ordering", "lesson", _std_doc(verify_level05_tower_middleware_ordering)),
    MarkdownRule("level07_regression_guards", "lesson", _std_doc(verify_level07_regression_guards)),
    MarkdownRule("level08_level12_markdown_regression", "lesson", _std_doc(verify_level08_level12_markdown_regression_guards)),
    MarkdownRule(
        "level09_crate_symbol_parity",
        "lesson",
        lambda c: verify_level09_crate_symbol_parity(
            c.md_file, c.text, c.repo_root, c.errors,
            example_symbols_cache=c.example_symbol_cache, rel_posix=c.rel_md_posix, doc=c.doc,
        ),
    ),
    MarkdownRule("level09_structure_and_anti_stub", "lesson", _std_doc(verify_level09_structure_and_anti_stub_guardrails)),
    MarkdownRule("level09_pedagogy_and_parity", "lesson", _std_doc(verify_level09_pedagogy_and_parity_guards)),
    MarkdownRule("level09_quic_varint_and_vm", "lesson", _std_doc(verify_level09_quic_varint_and_vm_guards)),
    MarkdownRule("level09_security_helper_and_vm", "lesson", _std_doc(verify_level09_security_helper_and_vm_invariants)),
    MarkdownRule("cross_block_signature_arity", "lesson", _std_doc(verify_cross_block_signature_arity)),
    MarkdownRule("opening_walkthrough_symbol_parity", "lesson", _std_doc(verify_opening_walkthrough_symbol_parity)),
    MarkdownRule("walkthrough_identifier_parity", "lesson", _std(verify_walkthrough_identifier_parity)),
    MarkdownRule("no_lines_map_while_result_ok", "lesson", _std(verify_no_lines_map_while_result_ok)),
    MarkdownRule("predict_section_no_comment_spoilers", "lesson", _std(verify_predict_section_no_comment_spoilers)),
    MarkdownRule("no_duplicate_pub_mod_in_challenge", "lesson", _std(verify_no_duplicate_pub_mod_in_challenge_solution)),
    MarkdownRule("first_use_term_glossing", "lesson", _std_doc(verify_first_use_term_glossing)),
    MarkdownRule("axum_curl_response_parity", "lesson", _std_doc(verify_axum_curl_response_parity)),
    MarkdownRule("ebpf_unchecked_ctx_data_add", "lesson", _std_doc(verify_ebpf_unchecked_ctx_data_add_guard)),
    MarkdownRule("ebpf_verifier_invariants", "lesson", _std_doc(verify_ebpf_verifier_invariants)),
    MarkdownRule("level10_mmio_bitmask_add", "lesson", _std_doc(verify_level10_mmio_bitmask_add_guard)),
    MarkdownRule("level10_parity_guardrails", "lesson", _std_doc(verify_level10_parity_guardrails)),
    MarkdownRule("level11_re_lab_regression", "lesson", _std_doc(verify_level11_re_lab_regression_guard)),
    MarkdownRule("level11_05_slsa_ed25519_dsse_pae", "lesson", _std_doc(verify_level11_05_slsa_ed25519_dsse_pae_guard)),
    MarkdownRule(
        "lesson_table_row_length",
        "lesson",
        lambda c: verify_lesson_table_row_length(
            c.md_file, c.text, c.repo_root, c.errors,
            max_chars=c.args.max_lesson_table_row_chars, rel_posix=c.rel_md_posix, doc=c.doc,
        ),
    ),
    MarkdownRule(
        "closing_takeaway_length",
        "lesson",
        lambda c: verify_closing_takeaway_length(
            c.md_file, c.text, c.repo_root, c.errors,
            max_chars=c.args.max_closing_takeaway_chars, rel_posix=c.rel_md_posix, doc=c.doc,
        ),
    ),
    MarkdownRule(
        "post_table_duplication",
        "lesson",
        lambda c: verify_post_table_duplication(
            c.md_file, c.text, c.repo_root, c.errors,
            enabled=c.args.check_post_table_duplication, rel_posix=c.rel_md_posix, doc=c.doc,
        ),
    ),
    MarkdownRule(
        "core_snippet_line_cap",
        "lesson",
        lambda c: verify_core_snippet_line_cap(
            c.md_file, c.text, c.repo_root, c.errors,
            max_non_empty_lines=c.args.max_rust_block_lines, rel_posix=c.rel_md_posix, doc=c.doc,
        ),
    ),
    MarkdownRule("opening_fn_main_guard", "lesson", _std(verify_opening_fn_main_guard)),
    MarkdownRule("applied_opening_gate", "lesson", _std_doc(verify_applied_opening_gate)),
    MarkdownRule("opening_concept_ordering_guard", "lesson", _std_doc(verify_opening_concept_ordering_guard)),
    MarkdownRule("structural_multi_responsibility", "lesson", _std_doc(verify_structural_multi_responsibility_guard)),
    MarkdownRule("h2_multi_concept_density", "lesson", _std_doc(verify_h2_multi_concept_density_guard)),
    MarkdownRule("rust_block_cohesion", "lesson", _std(verify_rust_block_cohesion)),
    MarkdownRule("global_binding_clarity", "lesson", _std_doc(verify_global_binding_clarity)),
    MarkdownRule(
        "appendix_snippet_guardrails",
        "lesson",
        lambda c: verify_appendix_snippet_guardrails(
            c.md_file, c.text, c.repo_root, c.errors,
            max_lines=c.args.max_rust_block_lines, rel_posix=c.rel_md_posix, doc=c.doc,
        ),
    ),
    MarkdownRule("per_section_four_step_flow", "lesson", _std_doc(verify_per_section_four_step_flow)),
    MarkdownRule("no_mechanical_walkthrough_headings", "lesson", _std_doc(verify_no_mechanical_walkthrough_headings)),
    MarkdownRule("post_code_walkthroughs", "lesson", _std_doc(verify_post_code_walkthroughs)),
    MarkdownRule("lesson_backtick_token_density", "lesson", _std_doc(verify_lesson_backtick_token_density)),
    MarkdownRule("l5_l6_l11_analogy_and_walkthrough", "lesson", lambda c: verify_l5_l6_l11_analogy_and_walkthrough_guards(c.md_file, c.text, c.repo_root, c.errors, doc=c.doc)),
    MarkdownRule("main_body_table_lead_ins", "lesson", _std_doc(verify_main_body_table_lead_ins)),
    MarkdownRule("lesson_code_invariants", "lesson", _std_doc(verify_lesson_code_invariants)),
    # --- Non-lesson rules (READMEs & auxiliary docs) ---
    MarkdownRule("concept_first_opening", "non_lesson", _std_doc(verify_concept_first_opening)),
    MarkdownRule("non_lesson_first_use_term_glossing", "non_lesson", _std_doc(verify_first_use_term_glossing)),
    MarkdownRule("readme_no_obsolete_line_cap", "non_lesson", _std_doc(verify_readme_no_obsolete_line_cap)),
    MarkdownRule("non_lesson_level06_snippet_security", "non_lesson", _std_doc(verify_level06_snippet_security_guards)),
    MarkdownRule(
        "readme_table_row_length",
        "non_lesson",
        lambda c: verify_readme_table_row_length(
            c.md_file, c.text, c.repo_root, c.errors,
            max_chars=c.args.max_readme_table_row_chars, rel_posix=c.rel_md_posix, doc=c.doc,
        ),
    ),
    MarkdownRule("non_lesson_level10_parity", "non_lesson", _std_doc(verify_level10_parity_guardrails)),
    MarkdownRule(
        "non_lesson_table_row_length",
        "non_lesson",
        lambda c: verify_lesson_table_row_length(
            c.md_file, c.text, c.repo_root, c.errors,
            max_chars=c.args.max_lesson_table_row_chars, rel_posix=c.rel_md_posix, doc=c.doc,
        ),
    ),
    # --- Extended teaching non-lesson rules ---
    MarkdownRule(
        "ext_curriculum_pedagogy",
        "extended_non_lesson",
        lambda c: verify_curriculum_pedagogy(
            c.md_file, c.text, c.repo_root, c.errors,
            strict_all=c.args.strict_pedagogy_all, rel_posix=c.rel_md_posix,
        ),
    ),
    MarkdownRule("ext_walkthrough_identifier_parity", "extended_non_lesson", _std(verify_walkthrough_identifier_parity)),
    MarkdownRule("ext_predict_section_no_spoilers", "extended_non_lesson", _std(verify_predict_section_no_comment_spoilers)),
    MarkdownRule("ext_no_duplicate_pub_mod", "extended_non_lesson", _std(verify_no_duplicate_pub_mod_in_challenge_solution)),
    MarkdownRule(
        "ext_core_snippet_line_cap",
        "extended_non_lesson",
        lambda c: verify_core_snippet_line_cap(
            c.md_file, c.text, c.repo_root, c.errors,
            max_non_empty_lines=c.args.max_rust_block_lines, rel_posix=c.rel_md_posix, doc=c.doc,
        ),
    ),
    MarkdownRule(
        "ext_appendix_snippet_guardrails",
        "extended_non_lesson",
        lambda c: verify_appendix_snippet_guardrails(
            c.md_file, c.text, c.repo_root, c.errors,
            max_lines=c.args.max_rust_block_lines, rel_posix=c.rel_md_posix, doc=c.doc,
        ),
    ),
    MarkdownRule("ext_per_section_four_step_flow", "extended_non_lesson", _std_doc(verify_per_section_four_step_flow)),
    MarkdownRule("ext_no_mechanical_walkthrough_headings", "extended_non_lesson", _std_doc(verify_no_mechanical_walkthrough_headings)),
    MarkdownRule("ext_post_code_walkthroughs", "extended_non_lesson", _std_doc(verify_post_code_walkthroughs)),
    # --- Delegated per-file rules (invoked via `verify_len_structure` to preserve direct-caller parity) ---
    MarkdownRule("commonmark_spacing", "delegated", _std_doc(verify_commonmark_spacing)),
    MarkdownRule(
        "level08_regression_guards",
        "delegated",
        lambda c: verify_level08_regression_guards(c.md_file, c.text, c.repo_root, c.errors, doc=c.doc),
    ),
    # --- Fenced-block per-file rules (opt-in via `include_block_rules=True`) ---
    MarkdownRule(
        "external_snippet_hygiene",
        "block_common",
        lambda c: verify_external_snippet_hygiene(
            c.md_file, list(c.doc.rust_blocks), c.repo_root, c.errors, rel_posix=c.rel_md_posix,
        ),
    ),
    MarkdownRule(
        "lesson_code_block_governance",
        "block_lesson",
        lambda c: verify_lesson_code_block_governance(
            c.md_file, c.text, list(c.doc.rust_blocks), c.repo_root, c.errors, rel_posix=c.rel_md_posix,
        ),
    ),
    MarkdownRule(
        "rust_block_length",
        "block_extended_teaching",
        lambda c: [
            verify_rust_block_length(blk, c.repo_root, c.errors, max_lines=c.args.max_rust_block_lines)
            for blk in c.doc.rust_blocks
        ] and None,
    ),
    MarkdownRule(
        "consecutive_rust_block_walls",
        "block_extended_teaching",
        lambda c: verify_consecutive_rust_block_walls(
            c.md_file, c.text, list(c.doc.rust_blocks), c.repo_root, c.errors,
            max_lines=c.args.max_consecutive_rust_lines,
            min_prose_lines=c.args.min_interleaved_prose_lines,
            rel_posix=c.rel_md_posix,
        ),
    ),
    MarkdownRule(
        "lesson_rust_line_lengths",
        "block_extended_teaching",
        lambda c: verify_lesson_rust_line_lengths(
            c.md_file, list(c.doc.rust_blocks), c.repo_root, c.errors,
            max_chars=c.args.max_rust_line_chars, rel_posix=c.rel_md_posix,
        ),
    ),
)

RepoRuleFn = Callable[[pathlib.Path, List[str], Optional[List[pathlib.Path]]], None]


@dataclasses.dataclass(frozen=True, slots=True)
class RepoMarkdownRule:
    """Declarative repository-wide Markdown verification rule entry."""

    rule_id: str
    runner: RepoRuleFn


MARKDOWN_REPO_RULE_REGISTRY: Tuple[RepoMarkdownRule, ...] = (
    RepoMarkdownRule("prose_acronym_coverage", lambda r, e, f: verify_prose_acronym_coverage(r, f or [], e)),
    RepoMarkdownRule("glossary_acronym_completeness", lambda r, e, f: verify_glossary_acronym_completeness(r, f or [], e)),
    RepoMarkdownRule("no_zwnj_in_glossary_json", lambda r, e, _f: verify_no_zwnj_in_glossary_json(r, e)),
    RepoMarkdownRule("index_and_manifest_parity", lambda r, e, _f: verify_index_and_manifest_parity(r, e)),
    RepoMarkdownRule("bibliography_parity", lambda r, e, _f: verify_bibliography_parity(r, e)),
    RepoMarkdownRule("lesson_nav_chain", lambda r, e, f: verify_lesson_nav_chain(r, e, lesson_files=f)),
    RepoMarkdownRule("level_readme_symbol_locations", lambda r, e, _f: verify_level_readme_symbol_locations(r, e)),
    RepoMarkdownRule("shared_crate_public_api_export_parity", lambda r, e, _f: verify_shared_crate_public_api_export_parity(r, e)),
    RepoMarkdownRule("curriculum_snippet_harness_coverage", lambda r, e, _f: verify_curriculum_snippet_harness_coverage(r, e)),
    RepoMarkdownRule("shared_primitive_crates_parity", lambda r, e, _f: verify_shared_primitive_crates_parity(r, e)),
    RepoMarkdownRule("workspace_production_module_parity", lambda r, e, _f: verify_workspace_production_module_parity(r, e)),
)

# Shared helper / table submodules under `scripts/verifier/markdown_checks/` delegated by registered rule modules.
MARKDOWN_HELPER_MODULES: Dict[str, str] = {
    "arabic_glossary_registry": "arabic_term_glossing, arabic_prose_coverage, let_underscore_drop, parity_rules",
    "crate_lesson_manifest": "lesson_code_invariants",
    "level01_02_pedagogy_tables": "pedagogical_ordering, short_fn_main",
    "level06_appendix_guards": "level06_snippet_security",
    "level10_extra_guardrails": "level10_parity_guardrails",
    "rust_line_delims": "rust_block_length",
    "rust_public_api_ast": "lesson_code_invariants, public_api_export_parity",
    "snippet_assertion_gate": "snippet_harness_coverage",
    "snippet_replacement_gate": "snippet_harness_coverage",
    "walkthrough_intro_and_single_word": "walkthrough_identifiers",
}

__all__ = [
    "MARKDOWN_HELPER_MODULES", "MARKDOWN_REPO_RULE_REGISTRY", "MARKDOWN_RULE_REGISTRY",
    "MarkdownRule", "MarkdownRuleContext", "RepoMarkdownRule",
    "dispatch_markdown_rules", "dispatch_repo_markdown_rules",
]


def dispatch_markdown_rules(ctx: MarkdownRuleContext, *, include_block_rules: bool = False) -> None:
    """Execute all declarative Markdown rules matching `ctx`'s document scope."""
    active_scopes = {"common"}
    if include_block_rules:
        active_scopes.add("block_common")
    if ctx.is_lesson:
        active_scopes.add("lesson")
        if include_block_rules:
            active_scopes.add("block_lesson")
    else:
        active_scopes.add("non_lesson")
        if ctx.is_extended_teaching:
            active_scopes.add("extended_non_lesson")
    if include_block_rules and ctx.is_extended_teaching:
        active_scopes.add("block_extended_teaching")
    for rule in MARKDOWN_RULE_REGISTRY:
        if rule.scope in active_scopes:
            rule.runner(ctx)


def dispatch_repo_markdown_rules(
    repo_root: pathlib.Path,
    errors: List[str],
    *,
    all_files: Optional[List[pathlib.Path]] = None,
    lesson_files: Optional[List[pathlib.Path]] = None,
    rule_id: Optional[str] = None,
) -> None:
    """Execute all (or a single `rule_id`) declarative repository-wide Markdown verification rules."""
    nav_files = lesson_files if lesson_files is not None else all_files
    for rule in MARKDOWN_REPO_RULE_REGISTRY:
        if rule_id is not None and rule.rule_id != rule_id:
            continue
        files_arg = nav_files if rule.rule_id == "lesson_nav_chain" else all_files
        rule.runner(repo_root, errors, files_arg)
        if rule_id is not None:
            return
    if rule_id is not None:
        raise KeyError(f"Unknown repo markdown rule_id: {rule_id!r}")
