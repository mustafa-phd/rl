"""Static symbol-to-subpackage export map for the PEP 562 lazy `verify_course` facade."""

from __future__ import annotations

from typing import Dict, Tuple

from verifier.rust_audit import dump_audit_registry


def _registry_security_facade_exports() -> Tuple[str, ...]:
    names = [
        str(entry["repo_guard_name"])
        for entry in dump_audit_registry().values()
        if isinstance(entry.get("repo_guard_name"), str)
        and entry["repo_guard_name"]
        and bool(entry.get("facade_export", False))
    ]
    return tuple(sorted(set(names)))


VERIFY_COURSE_EXPORTS: Dict[str, Tuple[str, ...]] = {
    'verifier.core': (
        'ALL_COURSE_LEVELS', 'REBUILT_APPLIED_LEVELS',
    ),
    'verifier.security_checks': (
        'EX05_OIDC_AZP_TEMPORAL_VECTORS', 'EX10_NOSTD_PARITY_VECTORS',
        'EX11_HARDENING_PARITY_VECTORS', 'extract_fn_decl_and_body_spans', 'find_matching_brace',
        'verify_rust_file_typestate_compliance', 'verify_typestate_compliance',
        'verify_cve_factual_guardrails', 'verify_duplicate_ct_eq_definitions',
        'verify_security_drift_guardrails', 'verify_ssrf_numeric_ip_pinning_guardrails',
        'verify_auth_extractor_encapsulation_guardrails',
        'verify_primitive_security_policy_enums_and_issuer_guardrails',
        'verify_session_auth_security_drift_guardrails', 'verify_jwt_claims_guardrails',
        'verify_policy_struct_encapsulation_guardrails',
        'verify_preauth_error_zero_alloc_guardrails',
        'verify_rust_file_security_drift_guardrails', 'verify_examples_target_feature_safety',
        'verify_exercise_security_parity',
        'verify_no_option_unwrap_or_default_in_typestate_builders',
        'verify_single_global_alloc_harness', 'verify_invariant_secret_zeroize_guard',
        'verify_token_issuer_secret_string_returns', 'verify_ttl_store_consumer_hygiene',
        'run_ex_guard_audit', 'verify_json_redaction_validity',
        'verify_level1_redaction_hardening', 'verify_unsafe_code_governance',
        'verify_verifier_sealing_and_secret_derives',
        'verify_stack_buf_and_zeroization_guardrails', 'verify_canonical_encoder_no_panics',
        'verify_durable_persistent_honesty', 'verify_level09_security_parity',
        'verify_concurrency_limit_per_route_guardrail',
        'verify_level05_pedagogical_security_parity',
        'verify_no_hardcoded_past_clock_timestamps',
        'verify_level11_vault_guard',
    ) + _registry_security_facade_exports(),
    'verifier.cargo_checks': (
        'ALLOWED_UNSAFE_CRATES', 'resolve_block_edition', 'prepare_rust_block_source',
        'verify_rust_block', 'classify_external_rust_block', 'verify_all_features_flag_usage',
        'verify_root_manifest_paths', 'verify_workspace_cargo_commands',
        'verify_workspace_manifest_hygiene', 'verify_ci_example_parity',
        'discover_miri_eligible_unsafe_crates',
        'discover_nostd_crates', 'verify_ci_exercise_loom_parity',
        'verify_ci_shared_crate_parity', 'verify_workflow_policy',
        'verify_miri_block',
        'verify_example_link_symbol_parity', 'verify_exercise_readme_symbol_parity',
        'verify_starter_lab_symbol_parity',
        'verify_authority_primitives_boundaries', 'verify_examples_readme_inventory',
        'verify_examples_readme_symbol_parity', 'verify_workspace_primitive_coverage',
        'verify_canonical_auth_ownership', 'verify_canonical_transport_hsm_ownership',
        'verify_bincode_ban_manifests', 'verify_compile_fail_doctests',
        'verify_manifest_split_debuginfo', 'verify_protocol_struct_encapsulation',
        'verify_toml_block_split_debuginfo', 'verify_workspace_clippy',
        'verify_workspace_formatting',
    ),
    'verifier.markdown_checks': (
        'BASIC_SYNTAX_RETEACH_RULES', 'CrossLevelTopicOwnershipRule', 'CROSS_LEVEL_TOPIC_OWNERS',
        'CodeBlock', 'DEFAULT_MAX_LESSON_TABLE_ROW_CHARS', 'DEFAULT_MAX_README_TABLE_ROW_CHARS',
        'DEFAULT_MAX_RUST_BLOCK_LINES', 'REBUILT_APPENDIX_LEVELS',
        'REBUILT_STRICT_NON_RUST_LINE_LEVELS', 'REBUILT_STRICT_RUST_LINE_LEVELS',
        'REBUILT_WORKING_OPENING_LEVELS', 'extract_block_expected_error_codes',
        'is_miri_compile_only_tool_block', 'should_skip_block',
        'normalize_source_url', 'verify_bibliography_parity', 'verify_index_and_manifest_parity',
        'verify_lesson_nav_chain', 'verify_lesson_readme_backlink',
        'verify_no_cross_level_duplicate_rust_blocks', 'verify_no_duplicate_compile_fail_blocks',
        'verify_no_near_duplicate_positive_blocks', 'extract_markdown_heading_slugs',
        'verify_cross_level_topic_ownership', 'verify_relative_links',
        'verify_scientific_claims', 'verify_companion_crate_links', 'verify_course_exclusions',
        'verify_source_urls', 'verify_standalone_framing', 'verify_starter_lab_no_facade_links',
        'verify_toolchain_policy_prose', 'verify_consecutive_rust_block_walls',
        'verify_lesson_rust_line_lengths', 'verify_rust_block_length',
        'verify_rust_block_line_length', 'verify_adjacent_fenced_blocks',
        'verify_lesson_backtick_token_density', 'verify_lesson_bullet_length',
        'verify_lesson_prose_length',
        'verify_lesson_table_row_length', 'verify_list_block_limits',
        'verify_readme_table_row_length', 'verify_blockquote_length',
        'verify_closing_takeaway_length', 'verify_gfm_table_columns', 'verify_heading_table_spacing',
        'verify_post_table_duplication', 'verify_len_structure', 'verify_lesson_line_count',
        'verify_markdown_bold_delimiters', 'verify_external_snippet_hygiene',
        'verify_lesson_code_block_governance', 'verify_bincode_ban_markdown',
        'verify_clippy_lint_group_accuracy', 'DEFAULT_CURRICULUM_SHORT_FN_MAIN_MAX_LINES',
        'verify_pedagogical_ordering', 'verify_concept_first_opening',
        'verify_level10_prose_function_parity', 'verify_level_quality_guardrails',
        'verify_short_fn_main_wrappers', 'verify_appendix_snippet_guardrails',
        'verify_core_snippet_line_cap', 'verify_main_body_table_lead_ins',
        'verify_post_code_walkthroughs', 'verify_rebuilt_level_guardrails',
        'verify_curriculum_pedagogy', 'verify_l10_l12_no_typestate_allow_pragmas',
        'verify_readme_no_obsolete_line_cap',
        'verify_arabic_terminology_hygiene', 'verify_let_underscore_drop_myth',
        'verify_level09_crate_symbol_parity',
        'verify_level09_structure_and_anti_stub_guardrails', 'verify_excluded_platform_domains',
        'verify_level05_03_regression_guards', 'verify_level10_parity_guardrails',
        'verify_level08_regression_guards', 'verify_walkthrough_identifier_parity',
        'verify_level03_macro_hygiene_and_route_table_parity',
        'verify_level05_tower_middleware_ordering',
        'verify_level11_05_slsa_ed25519_dsse_pae_guard',
        'verify_level20_readme_and_snippet_harness_parity',
        'verify_crate_lesson_manifest_coverage',
        'verify_lesson_code_invariants',
    ),
    'verifier.exercise_checks': (
        'extract_markdown_http_link_urls', 'REQUIRED_WORKSPACE_EDITION', 'is_fence_close',
        'parse_fence_open', 'collect_markdown_files', 'lex_rust2024_via_audit', 'classify_block',
        'mask_rust_literals', 'strip_line_comments', 'discover_helper_exercise_crates',
        'discover_loom_exercise_crates', 'extract_compile_fail_doctests',
        'parse_cargo_test_output', 'verify_exercise_test_counts',
        'discover_non_appendix_lessons', 'verify_lesson_exercise_coverage',
        'verify_exercise_typestate_compile_fail_coverage', 'verify_starter_tests_fail',
        'collect_exercise_todo_free_fns', 'collect_exercise_todo_impl_methods',
        'collect_exercise_todo_trait_methods', 'discover_anti_spoiler_level_mappings',
        'extract_free_fn_definitions', 'verify_drill_comment_spoilers',
        'verify_ex05_module_readme_parity', 'verify_lesson_exercise_anti_spoilers',
        'verify_cross_level_challenge_anti_spoilers', 'verify_lesson_challenge_self_spoilers',
        'verify_cross_level_drill_anti_spoilers',
        'verify_drill_harness_guard_coverage', 'verify_drill_stub_rejection',
        'verify_no_exercise_test_fallback_engines', 'verify_lesson_prose_symbol_drift',
        'verify_level08_abi_and_anti_spoilers',
        'verify_embedded_drill_solutions_and_l05_anti_spoilers',
        'verify_exercise_readme_inventory',
        'verify_level09_structural_anti_spoilers', 'verify_drill_file', 'verify_exercise_drills',
        'verify_exercise_zero_dependency_claims', 'verify_ex01_level1_syntax_only',
        'verify_exercise_guard_anti_regression', 'verify_exercise_newtype_privacy',
        'verify_exercise_structural_and_level3_parity', 'verify_ex10_nostd_mmio_parity',
        'verify_ex04_concurrency_completeness', 'verify_level04_readme_parity',
        'verify_sloc_and_inline_test_guardrails',
        'verify_untested_public_todo_starter_apis',
    ),
    'verifier.meta_lint': (
        'verify_verifier_meta_lint',
    ),
    'verifier.cli': (
        'RepoSnapshot', 'Stats', 'extract_fenced_blocks', 'WorkspaceCargoCatalog',
        'collect_crate_features_map', 'collect_workspace_cargo_metadata',
        'verify_external_rust_blocks', 'setup_miri_crate', 'main',
    ),
}
VERIFY_COURSE_SYMBOL_TO_MODULE: Dict[str, str] = {
    sym: mod for mod, syms in VERIFY_COURSE_EXPORTS.items() for sym in syms
}
VERIFY_COURSE_STDLIB_EXPORTS = frozenset({'json', 'os', 're', 'shutil', 'tempfile'})
VERIFY_COURSE_SUBPACKAGE_ALIASES: Dict[str, str] = {
    '_cargo_checks': 'verifier.cargo_checks',
    '_cli': 'verifier.cli',
    '_core': 'verifier.core',
    '_exercise_checks': 'verifier.exercise_checks',
    '_markdown_checks': 'verifier.markdown_checks',
    '_parsers': 'verifier.parsers',
    '_rust_audit': 'verifier.rust_audit',
    '_security_checks': 'verifier.security_checks',
    '_snapshot': 'verifier.snapshot',
}
