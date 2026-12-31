"""Lazy PEP 562 facade for `verifier.exercise_checks`."""

from __future__ import annotations

import pathlib
from typing import Dict, List, Tuple

from verifier.lazy_facade import make_lazy_facade

_EXPORTS: Dict[str, Tuple[str, ...]] = {
    'verifier.cargo_checks': (
        'CrateSymbolIndex', 'NON_CRATE_RUST_SYMBOLS', 'STARTER_LAB_MARKER_RE',
        'extract_linked_exercise_crates', 'collect_crate_features_map',
        'discover_helper_exercise_crates', 'discover_loom_exercise_crates',
        'extract_compile_fail_doctests',
    ),
    'verifier.core': (
        'ACTIVE_NO_STD_RE', 'ADDITIVE_AFTER_COUNT_RE', 'ADDITIVE_CLAUSE_LINE_RE',
        'ALL_MILESTONE_COVERAGE_RE', 'ANTI_SPOILER_EXERCISE_DIR_RE', 'ANTI_SPOILER_LEVEL_DIR_RE',
        'ARABIC_EXERCISE_COUNT_RE', 'BLOCKQUOTE_PREFIX_RE', 'CARGO_TOML_PACKAGE_NAME_RE',
        'CompileFailDoctest', 'EX_CRATE_LEVEL_RE', 'EX_CRATE_NAME_RE', 'HTML_DETAILS_SUMMARY_RE',
        'LEVEL_DIR_NUM_RE', 'MARKDOWN_HEADING_RE', 'MARKDOWN_HR_RE', 'MARKDOWN_LIST_ITEM_RE',
        'REQUIRED_WORKSPACE_EDITION', 'RUSTC_EMITTED_ERROR_CODE_RE', 'RUSTC_ERROR_CODE_RE',
        'Stats', 'TEST_ATTR_LINE_RE', 'ZERO_DEPENDENCY_CLAIM_RE', 'ZERO_DEP_DEFAULT_SCOPE_RE',
        'ZERO_DEP_RUNTIME_SCOPE_RE', 'WAVE2_STATE_BOUND_RE', 'crate_package_name',
        'find_matching_angle', 'find_matching_paren_end', 'is_fence_close', 'parse_fence_open',
        'parse_workspace_members', 'rustc_worker_count', 'collect_markdown_files',
        'extract_fenced_blocks', 'first_diagnostic_line', 'strip_fenced_blocks_for_links',
    ),
    'verifier.parsers': (
        'CargoWorkspaceResolver', 'FeatureActivation', 'YamlParseError',
        'collect_all_declared_dep_extra_features', 'expand_feature_activations',
        'extract_markdown_http_link_urls', 'is_rust_fence_info', 'parse_fence_info_tokens',
        'parse_yaml_workflow',
    ),
    'verifier.rust_audit': (
        'audit_ast_checks_via_audit', 'classify_block', 'count_inline_cfg_test_lines_via_audit',
        'extract_fn_body_spans', 'get_cfg_test_spans_via_audit', 'get_rust_symbol_index',
        'inspect_exercise_via_audit', 'lex_rust2024_via_audit', 'mask_rust_literals',
        'strip_line_comments', 'symbol_index_via_audit',
    ),
    'verifier.snapshot': (
        'RepoSnapshot', 'get_active_snapshot', 'snapshot_iter_manifests',
        'snapshot_iter_rs_files', 'snapshot_read_text', 'use_snapshot',
    ),
    '.test_count_helpers': (
        'CFG_TEST_PATH_MOD_RE', 'CHECKLIST_TOTAL_COUNT_RE', 'FILE_TEST_SUBCOUNT_CLAIM_RE',
        'INLINE_CONTAINS_TOTAL_RE', 'INLINE_SUM_TOTAL_RE', 'PAREN_DRILLS_TERM_RE',
        'PAREN_SUBCOUNT_TERM_RE', 'PAREN_SUM_PREFIX_RE', 'UNIT_INTEGRATION_SUBCOUNT_RE',
        '_SCRIPTS_DIR', '_check_exercises_readme_count_row',
        '_check_level_readme_exercise_counts', '_count_crate_test_functions_by_file',
        '_extract_parenthetical_groups', '_parse_plus_subcount_terms',
        '_resolve_effective_file_test_counts',
    ),
    '.exercise_test_counts': (
        'CARGO_COMPILE_ERROR_RE', 'CARGO_TEST_PASSING_LINE_RE', 'CARGO_TEST_SUMMARY_RE',
        'CargoTestSummary', '_verify_loom_per_test_fallback', '_verify_loom_starter_tests_fail',
        'parse_cargo_test_output', 'verify_exercise_test_counts',
    ),
    '.lesson_exercise_coverage': ('LESSON_EXERCISE_COVERAGE', 'discover_non_appendix_lessons', 'verify_lesson_exercise_coverage'),
    '.starter_tests_fail': (
        '_WAVE2_DOC_HEADING_RE', '_WAVE2_DRILL_FIX_SYNTAX_PATTERNS',
        '_WAVE2_DRILL_GIVEAWAY_PATTERNS', '_WAVE2_DRILL_REPR_ATTR_RE',
        '_WAVE2_DRILL_UNSAFE_ATTR_RE', '_WAVE2_GENERIC_STRUCT_HEAD_RE',
        '_WAVE2_SAFETY_COMMENT_RE', '_WAVE2_SAFETY_DOC_HEADING_RE',
        '_WAVE2_SEALED_TRAIT_RE', '_extract_typestate_symbols_in_source', '_normalize_rust_attr',
        'verify_exercise_compile_fail_probe_parity',
        'verify_exercise_typestate_compile_fail_coverage', 'verify_starter_tests_fail',
        'verify_untested_public_todo_starter_apis',
    ),
    '.drill_comment_spoilers': (
        '_GENERIC_IMPL_METHOD_NAMES', '_STRUCT_DEF_RE', 'collect_exercise_todo_free_fns',
        'collect_exercise_todo_impl_methods', 'collect_exercise_todo_trait_methods',
        'discover_anti_spoiler_level_mappings', 'extract_free_fn_definitions',
        'extract_impl_method_definitions', 'extract_trait_method_definitions',
        'verify_ex05_module_readme_parity',
    ),
    '.starter_arabic_parity': ('verify_starter_arabic_parity',),
    '.lesson_exercise_anti': (
        '_CHALLENGE_BACKTICK_RE', '_CHALLENGE_BARE_IDENT_CREATE_RE', '_CHALLENGE_BARE_PREFIX_RE',
        '_CHALLENGE_CREATE_FN_BEFORE_RE', '_CHALLENGE_DETAILS_OPEN_RE',
        '_CHALLENGE_FN_PREFIX_RE', '_CHALLENGE_HEADING_RE', '_CHALLENGE_HELPER_BEFORE_RE',
        '_CHALLENGE_IMPL_HEADER_RE', '_CHALLENGE_NEXT_SECTION_RE',
        '_CHALLENGE_QUALIFIED_PREFIX_RE', '_CHALLENGE_SELF_PARAM_RE',
        '_CHALLENGE_TRAIT_CTX_BEFORE_RE', '_CHALLENGE_TRAIT_INLINE_RE',
        '_CHALLENGE_TYPED_PARAM_RE', '_CHALLENGE_TYPE_CTX_AFTER_RE',
        '_CHALLENGE_TYPE_CTX_BEFORE_RE', '_CHALLENGE_TYPE_IDENT_RE',
        '_collect_drill_target_symbols', '_extract_challenge_line_ranges',
        '_split_balanced_parens', 'extract_lesson_challenge_prompt',
        'verify_lesson_exercise_anti_spoilers',
    ),
    '.extract_challenge_requested': (
        '_UNIFIED_DRILL_IGNORED_SYMBOLS', '_collect_all_exercise_todo_free_fns',
        '_collect_unified_drill_symbols', '_extract_lesson_challenge_spans',
        '_extract_top_level_rust_symbols', 'extract_challenge_requested_signatures',
        'extract_challenge_requested_symbols', 'verify_cross_level_challenge_anti_spoilers',
        'verify_lesson_challenge_self_spoilers',
    ),
    '.challenge_solution_parity': ('verify_lesson_challenge_solution_parity', 'verify_lesson_walkthrough_consistency'),
    '.cross_level_drill': (
        'PROSE_SYMBOL_DRIFT_GENERIC_EXEMPTIONS', '_DRILL_HARNESS_DRIVER_RE',
        '_DRILL_LEGACY_BINARY_RE', '_EXERCISE_TEST_FALLBACK_RE',
        '_PROSE_DRIFT_BACKTICK_SPAN_RE', '_PROSE_DRIFT_CHALLENGE_HEADING_RE',
        '_PROSE_DRIFT_DETAILS_CLOSE_RE', '_PROSE_DRIFT_DETAILS_OPEN_RE',
        '_PROSE_DRIFT_LAB_MENTION_RE', '_PROSE_DRIFT_NAV_LINE_RE', '_PROSE_DRIFT_PUB_TYPE_RE',
        '_collect_exercise_public_types', '_collect_prose_drift_exempt_lines',
        'verify_cross_level_drill_anti_spoilers', 'verify_drill_harness_guard_coverage',
        'verify_drill_stub_rejection', 'verify_drill_stub_rejection_for_crates',
        'verify_no_exercise_test_fallback_engines',
    ),
    '.lesson_prose_symbol': (
        '_DRILL_DEFINED_ITEM_RE', '_DRILL_EXTERNAL_DRIVER_RE', '_DRILL_SYMBOL_IGNORED_NAMES',
        '_EMBEDDED_DRILL_SOLUTION_RE', '_L05_ANTI_SPOILER_PATTERNS',
        '_L08_ANTI_SPOILER_PATTERNS', '_NEGATIVE_FIXTURE_BINDING_RE', '_RAW_DRILL_FN_MAIN_RE',
        '_collect_crate_drill_functions', '_collect_crate_drill_metadata',
        '_collect_crate_src_todo_functions', '_extract_drill_string_candidates',
        'verify_lesson_prose_symbol_drift', 'verify_level08_abi_and_anti_spoilers',
    ),
    '.embedded_drill_solutions': (
        '_L09_ANTI_SPOILER_PATTERNS', '_L09_DEBUG_IMPL_RE', '_L09_SECRET_TUPLE_32_RE',
        '_collect_drill_string_probes_for_file', '_collect_src_todo_probes_for_file',
        'collect_exercise_drill_prewarm_literals',
        'verify_embedded_drill_solutions_and_l05_anti_spoilers',
    ),
    '.level09_structural_anti': (
        '_classify_exercise_external_deps', '_crate_external_dependency_names',
        '_lockfile_has_external_packages', 'verify_exercise_readme_inventory',
        'verify_level09_structural_anti_spoilers',
    ),
    '.exercise_zero_dependency': (
        '_BLOCK_COMMENT_RE', '_CONST_INCLUDE_STR_BINDING_RE',
        '_DRILL_HEADER_LITERAL_HINT_PATTERNS', '_DRILL_SUITE_GUARD_CALL_RE',
        '_DRILL_SUITE_SELF_CHECK_CALL_RE', '_EX02_DRILL_HEADER_BARE_HRTB_RE',
        '_FETCH_UPDATE_GUARD_LITERAL_RE', '_FORBIDDEN_BODY_COMPACT_RE',
        '_FORBIDDEN_LEARNER_LIB_DRILL_SYMBOL_RE', '_GUARD_CALLBACK_IDENT_RE',
        '_INCLUDE_STR_CALL_RE', '_LET_INCLUDE_STR_BINDING_RE', '_PARSED_SOURCE_PARSE_CALL_RE',
        '_SIMPLE_IDENT_ARG_RE', '_TRY_UPDATE_GUARD_LITERAL_RE',
        '_UNCACHED_PARSED_SOURCE_CALL_RE', '_VERIFIER_AUDIT_CALL_RE',
        '_extract_include_str_target_at', '_extract_rust_string_literal',
        '_verify_drill_header_literal_hints', 'collect_exercise_drill_files',
        'extract_drill_header_error_codes', 'verify_drill_file', 'verify_exercise_drills',
        'verify_exercise_zero_dependency_claims',
    ),
    '.harness_and_api_key_guards': (
        '_API_KEY_ENCAPSULATED_STRUCTS', '_API_KEY_ENCAPSULATED_TARGETS',
        '_check_api_key_struct_encapsulation', '_check_deprecated_fetch_update_guards',
        '_check_guarded_crate_harness_isolation', '_check_repeated_uncached_include_str_parses',
    ),
    '.exercise_guard_anti': (
        '_EX01_CLOSURE_RE', '_EX01_FN_GENERIC_HEAD_RE', '_EX01_FORBIDDEN_SYNTAX_PATTERNS',
        '_EX03_MUTATION_LAB_REQUIRED_SYMBOLS', '_EX03_REQUIRED_PATHS',
        '_EXERCISE_STRUCTURAL_GUARD_EXPECTATIONS', '_extract_balanced_angle_body',
        '_split_top_level_generic_params', 'verify_ex01_level1_syntax_only',
        'verify_exercise_guard_anti_regression',
    ),
    '.exercise_structural_and': (
        '_EX10_BUILDER_FN_RE', '_EX10_CLEAR_ZEROIZE_CALL_RE',
        '_EX10_INLINE_GUARD_BYPASS_TEST_RE', '_EX10_LIB_REQUIRED_XDP_REEXPORTS',
        '_EX10_PARSED_SOURCE_LITERAL_RE', '_EX10_REQUIRED_NON_EXHAUSTIVE_ERROR_ENUMS',
        '_EX10_REQUIRED_XDP_CONSTS', '_EX10_VLAN_ETHERTYPE_RE',
        '_extract_be16_slice_write_value', '_extract_braced_fn_body',
        '_extract_cfg_test_for_ex10', '_has_nonzero_be16_slice_write',
        '_resolve_ex10_builder_l3_offset', '_verify_ex10_milestone_builders',
        'verify_exercise_newtype_privacy', 'verify_exercise_structural_and_level3_parity',
    ),
    '.ex10_nostd_mmio': ('_verify_ex10_src_enums_and_guards', '_verify_ex10_xdp_module', 'verify_ex10_nostd_mmio_parity'),
    '.sloc_and_inline': (
        '_EX04_MULTI_SEED_RE', '_L04_EXAMPLES_COUNT_RE', '_L04_README_TOKIO_COUNT_RE',
        '_L04_TOKIO_TEST_ATTR_RE', '_MAX_INLINE_CFG_TEST_RATIO_PCT', '_MAX_NON_TEST_FN_LINES',
        '_MAX_SRC_FILE_SLOC_BUDGET', '_is_dedicated_test_submodule_file',
        'check_sloc_ceilings_zero_slack', 'verify_ex04_concurrency_completeness',
        'verify_level04_readme_parity', 'verify_sloc_and_inline_test_guardrails',
    ),
}
_STDLIB_EXPORTS = frozenset({'json', 'os', 'pathlib', 're', 'shutil', 'subprocess', 'sys', 'tempfile'})
_SYMBOL_TO_MODULE, __getattr__, __dir__ = make_lazy_facade(
    __name__, globals(), _EXPORTS, stdlib_exports=_STDLIB_EXPORTS
)


def verify_drill_comment_spoilers(repo_root: pathlib.Path, errors: List[str]) -> None:
    """Run drill comment anti-spoiler checks plus starter `todo!()` Arabic parity checks."""
    from .drill_comment_spoilers import verify_drill_comment_spoilers as _verify_spoilers
    from .starter_arabic_parity import verify_starter_arabic_parity

    _verify_spoilers(repo_root, errors)
    verify_starter_arabic_parity(repo_root, errors)
